package packet

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
)

// Stats is a per-session packet count. Sent and Recv are framed packets written
// to and read from the client's stream; Dropped counts packets the session
// discarded (queue full, no route, non-IP, or oversized); Spoofed counts
// uplink packets dropped because their source address was not one assigned to
// the session (U8 source-address binding). Spoofed drops are not also counted
// in Dropped.
type Stats struct {
	Sent    int64
	Recv    int64
	Dropped int64
	Spoofed int64
}

// ServerOptions configures a Server.
type ServerOptions struct {
	// QueueSize is the per-client send queue in packets; default defaultQueueSize
	// when zero or negative.
	QueueSize int
	// Log, when non-nil, is called for notable events (drops, register, detach).
	Log func(event string, kv ...any)
	// OnPlaneDeath, when non-nil, is called when the shared server TUN read
	// loop ends on an error that is NOT the server's own teardown: the data
	// plane is dead while the process still believes it is up, and only the
	// caller can decide what that means (the daemon takes itself down with a
	// non-zero exit; ruling D4). It is never called after Close, and never
	// called twice.
	OnPlaneDeath func(err error)
	// OnSpoofed, when non-nil, is called at most once per session the first
	// time that session sends an uplink packet whose source address is not
	// one of its assigned addresses (U8). The arguments are the client ID,
	// the packet's claimed source, and the session's assigned address for
	// that packet's family ("none" when the session has no address in that
	// family). It is a notification for the operator log; the drop itself
	// happens regardless.
	OnSpoofed func(clientID, src, assigned string)
}

const defaultQueueSize = 256

// ErrDuplicate is returned by Register when an address of either family is
// already active. The wrapped error names the colliding address.
var ErrDuplicate = errors.New("packet: ip already registered")

// client is one registered client's internal state on the server.
type client struct {
	id  string
	ip  netip.Addr // assigned IPv4; always set, and the v4 table key
	ip6 netip.Addr // assigned IPv6; zero when unset, and the v6 table key when set
	// st is the client's stream. It is nil between Reserve and Activate
	// (X1/L3-3: the claim exists before the pumps that consume the stream),
	// and read by the pumps only once Activate has started them.
	st    *Stream
	queue chan []byte // bounded per-client send queue (server -> client)

	// admitMu serializes queue admission (push) with queue retirement
	// (writePump's final drain). A producer either completes its enqueue
	// before retirement starts — so the final drain gives the packet a
	// disposition — or sees retired and counts the drop itself, so every
	// accepted push lands exactly one final disposition before the pumps
	// exit (X1/L4-6). retired latches that state for the producers.
	admitMu sync.Mutex
	retired atomic.Bool
	// sent, recv, dropped and spoofed are the session's packet counters,
	// read by Stats and the close line while the pumps update them. Typed
	// atomics keep 64-bit access safe on 32-bit builds (L4-2).
	sent     atomic.Int64
	recv     atomic.Int64
	dropped  atomic.Int64
	spoofed  atomic.Int64
	stop     chan struct{} // closed to stop the pumps
	detached atomic.Bool   // set once by Detach/Close

	// spoofLogged latches the one operator-log line per session for U8
	// source-address binding: the first spoofed uplink is reported, the rest
	// are only counted (the session's close line carries the total).
	spoofLogged atomic.Bool

	// done closes when the session is gone for good: the read pump ended (on
	// any error, or a clean EOF), the downlink write pump hit a terminal
	// stream-write failure (L4-3), or the session was detached. This is how a
	// dead stream reaches the session's lifecycle owner NOW instead of
	// leaving an active-but-undeliverable session behind (U6). endErr
	// carries the first real reason, nil for clean ends.
	done     chan struct{}
	doneOnce sync.Once
	errMu    sync.Mutex
	endErr   error

	// pumps tracks the session's two pumps so the reaper can drop the client
	// from the server's live set exactly when both are gone (U6: Register
	// adds, session exit removes; the set no longer grows per reconnect).
	pumps sync.WaitGroup
}

// end closes done exactly once and records the first non-clean reason the
// session ended. io.EOF is a clean end and never recorded.
func (c *client) end(err error) {
	c.doneOnce.Do(func() {
		if err != nil && !errors.Is(err, io.EOF) {
			c.errMu.Lock()
			c.endErr = err
			c.errMu.Unlock()
		}
		close(c.done)
	})
}

// ServerSession is one registered client on a Server.
type ServerSession struct {
	cl  *client
	srv *Server
}

// Stats returns the session's packet counters.
func (ss *ServerSession) Stats() Stats {
	c := ss.cl
	return Stats{
		Sent:    c.sent.Load(),
		Recv:    c.recv.Load(),
		Dropped: c.dropped.Load(),
		Spoofed: c.spoofed.Load(),
	}
}

// Done returns a channel closed when this session ends for good: its stream
// died (any read error, including a clean EOF), its downlink write failed
// terminally (L4-3), or the session was detached. A daemon selects on it so a
// dead stream retires the session immediately with its real reason instead of
// letting it linger as active (U6).
func (ss *ServerSession) Done() <-chan struct{} { return ss.cl.done }

// Err reports why the session's stream died: nil while it runs, nil for a
// clean end-of-file, and the first read error or terminal downlink write
// error otherwise (a protocol error, a closed transport, and so on). X1
// (L4-3) added the write side: a stream-write failure that is not a
// packet-local validation drop ends the session and rides here.
func (ss *ServerSession) Err() error {
	c := ss.cl
	c.errMu.Lock()
	defer c.errMu.Unlock()
	return c.endErr
}

// Wait blocks until the session's pumps have finished: after Detach (and
// once the stream has been closed so the read pump can unblock), it marks
// the completion point after which the session's counters are final. The
// daemon takes its close-line snapshot behind a Wait so every accepted
// queue push has reached its one disposition (sent or dropped) before the
// line is written (X1/L4-6). It returns immediately for a reserved session
// that was never activated, as it has no pumps.
func (ss *ServerSession) Wait() { ss.cl.pumps.Wait() }

// Detach stops the session's pumps, drains its queue, and removes the table
// entries — the v4 one and, when the client holds one, the v6 one — if they
// still point at this session (so a reconnect of the same IP is not detached by
// the old session's cleanup). The client's IP claims are released here, which
// makes the address immediately reusable by the next registration. It is
// idempotent.
//
// X1 (L4-4) fixes the ordering the release depends on: the stop signal that
// revokes the old reader's routing authority closes BEFORE the table claim
// becomes reusable, so a reader paused mid-read sees its authority revoked
// by the time the next generation can claim the address, and the read pump
// refuses to route anything after stop.
func (ss *ServerSession) Detach() {
	c := ss.cl
	if c.detached.CompareAndSwap(false, true) {
		close(c.stop)
	}
	c.end(nil)
	ss.srv.evict(c)
}

// Server multiplexes packets across clients over one shared server TUN. It reads
// the TUN and routes return packets to the owning client's queue; per client it
// reads the client's stream, demultiplexes by destination (direct to another
// client, otherwise to the TUN uplink), and drains the client's queue back to the
// client's stream.
type Server struct {
	mu           sync.Mutex             // guards table, table6 and all
	table        map[netip.Addr]*client // IPv4 -> current client (Register/Detach live here)
	table6       map[netip.Addr]*client // IPv6 -> current client (only clients registered with an IPv6 appear here)
	all          map[*client]struct{}   // every registered client, for Close
	tunRW        io.ReadWriter
	queueSize    int
	log          func(event string, kv ...any)
	onPlaneDeath func(err error)
	onSpoofed    func(clientID, src, assigned string)
	wg           sync.WaitGroup
	closed       atomic.Bool
	// tunRecv, tunSent, tunDropped are server-wide counters for the shared TUN
	// read goroutine (drops with no owning client). Typed atomics keep 64-bit
	// access safe on 32-bit builds (L4-2).
	tunRecv    atomic.Int64
	tunSent    atomic.Int64
	tunDropped atomic.Int64
}

// NewServer creates a Server over the shared TUN rw. opts.QueueSize defaults to
// defaultQueueSize when <= 0. It starts the single TUN read goroutine.
func NewServer(tunRW io.ReadWriter, opts ServerOptions) *Server {
	if tunRW == nil {
		return &Server{
			table:  make(map[netip.Addr]*client),
			table6: make(map[netip.Addr]*client),
		}
	}
	s := &Server{
		table:        make(map[netip.Addr]*client),
		table6:       make(map[netip.Addr]*client),
		all:          make(map[*client]struct{}),
		tunRW:        tunRW,
		queueSize:    opts.QueueSize,
		log:          opts.Log,
		onPlaneDeath: opts.OnPlaneDeath,
		onSpoofed:    opts.OnSpoofed,
	}
	if s.queueSize <= 0 {
		s.queueSize = defaultQueueSize
	}
	s.wg.Add(1)
	go s.readTUN()
	return s
}

// Stats reports server-wide TUN demux counters (packets read from the TUN,
// pushed to client queues, and dropped as unroutable or non-IP).
func (s *Server) Stats() Stats {
	return Stats{
		Sent:    s.tunSent.Load(),
		Recv:    s.tunRecv.Load(),
		Dropped: s.tunDropped.Load(),
	}
}

// Reserve claims the addresses of one authenticated client in the routing
// tables without starting any traffic: it validates ip (required, valid) and
// the optional ip6 (zero Addr = no IPv6 assignment), checks the tables, and
// on success the client's addresses are no longer registrable by anyone else.
// Nothing flows until the session is Activated, and a reservation that
// admission rejects is undone with Release — the reserve → decide → activate
// lifecycle X1 (L3-3/L4-5) splits out of the old Register so the daemon's
// admission decisions (registry cap, duplicate IP, stopping, eviction
// re-check) all land before a single packet is forwarded. It returns
// ErrDuplicate naming the colliding address when either address is already
// active in its own family table, and an error when the server is closed.
func (s *Server) Reserve(clientID string, ip, ip6 netip.Addr) (*ServerSession, error) {
	// The zero Addr is the only invalid Addr, so has6 is false exactly when the
	// caller passed no IPv6 assignment for this client.
	has6 := ip6.IsValid()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ip.IsValid() {
		return nil, fmt.Errorf("packet: invalid ip %v", ip)
	}
	if s.closed.Load() {
		return nil, errors.New("packet: server closed")
	}
	if _, exists := s.table[ip]; exists {
		return nil, fmt.Errorf("%w: %v", ErrDuplicate, ip)
	}
	if has6 {
		if _, exists := s.table6[ip6]; exists {
			return nil, fmt.Errorf("%w: %v", ErrDuplicate, ip6)
		}
	}
	c := &client{
		id:    clientID,
		ip:    ip,
		ip6:   ip6,
		queue: make(chan []byte, s.queueSize),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	s.table[ip] = c
	if has6 {
		s.table6[ip6] = c
	}
	s.all[c] = struct{}{}
	return &ServerSession{cl: c, srv: s}, nil
}

// Register claims the client's addresses (Reserve) and immediately starts the
// pumps over st (Activate) — the combined form for callers whose admission
// decision is already made. A stream is required, checked before anything is
// claimed.
func (s *Server) Register(clientID string, ip, ip6 netip.Addr, st *Stream) (*ServerSession, error) {
	if st == nil {
		return nil, errors.New("packet: stream must not be nil")
	}
	ss, err := s.Reserve(clientID, ip, ip6)
	if err != nil {
		return nil, err
	}
	if err := ss.Activate(st); err != nil {
		ss.Release()
		return nil, err
	}
	return ss, nil
}

// Activate starts the session's pumps over st and logs the register event.
// It fails, leaving the session stopped, when the server has closed or the
// reservation was already released or detached.
func (ss *ServerSession) Activate(st *Stream) error {
	if st == nil {
		return errors.New("packet: stream must not be nil")
	}
	s, c := ss.srv, ss.cl
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.detached.Load() {
		return errors.New("packet: session already released")
	}
	if s.closed.Load() {
		return errors.New("packet: server closed")
	}
	c.st = st
	c.pumps.Add(2)
	s.wg.Add(3)
	go c.readPump(s)
	go c.writePump(s)
	go c.reap(s)
	if s.log != nil {
		kv := []any{"client", c.id, "ip", c.ip.String()}
		if c.ip6.IsValid() {
			kv = append(kv, "ip6", c.ip6.String())
		}
		s.log("register", kv...)
	}
	return nil
}

// Release gives up a reservation that was never activated: it removes the
// address claims (and the live-set entry) so the addresses are immediately
// registrable again, and marks the session ended so any Done waiter wakes.
// Pumps never ran, so no queue or stream is touched — a reservation holds no
// stream. It is idempotent, and safe (though not needed) after Detach.
func (ss *ServerSession) Release() {
	c := ss.cl
	if c.detached.CompareAndSwap(false, true) {
		close(c.stop)
	}
	c.end(nil)
	s := ss.srv
	s.mu.Lock()
	if s.table[c.ip] == c {
		delete(s.table, c.ip)
	}
	if c.ip6.IsValid() && s.table6[c.ip6] == c {
		delete(s.table6, c.ip6)
	}
	delete(s.all, c)
	s.mu.Unlock()
}

// Close stops every pump, drains queues, closes the shared TUN (if it is an
// io.Closer), and waits for goroutines. It is idempotent. Close failures from
// the client streams and the shared TUN are joined into the returned error
// instead of vanishing (U7); a clean close still returns nil.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	s.mu.Lock()
	sessions := make([]*client, 0, len(s.all))
	for c := range s.all {
		sessions = append(sessions, c)
	}
	s.table = make(map[netip.Addr]*client)
	s.table6 = make(map[netip.Addr]*client)
	s.all = make(map[*client]struct{})
	s.mu.Unlock()

	var closeErrs []error
	for _, c := range sessions {
		if c.detached.CompareAndSwap(false, true) {
			close(c.stop)
		}
		c.end(nil)
		// Close the client stream so a read-pump blocked in ReadPacket returns.
		// A reservation that never activated holds no stream (X1/L3-3): there
		// is nothing to interrupt and no pump joined the wait group.
		if c.st != nil {
			if err := c.st.Close(); err != nil {
				closeErrs = append(closeErrs, fmt.Errorf("packet: close client %s stream: %w", c.id, err))
			}
		}
	}
	// Unblock the shared TUN read goroutine, then wait for everything.
	if c, ok := s.tunRW.(io.Closer); ok {
		if err := c.Close(); err != nil {
			closeErrs = append(closeErrs, fmt.Errorf("packet: close TUN device: %w", err))
		}
	}
	s.wg.Wait()
	return errors.Join(closeErrs...)
}

// evict removes c from both family tables, each only if it still points at c.
func (s *Server) evict(c *client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.table[c.ip] == c {
		delete(s.table, c.ip)
	}
	if c.ip6.IsValid() && s.table6[c.ip6] == c {
		delete(s.table6, c.ip6)
	}
}

// reap waits for the session's pumps to finish and then drops the client from
// the server's live set. This is the U6 removal-symmetry point: Register adds
// every client to Server.all, and every path that ends a session — a dead
// stream retiring on its own (readPump closing done), Detach, the lifecycle
// monitor's eviction, and drain's force-close, all of which close the stream
// so a pump unblocks — flows through the pumps ending and lands here, so the
// set returns to its baseline after N reconnects instead of growing per
// reconnect. It runs as its own goroutine so a stream whose owner never
// closes it (a Detach where the caller keeps the read side open) can never
// deadlock Server.Close, which snapshots and closes every live stream first.
func (c *client) reap(s *Server) {
	defer s.wg.Done()
	c.pumps.Wait()
	s.mu.Lock()
	delete(s.all, c)
	s.mu.Unlock()
}

// lookup returns the client assigned to ip in the v4 table, locking the table.
func (s *Server) lookup(ip netip.Addr) (*client, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.table[ip]
	return c, ok
}

// lookup6 returns the client assigned to ip6 in the v6 table, locking the table.
func (s *Server) lookup6(ip6 netip.Addr) (*client, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.table6[ip6]
	return c, ok
}

// owns reports whether c still holds its address claims in both family
// tables it was registered for (X1/L4-4): a session whose claim was evicted
// — detached and possibly reassigned to a newer generation — has lost its
// authority to route, whatever its own copy of the addresses says.
func (s *Server) owns(c *client) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.table[c.ip] != c {
		return false
	}
	return !c.ip6.IsValid() || s.table6[c.ip6] == c
}

// ipVersion reports the IP version nibble of pkt, or 0 for an empty frame.
func ipVersion(pkt []byte) byte {
	if len(pkt) == 0 {
		return 0
	}
	return pkt[0] >> 4
}

// destClient is the server's family switch: it resolves pkt's destination in the
// routing table of its own family — version nibble 4 against the v4 table, 6
// against the v6 table. isIP is false for a frame that is not a parseable IP
// packet of either family (no or unknown nibble, too short for that family's
// header); a frame that parses but matches no registered client returns a nil
// client with isIP true, which is the unroutable case each pump handles its own
// way.
func (s *Server) destClient(pkt []byte) (owner *client, isIP bool) {
	switch ipVersion(pkt) {
	case 4:
		dest, ok := ParseIPv4Dest(pkt)
		if !ok {
			return nil, false
		}
		c, _ := s.lookup(dest)
		return c, true
	case 6:
		dest, ok := ParseIPv6Dest(pkt)
		if !ok {
			return nil, false
		}
		c, _ := s.lookup6(dest)
		return c, true
	default:
		return nil, false
	}
}

// readTUN is the single server-TUN goroutine. It reads one packet per Read,
// resolves the destination in the routing table of the packet's own family, and
// routes: a matching client gets a non-blocking queue push (full queue -> that
// client's Dropped++); anything else (a non-IP frame, or a destination of either
// family that no client owns) is a counted server-wide drop.
//
// The loop ends on any read error or empty read. When the server was not being
// closed, that end is a PLANE DEATH: the shared TUN went away underneath a
// running daemon (U5, ruling D4), so the failure is reported once through
// ServerOptions.OnPlaneDeath before the goroutine returns. An error that
// follows Close is expected teardown and stays silent.
func (s *Server) readTUN() {
	defer s.wg.Done()
	buf := make([]byte, MaxPacket)
	for {
		n, err := s.tunRW.Read(buf)
		if err == nil && n == 0 {
			// A clean end-of-file from a device nobody closed is still a dead
			// plane; io.EOF names the cause for the caller.
			err = io.EOF
		}
		if err != nil {
			if !s.closed.Load() && s.onPlaneDeath != nil {
				s.onPlaneDeath(err)
			}
			return
		}
		s.tunRecv.Add(1)
		pkt := buf[:n]
		owner, isIP := s.destClient(pkt)
		if !isIP || owner == nil {
			// Non-IP frame, or an unroutable v4/v6 destination.
			s.tunDropped.Add(1)
			continue
		}
		s.push(owner, pkt)
	}
}

// push enqueues pkt for c without blocking; a full queue counts as a drop for c.
// It serves both routes into a client's queue: the shared TUN read goroutine and
// another client's readPump (W6a). The queue outlives the caller's buffer — both
// loops reuse a single read buffer — so the enqueue takes an owned copy. (Phase P
// found the aliasing this prevents: a queued packet was overwritten by the next
// TUN read while writePump still referenced it.)
//
// Admission is serialized against queue retirement (X1/L4-6): the stop check
// and the enqueue happen under the client's admission mutex, so a producer
// that was pre-empted between checking stop and enqueuing cannot strand a
// counted packet in a queue whose final drain already ran. Either the push
// lands before retirement and the drain gives it a disposition (sent, or
// dropped on a write failure), or the producer sees the retired queue and
// counts the drop itself. Every accepted push therefore has exactly one
// final disposition before the pumps exit and the counters go final.
func (s *Server) push(c *client, pkt []byte) {
	// Once the session's writer has retired its queue (detached, evicted, or
	// drained closed), the queue nobody drains anymore: a packet pushed now
	// is never delivered, so it counts as dropped, not as a server-side send
	// into a queue with no reader (U6).
	c.admitMu.Lock()
	defer c.admitMu.Unlock()
	if c.retired.Load() {
		c.dropped.Add(1)
		return
	}
	b := make([]byte, len(pkt))
	copy(b, pkt)
	select {
	case c.queue <- b:
		s.tunSent.Add(1)
	default:
		c.dropped.Add(1)
		if s.log != nil {
			s.log("queue-full", "client", c.id, "ip", c.ip.String())
		}
	}
}

// sourceBinding enforces U8 source-address binding on an uplink packet: the
// packet's source must be one of the session's assigned addresses of the
// packet's own family. It returns the claimed source and whether the packet is
// bound to this session. A v6 packet on a session with no v6 assignment is a
// mismatch (assigned is "none"). Binding is enforced for every routed packet,
// not just uplinks: a frame claiming another client's address is as much a
// theft when it would be forwarded peer-to-peer as when it would reach the
// TUN. This stops a client from stealing (or double-using) an address it was
// not assigned; blind packet injection is a separate, out-of-scope concern
// (the stream's AEAD tag already rejects unforgable guesses).
func (c *client) sourceBinding(pkt []byte) (src netip.Addr, ok bool) {
	switch ipVersion(pkt) {
	case 4:
		src, ok = ParseIPv4Src(pkt)
		if !ok {
			return src, true // destClient already accepted this family; cannot happen
		}
		return src, src == c.ip
	case 6:
		src, ok = ParseIPv6Src(pkt)
		if !ok {
			return src, true
		}
		return src, c.ip6.IsValid() && src == c.ip6
	default:
		return src, true
	}
}

// assignedFor returns the session's assigned address for the packet's family,
// formatted for the spoof log line; "none" when the session holds no address
// in that family.
func (c *client) assignedFor(pkt []byte) string {
	if ipVersion(pkt) == 6 {
		if !c.ip6.IsValid() {
			return "none"
		}
		return c.ip6.String()
	}
	return c.ip.String()
}

// readPump reads packets from the client's stream and routes them: another
// active client -> a non-blocking push onto that client's own send queue (no
// uplink, and never a write on the sender's pump); otherwise -> server TUN
// uplink.
// The destination is resolved in the table of the packet's own family. Non-IP
// frames are counted drops. A packet whose source is not one of this session's
// assigned addresses is dropped as spoofed (U8): counted per session, logged
// once.
//
// Routing authority is bounded two ways (X1/L4-4): the pump stops routing at
// once once the session is stopped (Detach closes stop before releasing the
// claim, so a reader paused mid-read is quiesced by the time the address is
// reusable), and an uplink additionally re-validates that this session still
// holds its table claim before the packet reaches the TUN — comparing the
// packet's source to this object's own immutable address is not ownership.
func (c *client) readPump(s *Server) {
	defer s.wg.Done()
	defer c.pumps.Done()
	buf := make([]byte, MaxPacket)
	for {
		pkt, err := c.st.ReadPacket(buf)
		if err != nil {
			// U6: the stream is finished — protocol error, closed transport,
			// or a clean EOF. Closing the session's done channel here is what
			// makes the daemon retire the session NOW, with this error as its
			// recorded reason, instead of holding it active until an unrelated
			// eviction (state=rekey-timeout) finally clears it.
			c.end(err)
			return
		}
		c.recv.Add(1)
		// L4-4: stop revokes routing authority before the claim becomes
		// reusable. The packet just consumed from the stream still gets its
		// disposition (a drop) on the way out.
		select {
		case <-c.stop:
			c.dropped.Add(1)
			return
		default:
		}
		other, isIP := s.destClient(pkt)
		if !isIP {
			c.dropped.Add(1)
			continue
		}
		// U8 source-address binding: drop a packet that claims an address the
		// session was not assigned, count it, and warn the operator exactly
		// once per session. The counter reaches the session's close line.
		if src, bound := c.sourceBinding(pkt); !bound {
			c.spoofed.Add(1)
			if !c.spoofLogged.Swap(true) && s.onSpoofed != nil {
				s.onSpoofed(c.id, src.String(), c.assignedFor(pkt))
			}
			continue
		}
		if other != nil && other != c {
			// W6a (review M1): forward through the destination's bounded queue,
			// exactly like the TUN path, instead of writing into its stream from
			// inside this pump. A direct WritePacket takes the peer's stream
			// lock and, with the default write timeout of 0, never returns while
			// that peer's socket window is full — so one client that stops
			// reading parked every peer that sends to it (and the parked victim
			// could then itself be evicted as idle). The queue is bounded: a peer
			// that cannot keep up loses packets (its own Dropped++) instead of
			// stalling the sender, and its writePump stays the single writer on
			// its stream, so the delivery still counts in its Sent.
			s.push(other, pkt)
			continue
		}
		// Own address or unroutable (either family): uplink to the TUN — but
		// only while this session still owns its claim. A session detached and
		// superseded by a newer generation must not keep injecting packets
		// that carry the new generation's address onto the host network.
		if !s.owns(c) {
			c.dropped.Add(1)
			continue
		}
		if _, err := s.tunRW.Write(pkt); err != nil {
			c.dropped.Add(1)
		}
	}
}

// writePump drains the client's queue to its stream (single writer per stream)
// until stopped, then retires the queue: settles a final disposition for every
// packet still queued and blocks no further admissions.
//
// Write failures split two ways (X1/L4-3). A packet-local validation failure
// (ErrTooLarge, ErrEmpty: this packet is not frameable) stays what it always
// was — a counted drop of one packet, pump keeps running. Any other error is a
// terminal stream-write failure: the downlink is dead (the tunnel Conn makes
// its write errors sticky, so every later write fails the same way), so the
// session ENDS here with the write cause recorded, instead of owning its
// address and counting drops forever while its read side stays open.
func (c *client) writePump(s *Server) {
	defer s.wg.Done()
	defer c.pumps.Done()
	for {
		select {
		case <-c.stop:
			c.retire(s)
			return
		case pkt := <-c.queue:
			if err := c.st.WritePacket(pkt); err != nil {
				c.dropped.Add(1)
				if !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrEmpty) {
					c.end(err)
					c.retire(s)
					return
				}
			} else {
				c.sent.Add(1)
			}
		}
	}
}

// retire settles the send queue exactly once: it blocks further admissions
// (push holds the same mutex across its admission decision and its enqueue),
// then drains everything already queued so every accepted push ends as a send
// or a drop — never as a packet counted into a queue nobody reads. It runs
// from writePump's exit paths only, so once the pump has returned the
// session's counters are final (X1/L4-6).
func (c *client) retire(s *Server) {
	c.admitMu.Lock()
	defer c.admitMu.Unlock()
	c.retired.Store(true)
	c.drain(s)
}

// drain settles every remaining queued packet, one at a time, until the queue
// is empty: each packet gets exactly one disposition (a delivered send or a
// counted drop) — the close line's conservation guarantee (X1/L4-6). Once a
// write fails terminally (not a packet-local validation drop) the downlink is
// dead, so the rest are counted as drops without further attempts: a dead
// peer must neither strand packets behind it nor block the pump on writes
// nobody will ever read (X1/L4-3).
func (c *client) drain(s *Server) {
	dead := false
	for {
		select {
		case pkt := <-c.queue:
			if dead {
				c.dropped.Add(1)
				continue
			}
			if err := c.st.WritePacket(pkt); err != nil {
				c.dropped.Add(1)
				if !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrEmpty) {
					c.end(err)
					dead = true
				}
			} else {
				c.sent.Add(1)
			}
		default:
			return
		}
	}
}
