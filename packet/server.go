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
// discarded (queue full, no route, non-IPv4, or oversized).
type Stats struct {
	Sent    int64
	Recv    int64
	Dropped int64
}

// ServerOptions configures a Server.
type ServerOptions struct {
	// QueueSize is the per-client send queue in packets; default defaultQueueSize
	// when zero or negative.
	QueueSize int
	// Log, when non-nil, is called for notable events (drops, register, detach).
	Log func(event string, kv ...any)
}

const defaultQueueSize = 256

// ErrDuplicate is returned by Register when the IP is already active.
var ErrDuplicate = errors.New("packet: ip already registered")

// client is one registered client's internal state on the server.
type client struct {
	id       string
	ip       netip.Addr
	st       *Stream
	queue    chan []byte // bounded per-client send queue (server -> client)
	stats    Stats
	stop     chan struct{} // closed to stop the pumps
	detached atomic.Bool   // set once by Detach/Close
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
		Sent:    atomic.LoadInt64(&c.stats.Sent),
		Recv:    atomic.LoadInt64(&c.stats.Recv),
		Dropped: atomic.LoadInt64(&c.stats.Dropped),
	}
}

// Detach stops the session's pumps, drains its queue, and removes the table
// entry if it still points at this session (so a reconnect of the same IP is not
// detached by the old session's cleanup). It is idempotent.
func (ss *ServerSession) Detach() {
	c := ss.cl
	if c.detached.CompareAndSwap(false, true) {
		close(c.stop)
	}
	ss.srv.evict(c)
}

// Server multiplexes packets across clients over one shared server TUN. It reads
// the TUN and routes return packets to the owning client's queue; per client it
// reads the client's stream, demultiplexes by destination (direct to another
// client, otherwise to the TUN uplink), and drains the client's queue back to the
// client's stream.
type Server struct {
	mu        sync.Mutex             // guards table and all
	table     map[netip.Addr]*client // ip -> current client (Register/Detach live here)
	all       map[*client]struct{}   // every registered client, for Close
	tunRW     io.ReadWriter
	queueSize int
	log       func(event string, kv ...any)
	wg        sync.WaitGroup
	closed    atomic.Bool
	// tunRecv, tunSent, tunDropped are server-wide counters for the shared TUN
	// read goroutine (drops with no owning client).
	tunRecv    int64
	tunSent    int64
	tunDropped int64
}

// NewServer creates a Server over the shared TUN rw. opts.QueueSize defaults to
// defaultQueueSize when <= 0. It starts the single TUN read goroutine.
func NewServer(tunRW io.ReadWriter, opts ServerOptions) *Server {
	if tunRW == nil {
		return &Server{table: make(map[netip.Addr]*client)}
	}
	s := &Server{
		table:     make(map[netip.Addr]*client),
		all:       make(map[*client]struct{}),
		tunRW:     tunRW,
		queueSize: opts.QueueSize,
		log:       opts.Log,
	}
	if s.queueSize <= 0 {
		s.queueSize = defaultQueueSize
	}
	s.wg.Add(1)
	go s.readTUN()
	return s
}

// Stats reports server-wide TUN demux counters (packets read from the TUN,
// pushed to client queues, and dropped as unroutable or non-IPv4).
func (s *Server) Stats() Stats {
	return Stats{
		Sent:    atomic.LoadInt64(&s.tunSent),
		Recv:    atomic.LoadInt64(&s.tunRecv),
		Dropped: atomic.LoadInt64(&s.tunDropped),
	}
}

// Register starts the pumps for one authenticated client and claims ip. It
// returns ErrDuplicate if ip is already active.
func (s *Server) Register(clientID string, ip netip.Addr, st *Stream) (*ServerSession, error) {
	if st == nil {
		return nil, errors.New("packet: stream must not be nil")
	}
	if !ip.IsValid() {
		return nil, fmt.Errorf("packet: invalid ip %v", ip)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, errors.New("packet: server closed")
	}
	if _, exists := s.table[ip]; exists {
		return nil, fmt.Errorf("%w: %v", ErrDuplicate, ip)
	}
	c := &client{
		id:    clientID,
		ip:    ip,
		st:    st,
		queue: make(chan []byte, s.queueSize),
		stop:  make(chan struct{}),
	}
	s.table[ip] = c
	s.all[c] = struct{}{}
	s.wg.Add(2)
	go c.readPump(s)
	go c.writePump(s)
	if s.log != nil {
		s.log("register", "client", clientID, "ip", ip.String())
	}
	return &ServerSession{cl: c, srv: s}, nil
}

// Close stops every pump, drains queues, closes the shared TUN (if it is an
// io.Closer), and waits for goroutines. It is idempotent.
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
	s.mu.Unlock()

	for _, c := range sessions {
		if c.detached.CompareAndSwap(false, true) {
			close(c.stop)
		}
		// Close the client stream so a read-pump blocked in ReadPacket returns.
		_ = c.st.Close()
	}
	// Unblock the shared TUN read goroutine, then wait for everything.
	if c, ok := s.tunRW.(io.Closer); ok {
		_ = c.Close()
	}
	s.wg.Wait()
	return nil
}

// evict removes c from the table only if it still points at c.
func (s *Server) evict(c *client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.table[c.ip] == c {
		delete(s.table, c.ip)
	}
}

// lookup returns the client assigned to ip, locking the table.
func (s *Server) lookup(ip netip.Addr) (*client, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.table[ip]
	return c, ok
}

// readTUN is the single server-TUN goroutine. It reads one packet per Read,
// parses the destination, and routes: a matching client gets a non-blocking
// queue push (full queue -> that client's Dropped++); anything else (non-IPv4 or
// unroutable) is a counted server-wide drop.
func (s *Server) readTUN() {
	defer s.wg.Done()
	buf := make([]byte, MaxPacket)
	for {
		n, err := s.tunRW.Read(buf)
		if err != nil || n == 0 {
			return // TUN closed or clean end
		}
		atomic.AddInt64(&s.tunRecv, 1)
		pkt := buf[:n]
		dest, ok := ParseIPv4Dest(pkt)
		if !ok {
			atomic.AddInt64(&s.tunDropped, 1)
			continue
		}
		c, ok := s.lookup(dest)
		if !ok {
			atomic.AddInt64(&s.tunDropped, 1)
			continue
		}
		s.push(c, pkt)
	}
}

// push enqueues pkt for c without blocking; a full queue counts as a drop for c.
// The queue outlives the caller's buffer — readTUN reuses a single read buffer —
// so the enqueue takes an owned copy. (Phase P found the aliasing this prevents:
// a queued packet was overwritten by the next TUN read while writePump still
// referenced it.)
func (s *Server) push(c *client, pkt []byte) {
	b := make([]byte, len(pkt))
	copy(b, pkt)
	select {
	case c.queue <- b:
		atomic.AddInt64(&s.tunSent, 1)
	default:
		atomic.AddInt64(&c.stats.Dropped, 1)
		if s.log != nil {
			s.log("queue-full", "client", c.id, "ip", c.ip.String())
		}
	}
}

// readPump reads packets from the client's stream and routes them: another
// active client -> direct forward (no uplink); otherwise -> server TUN uplink.
// Non-IPv4 destinations are counted drops.
func (c *client) readPump(s *Server) {
	defer s.wg.Done()
	buf := make([]byte, MaxPacket)
	for {
		pkt, err := c.st.ReadPacket(buf)
		if err != nil {
			return // clean EOF or fatal error ends the session
		}
		atomic.AddInt64(&c.stats.Recv, 1)
		dest, ok := ParseIPv4Dest(pkt)
		if !ok {
			atomic.AddInt64(&c.stats.Dropped, 1)
			continue
		}
		if other, ok := s.lookup(dest); ok && other != c {
			if err := other.st.WritePacket(pkt); err != nil {
				atomic.AddInt64(&other.stats.Dropped, 1)
			} else {
				atomic.AddInt64(&other.stats.Sent, 1)
			}
			continue
		}
		if _, err := s.tunRW.Write(pkt); err != nil {
			atomic.AddInt64(&c.stats.Dropped, 1)
		}
	}
}

// writePump drains the client's queue to its stream (single writer per stream)
// until stopped, then drains whatever remains.
func (c *client) writePump(s *Server) {
	defer s.wg.Done()
	for {
		select {
		case <-c.stop:
			c.drain(s)
			return
		case pkt := <-c.queue:
			if err := c.st.WritePacket(pkt); err != nil {
				atomic.AddInt64(&c.stats.Dropped, 1)
			} else {
				atomic.AddInt64(&c.stats.Sent, 1)
			}
		}
	}
}

// drain writes every remaining queued packet, one at a time, until the queue is
// empty.
func (c *client) drain(s *Server) {
	for {
		select {
		case pkt := <-c.queue:
			if err := c.st.WritePacket(pkt); err != nil {
				atomic.AddInt64(&c.stats.Dropped, 1)
			} else {
				atomic.AddInt64(&c.stats.Sent, 1)
			}
		default:
			return
		}
	}
}
