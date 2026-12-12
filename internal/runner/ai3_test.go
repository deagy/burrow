//go:build unix

package runner

// ai3_test.go is the shared harness for the identity-signer hot-swap and
// rekey-authorization suite: a live stdio daemon on a reserved TCP port with
// a server-identity holder that can be rotated mid-session, a client that
// dials it with the production establish recipe, and a payload packet
// numbering instrument — each direction streams 24-byte records sequenced
// from 1, and the receiver fails naming the FIRST missing sequence number,
// read through waitFor-style predicates that dump the log on timeout.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/daemon"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/deagy/burrow/pkg/tunnel"
)

// aiPortBase is the TCP base for this suite's reserved ports; the runner
// package owns no shared reserver, so it carries its own copy of the CLI
// suite's reserve-once idiom. Bases 20100-23300 belong to the CLI suite.
// The reserve HOLDS the listener rather than closing and rebinding it: a
// released reservation is just an invitation on a loaded runner, which is
// how a rooted CI run lost port 23889 between the two binds
// (run 49033650902, listen: address already in use).
const aiPortBase = 23800

var aiReserveCounter = int32(os.Getpid() % 100)

// aiReserveListener binds a port under aiPortBase and returns the LIVE
// listener: whoever receives it owns the port with no gap, and closes it.
func aiReserveListener(t *testing.T) net.Listener {
	t.Helper()
	for i := 0; i < 100; i++ {
		port := aiPortBase + int(atomic.AddInt32(&aiReserveCounter, 1)%100)
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err != nil {
			continue
		}
		return ln
	}
	t.Fatalf("no reserved port under %d", aiPortBase)
	return nil
}

// ai3Gen is one server signing generation: the seed file's exact accepted
// bytes plus everything the holder derives from them.
type ai3Gen struct {
	path     string
	accepted []byte
	seed     []byte
	bundle   []byte
	fp       string
	pin      []byte // Ed25519 element tail: the client's element pin
}

func ai3LoadGen(t *testing.T, dir, name string) ai3Gen {
	t.Helper()
	id := makeTestIdentity(t, dir, name)
	accepted, err := os.ReadFile(id.seedPath)
	if err != nil {
		t.Fatalf("read seed fixture: %v", err)
	}
	seed, bundle, err := LoadServerKeySeedBytes(id.seedPath, accepted)
	if err != nil {
		t.Fatalf("load seed fixture: %v", err)
	}
	return ai3Gen{
		path:     id.seedPath,
		accepted: accepted,
		seed:     seed,
		bundle:   bundle,
		fp:       auth.IdentityFingerprint(bundle),
		pin:      append([]byte(nil), bundle[len(bundle)-32:]...),
	}
}

// ai3Daemon is a live stdio-mode daemon wired the way the run path wires it,
// serving exactly one concurrent stdio session on a reserved port.
type ai3Daemon struct {
	cancel   context.CancelFunc // the daemon context's cancel, exposed so a test can retire the daemon and force the refusal-aggregate flush
	r        *DaemonRunner
	log      *safeBuffer
	out      *safeBuffer
	ln       net.Listener
	stdinW   *io.PipeWriter
	ringPath string
	keyFile  string
	alice    testIdentity
	genA     ai3Gen
	genB     ai3Gen
}

func ai3Start(t *testing.T, policy string, period time.Duration) *ai3Daemon {
	t.Helper()
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	ringPath := filepath.Join(dir, "ring.json")
	writeClientsFile(t, ringPath, alice)
	genA := ai3LoadGen(t, dir, "server-a")
	genB := ai3LoadGen(t, dir, "server-b")

	ring, err := auth.LoadKeyRing(ringPath)
	if err != nil {
		t.Fatalf("load ring: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stdinR, stdinW := io.Pipe()
	var log safeBuffer
	var out safeBuffer
	d := &ai3Daemon{
		cancel:   cancel, // exposed so a test can retire the daemon and force the aggregate flush
		log:      &log,
		out:      &out,
		stdinW:   stdinW,
		ringPath: ringPath,
		keyFile:  genA.path,
		alice:    alice,
		genA:     genA,
		genB:     genB,
	}
	d.r = &DaemonRunner{
		Registry:          daemon.NewRegistry(0),
		Conns:             make(map[string]io.Closer),
		evictables:        make(map[string]*evictableSession),
		Policy:            "aesgcm",
		KeyRing:           NewKeyRingHolder(ring, ringPath, sha256HexFile(t, ringPath)),
		ServerIdentity:    NewServerIdentityHolder(genA.seed, genA.bundle, genA.path, genA.accepted),
		ServerKeySeed:     genA.seed,
		ServerKeyFile:     genA.path,
		RevocationEnforce: policy,
		RekeyPeriod:       period,
		AuthTimeout:       10 * time.Second,
		Admission:         NewHandshakeAdmission(0),
		StdioMulti:        true, // several probes may be open while one streams
		Ctx:               ctx,
		Stdin:             NewLockedReader(stdinR),
		Stdout:            NewLockedWriter(&out),
		Log:               NewLockedWriter(&log),
		refuseCh:          make(chan string, refusalLogQueue),
		refusalEvents:     make(chan refusalEvent, refusalLogQueue),
	}
	go drainRefusalLogs(ctx, d.r)
	// The daemon-owned stdin hub, exactly as runDaemonLifecycle wires it: the
	// forwarder reads a cancellable subscriber, so a session whose peer died
	// retires instead of parking forever on the shared stdin.
	d.r.hub = newStdinHub(d.r.Stdin)
	go d.r.hub.run(ctx)

	ln := aiReserveListener(t)
	d.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			sc, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = d.r.HandlerAuth(sc) }()
		}
	}()
	return d
}

// ai3InstallGen writes a generation's accepted bytes over the daemon's key
// file: exactly what an operator does before signalling the daemon.
func (d *ai3Daemon) ai3InstallGen(t *testing.T, g ai3Gen) {
	t.Helper()
	if err := os.WriteFile(d.keyFile, g.accepted, 0o600); err != nil {
		t.Fatalf("install generation: %v", err)
	}
}

// ai3RevokeRing rewrites the ring file so alice's authenticated key is still
// LISTED but revoked, and reloads — the membership-retaining, validity-
// refusing generation the enforcement path is judged against.
func (d *ai3Daemon) ai3RevokeRing(t *testing.T) {
	t.Helper()
	d.ai3WriteRing(t, v3EntryJSON(d.alice.id, "",
		v3KeyJSON(t, identityBundle(t, d.alice), `,"revoked":true`)))
}

// ai3ExpireRing rewrites the ring with alice's key listed but expired.
func (d *ai3Daemon) ai3ExpireRing(t *testing.T) {
	t.Helper()
	d.ai3WriteRing(t, v3EntryJSON(d.alice.id, "",
		v3KeyJSON(t, identityBundle(t, d.alice), `,"not_after":"2020-01-01T00:00:00Z"`)))
}

func (d *ai3Daemon) ai3WriteRing(t *testing.T, entries ...string) {
	t.Helper()
	doc := `{"clients":[` + strings.Join(entries, ",") + `]}`
	if err := os.WriteFile(d.ringPath, []byte(doc), 0o600); err != nil {
		t.Fatalf("write ring: %v", err)
	}
	d.r.ReloadKeyRing()
	waitForLog(t, 5*time.Second, "ring reload success line", d.log,
		func(s string) bool { return strings.Contains(s, "daemon keyring reloaded") })
}

// ai3Client is a dialed, established client session.
type ai3Client struct {
	c      *tunnel.Conn
	nc     net.Conn
	sess   auth.Session // copied before zeroization
	pumpCh chan struct{}
	pumpW  *io.PipeWriter
	pumpR  *io.PipeReader
}

// startPump stands in for the client relay loop: the tunnel Conn has no
// background reader (frames are processed inside Read/Write calls), so a
// client that is not streaming must still pump its conn for a REKEY REPLY —
// or any inbound frame — to be consumed. Production relay loops do exactly
// this; a test that calls Rekey outside a stream must, too. Everything the
// daemon sends is forwarded into reader() so a test never races the pump for
// the same conn.
func (c *ai3Client) startPump() {
	if c.c == nil || c.pumpCh != nil {
		return
	}
	c.pumpCh = make(chan struct{})
	c.pumpR, c.pumpW = io.Pipe()
	go func() {
		_, err := io.Copy(c.pumpW, c.c)
		c.pumpW.CloseWithError(err)
	}()
}

// reader returns the stream carrying everything the daemon sent: the pump's
// forwarding pipe when the pump is live, the conn itself otherwise.
func (c *ai3Client) reader() io.Reader {
	if c.pumpR != nil {
		return c.pumpR
	}
	return c.c
}

// ai3Dial runs the production client recipe against the harness daemon:
// auth.ClientEstablish with an element pin, then the tunnel handshake. It
// returns the handshake error (and the half-built client) so refusal tests
// can assert on the failure side too.
func ai3Dial(t *testing.T, d *ai3Daemon, client testIdentity, pin []byte) (*ai3Client, error) {
	t.Helper()
	nc, err := net.Dial("tcp", d.ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	sess, err := auth.ClientEstablish(context.Background(), nc, auth.ClientConfig{
		ClientID:        client.id,
		PrivateKeySeed:  client.seed,
		ServerPublicKey: pin,
		Timeout:         10 * time.Second,
	})
	if err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("client establish: %w", err)
	}
	c, err := tunnel.NewConnWithPolicy(nc, tunnel.NewPolicy(), d.r.Policy, sess.Seed, true)
	if err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("new conn: %w", err)
	}
	c.SetHandshakeV4(true)
	info := *sess
	auth.Zeroize(sess)
	if err := ApplySessionRekeySuite(c, info.Suite); err != nil {
		_ = nc.Close()
		return nil, fmt.Errorf("apply suite: %w", err)
	}
	c.SetReadTimeout(15 * time.Second)
	c.SetWriteTimeout(15 * time.Second)
	if err := c.Handshake(); err != nil {
		_ = nc.Close()
		return &ai3Client{nc: nc, sess: info}, fmt.Errorf("tunnel handshake: %w", err)
	}
	c.SetSeed(nil)
	_ = c.SetRekeyBinder(ComposeRekeyBinder(info.ServerKeyFingerprint, info.ClientID, info.Mode))
	return &ai3Client{c: c, nc: nc, sess: info}, nil
}

// ai3Live dials alice, waits for her status row, and returns both.
func ai3Live(t *testing.T, d *ai3Daemon) (*ai3Client, StatusSession) {
	t.Helper()
	cli, err := ai3Dial(t, d, d.alice, d.genA.pin)
	if err != nil {
		t.Fatalf("live client session: %v", err)
	}
	// Production clients never leave the tunnel unread: the relay loop
	// pumps the conn in both directions at all times. A conn with no
	// reader under scheduler pressure is a harness shape no real client
	// has, so every live session here pumps from the moment it is live.
	cli.startPump()
	row := ai3Row(t, d, d.alice.id, 10*time.Second)
	return cli, row
}

// ai3Row waits for the status row of a client and returns its latest view.
// On timeout it dumps the daemon log: a row that vanished mid-test must
// report what ended the session, not just that it is missing.
func ai3Row(t *testing.T, d *ai3Daemon, client string, timeout time.Duration) StatusSession {
	t.Helper()
	var row StatusSession
	waitForLog(t, timeout, "status row for client="+client, d.log, func(s string) bool {
		for _, s := range d.r.BuildStatusSnapshot(StatusMeta{}).Sessions {
			if s.Client == client {
				row = s
				return true
			}
		}
		return false
	})
	return row
}

// ai3RowGone waits until no status row names the client any more.
func ai3RowGone(t *testing.T, d *ai3Daemon, client string, timeout time.Duration) {
	t.Helper()
	waitFor(t, timeout, "status row for client="+client+" to disappear", func() bool {
		for _, s := range d.r.BuildStatusSnapshot(StatusMeta{}).Sessions {
			if s.Client == client {
				return false
			}
		}
		return true
	})
}

// ai3StatusFingerprint returns the daemon-scope fingerprint the status
// document currently reports.
func ai3StatusFingerprint(d *ai3Daemon) string {
	return d.r.BuildStatusSnapshot(StatusMeta{}).Fingerprint
}

// ---- payload packet numbering instrument (test-side only, no wire change) ----
//
// Each direction streams fixed 24-byte records: an 8-byte big-endian
// sequence number starting at 1 behind a 4-byte magic, then a deterministic
// fill. The receiver asserts a monotonic, gap-free sequence over N and names
// the FIRST missing sequence number on failure.

const (
	ai3RecLen   = 24
	ai3FillLen  = ai3RecLen - 8
	streamMagic = "\xb7:\x1d\xe9"
)

func ai3Record(seq uint64) []byte {
	rec := make([]byte, ai3RecLen)
	binary.BigEndian.PutUint64(rec[:8], seq)
	for i := 0; i < ai3FillLen; i++ {
		rec[8+i] = byte(seq*31 + uint64(i)*7)
	}
	return rec
}

// ai3SendStream writes magic + records 1..n. chunkPaceMs > 0 paces the send
// so a mid-stream event (a hot swap) can be triggered while bytes flow; the
// pace is pacing, never an assertion.
func ai3SendStream(w io.Writer, n uint64, chunkPace time.Duration) error {
	if _, err := io.WriteString(w, streamMagic); err != nil {
		return err
	}
	const chunk = 40
	for seq := uint64(1); seq <= n; seq++ {
		if _, err := w.Write(ai3Record(seq)); err != nil {
			return err
		}
		if chunkPace > 0 && seq%chunk == 0 {
			time.Sleep(chunkPace)
		}
	}
	return nil
}

// ai3RecvStream reads magic then records 1..n and returns "" or a message
// naming the first missing sequence number.
func ai3RecvStream(r io.Reader, n uint64, dir string) string {
	buf := make([]byte, ai3RecLen)
	if err := ai3ScanMagic(r, buf[:len(streamMagic)]); err != nil {
		return fmt.Sprintf("%s: magic never arrived: %v", dir, err)
	}
	var seen uint64
	for expected := uint64(1); expected <= n; expected++ {
		if _, err := io.ReadFull(r, buf); err != nil {
			return fmt.Sprintf("%s: first missing sequence number %d (stream died after %d): %v", dir, expected, seen, err)
		}
		seq := binary.BigEndian.Uint64(buf[:8])
		if seq != expected {
			return fmt.Sprintf("%s: first missing sequence number %d (record %d arrived in its place after %d)", dir, expected, seq, seen)
		}
		want := ai3Record(seq)
		if string(buf) != string(want) {
			return fmt.Sprintf("%s: record %d payload corrupted", dir, seq)
		}
		seen = seq
	}
	return ""
}

func ai3ScanMagic(r io.Reader, head []byte) error {
	if _, err := io.ReadFull(r, head); err != nil {
		return err
	}
	for i := 0; i < 4096 && string(head) != streamMagic; i++ {
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return err
		}
		copy(head, head[1:])
		head[3] = b[0]
	}
	if string(head) != streamMagic {
		return errors.New("stream not synchronised after 4096 lead bytes")
	}
	return nil
}

// ai3StreamPair runs both directions of the instrument concurrently with the
// given senders and fails the test naming the first missing sequence number
// on either side. It waits on result channels with a deadline — never a bare
// sleep — and dumps the daemon log on timeout.
func ai3StreamPair(t *testing.T, d *ai3Daemon, cli *ai3Client, n uint64, pace time.Duration) {
	t.Helper()
	type result struct {
		dir string
		msg string
	}
	errs := make(chan result, 2)
	// client -> daemon: ciphertext over the wire, plaintext on daemon Stdout.
	go func() {
		if err := ai3SendStream(cli.c, n, pace); err != nil {
			errs <- result{"client->daemon send", fmt.Sprint(err)}
			return
		}
		errs <- result{"client->daemon send", ""}
	}()
	go func() {
		errs <- result{"client->daemon recv (daemon stdout)", ai3RecvStream(&ai3BufReader{buf: d.out, deadline: time.Now().Add(20 * time.Second)}, n, "client->daemon")}
	}()
	// daemon -> client: plaintext into daemon Stdin, ciphertext to the client.
	go func() {
		if err := ai3SendStream(d.stdinW, n, pace); err != nil {
			errs <- result{"daemon->client send", fmt.Sprint(err)}
			return
		}
		errs <- result{"daemon->client send", ""}
	}()
	go func() {
		errs <- result{"daemon->client recv (client conn)", ai3RecvStream(cli.reader(), n, "daemon->client")}
	}()
	deadline := time.After(30 * time.Second)
	for i := 0; i < 4; i++ {
		select {
		case res := <-errs:
			if res.msg != "" {
				t.Fatalf("zero-drop check failed: %s\n%s\nlog:\n%s", res.dir, res.msg, d.log.String())
			}
		case <-deadline:
			t.Fatalf("zero-drop check stalled; log:\n%s", d.log.String())
		}
	}
}

// ai3BufReader reads the daemon stdout capture buffer incrementally: the
// daemon's stdout pump writes into memory (never blocks), so the stream is
// drained by polling the buffer with a deadline — a stalled stream errors
// with the first missing sequence number rather than parking the reader.
type ai3BufReader struct {
	buf      *safeBuffer
	off      int
	deadline time.Time
}

func (r *ai3BufReader) Read(p []byte) (int, error) {
	for {
		all := r.buf.Bytes()
		if r.off < len(all) {
			n := copy(p, all[r.off:])
			r.off += n
			return n, nil
		}
		if time.Now().After(r.deadline) {
			return 0, io.EOF
		}
		time.Sleep(time.Millisecond)
	}
}

// ai3Count counts non-overlapping occurrences of sub in the daemon log.
func ai3Count(d *ai3Daemon, sub string) int {
	return strings.Count(d.log.String(), sub)
}
