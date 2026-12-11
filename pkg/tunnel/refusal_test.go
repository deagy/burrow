package tunnel

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readTunnelGolden returns the exact text of a golden under testdata/goldens/,
// trimmed of trailing whitespace, following the refusal-golden convention of
// the preparation phase.
func readTunnelGolden(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "goldens", name))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return strings.TrimRight(string(data), " \t\r\n")
}

// assertShortASCIIReason pins the cleartext reason's shape the contract binds:
// at most 32 bytes, every byte printable ASCII (0x20..0x7E), so a pre-v4 peer
// can read it without tripping over binary framing.
func assertShortASCIIReason(t *testing.T, label, reason string) {
	t.Helper()
	if len(reason) > refusalReasonMax {
		t.Errorf("%s is %d bytes, want at most %d", label, len(reason), refusalReasonMax)
	}
	for i := 0; i < len(reason); i++ {
		b := reason[i]
		if b < 0x20 || b > 0x7E {
			t.Errorf("%s byte %d = 0x%02x, want printable ASCII 0x20..0x7E", label, i, b)
			return
		}
	}
}

// scriptedWire is an in-memory peer wire for driving the real handshake with
// canned bytes: reads come from the scripted hello, writes are captured for
// byte-for-byte comparison against the frozen golden.
type scriptedWire struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (s *scriptedWire) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *scriptedWire) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *scriptedWire) Close() error                { return nil }

// scriptedV3Hello builds a v3 tunnel hello: version byte, the fixed-width
// name field, a nonce and a mac1 whose VALUES are irrelevant to the refusal
// path — the server never checks them before refusing the version byte.
func scriptedV3Hello(name string) []byte {
	hello := []byte{handshakeVersionV3}
	hello = append(hello, nameFieldBytes(name)...)
	hello = append(hello, make([]byte, nonceSize)...)
	hello = append(hello, make([]byte, macSize)...)
	return hello
}

// TestTunnelVersionRefusalGoldenBoundToEmitter drives the real server half of
// the v4 daemon session against a scripted pre-v4 (0x03) tunnel hello and
// binds the tunnel plane's cleartext refusal to its golden: the bytes written
// to the peer are the frozen reason byte for byte, and nothing else — no
// failure dance, no versioned reply — follows it on the wire. The server's
// own error is the operator-facing named refusal (observed byte, required
// version, remedy), unchanged from the shape it has always carried.
func TestTunnelVersionRefusalGoldenBoundToEmitter(t *testing.T) {
	golden := readTunnelGolden(t, "tunnel-protocol-v4-refusal.txt")
	seed := []byte("tunnel-refusal-golden-seed")

	wire := &scriptedWire{r: bytes.NewReader(scriptedV3Hello("aesgcm"))}
	c, err := NewConnWithPolicy(wire, NewPolicy(), "aesgcm", seed, false)
	if err != nil {
		t.Fatalf("NewConnWithPolicy: %v", err)
	}
	c.SetHandshakeV4(true)

	err = c.Handshake()
	if err == nil {
		t.Fatal("server accepted a 0x03 hello at a v4 session, want refusal")
	}
	if !errors.Is(err, ErrHandshake) {
		t.Errorf("server error = %v, must wrap ErrHandshake", err)
	}
	if !strings.Contains(err.Error(), "0x03") ||
		!strings.Contains(err.Error(), "is not v4") ||
		!strings.Contains(err.Error(), "upgrade the peer") {
		t.Errorf("server error = %q, must name the observed byte, the required version and the remedy", err)
	}

	got := wire.w.String()
	if got != golden {
		t.Errorf("wire bytes =\n%q\nwant golden cleartext\n%q", got, golden)
	}
	assertShortASCIIReason(t, "tunnel refusal", got)
}

// TestTunnelHelloRefusalGoldenBoundToReceiver is the receiver half of the same
// binding: a scripted server writes exactly the frozen golden and nothing
// else, then dies; the real v3 one-shot client must read it whole and return
// an error that names the reason AND carries ErrHelloRefusal — a refusal the
// peer understood, distinguishable from every network death.
func TestTunnelHelloRefusalGoldenBoundToReceiver(t *testing.T) {
	golden := readTunnelGolden(t, "tunnel-protocol-v4-refusal.txt")
	seed := []byte("tunnel-refusal-golden-seed")

	// The scripted server's whole reply is the golden's exact bytes, then the
	// read side dies — exactly what the refusing v4 server puts on the wire.
	clientReader := bytes.NewReader([]byte(golden))
	cc, err := NewConnWithPolicy(&twoSidedWire{r: clientReader}, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatalf("NewConnWithPolicy client: %v", err)
	}

	err = cc.Handshake()
	if err == nil {
		t.Fatal("client accepted the cleartext reason as a handshake, want refusal")
	}
	if !errors.Is(err, ErrHelloRefusal) {
		t.Errorf("error = %v, must carry ErrHelloRefusal (the peer explained the refusal)", err)
	}
	if !errors.Is(err, ErrHandshake) {
		t.Errorf("error = %v, must wrap ErrHandshake (every handshake death still is one)", err)
	}
	if !strings.Contains(err.Error(), golden) {
		t.Errorf("error = %q, must name the reason the peer sent (%q)", err.Error(), golden)
	}
}

// twoSidedWire is a scriptedWire whose read side can be replaced: it exists so
// the receiver-binding test feeds the golden's exact bytes as the server's
// whole reply without a real transport.
type twoSidedWire struct {
	r io.Reader
}

func (s *twoSidedWire) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *twoSidedWire) Write(p []byte) (int, error) { return len(p), nil }
func (s *twoSidedWire) Close() error                { return nil }

// TestTunnelHelloRefusalLivePairClassified runs the refusal over a real TCP
// transport — the shape an operator's peer actually sees: a v3 one-shot client
// against a real v4 daemon session. The client's error must classify as the
// refusal (ErrHelloRefusal, carrying the golden's bytes in its text), never as
// a bare network death, and the server's named refusal must still name the
// observed byte and the remedy. No data flows on the dead session.
func TestTunnelHelloRefusalLivePairClassified(t *testing.T) {
	golden := readTunnelGolden(t, "tunnel-protocol-v4-refusal.txt")
	seed := []byte("tunnel-refusal-live-seed")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	serverDone := make(chan error, 1)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		c, err := NewConnWithPolicy(nc, NewPolicy(), "aesgcm", seed, false)
		if err != nil {
			serverDone <- err
			return
		}
		c.SetHandshakeV4(true)
		serverDone <- c.Handshake()
	}()

	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = nc.Close() }()
	client, err := NewConnWithPolicy(nc, NewPolicy(), "aesgcm", seed, true)
	if err != nil {
		t.Fatalf("NewConnWithPolicy client: %v", err)
	}

	clientErr := client.Handshake()
	if clientErr == nil {
		t.Fatal("v3 client handshake against a v4 session succeeded, want refusal")
	}
	if !errors.Is(clientErr, ErrHelloRefusal) {
		t.Errorf("client error = %v, must classify as the explained refusal (ErrHelloRefusal), not a network death", clientErr)
	}
	if !errors.Is(clientErr, ErrHandshake) {
		t.Errorf("client error = %v, must wrap ErrHandshake", clientErr)
	}
	if !strings.Contains(clientErr.Error(), golden) {
		t.Errorf("client error = %q, must carry the reason bytes the peer sent (%q)", clientErr.Error(), golden)
	}

	serverErr := <-serverDone
	if serverErr == nil || !errors.Is(serverErr, ErrHandshake) {
		t.Fatalf("server error = %v, want the named refusal", serverErr)
	}
	if !strings.Contains(serverErr.Error(), "0x03") || !strings.Contains(serverErr.Error(), "is not v4") {
		t.Errorf("server error = %q, must name the observed hello byte and the required version", serverErr)
	}
}

// TestTunnelHelloNetworkErrorShapesStayDistinct pins that the refusal and the
// network death never merge: a bare close mid-hello and a truncated reason
// both leave the client on its ordinary failure path (no ErrHelloRefusal),
// while the full frozen reason classifies as the refusal. Only the complete
// sentence counts as an explained refusal; anything shorter is a stream that
// died.
func TestTunnelHelloNetworkErrorShapesStayDistinct(t *testing.T) {
	golden := readTunnelGolden(t, "tunnel-protocol-v4-refusal.txt")
	seed := []byte("tunnel-refusal-shapes-seed")

	for _, tc := range []struct {
		name   string
		script func(nc net.Conn)
	}{
		{
			// The server reads the version byte and closes raw without
			// saying anything: the client sees a clean EOF mid-read.
			name: "bare close mid-hello",
			script: func(nc net.Conn) {
				var v [1]byte
				_, _ = io.ReadFull(nc, v[:])
				_ = nc.Close()
			},
		},
		{
			// The server writes the reason truncated and closes: the client
			// never read the whole sentence, so this is a death, not an
			// explained refusal.
			name: "refusal reason truncated",
			script: func(nc net.Conn) {
				var v [1]byte
				_, _ = io.ReadFull(nc, v[:])
				_, _ = nc.Write([]byte(golden[:len(golden)-10]))
				_ = nc.Close()
			},
		},
		{
			// The server writes a full-width stream of bytes that are not
			// the frozen reason: a same-length forgery must not borrow the
			// refusal classification either — only the exact frozen
			// sentence is an explained refusal.
			name: "same-length non-reason bytes",
			script: func(nc net.Conn) {
				var v [1]byte
				_, _ = io.ReadFull(nc, v[:])
				forgery := []byte("burrow: something else entirely") // same length, wrong text
				if len(forgery) != len(golden) {
					panic("forgery length must match the frozen reason")
				}
				_, _ = nc.Write(forgery)
				_ = nc.Close()
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()

			go func() {
				nc, err := ln.Accept()
				if err != nil {
					return
				}
				tc.script(nc)
			}()

			nc, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = nc.Close() }()
			client, err := NewConnWithPolicy(nc, NewPolicy(), "aesgcm", seed, true)
			if err != nil {
				t.Fatalf("NewConnWithPolicy: %v", err)
			}

			err = client.Handshake()
			if err == nil {
				t.Fatal("handshake succeeded against a scripted death, want failure")
			}
			if errors.Is(err, ErrHelloRefusal) {
				t.Errorf("error = %v must NOT classify as the explained refusal: the peer did not send the complete reason", err)
			}
		})
	}
}
