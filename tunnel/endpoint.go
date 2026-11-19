package tunnel

// Single-endpoint listen/dial factories. Split out of conn.go unchanged
// (Phase W7a layout; behavior-neutral moves).

import (
	"context"
	"fmt"
	"net"
)

// ListenContext accepts one connection on addr over network, applies policyName
// and seed, and returns a server-side Conn (isClient = false). Cancellation
// closes the listener so a blocked Accept returns promptly.
func ListenContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error) {
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ln.Close() }()

	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	nc, err := acceptOnce(ln)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("tunnel: listen cancelled: %w", ctx.Err())
		}
		return nil, err
	}
	return newConnFromNet(nc, policyName, seed, false)
}

// Listen accepts one connection on addr over the "tcp" network, applies
// policyName and seed, and returns a server-side Conn (isClient = false).
func Listen(addr, policyName string, seed []byte) (*Conn, error) {
	return ListenContext(context.Background(), "tcp", addr, policyName, seed)
}

// ListenUnix accepts one connection on addr over the "unix" network, applies
// policyName and seed, and returns a server-side Conn (isClient = false).
func ListenUnix(addr, policyName string, seed []byte) (*Conn, error) {
	return ListenContext(context.Background(), "unix", addr, policyName, seed)
}

// DialContext connects to addr over network, applies policyName and seed, and
// returns a client-side Conn (isClient = true). Dial cancellation is handled by
// net.Dialer.DialContext.
func DialContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error) {
	var d net.Dialer
	nc, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, fmt.Errorf("tunnel: dial: %w", err)
	}
	return newConnFromNet(nc, policyName, seed, true)
}

// Dial connects to addr over the "tcp" network, applies policyName and seed,
// and returns a client-side Conn (isClient = true).
func Dial(addr, policyName string, seed []byte) (*Conn, error) {
	return DialContext(context.Background(), "tcp", addr, policyName, seed)
}

// DialUnix connects to addr over the "unix" network, applies policyName and
// seed, and returns a client-side Conn (isClient = true).
func DialUnix(addr, policyName string, seed []byte) (*Conn, error) {
	return DialContext(context.Background(), "unix", addr, policyName, seed)
}

func newConnFromNet(nc net.Conn, policyName string, seed []byte, isClient bool) (*Conn, error) {
	// Build the cipher and handshake seed from the same seed via one constructor.
	c, err := NewConnWithPolicy(nc, NewPolicy(), policyName, seed, isClient)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	return c, nil
}

// acceptOnce accepts a single connection. (It exists so ListenContext reads
// symmetrically with the dial path; the listener's error already carries the
// reason a failed Accept failed, so no retry logic belongs here.)
func acceptOnce(ln net.Listener) (net.Conn, error) {
	return ln.Accept()
}
