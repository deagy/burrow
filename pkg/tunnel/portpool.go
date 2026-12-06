package tunnel

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"
)

// maxPoolSize caps how many listeners a pool may bind. The cap bounds port and
// file-descriptor use; a pool of one address is allowed.
const maxPoolSize = 64

// dialAttemptTimeout bounds each member dial so a pool fallback cannot hang on
// one unreachable address. The caller's context, or the CLI --dial-timeout,
// bounds the whole pool attempt.
const dialAttemptTimeout = 2 * time.Second

// ParsePortPool turns a comma-separated port list into full host:port pool
// addresses. It validates the host, port range, uniqueness, and pool size.
func ParsePortPool(host, raw string) ([]string, error) {
	host = strings.TrimSpace(host)
	raw = strings.TrimSpace(raw)
	if host == "" {
		return nil, errors.New("tunnel: pool host must not be empty")
	}
	if raw == "" {
		return nil, errors.New("tunnel: pool ports must not be empty")
	}

	parts := strings.Split(raw, ",")
	if len(parts) > maxPoolSize {
		return nil, fmt.Errorf("tunnel: port pool exceeds %d members", maxPoolSize)
	}

	seen := make(map[int]bool, len(parts))
	addresses := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("tunnel: pool contains an empty port")
		}
		port, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("tunnel: invalid pool port %q", part)
		}
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("tunnel: pool port %d must be in 1..65535", port)
		}
		if seen[port] {
			return nil, fmt.Errorf("tunnel: duplicate pool port %d", port)
		}
		seen[port] = true
		addresses = append(addresses, net.JoinHostPort(host, strconv.Itoa(port)))
	}
	return addresses, nil
}

// randomIndex returns a uniform index in [0,n). crypto/rand.Int avoids the
// modulo bias of a single random byte.
func randomIndex(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("tunnel: pool must not be empty")
	}
	idx, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("tunnel: pool selection: %w", err)
	}
	return int(idx.Int64()), nil
}

// shuffleOrder returns a permutation of 0..n-1 built by Fisher-Yates
// (Durstenfeld) swaps, taking each swap index from next, which must return a
// uniform index in [0,m). Every position of the result is uniform over the
// index space, which is what makes the first element an unbiased first choice
// and the rest an unbiased fallback order.
//
// next is a parameter rather than a call to crypto/rand so a test can replay a
// fixed sequence of picks and pin the exact permutation; production passes
// randomIndex.
func shuffleOrder(n int, next func(m int) (int, error)) ([]int, error) {
	if n <= 0 {
		return nil, errors.New("tunnel: pool must not be empty")
	}
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, err := next(i + 1)
		if err != nil {
			return nil, err
		}
		if j < 0 || j > i {
			return nil, fmt.Errorf("tunnel: pool selection index %d out of range [0,%d]", j, i)
		}
		order[i], order[j] = order[j], order[i]
	}
	return order, nil
}

// poolDialOrder is the index order one pool dial attempt uses: one member
// picked uniformly at random, then every remaining member in shuffled order,
// each appearing exactly once.
//
// The retry order must be shuffled. A rotation —
// addresses[(start+i)%len] — is not shuffled: an observer who learns the first
// choice predicts the entire retry sequence, and the retry order is fixed by
// pool position rather than by luck, so every client that happens to pick
// member k first hits k+1 next. The shuffle is drawn once per dial attempt and
// consumed in full, which is what keeps the at-most-once-per-member rule.
func poolDialOrder(n int) ([]int, error) {
	return shuffleOrder(n, randomIndex)
}

func validatePool(addresses []string, network string) error {
	if network != "tcp" {
		return fmt.Errorf("tunnel: port pool requires tcp, got %q", network)
	}
	if len(addresses) == 0 {
		return errors.New("tunnel: port pool must not be empty")
	}
	if len(addresses) > maxPoolSize {
		return fmt.Errorf("tunnel: port pool exceeds %d members", maxPoolSize)
	}
	return nil
}

func closeListeners(listeners []net.Listener) {
	for _, ln := range listeners {
		_ = ln.Close()
	}
}

func bindPool(addresses []string) ([]net.Listener, error) {
	listeners := make([]net.Listener, 0, len(addresses))
	for _, addr := range addresses {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			closeListeners(listeners)
			return nil, fmt.Errorf("tunnel: pool listen %s: %w", addr, err)
		}
		listeners = append(listeners, ln)
	}
	return listeners, nil
}

type poolAccept struct {
	nc  net.Conn
	err error
}

// acceptAny waits for the first connection on any listener. It returns the
// accepted conn or the last listener error; cancellation is reported by the
// caller via ctx.Err().
//
// A member that accepts after the winner has been chosen — a connection racing
// in while the caller closes the unused listeners — has no owner, so the
// leftover results are drained in the background and their conns closed
// instead of dropped on the floor with the descriptor still open.
func acceptAny(ctx context.Context, listeners []net.Listener) (net.Conn, error) {
	ch := make(chan poolAccept, len(listeners))
	for _, ln := range listeners {
		go func(l net.Listener) {
			nc, err := l.Accept()
			ch <- poolAccept{nc: nc, err: err}
		}(ln)
	}

	var lastErr error
	for i := 0; i < len(listeners); i++ {
		result := <-ch
		if result.err == nil {
			go drainAccepts(ch, len(listeners)-i-1)
			return result.nc, nil
		}
		lastErr = result.err
		if ctx.Err() != nil {
			go drainAccepts(ch, len(listeners)-i-1)
			return nil, ctx.Err()
		}
	}
	return nil, lastErr
}

// drainAccepts closes the conns the remaining member goroutines report once
// their listeners are closed. It exits after n results, one per outstanding
// goroutine, so it never outlives the accept goroutines it drains.
func drainAccepts(ch chan poolAccept, n int) {
	for i := 0; i < n; i++ {
		if r := <-ch; r.nc != nil {
			_ = r.nc.Close()
		}
	}
}

// ListenPoolContext binds every address in the pool, accepts the first incoming
// connection, and closes the unused listeners. A single invocation serves one
// session; callers that need repeated sessions should add a ServePool loop.
func ListenPoolContext(ctx context.Context, network string, addresses []string,
	policyName string, seed []byte) (*Conn, error) {
	if err := validatePool(addresses, network); err != nil {
		return nil, err
	}
	listeners, err := bindPool(addresses)
	if err != nil {
		return nil, err
	}
	defer closeListeners(listeners)

	stop := context.AfterFunc(ctx, func() { closeListeners(listeners) })
	defer stop()

	nc, err := acceptAny(ctx, listeners)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("tunnel: pool listen cancelled: %w", ctx.Err())
		}
		return nil, err
	}

	// The accepted connection stays open; only the listener endpoints are closed.
	closeListeners(listeners)
	return newConnFromNet(nc, policyName, seed, false)
}

// DialPoolContext selects one pool member uniformly at random, then tries the
// other members in shuffled order if the selected dial fails. Each member is
// tried at most once; the caller's context bounds the whole attempt.
//
// The order comes from poolDialOrder, the same order the raw pool dialer uses,
// so a framed and a raw session against one pool fall back the same way.
//
// When no member dials, every member's failure is reported, each named by its
// address: the terminal error keeps the "tunnel: pool dial failed: " prefix and
// joins the causes with the LAST member's failure first, so errors.Is against
// that failure — the one the old error carried — still matches. Cancellation is
// reported the way ListenPoolContext reports it, wrapping the context error and
// naming how far the attempt got.
func DialPoolContext(ctx context.Context, network string, addresses []string,
	policyName string, seed []byte) (*Conn, error) {
	if err := validatePool(addresses, network); err != nil {
		return nil, err
	}
	order, err := poolDialOrder(len(addresses))
	if err != nil {
		return nil, err
	}

	// causes holds every member failure in the order the members were tried,
	// so the last entry is the last cause and the rest are the earlier ones.
	// Overwriting a single lastErr dropped every cause but the final one, and
	// a member that failed early is exactly the evidence an operator needs to
	// tell "one port is wrong" from "the whole pool is down".
	var (
		causes    []error
		attempted int
	)
	for _, idx := range order {
		addr := addresses[idx]
		d := net.Dialer{Timeout: dialAttemptTimeout}
		nc, err := d.DialContext(ctx, network, addr)
		attempted++
		if err == nil {
			return newConnFromNet(nc, policyName, seed, true)
		}
		cause := fmt.Errorf("%s: %w", addr, err)
		causes = append(causes, cause)
		if ctx.Err() != nil {
			return nil, fmt.Errorf("tunnel: pool dial cancelled after %d/%d members: %w: %w",
				attempted, len(addresses), ctx.Err(), cause)
		}
	}

	last := causes[len(causes)-1]
	joined := errors.Join(append([]error{last}, causes[:len(causes)-1]...)...)
	return nil, fmt.Errorf("tunnel: pool dial failed: %w", joined)
}
