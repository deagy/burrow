package main

// serve.go is the one-shot listening side of the tunnel. It handles exactly
// one connection and exits; the long-lived daemon serving loops live in
// internal/runner/daemon_run.go and internal/runner/daemon_lifecycle.go, and
// the same-package dial split lives in dial.go.
//
// serve documents itself below; the shared end-classification helpers it
// uses (runner.Completion, iface.CloseLogged) come from internal/runner and
// internal/iface, not main.go.

import (
	"context"
	"errors"
	"fmt"
	"github.com/deagy/burrow/internal/iface"
	"github.com/deagy/burrow/internal/runner"
	"io"
	"strings"
	"time"

	"github.com/deagy/burrow/pkg/tunnel"
)

func serve(ctx context.Context, addr string, pool []string, policy, net string, mtu int, readTimeout, writeTimeout time.Duration, seed []byte, stdin io.Reader, stdout, stderr io.Writer) error {
	var (
		c   *tunnel.Conn
		err error
	)
	if len(pool) > 0 {
		c, err = tunnel.ListenPoolContext(ctx, "tcp", pool, policy, seed)
	} else {
		switch net {
		case "tcp", "unix":
			c, err = tunnel.ListenContext(ctx, net, addr, policy, seed)
		default:
			return fmt.Errorf("burrow: --net %q (want tcp or unix)", net)
		}
	}
	if err != nil {
		return err
	}
	defer iface.CloseLogged(c, stderr)
	c.SetReadTimeout(readTimeout)
	c.SetWriteTimeout(writeTimeout)

	// Start the cancellation path before Handshake so a signal can force-close
	// the transport and unblock a stuck handshake. CloseTransport is used
	// instead of Close because it does not wait on handshakeMu.
	go func() {
		<-ctx.Done()
		_ = c.CloseTransport()
	}()

	if len(pool) > 0 {
		_, _ = fmt.Fprintf(stderr, "serving pool %s [tcp] policy=%s\n", strings.Join(pool, ","), policy)
		if la := c.LocalAddr(); la != nil {
			_, _ = fmt.Fprintf(stderr, "accepted on %s\n", la)
		}
	} else {
		_, _ = fmt.Fprintf(stderr, "serving on %s [%s] policy=%s\n", addr, net, policy)
	}
	if err := c.Handshake(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("handshake: %w", err)
	}

	// stdin -> burrow: framed in <= mtu-byte chunks when mtu > 0, half-closing
	// once stdin is drained so the peer's reader sees EOF promptly.
	var forwardErr error
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		_, ferr := tunnel.ForwardChunked(c, stdin, mtu)
		forwardErr = ferr
		if cerr := c.CloseWrite(); cerr != nil {
			if forwardErr == nil {
				forwardErr = cerr
			} else {
				forwardErr = errors.Join(forwardErr, cerr)
			}
		}
	}()

	// On signal/ctx cancellation, force-close the transport so io.Copy returns
	// promptly. The cancellation goroutine is already running and may have
	// closed the transport before this point.
	_, copyErr := io.Copy(stdout, c)
	// Wait for the forwarder to finish flushing every frame before the deferred
	// Close runs: io.Copy returns as soon as we read the peer's EOF, which for
	// an empty peer happens almost immediately, so a plain defer c.Close() can
	// truncate in-flight writes and drop frames. A blocked local stdin must not
	// keep the process alive after cancellation.
	// A legacy stdio session has no client identity and no lifecycle, so it
	// classifies on the transport end alone.
	return runner.Completion(ctx, forwardDone, &forwardErr, copyErr, "", nil, stderr)
}
