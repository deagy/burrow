package runner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/tunnel"
)

// TestRekeyAskFailureLogged is the lifecycle logging bullet: a rekey ask that
// cannot reach the client names the session instead of vanishing.
func TestRekeyAskFailureLogged(t *testing.T) {
	// A Conn whose transport is already dead: every RekeyAsk write fails.
	p1, p2 := net.Pipe()
	_ = p2.Close()
	c, err := tunnel.NewConnWithPolicy(p1, tunnel.NewPolicy(), "plain", nil, false)
	if err != nil {
		t.Fatalf("new conn: %v", err)
	}

	sctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logged := &safeBuffer{}
	logf := func(format string, args ...any) { _, _ = fmt.Fprintf(logged, format, args...) }
	lf := &conf.Lifecycle{RekeyMax: 40 * time.Millisecond}
	m := startSessionMonitor(sctx, cancel, logf, c, "sess1", "alice", lf)
	defer m.stop()

	waitFor(t, 5*time.Second, "the rekey-ask failure line", func() bool {
		return strings.Contains(logged.String(), "rekey-ask: err=")
	})
	if !strings.Contains(logged.String(), "session=sess1 client=alice rekey-ask: err=") {
		t.Errorf("rekey-ask line must name the session and client:\n%s", logged.String())
	}
}
