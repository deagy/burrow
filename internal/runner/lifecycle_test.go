package runner

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/pkg/tunnel"
)

// The client lifecycle must arm the Conn-side volume check with the shared
// frame limit: with keepalive off there is no tick to fall back on, so the
// CLI-side wiring is the only route to the volume rekey. Mutation: delete
// the SetVolumeRekeyLimit call in StartClientLifecycle and this assertion
// fails — VolumeRekeyLimit reads 0.
func TestStartClientLifecycleWiresVolumeRekeyLimit(t *testing.T) {
	l, r := net.Pipe()
	defer func() { _ = l.Close() }()
	defer func() { _ = r.Close() }()
	plain, err := tunnel.NewPolicy().Make("plain", nil)
	if err != nil {
		t.Fatalf("Make plain: %v", err)
	}
	c, err := tunnel.NewConn(l, plain, true)
	if err != nil {
		t.Fatalf("NewConn: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The test returns while the lifecycle goroutine may still run on the
	// same ctx; stopFn cancels it at cleanup.
	defer cancel()
	lc := StartClientLifecycle(ctx, cancel, c, &conf.Lifecycle{}, "agent", io.Discard)
	defer lc.Stop()

	if got := c.VolumeRekeyLimit(); got != rekeyFrameLimit {
		t.Fatalf("VolumeRekeyLimit = %d, want rekeyFrameLimit (%d)", got, rekeyFrameLimit)
	}
}
