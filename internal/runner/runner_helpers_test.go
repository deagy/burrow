// Test-only helpers duplicated from the cmd/burrow package for the moved unit tests.
// They are intentionally not exported from the runner package.

package runner

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// safeBuffer is a bytes.Buffer that can be read while a reconnect engine writes
// to it.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *safeBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

// waitFor polls cond until it holds or the timeout expires.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s", timeout, what)
}

// waitForLog polls cond against log.String() until it holds or the timeout
// expires, then fails dumping the whole log — the same bounded-wait shape the
// CLI tests use, so a log assertion never sleeps and never fails without
// showing what it actually saw.
func waitForLog(t *testing.T, timeout time.Duration, what string, log fmt.Stringer, cond func(string) bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond(log.String()) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for %s; log:\n%s", timeout, what, log.String())
}

// writeConf writes content to a uniquely named file in a temp dir and returns
// its path. The file name carries no directory depth, so error strings report a
// stable "<name>:<line>" prefix.
func writeConf(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write conf %s: %v", name, err)
	}
	return path
}

// logHasLine reports whether log carries want as a complete line.
func logHasLine(log, want string) bool {
	for _, line := range strings.Split(log, "\n") {
		if line == want {
			return true
		}
	}
	return false
}
