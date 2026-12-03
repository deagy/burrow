package runner

import (
	"fmt"
	"io"
	"testing"

	"github.com/deagy/burrow/pkg/tunnel"
)

// TestCloseAndTruncatedFields pins the line-end append helpers: clean
// ends append nothing (existing close lines stay byte-identical), truncation
// appends state=truncated, and a non-nil Close error appends err=.
func TestCloseAndTruncatedFields(t *testing.T) {
	if got := TruncatedField(nil); got != "" {
		t.Errorf("TruncatedField(nil) = %q, want empty", got)
	}
	if got := TruncatedField(io.EOF); got != "" {
		t.Errorf("TruncatedField(io.EOF) = %q, want empty", got)
	}
	if got := TruncatedField(tunnel.ErrTruncated); got != " state=truncated" {
		t.Errorf("TruncatedField(ErrTruncated) = %q", got)
	}
	if got := TruncatedField(fmt.Errorf("wrapped: %w", tunnel.ErrTruncated)); got != " state=truncated" {
		t.Errorf("TruncatedField(wrapped ErrTruncated) = %q", got)
	}
	if got := CloseErrField(nil); got != "" {
		t.Errorf("CloseErrField(nil) = %q, want empty", got)
	}
	if got := CloseErrField(errDaemonStopping); got != " err=burrow: daemon is shutting down" {
		t.Errorf("CloseErrField(err) = %q", got)
	}
}
