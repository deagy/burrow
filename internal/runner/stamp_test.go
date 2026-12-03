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
	if got := truncatedField(nil); got != "" {
		t.Errorf("truncatedField(nil) = %q, want empty", got)
	}
	if got := truncatedField(io.EOF); got != "" {
		t.Errorf("truncatedField(io.EOF) = %q, want empty", got)
	}
	if got := truncatedField(tunnel.ErrTruncated); got != " state=truncated" {
		t.Errorf("truncatedField(ErrTruncated) = %q", got)
	}
	if got := truncatedField(fmt.Errorf("wrapped: %w", tunnel.ErrTruncated)); got != " state=truncated" {
		t.Errorf("truncatedField(wrapped ErrTruncated) = %q", got)
	}
	if got := closeErrField(nil); got != "" {
		t.Errorf("closeErrField(nil) = %q, want empty", got)
	}
	if got := closeErrField(errDaemonStopping); got != " err=burrow: daemon is shutting down" {
		t.Errorf("closeErrField(err) = %q", got)
	}
}
