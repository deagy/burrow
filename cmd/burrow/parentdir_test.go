package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustAnchorParentDirWritableRefused(t *testing.T) {
	dir := t.TempDir()
	defer func() { _ = os.Chmod(dir, 0o700) }()
	anchor := filepath.Join(dir, "anchor.pem")
	if err := os.WriteFile(anchor, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	_, _, refusal := auditTrustAnchorsBytes(true, anchor)
	if refusal == nil {
		t.Fatalf("auditTrustAnchorsBytes accepted an anchor under a world-writable parent; want refusal")
	}
	if !strings.Contains(refusal.Error(), "parent directory") {
		t.Errorf("refusal %q does not name the parent-directory cause", refusal)
	}
	_, _, refusal = auditPrivateSeedsBytes(true, anchor)
	if refusal == nil {
		t.Fatalf("auditPrivateSeedsBytes accepted an anchor under a world-writable parent; want refusal")
	}
}
