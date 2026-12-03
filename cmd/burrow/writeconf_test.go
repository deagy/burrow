package main

import (
	"os"
	"path/filepath"
	"testing"
)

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

// writeConfFile writes one conf file in dir and returns its path.
func writeConfFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
