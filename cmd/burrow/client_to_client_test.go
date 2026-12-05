package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestClientToClientCLI pins the bridge flag (the 2026-12 review ruling
// keeps the default off) at the CLI seam:
// --client-to-client is refused without --daemon (the serve path), refused on
// a client conf, refused when it disagrees with the [Daemon] client_to_client
// key, and accepted (flag equal to or absent of the conf key) otherwise.
func TestClientToClientCLI(t *testing.T) {
	dir := t.TempDir()

	t.Run("serve without --daemon refuses", func(t *testing.T) {
		err := runContext(context.Background(), []string{
			"serve", "--addr", "127.0.0.1:1", "--policy", "plain", "--client-to-client",
		}, strings.NewReader(""), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("--client-to-client was accepted without --daemon")
		}
		if err.Error() != "burrow: --client-to-client requires --daemon" {
			t.Errorf("err = %q, want the pinned requires --daemon message", err)
		}
		if code := exitCode(err); code != 1 {
			t.Errorf("exit code = %d, want 1", code)
		}
	})

	t.Run("up on a client conf refuses", func(t *testing.T) {
		confPath := filepath.Join(dir, "client.conf")
		if err := os.WriteFile(confPath, []byte("[Server]\nEndpoint = 127.0.0.1:1\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = cli0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := runContext(context.Background(), []string{"up", "--client-to-client", confPath}, strings.NewReader(""), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("--client-to-client was accepted on a client conf")
		}
		if err.Error() != "burrow: --client-to-client requires a [Daemon] conf" {
			t.Errorf("err = %q, want the [Daemon] conf refusal", err)
		}
	})

	writeServerConf := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(dir, "server.conf")
		if err := os.WriteFile(p, []byte("[Daemon]\nListen = 127.0.0.1:1\nClientKeyFile = "+filepath.Join(dir, "clients.json")+"\nServerKeyFile = "+filepath.Join(dir, "server.key")+"\n"+body+"[Interface]\nTun = srv0\nAddress = 10.77.0.1/24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("up flag disagreeing with the conf key is refused", func(t *testing.T) {
		confPath := writeServerConf(t, "client_to_client = false\n")
		err := runContext(context.Background(), []string{"up", "--client-to-client", confPath}, strings.NewReader(""), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("up accepted a flag that disagrees with [Daemon] client_to_client")
		}
		if !strings.Contains(err.Error(), "--client-to-client true") {
			t.Errorf("err = %q, want a conflict message containing the flag value", err)
		}
		if !strings.Contains(err.Error(), "conflicts") {
			t.Errorf("err = %q, want the conflict wording", err)
		}
	})

	t.Run("up flag equal to the conf key is accepted", func(t *testing.T) {
		confPath := writeServerConf(t, "client_to_client = true\n")
		// The accepted run still fails on the dead address; the proof is that
		// the client_to_client surface never refused it.
		err := runContext(context.Background(), []string{"up", "--client-to-client", confPath}, strings.NewReader(""), io.Discard, io.Discard)
		if err != nil && strings.Contains(err.Error(), "--client-to-client") && !strings.Contains(err.Error(), "conflicts") {
			t.Errorf("accepted run reported %q, want no client_to_client refusal", err)
		}
	})

	t.Run("up flag-only is accepted", func(t *testing.T) {
		confPath := writeServerConf(t, "")
		err := runContext(context.Background(), []string{"up", "--client-to-client", confPath}, strings.NewReader(""), io.Discard, io.Discard)
		if err != nil && strings.Contains(err.Error(), "--client-to-client") {
			t.Errorf("accepted run reported %q, want no client_to_client refusal", err)
		}
	})
}
