package main

// X6 conf/flag consistency pins (SPEC-X AC-X6, review L3-17): every conf
// duration key has a flag equivalent whose validator refuses negatives, but
// the conf path used to accept them — a negative WriteTimeout disabled the
// write deadline it configured and a negative ShutdownTimeout put the drain
// deadline in the past. The conf parser now refuses them with flag-path
// parity, at the key's own file:line.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// x6WriteConf writes one conf file in dir and returns its path.
func x6WriteConf(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const x6ClientConfHeader = "[Server]\nEndpoint = 127.0.0.1:5000\nClientID = alice\nIdentityFile = /keys/alice.key\n"
const x6ClientConfFooter = "[Interface]\nTun = burrow0\n"
const x6ServerConfHeader = "[Daemon]\nListen = 127.0.0.1:5000\nClientKeyFile = /keys/clients.json\n"
const x6ServerConfFooter = "[Interface]\nTun = burrow0\nAddress = 10.77.0.1/24\n"

func TestX6ConfNegativeDurationsRefused(t *testing.T) {
	cases := []struct {
		name  string
		load  func(string) (any, error)
		body  string
		key   string
		value string
		line  int
	}{
		{
			name:  "client Tunnel WriteTimeout",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  x6ClientConfHeader + "[Tunnel]\nWriteTimeout = -5s\n" + x6ClientConfFooter,
			key:   "WriteTimeout",
			value: "-5s",
			line:  6,
		},
		{
			name:  "client Server Rekey",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  x6ClientConfHeader + "Rekey = -1h\n" + x6ClientConfFooter,
			key:   "Rekey",
			value: "-1h0m0s",
			line:  5,
		},
		{
			name:  "client Server Keepalive",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  x6ClientConfHeader + "Keepalive = -30s\n" + x6ClientConfFooter,
			key:   "Keepalive",
			value: "-30s",
			line:  5,
		},
		{
			name:  "client Server DeadTimeout",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  x6ClientConfHeader + "DeadTimeout = -45s\n" + x6ClientConfFooter,
			key:   "DeadTimeout",
			value: "-45s",
			line:  5,
		},
		{
			name:  "server Tunnel WriteTimeout",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  x6ServerConfHeader + "[Tunnel]\nWriteTimeout = -5s\n" + x6ServerConfFooter,
			key:   "WriteTimeout",
			value: "-5s",
			line:  5,
		},
		{
			name:  "server Daemon ShutdownTimeout",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  x6ServerConfHeader + "ShutdownTimeout = -5s\n" + x6ServerConfFooter,
			key:   "ShutdownTimeout",
			value: "-5s",
			line:  4,
		},
		{
			name:  "server Daemon RekeyMax",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  x6ServerConfHeader + "RekeyMax = -2h\n" + x6ServerConfFooter,
			key:   "RekeyMax",
			value: "-2h0m0s",
			line:  4,
		},
		{
			name:  "server Daemon IdleTimeout",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  x6ServerConfHeader + "IdleTimeout = -45s\n" + x6ServerConfFooter,
			key:   "IdleTimeout",
			value: "-45s",
			line:  4,
		},
	}
	dir := t.TempDir()
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := x6WriteConf(t, dir, fmt.Sprintf("neg-%d.conf", i), tc.body)
			_, err := tc.load(path)
			if err == nil {
				t.Fatalf("%s = %s accepted; the conf path must refuse what the flag path refuses", tc.key, tc.value)
			}
			want := fmt.Sprintf("conf: %s:%d: %s must be non-negative, got %s", path, tc.line, tc.key, tc.value)
			if err.Error() != want {
				t.Errorf("error =\n %q\nwant\n %q", err.Error(), want)
			}
		})
	}
}

// TestX6ConfZeroDurationsStayLegal guards the other side of the boundary: 0
// keeps meaning "disabled" on the conf path exactly as it does on the flag
// path — only negatives are new refusals.
func TestX6ConfZeroDurationsStayLegal(t *testing.T) {
	dir := t.TempDir()
	cc, err := LoadClientConf(x6WriteConf(t, dir, "zero-client.conf",
		x6ClientConfHeader+"ServerKey = /keys/server.pub\nRekey = 0s\n[Tunnel]\nWriteTimeout = 0s\n"+x6ClientConfFooter))
	if err != nil {
		t.Fatalf("zero durations refused on the client conf: %v", err)
	}
	client := cc
	if client.life.rekey != 0*time.Second || !client.life.rekeySet {
		t.Errorf("Rekey = %s set=%v, want 0 set", client.life.rekey, client.life.rekeySet)
	}
	if client.shared.writeTimeout != 0*time.Second {
		t.Errorf("WriteTimeout = %s, want 0", client.shared.writeTimeout)
	}
	sc, err := LoadServerConf(x6WriteConf(t, dir, "zero-server.conf",
		x6ServerConfHeader+"ServerKeyFile = /keys/server.key\nShutdownTimeout = 0s\nIdleTimeout = 0s\n"+x6ServerConfFooter))
	if err != nil {
		t.Fatalf("zero durations refused on the server conf: %v", err)
	}
	server := sc
	if server.daemon.shutdownTimeout != 0*time.Second {
		t.Errorf("ShutdownTimeout = %s, want 0", server.daemon.shutdownTimeout)
	}
	if server.life.idleTimeout != 0*time.Second || !server.life.idleSet {
		t.Errorf("IdleTimeout = %s set=%v, want 0 set", server.life.idleTimeout, server.life.idleSet)
	}
}

// TestX6ConfPositiveDurationsUnchanged keeps the happy path byte-identical:
// every duration key still parses its positive values into the same fields.
func TestX6ConfPositiveDurationsUnchanged(t *testing.T) {
	dir := t.TempDir()
	cc, err := LoadClientConf(x6WriteConf(t, dir, "pos-client.conf",
		x6ClientConfHeader+"ServerKey = /keys/server.pub\nRekey = 1h\nKeepalive = 30s\nDeadTimeout = 90s\n[Tunnel]\nWriteTimeout = 5s\n"+x6ClientConfFooter))
	if err != nil {
		t.Fatal(err)
	}
	client := cc
	if client.life.rekey != time.Hour || client.life.keepalive != 30*time.Second ||
		client.life.deadTimeout != 90*time.Second || client.shared.writeTimeout != 5*time.Second {
		t.Errorf("positive client durations changed meaning: %+v", client.life)
	}
	sc, err := LoadServerConf(x6WriteConf(t, dir, "pos-server.conf",
		x6ServerConfHeader+"ServerKeyFile = /keys/server.key\nShutdownTimeout = 15s\nRekeyMax = 2h\nIdleTimeout = 45s\n"+x6ServerConfFooter))
	if err != nil {
		t.Fatal(err)
	}
	server := sc
	if server.daemon.shutdownTimeout != 15*time.Second || server.life.rekeyMax != 2*time.Hour ||
		server.life.idleTimeout != 45*time.Second {
		t.Errorf("positive server durations changed meaning: %+v %+v", server.daemon, server.life)
	}
}
