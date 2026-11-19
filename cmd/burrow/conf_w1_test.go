package main

import (
	"strings"
	"testing"
	"time"
)

// TestConfTunnelWriteTimeout pins the D-W1 conf key: [Tunnel] WriteTimeout,
// reachable from both a client (dial) and a server (serve) conf, wired into the
// same shared.writeTimeout field --write-timeout feeds. The default stays 0
// (disabled) when the key is absent, so a bounded Close (W1a) carries revocation
// without a silent policy change. An unparseable value fails through the house
// "conf:" error format.
func TestConfTunnelWriteTimeout(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	clientHead := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n"
	serverHead := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"

	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		want    time.Duration
		wantErr []string // substrings that must ALL appear in the error
	}{
		{
			name: "client absent keeps default 0",
			conf: clientHead,
			load: clientLoad, want: 0,
		},
		{
			name: "server absent keeps default 0",
			conf: serverHead,
			load: serverLoad, want: 0,
		},
		{
			name: "client sets 2s",
			conf: clientHead + "[Tunnel]\nWriteTimeout = 2s\n",
			load: clientLoad, want: 2 * time.Second,
		},
		{
			name: "server sets 2s",
			conf: serverHead + "[Tunnel]\nWriteTimeout = 2s\n",
			load: serverLoad, want: 2 * time.Second,
		},
		{
			name: "explicit zero disables",
			conf: clientHead + "[Tunnel]\nWriteTimeout = 0\n",
			load: clientLoad, want: 0,
		},
		{
			name: "case-insensitive section and key",
			conf: clientHead + "[tunnel]\nWRITETIMEOUT = 7s\n",
			load: clientLoad, want: 7 * time.Second,
		},
		{
			name:    "bad duration is a conf error",
			conf:    clientHead + "[Tunnel]\nWriteTimeout = banana\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "WriteTimeout", `"banana"`},
		},
		{
			name:    "unknown key in [Tunnel] rejected",
			conf:    clientHead + "[Tunnel]\nReadTimeout = 1s\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "unknown key ReadTimeout in [Tunnel]"},
		},
		{
			name:    "duplicate WriteTimeout rejected",
			conf:    clientHead + "[Tunnel]\nWriteTimeout = 2s\nWriteTimeout = 3s\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "duplicate key WriteTimeout in [Tunnel]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "tunnel.conf", tc.conf)
			v, err := tc.load(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			var got time.Duration
			switch cc := v.(type) {
			case *clientConf:
				got = cc.shared.writeTimeout
			case *serverConf:
				got = cc.shared.writeTimeout
			default:
				t.Fatalf("unexpected conf type %T", v)
			}
			if got != tc.want {
				t.Errorf("shared.writeTimeout = %s, want %s", got, tc.want)
			}
		})
	}
}
