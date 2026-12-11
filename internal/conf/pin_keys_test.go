package conf

// Tests for the client-side pin conf keys: [Server] Pin (v2 pin file path),
// [Server] TrustedFingerprints (inline fingerprints), and [Server]
// InsecureUnpinned (the conf-path twin of --insecure-unpinned), plus the
// pin-source resolution at the end of the client parse.

import (
	"strings"
	"testing"
)

const (
	pinTestFP1 = "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"
	pinTestFP2 = "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000ff"
)

// pinTestConf builds a minimal client conf whose [Server] section carries the
// given extra lines.
func pinTestConf(extra ...string) string {
	body := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n"
	for _, l := range extra {
		body += l + "\n"
	}
	return body + "[Interface]\nTun = t\n"
}

func TestClientConfPinKeysParse(t *testing.T) {
	cases := []struct {
		name  string
		lines []string
		want  func(*testing.T, *Client)
	}{
		{
			name:  "Pin path",
			lines: []string{"Pin = /etc/burrow/pins.conf"},
			want: func(t *testing.T, cc *Client) {
				if cc.Auth.Pin != "/etc/burrow/pins.conf" {
					t.Errorf("Auth.Pin = %q, want the typed path", cc.Auth.Pin)
				}
			},
		},
		{
			name:  "TrustedFingerprints single",
			lines: []string{"TrustedFingerprints = " + pinTestFP1},
			want: func(t *testing.T, cc *Client) {
				if len(cc.Auth.TrustedFingerprints) != 1 || cc.Auth.TrustedFingerprints[0] != pinTestFP1 {
					t.Errorf("Auth.TrustedFingerprints = %q, want [%s]", cc.Auth.TrustedFingerprints, pinTestFP1)
				}
			},
		},
		{
			name:  "TrustedFingerprints CSV with spaces",
			lines: []string{"TrustedFingerprints = " + pinTestFP1 + " , " + pinTestFP2},
			want: func(t *testing.T, cc *Client) {
				if len(cc.Auth.TrustedFingerprints) != 2 ||
					cc.Auth.TrustedFingerprints[0] != pinTestFP1 ||
					cc.Auth.TrustedFingerprints[1] != pinTestFP2 {
					t.Errorf("Auth.TrustedFingerprints = %q, want both fingerprints in order", cc.Auth.TrustedFingerprints)
				}
			},
		},
		{
			name:  "InsecureUnpinned true",
			lines: []string{"InsecureUnpinned = true"},
			want: func(t *testing.T, cc *Client) {
				if !cc.Auth.InsecureUnpinned {
					t.Error("Auth.InsecureUnpinned = false, want true")
				}
				if cc.Auth.ServerKey != "" || cc.Auth.Pin != "" || len(cc.Auth.TrustedFingerprints) != 0 {
					t.Errorf("InsecureUnpinned alone must leave every pin source empty, got ServerKey=%q Pin=%q TrustedFingerprints=%q",
						cc.Auth.ServerKey, cc.Auth.Pin, cc.Auth.TrustedFingerprints)
				}
			},
		},
		{
			name:  "InsecureUnpinned false keeps the pin required",
			lines: []string{"InsecureUnpinned = false"},
			want:  func(*testing.T, *Client) {},
		},
		{
			name:  "ServerKey alone still parses (legacy path unchanged)",
			lines: []string{"ServerKey = /etc/burrow/server.pub"},
			want: func(t *testing.T, cc *Client) {
				if cc.Auth.ServerKey != "/etc/burrow/server.pub" {
					t.Errorf("Auth.ServerKey = %q, want the typed path", cc.Auth.ServerKey)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := tc.lines
			expectOK := tc.name != "InsecureUnpinned false keeps the pin required"
			if !expectOK {
				// false without a pin source is still the no-pin refusal.
				lines = append([]string{"ServerKey = k.pub"}, lines...)
			}
			p := writeConf(t, "pin-keys.conf", pinTestConf(lines...))
			cc, err := LoadClientConf(p)
			if err != nil {
				t.Fatalf("LoadClientConf: %v", err)
			}
			tc.want(t, cc)
		})
	}
}

func TestClientConfTrustedFingerprintsRefusals(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		wantErr string
	}{
		{
			name:    "short fingerprint",
			value:   "abc123",
			wantErr: `TrustedFingerprints entry "abc123" must be 96 lowercase hex characters`,
		},
		{
			name:    "uppercase hex refused",
			value:   strings.ToUpper(pinTestFP2),
			wantErr: "must be 96 lowercase hex characters",
		},
		{
			name:    "non-hex refused",
			value:   pinTestFP1[:95] + "z",
			wantErr: "must be 96 lowercase hex characters",
		},
		{
			name:    "empty entry refused",
			value:   pinTestFP1 + ",," + pinTestFP2,
			wantErr: "empty entry",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeConf(t, "tf-bad.conf", pinTestConf("TrustedFingerprints = "+tc.value))
			_, err := LoadClientConf(p)
			if err == nil {
				t.Fatalf("LoadClientConf = nil error, want refusal naming %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tc.wantErr)
			}
			// The refusal names the conf line the key sits on (line 5 of the
			// generated body), the shared file:line convention.
			if !strings.Contains(err.Error(), p+":5:") {
				t.Errorf("error = %v, want it to name %s:5:", err, p)
			}
		})
	}
}

func TestClientConfPinSourceResolution(t *testing.T) {
	cases := []struct {
		name    string
		lines   []string
		wantErr string // "" = must load
	}{
		{
			name:  "Pin alone loads",
			lines: []string{"Pin = pins.txt"},
		},
		{
			name:  "TrustedFingerprints alone loads",
			lines: []string{"TrustedFingerprints = " + pinTestFP1},
		},
		{
			name:  "InsecureUnpinned alone loads",
			lines: []string{"InsecureUnpinned = true"},
		},
		{
			name:    "no pin source names all three sources out",
			wantErr: "[Server] requires one pin source: ServerKey, Pin, or TrustedFingerprints; set [Server] InsecureUnpinned = true to admit a dial without a pin",
		},
		{
			name:    "ServerKey plus Pin refused",
			lines:   []string{"ServerKey = k.pub", "Pin = pins.txt"},
			wantErr: "[Server] pin sources ServerKey, Pin are mutually exclusive; set at most one",
		},
		{
			name:    "ServerKey plus TrustedFingerprints refused",
			lines:   []string{"ServerKey = k.pub", "TrustedFingerprints = " + pinTestFP1},
			wantErr: "[Server] pin sources ServerKey, TrustedFingerprints are mutually exclusive; set at most one",
		},
		{
			name:    "Pin plus TrustedFingerprints refused",
			lines:   []string{"Pin = pins.txt", "TrustedFingerprints = " + pinTestFP1},
			wantErr: "[Server] pin sources Pin, TrustedFingerprints are mutually exclusive; set at most one",
		},
		{
			name:    "all three refused",
			lines:   []string{"ServerKey = k.pub", "Pin = pins.txt", "TrustedFingerprints = " + pinTestFP1},
			wantErr: "[Server] pin sources ServerKey, Pin, TrustedFingerprints are mutually exclusive; set at most one",
		},
		{
			name:    "InsecureUnpinned rides no pin (ServerKey)",
			lines:   []string{"ServerKey = k.pub", "InsecureUnpinned = true"},
			wantErr: "[Server] InsecureUnpinned = true cannot be combined with a pinned identity (ServerKey); drop the pin source or the opt-out",
		},
		{
			name:    "InsecureUnpinned rides no pin (Pin)",
			lines:   []string{"Pin = pins.txt", "InsecureUnpinned = true"},
			wantErr: "cannot be combined with a pinned identity (Pin)",
		},
		{
			name:    "InsecureUnpinned rides no pin (TrustedFingerprints)",
			lines:   []string{"TrustedFingerprints = " + pinTestFP1, "InsecureUnpinned = true"},
			wantErr: "cannot be combined with a pinned identity (TrustedFingerprints)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeConf(t, "pin-resolve.conf", pinTestConf(tc.lines...))
			_, err := LoadClientConf(p)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("LoadClientConf: %v, want load", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("LoadClientConf = nil error, want refusal naming %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestClientConfInsecureUnpinnedBoolText(t *testing.T) {
	p := writeConf(t, "iubad.conf", pinTestConf("ServerKey = k.pub", "InsecureUnpinned = maybe"))
	_, err := LoadClientConf(p)
	if err == nil {
		t.Fatal("LoadClientConf = nil error, want not-a-bool refusal")
	}
	if want := `InsecureUnpinned "maybe" is not a bool (want true or false)`; !strings.Contains(err.Error(), want) {
		t.Errorf("error = %v, want it to contain %q", err, want)
	}
}
