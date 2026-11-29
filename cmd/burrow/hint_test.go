package main

import (
	"fmt"
	"strings"
	"testing"
)

// hint_test.go pins the conf unknown-key hint: a refusal one typo away from
// working names the candidate, a retired key says it was retired, and nothing
// about the refusal changes — an unknown key stays fatal with or without a
// hint, and an unrelated key stays unhinted rather than being tied to a
// random real key.

// The bases split at the extra-key slot: one line is injected inside the
// [Server] (or [Daemon]) section, where the test's typo belongs, and the
// [Interface] section closes the conf as the shape requires.
const hintClientInject = `[Server]
Endpoint = 198.51.100.1:5000
ClientID = alice
IdentityFile = /keys/alice.key
ServerKey = /keys/server.pub
%s
[Interface]
Tun = burrow0
Address = 10.77.0.2
`

const hintServerInject = `[Daemon]
Listen = 0.0.0.0:5000
ClientKeyFile = /keys/clients.json
ServerKeyFile = /keys/server.key
%s
[Interface]
Tun = burrow0
Address = 10.77.0.1
`

// hintClientValid is the same client conf with no injected key: it parses.
var hintClientValid = fmt.Sprintf(hintClientInject, "")

func TestConfUnknownKeyHint(t *testing.T) {
	cases := []struct {
		name    string
		conf    string
		load    func(path string) error
		want    string // substring of the error
		dontWan string // must NOT appear
	}{
		{
			name: "one-typo key names the candidate",
			conf: fmt.Sprintf(hintClientInject, "IdentifyFile = /keys/alice.key"),
			load: func(p string) error { _, err := LoadClientConf(p); return err },
			want: `unknown key IdentifyFile in [Server] (did you mean "identityfile"?)`,
		},
		{
			name: "the hint ignores case",
			conf: fmt.Sprintf(hintClientInject, "ENDPOONT = 198.51.100.1:5000"),
			load: func(p string) error { _, err := LoadClientConf(p); return err },
			want: `did you mean "endpoint"?`,
		},
		{
			name: "transposition still lands",
			conf: fmt.Sprintf(hintClientInject, "Plicy = aesgcm"),
			load: func(p string) error { _, err := LoadClientConf(p); return err },
			want: `did you mean "policy"?`,
		},
		{
			name:    "an unrelated key gets no misleading hint",
			conf:    fmt.Sprintf(hintClientInject, "Zebra = stripes"),
			load:    func(p string) error { _, err := LoadClientConf(p); return err },
			want:    "unknown key Zebra in [Server]",
			dontWan: "did you mean",
		},
		{
			name: "a retired key is named as retired",
			conf: fmt.Sprintf(hintServerInject, "Handshake = v1"),
			load: func(p string) error { _, err := LoadServerConf(p); return err },
			want: `unknown key Handshake in [Daemon] (retired:`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "hint.conf", tc.conf)
			err := tc.load(path)
			if err == nil {
				t.Fatal("an unknown key was accepted; the hint must not soften the refusal")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
			if tc.dontWan != "" && strings.Contains(err.Error(), tc.dontWan) {
				t.Errorf("err = %v, must not contain %q", err, tc.dontWan)
			}
		})
	}
}

// TestConfHintDoesNotMaskStrictness pins the refusal itself with the hint
// wired in: unknown keys and unknown sections still fail the load, and a conf
// with only known keys still parses.
func TestConfHintDoesNotMaskStrictness(t *testing.T) {
	if _, err := LoadClientConf(writeConf(t, "ok.conf", hintClientValid)); err != nil {
		t.Fatalf("valid conf rejected: %v", err)
	}
	if _, err := LoadClientConf(writeConf(t, "dup.conf",
		fmt.Sprintf(hintClientInject, "Endpoint = x"))); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := LoadClientConf(writeConf(t, "sec.conf", hintClientValid+"[Nope]\nX = y\n")); err == nil {
		t.Fatal("unknown section accepted")
	}
}
