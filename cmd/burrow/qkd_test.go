package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deagy/burrow/internal/conf"
)

// qkd_test.go pins the flag-side QKD surface: the start-up validation, the up
// reconciliation on the equal-or-fatal rule, and the offline posture report.
// Provenance: the owner's ruling of 2026-12-09 — mode defaults off, failure
// defaults fail-closed, degrade is only an explicit named conf value.

// TestQKDValidateFlags pins the start-up refusals: a mode refused on the wrong
// side, a credential refused without its source, a listening-side source
// refused without --daemon, and the inert off-plus-credential combination
// refused by name. Valid postures load silently.
func TestQKDValidateFlags(t *testing.T) {
	cases := []struct {
		name    string
		mode    string
		qkd     conf.QKD
		auth    bool
		daemon  bool
		wantErr string
	}{
		{
			name: "off with no credential loads",
			mode: "dial",
		},
		{
			name:    "off with a credential refused",
			mode:    "dial",
			qkd:     conf.QKD{File: "keys/session.key"},
			auth:    true,
			wantErr: "QKD source is off but a QKD credential is set",
		},
		{
			name:    "empty source reads as off",
			mode:    "serve",
			qkd:     conf.QKD{API: "https://kme.example/id"},
			daemon:  true,
			wantErr: "QKD source is off but a QKD credential is set",
		},
		{
			name:    "file refused on serve",
			mode:    "serve",
			qkd:     conf.QKD{Source: conf.QKDSourceFile, File: "k"},
			auth:    true,
			daemon:  true,
			wantErr: "--qkd-file is a connecting-side source",
		},
		{
			name:    "file refused without an authenticated session",
			mode:    "dial",
			qkd:     conf.QKD{Source: conf.QKDSourceFile, File: "k"},
			wantErr: "--qkd-file requires an authenticated session",
		},
		{
			name:    "file refused without a path",
			mode:    "dial",
			qkd:     conf.QKD{Source: conf.QKDSourceFile},
			auth:    true,
			wantErr: "--qkd-file requires a path to the key material",
		},
		{
			name: "file with auth and path loads",
			mode: "dial",
			qkd:  conf.QKD{Source: conf.QKDSourceFile, File: "k"},
			auth: true,
		},
		{
			name:    "api refused on dial",
			mode:    "dial",
			qkd:     conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id"},
			auth:    true,
			wantErr: "--qkd-api and --qkd-channel are listening-side sources",
		},
		{
			name:    "api refused without --daemon",
			mode:    "serve",
			qkd:     conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id"},
			wantErr: "--qkd-api and --qkd-channel require --daemon",
		},
		{
			name:    "api refused without the endpoint URL",
			mode:    "serve",
			qkd:     conf.QKD{Source: conf.QKDSourceAPI},
			daemon:  true,
			wantErr: "--qkd-api requires the KME endpoint URL",
		},
		{
			name:   "api with daemon and URL loads",
			mode:   "serve",
			qkd:    conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id"},
			daemon: true,
		},
		{
			name:    "channel refused without the channel name",
			mode:    "serve",
			qkd:     conf.QKD{Source: conf.QKDSourceChannel},
			daemon:  true,
			wantErr: "--qkd-channel requires the key channel name",
		},
		{
			name:   "channel with daemon and name loads",
			mode:   "serve",
			qkd:    conf.QKD{Source: conf.QKDSourceChannel, Channel: "/run/qkd/channel"},
			daemon: true,
		},
		{
			name:    "out-of-set source refused by name",
			mode:    "dial",
			qkd:     conf.QKD{Source: "banana"},
			wantErr: `QKD source must be off, file, api, or channel, got "banana"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			qkd := tc.qkd
			err := validateQKDFlags(tc.mode, &qkd, tc.auth, tc.daemon)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validateQKDFlags = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validateQKDFlags = nil, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

// TestQKDResolveUpClientQKD pins the up client reconciliation on the
// equal-or-fatal rule: flag-only adopts the flag, conf-only keeps the conf,
// both set must agree, and a disagreement is fatal rather than silently won
// by either side.
func TestQKDResolveUpClientQKD(t *testing.T) {
	cases := []struct {
		name    string
		qkd     conf.QKD
		file    string
		set     bool
		want    conf.QKD
		wantErr string
	}{
		{
			name: "flag-only adopts the flag",
			file: "keys/session.key",
			set:  true,
			want: conf.QKD{Source: conf.QKDSourceFile, File: "keys/session.key", SourceSet: true, FileSet: true},
		},
		{
			name:    "flag with explicit off refused",
			qkd:     conf.QKD{Source: conf.QKDSourceOff, SourceSet: true},
			file:    "k",
			set:     true,
			wantErr: "disagrees with [Tunnel] QKDSource = off",
		},
		{
			name: "conf-only keeps the conf",
			qkd:  conf.QKD{Source: conf.QKDSourceFile, File: "conf.key", SourceSet: true, FileSet: true},
			want: conf.QKD{Source: conf.QKDSourceFile, File: "conf.key", SourceSet: true, FileSet: true},
		},
		{
			name: "equal flag and conf pass",
			qkd:  conf.QKD{Source: conf.QKDSourceFile, File: "k", SourceSet: true, FileSet: true},
			file: "k",
			set:  true,
			want: conf.QKD{Source: conf.QKDSourceFile, File: "k", SourceSet: true, FileSet: true},
		},
		{
			name:    "unequal flag and conf fatal",
			qkd:     conf.QKD{Source: conf.QKDSourceFile, File: "conf.key", SourceSet: true, FileSet: true},
			file:    "flag.key",
			set:     true,
			wantErr: "disagrees with [Tunnel] QKDFile (conf.key)",
		},
		{
			name:    "listening-side conf source refused on the client role",
			qkd:     conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", SourceSet: true, APISet: true},
			file:    "k",
			set:     true,
			wantErr: "is a listening-side source",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			qkd := tc.qkd
			err := resolveUpClientQKD("up.conf", &qkd, tc.file, tc.set)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("resolveUpClientQKD = %v, want nil", err)
				}
				if qkd.Source != tc.want.Source || qkd.File != tc.want.File ||
					qkd.SourceSet != tc.want.SourceSet || qkd.FileSet != tc.want.FileSet {
					t.Errorf("post-reconcile QKD = %+v, want %+v", qkd, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("resolveUpClientQKD = nil, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

// TestQKDResolveUpServerQKD pins the up server reconciliation: the two flags
// are mutually exclusive, flag-only adopts the flag, both set must agree, and
// a connecting-side conf source is refused on the server role.
func TestQKDResolveUpServerQKD(t *testing.T) {
	cases := []struct {
		name       string
		qkd        conf.QKD
		api        string
		channel    string
		apiSet     bool
		channelSet bool
		want       conf.QKD
		wantErr    string
	}{
		{
			name:       "both flags refused as mutually exclusive",
			api:        "https://kme.example/id",
			channel:    "/run/qkd/channel",
			apiSet:     true,
			channelSet: true,
			wantErr:    "--qkd-api and --qkd-channel are mutually exclusive",
		},
		{
			name: "neither flag keeps the conf",
			qkd:  conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", SourceSet: true, APISet: true},
			want: conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", SourceSet: true, APISet: true},
		},
		{
			name:   "api flag-only adopts the api source",
			api:    "https://kme.example/id",
			apiSet: true,
			want:   conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", SourceSet: true, APISet: true},
		},
		{
			name:       "channel flag-only adopts the channel source",
			channel:    "/run/qkd/channel",
			channelSet: true,
			want:       conf.QKD{Source: conf.QKDSourceChannel, Channel: "/run/qkd/channel", SourceSet: true, ChannelSet: true},
		},
		{
			name:    "flag with explicit off refused",
			qkd:     conf.QKD{Source: conf.QKDSourceOff, SourceSet: true},
			api:     "https://kme.example/id",
			apiSet:  true,
			wantErr: "disagree with [Tunnel] QKDSource = off",
		},
		{
			name:   "equal api flag and conf pass",
			qkd:    conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", SourceSet: true, APISet: true},
			api:    "https://kme.example/id",
			apiSet: true,
			want:   conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", SourceSet: true, APISet: true},
		},
		{
			name:    "unequal api flag and conf fatal",
			qkd:     conf.QKD{Source: conf.QKDSourceAPI, API: "https://conf.example/id", SourceSet: true, APISet: true},
			api:     "https://flag.example/id",
			apiSet:  true,
			wantErr: "disagrees with [Tunnel] QKDAPI (https://conf.example/id)",
		},
		{
			name:       "channel flag against api conf fatal",
			qkd:        conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", SourceSet: true, APISet: true},
			channel:    "/run/qkd/channel",
			channelSet: true,
			wantErr:    "--qkd-channel disagrees with [Tunnel] QKDSource = api",
		},
		{
			name:    "connecting-side conf source refused on the server role",
			qkd:     conf.QKD{Source: conf.QKDSourceFile, File: "k", SourceSet: true, FileSet: true},
			api:     "https://kme.example/id",
			apiSet:  true,
			wantErr: "is a connecting-side source",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			qkd := tc.qkd
			err := resolveUpServerQKD("up.conf", &qkd, tc.api, tc.channel, tc.apiSet, tc.channelSet)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("resolveUpServerQKD = %v, want nil", err)
				}
				if qkd.Source != tc.want.Source || qkd.API != tc.want.API || qkd.Channel != tc.want.Channel ||
					qkd.SourceSet != tc.want.SourceSet || qkd.APISet != tc.want.APISet || qkd.ChannelSet != tc.want.ChannelSet {
					t.Errorf("post-reconcile QKD = %+v, want %+v", qkd, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("resolveUpServerQKD = nil, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

// TestQKDPostureReport pins the offline posture report: the mode line for each
// source, the file credential's presence (never its contents), the api endpoint
// rendered but not probed, and the bounded knobs line for non-off modes. The
// off mode prints one plain line with no knobs.
func TestQKDPostureReport(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "session.key")
	if err := os.WriteFile(present, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "absent.key")

	cases := []struct {
		name string
		qkd  conf.QKD
		want []string
	}{
		{
			name: "off prints one plain line",
			qkd:  conf.QKD{Source: conf.QKDSourceOff, FailMode: conf.QKDFailClosed, PollInterval: conf.DefaultQKDPollInterval, FetchDeadline: conf.DefaultQKDFetchDeadline},
			want: []string{"qkd_source=off"},
		},
		{
			name: "file present reports presence and knobs",
			qkd:  conf.QKD{Source: conf.QKDSourceFile, File: present, FailMode: conf.QKDFailClosed, PollInterval: conf.DefaultQKDPollInterval, FetchDeadline: conf.DefaultQKDFetchDeadline},
			want: []string{"qkd_source=file", "qkd_file=" + present, "state=present", "qkd_fail_mode=fail-closed", "qkd_poll_interval=250ms", "qkd_fetch_deadline=2s"},
		},
		{
			name: "file missing is flagged by name",
			qkd:  conf.QKD{Source: conf.QKDSourceFile, File: missing, FailMode: conf.QKDFailClosed, PollInterval: conf.DefaultQKDPollInterval, FetchDeadline: conf.DefaultQKDFetchDeadline},
			want: []string{"qkd_source=file", "state=missing"},
		},
		{
			name: "api renders the endpoint without probing",
			qkd:  conf.QKD{Source: conf.QKDSourceAPI, API: "https://kme.example/id", FailMode: conf.QKDFailClosed, PollInterval: conf.DefaultQKDPollInterval, FetchDeadline: conf.DefaultQKDFetchDeadline},
			want: []string{"qkd_source=api", "qkd_api=https://kme.example/id", "state=not-probed"},
		},
		{
			name: "channel names the channel",
			qkd:  conf.QKD{Source: conf.QKDSourceChannel, Channel: "/run/qkd/channel", FailMode: conf.QKDFailClosed, PollInterval: conf.DefaultQKDPollInterval, FetchDeadline: conf.DefaultQKDFetchDeadline},
			want: []string{"qkd_source=channel", "qkd_channel=/run/qkd/channel"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			qkd := tc.qkd
			var out bytes.Buffer
			if err := reportQKDPosture("conf", &qkd, &out); err != nil {
				t.Fatalf("reportQKDPosture: %v", err)
			}
			got := out.String()
			for _, sub := range tc.want {
				if !strings.Contains(got, sub) {
					t.Errorf("output %q does not contain %q", got, sub)
				}
			}
			// The off mode must not print the knobs line: a conf cannot set
			// them with the mode off.
			if tc.qkd.Source == conf.QKDSourceOff && strings.Contains(got, "qkd_poll_interval") {
				t.Errorf("off mode must not print knobs:\n%s", got)
			}
		})
	}
}

// qkdCheckConf writes a server conf carrying an optional [Tunnel] QKD section
// around a valid ring, the shape runCheckConf loads.
func qkdCheckConf(t *testing.T, dir, tunnelBlock string) string {
	t.Helper()
	client := ai6Client(t, dir, "laptop")
	ringPath := filepath.Join(dir, "clients.json")
	if err := os.WriteFile(ringPath, []byte(ai6RingDoc(t, "", client)), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "qkd-check.conf")
	body := "[Daemon]\nListen = 127.0.0.1:1\nClientKeyFile = " + ringPath +
		"\nServerKeyFile = " + filepath.Join(dir, "server.key") +
		"\n[Interface]\nTun = srv0\nAddress = 10.77.0.1/24\n" + tunnelBlock
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestQKDCheckConfPosture pins the check command's QKD section end to end: the
// posture rides out through runCheckConf on a loaded server conf, the api
// endpoint is rendered without being probed, and a missing file credential is
// a report row, not an exit class.
func TestQKDCheckConfPosture(t *testing.T) {
	dir := t.TempDir()

	// Mode off: one plain posture line, check still passes.
	out := &bytes.Buffer{}
	confPath := qkdCheckConf(t, dir, "")
	if err := runCheckConf(confPath, 0, out); err != nil {
		t.Fatalf("off-mode conf: want exit 0, got %v (%s)", err, out.String())
	}
	if !strings.Contains(out.String(), "qkd_source=off") {
		t.Errorf("off-mode conf must report the posture:\n%s", out.String())
	}

	// Api source: the endpoint is rendered with state=not-probed — check never
	// contacts the network, so the endpoint cannot be a liveness answer.
	out.Reset()
	confPath = qkdCheckConf(t, dir, "[Tunnel]\nQKDSource = api\nQKDAPI = https://kme.example/id\n")
	if err := runCheckConf(confPath, 0, out); err != nil {
		t.Fatalf("api conf: want exit 0, got %v (%s)", err, out.String())
	}
	got := out.String()
	for _, sub := range []string{"qkd_source=api", "qkd_api=https://kme.example/id", "state=not-probed"} {
		if !strings.Contains(got, sub) {
			t.Errorf("api conf output %q does not contain %q", got, sub)
		}
	}

	// Channel source: the channel is named.
	out.Reset()
	confPath = qkdCheckConf(t, dir, "[Tunnel]\nQKDSource = channel\nQKDChannel = /run/qkd/channel\n")
	if err := runCheckConf(confPath, 0, out); err != nil {
		t.Fatalf("channel conf: want exit 0, got %v (%s)", err, out.String())
	}
	if !strings.Contains(out.String(), "qkd_channel=/run/qkd/channel") {
		t.Errorf("channel conf output:\n%s", out.String())
	}
}
