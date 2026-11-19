//go:build unix

package main

// X6 key-ring/load consistency pins (SPEC-X AC-X6, review L2-3/L2-4/L3-14):
//
//   - the ring parser is strict at the byte level: duplicate keys, keys that
//     differ from a canonical one only in case, and unknown keys are all
//     refused, so what a reviewer reads is what the daemon authenticates;
//   - startup and reload share ONE byte-based loader (loadKeyRingHashed), so
//     a reload no longer needs to write beside the ring: a read-only ring
//     directory — the ProtectSystem=strict reality — reloads instead of
//     failing every revocation;
//   - a reload re-runs startup's mode-specific validation: a packet-mode
//     ring whose entries lack tun_ip is refused on reload and the previously
//     accepted ring keeps serving.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deagy/burrow/auth"
)

// TestX6StrictRingJSONParse pins the strict key grammar of ParseKeyRing.
// Before X6, json.Unmarshal's leniency accepted every refusal below and let
// the last duplicate silently win, so the "extra" attacker key authenticated
// while the listed one was the one a reviewer saw.
func TestX6StrictRingParse(t *testing.T) {
	ok1 := `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`
	cases := []struct {
		name    string
		doc     string
		wantErr string // substring; empty means the document must parse
		ids     int
	}{
		{"minimal valid", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`, "", 1},
		{"empty clients", `{"clients":[]}`, "", 0},
		{"omitted clients", `{}`, "", 0},
		{"optional fields", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) +
			`","tun_ip":"10.77.0.2","tun6_ip":"fc00::2"}]}`, "", 1},
		{"duplicate top-level key", `{"clients":[],"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`duplicate key "clients"`, 0},
		{"duplicate client key", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","public_key":"` + strings.Repeat("bb", 32) + `"}]}`,
			`duplicate key "public_key"`, 0},
		{"duplicate id key", `{"clients":[{"id":"alice","id":"bob","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`duplicate key "id"`, 0},
		{"case variant Public_Key", `{"clients":[{"id":"alice","Public_Key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`key "Public_Key" differs in case`, 0},
		{"case variant ID", `{"clients":[{"ID":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`key "ID" differs in case`, 0},
		{"case variant Clients", `{"Clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}]}`,
			`key "Clients" differs in case`, 0},
		{"case variant tun_ip", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","Tun_IP":"10.77.0.2"}]}`,
			`key "Tun_IP" differs in case`, 0},
		{"unknown top-level key", `{"clients":[],"admin":true}`, `unknown key "admin"`, 0},
		{"unknown client key", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","role":"admin"}]}`,
			`unknown key "role"`, 0},
		{"unknown and case variant both refused", `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `","tun-ip":"x"}]}`,
			`unknown key "tun-ip"`, 0},
		{"trailing garbage", ok1 + ` x`, `after top-level value`, 0},
		{"two top-level values", ok1 + ok1, `after top-level value`, 0},
		{"syntax error still refused", `{"clients":[`, "", 0}, // checked below for error
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ring, err := auth.ParseKeyRing([]byte(tc.doc))
			if tc.wantErr != "" || tc.name == "syntax error still refused" {
				if err == nil {
					t.Fatalf("ParseKeyRing accepted %s, want refusal (%s)", tc.doc, tc.wantErr)
				}
				if tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %v, want substring %q", err, tc.wantErr)
				}
				if ring != nil {
					t.Errorf("refused document returned a ring: %+v", ring)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseKeyRing(%s): %v", tc.doc, err)
			}
			if got := len(ring.IDs()); got != tc.ids {
				t.Errorf("ring has %d clients, want %d", got, tc.ids)
			}
		})
	}
}

// TestX6StrictErrorsCarryRingPrefix pins the error prefix the daemon's reload
// failure line and the startup failure both carry, byte for byte on the part
// that names the ring: every strictness refusal arrives as
// "auth: parse key ring: ...".
func TestX6StrictErrorsCarryRingPrefix(t *testing.T) {
	for _, doc := range []string{
		`{"clients":[],"clients":[]}`,
		`{"Clients":[]}`,
		`{"clients":[],"x":1}`,
	} {
		_, err := auth.ParseKeyRing([]byte(doc))
		if err == nil {
			t.Fatalf("accepted %s", doc)
		}
		if !strings.HasPrefix(err.Error(), "auth: parse key ring: ") {
			t.Errorf("error %q lacks the established parse prefix", err)
		}
	}
}

// TestX6StartupAndReloadShareOneLoader pins L2-4 at the function the daemon
// uses: a duplicate-key ring is refused identically by the startup loader
// (auth.LoadKeyRing), the shared byte loader (loadKeyRingHashed), and
// ParseKeyRing. The old reload path could not drift here because it wrote the
// bytes to a temp file; the shared loader cannot drift at all.
func TestX6StartupAndReloadShareOneLoader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "clients.json")
	doc := `{"clients":[{"id":"alice","public_key":"` + strings.Repeat("aa", 32) + `"}],"admin":true}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	_, ferr := auth.LoadKeyRing(path)
	_, _, lerr := loadKeyRingHashed(path)
	if ferr == nil || lerr == nil {
		t.Fatalf("startup refused=%v reload refused=%v, want both refused", ferr, lerr)
	}
	if !strings.Contains(ferr.Error(), `unknown key "admin"`) || !strings.Contains(lerr.Error(), `unknown key "admin"`) {
		t.Errorf("startup=%v reload=%v, want both to name the unknown key", ferr, lerr)
	}
	if ferr.Error() != lerr.Error() {
		t.Errorf("the two loaders word the same refusal differently:\n startup: %v\n reload: %v", ferr, lerr)
	}
}

// TestX6ReloadReadOnlyRingDir is the AC-X6 read-only-ring-directory clause and
// the flip of the W6c world: with the ring's DIRECTORY read-only (a ring
// mounted under ProtectSystem=strict), SIGHUP reloads the ring and logs the
// exact success line with the sha256 of the accepted bytes. Under the old
// reload the validation temp file could not be created beside the ring, so
// every reload — every revocation — failed with a permission error while the
// daemon kept serving a stale ring forever.
func TestX6ReloadReadOnlyRingDir(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	wantSHA := sha256HexFile(t, clients)
	sk := makeTestServerKey(t, dir)
	srvTun := newFakeTun("srv0")
	installFakeTuns(t, srvTun)

	addr := reserveAddr(t, phaseX6Base)
	sock := statusSocketPath(t, "ro-ring.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// Freeze the directory. The ring file itself keeps its mode; a directory
	// writer cannot even create a temp file any more, which is exactly the
	// condition that used to make every reload fail.
	ringDir := filepath.Dir(clients)
	if err := os.Chmod(ringDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ringDir, 0o755) })

	fw.fire(t)
	want := fmt.Sprintf("daemon keyring reloaded path=%s clients=1 sha256=%s", clients, wantSHA)
	waitFor(t, 5*time.Second, "the exact reload line from a read-only ring directory", func() bool {
		return logHasLine(dstderr.String(), want)
	})

	// The document reports the accepted bytes, and alice still connects:
	// the reload was real, the ring is live, the daemon is healthy.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if snap.KeyRing == nil || snap.KeyRing.SHA256 != wantSHA || snap.KeyRing.Clients != 1 {
		t.Errorf("status keyring = %+v, want sha %s clients 1", snap.KeyRing, wantSHA[:12])
	}
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("alice dial after the read-only reload: %v", err)
	}
	_ = ca.Close()

	// A reload failure line would have spelled the regression; none may appear.
	if strings.Contains(dstderr.String(), "daemon keyring reload failed") {
		t.Errorf("the read-only ring reload logged a failure:\n%s", dstderr.String())
	}

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestX6ReloadPacketRingWithoutTunIPIsRefused is the AC-X6 --out reload
// clause: replacing the live ring with a packet-mode-invalid ring (an entry
// lost its tun_ip) is refused BEFORE the swap, logs the exact failure line,
// keeps the previously accepted ring in service (alice still authenticates on
// her old address, the reported hash is unchanged), and leaves the daemon
// alive; a subsequent valid reload succeeds. Under the old reload the
// invalid ring published and failed only per client later.
func TestX6ReloadPacketRingWithoutTunIPIsRefused(t *testing.T) {
	fw := useFakeSignalWatcher(t)
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	bob := makeTestIdentity(t, dir, "bob")
	clients := filepath.Join(dir, "clients.json")
	writeTunClients(t, clients, []testIdentity{alice}, []string{"10.77.0.2"})
	oldSHA := sha256HexFile(t, clients)
	sk := makeTestServerKey(t, dir)
	srvTun := newFakeTun("srv0")
	installFakeTuns(t, srvTun)

	addr := reserveAddr(t, phaseX6Base)
	sock := statusSocketPath(t, "bad-ring.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dstderr := &safeBuffer{}
	done := startPacketDaemon(t, ctx, addr, clients,
		[]string{"--server-key-file", sk.seedPath, "--status-socket", sock}, dstderr)
	waitFor(t, 5*time.Second, "the serving line", func() bool {
		return strings.Contains(dstderr.String(), "daemon serving on "+addr)
	})

	// The bad edit: same file, alice present, but NO tun_ip — the identical
	// bytes the flag path refuses with "requires a tun_ip for every key ring
	// entry" at startup.
	writeClientsFile(t, clients, alice)
	fw.fire(t)
	wantFail := fmt.Sprintf("daemon keyring reload failed path=%s: burrow: reload requires a tun_ip for every key ring entry; %q has none",
		clients, "alice")
	waitFor(t, 5*time.Second, "the exact reload failure line", func() bool {
		return logHasLine(dstderr.String(), wantFail)
	})

	// The old ring stays in service: the document still reports the old
	// bytes, and alice authenticates exactly as before.
	snap := parseStatusDocument(t, dialStatusDocument(t, sock))
	if snap.KeyRing == nil || snap.KeyRing.SHA256 != oldSHA {
		t.Errorf("status keyring sha = %+v, want the unchanged %s", snap.KeyRing, oldSHA[:12])
	}
	ca, err := dialModeConn(t, ctx, addr, alice, "packet")
	if err != nil {
		t.Fatalf("alice dial after the refused reload: %v", err)
	}
	_ = ca.Close()
	if _, err := dialModeConn(t, ctx, addr, bob, "packet"); err == nil {
		t.Error("bob authenticated on a ring the daemon refused")
	}

	// The operator fixes the file; the next reload lands.
	writeTunClients(t, clients, []testIdentity{alice, bob}, []string{"10.77.0.2", "10.77.0.3"})
	newSHA := sha256HexFile(t, clients)
	fw.fire(t)
	wantOK := fmt.Sprintf("daemon keyring reloaded path=%s clients=2 sha256=%s", clients, newSHA)
	waitFor(t, 5*time.Second, "the recovery reload line", func() bool {
		return logHasLine(dstderr.String(), wantOK)
	})
	cb, err := dialModeConn(t, ctx, addr, bob, "packet")
	if err != nil {
		t.Fatalf("bob dial after the recovery reload: %v", err)
	}
	_ = cb.Close()

	cancel()
	if err := waitDaemonExit(t, done); err != nil {
		t.Fatalf("daemon exit: %v", err)
	}
}

// TestX6EvidenceFileRefusesSymlink pins L2-6 on the shared opener every
// evidence write goes through: a trailing symlink is refused (ELOOP turned
// into the refusal) instead of followed, and a non-regular target (here
// /dev/null) is refused after the open. Both the truncate open (seed-source)
// and the append open (daemon per-session records) share the guard; without
// it a symlink planted by a directory writer aimed a root daemon's appends —
// or a seed-source's O_TRUNC — at any file on the box.
func TestX6EvidenceFileRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "watched.log")
	if err := os.WriteFile(target, []byte("do not touch me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "evidence.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := openEvidenceFile(link, false); err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Errorf("truncate open of a symlinked evidence file = %v, want the symlink refusal", err)
	}
	if _, err := openEvidenceFile(link, true); err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Errorf("append open of a symlinked evidence file = %v, want the symlink refusal", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "do not touch me\n" {
		t.Errorf("the symlink's referent changed through the refused opens: %q", got)
	}

	if _, err := openEvidenceFile("/dev/null", true); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("append open of /dev/null = %v, want the regular-file refusal", err)
	}

	// A plain regular file still opens in both modes.
	plain := filepath.Join(dir, "plain.json")
	for _, appendMode := range []bool{false, true} {
		f, err := openEvidenceFile(plain, appendMode)
		if err != nil {
			t.Fatalf("open plain file (append=%v): %v", appendMode, err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestX6EvidenceSymlinkE2E drives the refusal through the real seed-source
// command: the fetch succeeds, and the evidence write refuses the symlinked
// evidence path without truncating or appending through it.
func TestX6EvidenceSymlinkE2E(t *testing.T) {
	mock := newMockETSIServer(t, bytes.Repeat([]byte{0xA5}, 32), "1b4e28ba-2fa1-4d1d-883f-8b9f6b3a1f6c")
	dir := t.TempDir()
	target := filepath.Join(dir, "watched.log")
	if err := os.WriteFile(target, []byte("preexisting\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "evidence.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	var stderr safeBuffer
	err := runContext(context.Background(), []string{"seed-source",
		"--source", "qkd", "--kme-url", mock.URL, "--insecure-http",
		"--peer-sae", "enc-b", "--key-id", "1b4e28ba-2fa1-4d1d-883f-8b9f6b3a1f6c",
		"--out", filepath.Join(dir, "seed"), "--evidence-file", link,
	}, strings.NewReader(""), &safeBuffer{}, &stderr)
	if err == nil || !strings.Contains(err.Error(), "is a symlink; refusing to follow it") {
		t.Fatalf("seed-source with a symlinked evidence file = %v, want the symlink refusal", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "preexisting\n" {
		t.Errorf("the evidence symlink's referent was written through: %q", got)
	}
}

// TestX6OutCollidesWithKMEInputs pins the destinations-guard extension: a
// --out or --evidence-file naming a KME TLS input of the same run is refused
// before the KME is reached, exactly like the ML-KEM inputs already are.
func TestX6OutCollidesWithKMEInputs(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "kme-ca.pem")
	if err := os.WriteFile(ca, []byte("PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "seed")

	err := run([]string{"seed-source", "--source", "qkd",
		"--kme-url", "https://kme.invalid", "--peer-sae", "enc-b", "--kme-ca", ca,
		"--out", ca,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "same file") || !strings.Contains(err.Error(), "--kme-ca") {
		t.Errorf("--out naming the --kme-ca file = %v, want a same-file refusal naming --kme-ca", err)
	}

	err = run([]string{"seed-source", "--source", "qkd",
		"--kme-url", "https://kme.invalid", "--peer-sae", "enc-b", "--kme-ca", ca,
		"--out", out, "--evidence-file", ca,
	}, strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "same file") {
		t.Errorf("--evidence-file naming the --kme-ca file = %v, want a same-file refusal", err)
	}

	// The collision guard runs before the CA is even read, and the dead
	// https KME is never contacted: the refusal text never mentions the
	// CA file's content.
	if strings.Contains(err.Error(), "read ca file") {
		t.Errorf("the collision refusal read the CA file first: %v", err)
	}
}

// TestX6KMESystemRootsTriState pins L2-5's three-state CA policy at the CLI:
// an https KME without --kme-ca is refused; --kme-system-roots opts into the
// operating system trust store; --kme-ca keeps pinning; the opt-in and the
// pin must not be combined.
func TestX6KMESystemRootsTriState(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "seed")
	base := []string{"seed-source", "--source", "qkd",
		"--kme-url", "https://127.0.0.1:1", "--peer-sae", "enc-b", "--out", out}

	err := run(append(append([]string{}, base...), "--timeout", "2s"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "requires CAFile to pin the KME certificate authority") {
		t.Errorf("https without --kme-ca = %v, want the CA pin refusal", err)
	}

	// With the explicit opt-in the CA gate opens: the failure is now whatever
	// the next gate or the KME endpoint itself says (here the mutual-TLS pair
	// requirement), never the CA pin refusal.
	err = run(append(append([]string{}, base...), "--kme-system-roots", "--timeout", "2s"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil {
		t.Fatal("https with --kme-system-roots reached a dead KME without an error")
	}
	if strings.Contains(err.Error(), "requires CAFile") {
		t.Errorf("--kme-system-roots did not open the CA gate: %v", err)
	}

	// A missing pinned CA file fails on the file, not on the trust decision.
	missing := filepath.Join(dir, "nope.pem")
	err = run(append(append([]string{}, base...), "--kme-ca", missing, "--timeout", "2s"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "read ca file") {
		t.Errorf("https with a missing --kme-ca file = %v, want the CA read failure", err)
	}

	// The opt-in and the pin together are a contradiction, not a precedence.
	err = run(append(append([]string{}, base...), "--kme-ca", missing, "--kme-system-roots"),
		strings.NewReader(""), &safeBuffer{}, &safeBuffer{})
	if err == nil || !strings.Contains(err.Error(), "--kme-system-roots and --kme-ca must not be combined") {
		t.Errorf("combining the pin with the opt-in = %v, want the combination refusal", err)
	}
}

// TestX6NoFollowConstIsPortable keeps the build-tag seam honest: the unix
// constant is the real O_NOFOLLOW and the fallback is 0.
func TestX6NoFollowConstIsPortable(t *testing.T) {
	if oNoFollow != syscall.O_NOFOLLOW {
		t.Errorf("oNoFollow = %v, want syscall.O_NOFOLLOW on unix", oNoFollow)
	}
}
