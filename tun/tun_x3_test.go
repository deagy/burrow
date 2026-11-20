//go:build linux

package tun

// X3 (L4-1, L4-9): interface identity and split teardown.
//
//   - Close must delete the link THIS handle opened, never a same-name
//     replacement created after it (netns test).
//   - StopIO must wake the pumps while keeping the interface alive until
//     Close destroys it (rooted device test).
//
// Both tests compile against the pre-X3 tree so each is a behavior red, not
// a compile red: the identity test only uses Open/Close and sysfs, and the
// StopIO test reaches the method through an inline interface assertion that
// fails (red) on a tree without StopIO.

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// x3NetnsEnv marks the re-executed child that runs the scenario inside a
// fresh network namespace (unshare --net), where same-name churn is private
// to the test.
const x3NetnsEnv = "BURROW_X3_NETNS"

// x3LinkIndex resolves a link's ifindex with `ip -o link show`, the way the
// kernel answers it over netlink — netlink sockets follow the PROCESS
// network namespace, so this sees the unshared child's private interfaces
// (sysfs would not: it belongs to the mount namespace). A non-existent link
// returns an error, which is the "link gone" signal.
func x3LinkIndex(t *testing.T, name string) (int, error) {
	t.Helper()
	out, err := exec.Command("ip", "-o", "link", "show", name).Output()
	if err != nil {
		return 0, err
	}
	// Line shape: "12: bx3rep0: <POINTOPOINT,...> mtu 1500 ..."
	i := strings.Index(string(out), ":")
	if i <= 0 {
		return 0, errors.New("unparsable ip output: " + string(out))
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out[:i])))
	if err != nil {
		return 0, err
	}
	return n, nil
}

// x3OpenX opens a device applying the shared root gate, WITHOUT registering a
// cleanup close: these tests control Close explicitly because Close is the
// behavior under test. A best-effort Close still runs via t.Cleanup so a
// failed assertion does not strand an interface.
func x3OpenX(t *testing.T, name string) *Device {
	t.Helper()
	dev, err := Open(name)
	if err != nil {
		switch rootAxisAction(err, os.Geteuid() == 0, requireRootRequested()) {
		case "skip":
			t.Skipf("TUN device unavailable here: %v", err)
		case "fail":
			if requireRootRequested() {
				t.Fatalf("%s=1 but the root axis could not run: Open(%q): %v", rootAxisEnv, name, err)
			}
			t.Fatalf("Open(%q): %v", name, err)
		}
	}
	t.Cleanup(func() { _ = dev.Close() })
	return dev
}

func TestX3CloseDeletesOwnLinkNotSameNameReplacement(t *testing.T) {
	if os.Getenv(x3NetnsEnv) == "1" {
		x3RunNetnsIdentityScenario(t)
		return
	}
	if os.Geteuid() != 0 {
		if requireRootRequested() {
			t.Fatalf("%s=1 but the netns identity test is not running as root (it must run under sudo)", rootAxisEnv)
		}
		t.Skip("same-name replacement test needs root to unshare a network namespace")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		if requireRootRequested() {
			t.Fatalf("%s=1 but unshare is unavailable, the netns identity test cannot run: %v", rootAxisEnv, err)
		}
		t.Skipf("no unshare binary: %v", err)
	}
	cmd := exec.Command("unshare", "--net", os.Args[0],
		"-test.run", "^"+t.Name()+"$", "-test.count", "1", "-test.timeout", "60s")
	cmd.Env = append(os.Environ(), x3NetnsEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("netns child failed: %v\n%s", err, out)
	}
	t.Logf("netns child passed:\n%s", out)
}

// x3RunNetnsIdentityScenario is the AC-X3 clause-1 scenario: open a device,
// have its interface deleted from underneath it and the name reused by a new
// link, then Close the original handle. The replacement must survive.
func x3RunNetnsIdentityScenario(t *testing.T) {
	const name = "bx3rep0"
	d1 := x3OpenX(t, name)
	idx1, err := x3LinkIndex(t, name)
	if err != nil {
		t.Fatalf("first device link missing: %v", err)
	}

	// Delete d1's link out from under the handle, then bind the name to a
	// fresh interface: same name, different identity.
	mustNetCmd(t, "link", "del", name)
	d2 := x3OpenX(t, name)
	idx2, err := x3LinkIndex(t, name)
	if err != nil {
		t.Fatalf("replacement link missing: %v", err)
	}
	if idx2 == idx1 {
		t.Fatalf("replacement reused ifindex %d; test cannot tell the links apart", idx1)
	}

	// Closing the original handle must destroy ITS link (already gone: that
	// is success) and leave the replacement alone.
	if err := d1.Close(); err != nil {
		t.Fatalf("Close of the original handle: %v", err)
	}
	if got, err := x3LinkIndex(t, name); err != nil || got != idx2 {
		t.Fatalf("same-name replacement did not survive Close of the old handle: index=%d err=%v, want %d", got, err, idx2)
	}

	// The replacement's own handle still destroys its link.
	if err := d2.Close(); err != nil {
		t.Fatalf("Close of the replacement handle: %v", err)
	}
	if _, err := x3LinkIndex(t, name); err == nil {
		t.Fatalf("replacement link survived its own Close: still present")
	}
}

func TestX3StopIOStopsPacketsButKeepsInterface(t *testing.T) {
	const name = "bx3io0"
	dev := x3OpenX(t, name)

	// Inline interface: on a tree without StopIO the assertion itself is the
	// failure (behavioral red, file still compiles).
	s, ok := interface{}(dev).(interface{ StopIO() error })
	if !ok {
		t.Fatal("*tun.Device has no StopIO: packet I/O cannot stop while the interface lives")
	}

	if _, err := x3LinkIndex(t, name); err != nil {
		t.Fatalf("fresh device link missing: %v", err)
	}
	if err := s.StopIO(); err != nil {
		t.Fatalf("StopIO: %v", err)
	}
	// The interface, its identity, and the sysfs entry are still there for a
	// --down-cmd hook to act on.
	if _, err := x3LinkIndex(t, name); err != nil {
		t.Fatalf("StopIO destroyed the interface: %v", err)
	}
	// And packet I/O is over: a Read returns the closed-device error rather
	// than parking forever.
	p := make([]byte, 64)
	if n, err := dev.Read(p); err == nil {
		t.Fatalf("Read after StopIO returned %d bytes with nil error, want closed-device error", n)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close after StopIO: %v", err)
	}
	if _, err := x3LinkIndex(t, name); err == nil {
		t.Fatalf("Close did not destroy the held interface: still present")
	}
}
