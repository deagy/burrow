//go:build unix

package seedlayer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// secretfile_test.go pins the package's atomic publish helper: the requested
// mode is set through the temp's own descriptor before that descriptor closes
// (no chmod by path to follow a swapped symlink), and the published path must
// hold the very inode that was written (a swap between close and publish is
// refused, not adopted). The cmd/burrow copy carries the same controls and the
// mirrored tests; the two copies stay in lockstep on purpose.

// setPublishHook installs a publish-window hook for one test and restores the
// production nil on cleanup.
func setPublishHook(t *testing.T, hook func(tmpName, path string)) {
	t.Helper()
	prev := publishTestHook
	publishTestHook = hook
	t.Cleanup(func() { publishTestHook = prev })
}

// swapTempWithSymlink replaces the temp name with a symlink to the attacker's
// bystander between the close and the publish primitive.
func swapTempWithSymlink(t *testing.T, bystander string) func(tmpName, path string) {
	t.Helper()
	return func(tmpName, _ string) {
		if err := os.Remove(tmpName); err != nil {
			t.Errorf("remove temp for swap: %v", err)
			return
		}
		if err := os.Symlink(bystander, tmpName); err != nil {
			t.Errorf("plant swap symlink: %v", err)
		}
	}
}

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// TestSeedlayerPublishModeIsFchmodBeforeClose pins that the requested mode was
// set through the temp's own descriptor BEFORE the close: a by-path chmod after
// the close would follow the swapped symlink and stamp 0644 onto the bystander.
// Mutation named: reverting to os.Chmod(tmpName, mode) after tmp.Close() turns
// the bystander-mode assertion red in both subtests.
func TestSeedlayerPublishModeIsFchmodBeforeClose(t *testing.T) {
	for _, force := range []bool{true, false} {
		name := "link"
		if force {
			name = "rename"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			bystander := filepath.Join(dir, "bystander")
			if err := os.WriteFile(bystander, []byte("shadow"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "public")
			setPublishHook(t, swapTempWithSymlink(t, bystander))

			err := writeSecretFile(path, []byte("pubkey"), 0o644, force)
			if err == nil || !strings.Contains(err.Error(), "not the file that was written") {
				t.Fatalf("swapped publish = %v, want the identity refusal", err)
			}
			if modeOf(t, bystander) != 0o600 {
				t.Errorf("the bystander was chmod'ed through the swapped temp name: mode %v", modeOf(t, bystander))
			}
		})
	}
}

// TestSeedlayerPublishIdentityVerified pins the post-publish dev/inode check in
// both publish modes plus the passing side. Mutations named: dropping the
// verifyPublishedIdentity calls turns the refusal assertions red; always
// failing the check turns TestSeedlayerPublishBasics red.
func TestSeedlayerPublishIdentityVerified(t *testing.T) {
	for _, force := range []bool{true, false} {
		name := "link"
		if force {
			name = "rename"
		}
		t.Run("swapped "+name+" refuses", func(t *testing.T) {
			dir := t.TempDir()
			bystander := filepath.Join(dir, "bystander")
			if err := os.WriteFile(bystander, []byte("attacker bytes"), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "secret")
			setPublishHook(t, swapTempWithSymlink(t, bystander))

			err := writeSecretFile(path, []byte("real"), 0o600, force)
			if err == nil || !strings.Contains(err.Error(), "not the file that was written") {
				t.Fatalf("swapped publish = %v, want the identity refusal", err)
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("refusal does not name the path %q: %v", path, err)
			}
			if raw, err := os.ReadFile(bystander); err != nil || string(raw) != "attacker bytes" {
				t.Errorf("the bystander changed: %q (err %v)", raw, err)
			}
		})
	}
}

// TestSeedlayerPublishBasics pins the un-hooked behavior the controls sit on
// top of: fresh publish lands at the requested mode with the requested bytes,
// and an existing target is refused without force (wrapping fs.ErrExist) and
// replaced with it.
func TestSeedlayerPublishBasics(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "seed")
	if err := writeSecretFile(secret, []byte("s"), 0o600, false); err != nil {
		t.Fatal(err)
	}
	if modeOf(t, secret) != 0o600 {
		t.Errorf("secret mode = %v, want 0600", modeOf(t, secret))
	}
	if err := writeSecretFile(secret, []byte("x"), 0o600, false); !errors.Is(err, fs.ErrExist) {
		t.Errorf("refuse without force = %v, want fs.ErrExist", err)
	}
	pub := filepath.Join(dir, "public")
	if err := writeSecretFile(pub, []byte("p"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	if modeOf(t, pub) != 0o644 {
		t.Errorf("public mode = %v, want 0644", modeOf(t, pub))
	}
	if err := writeSecretFile(pub, []byte("q"), 0o644, true); err != nil {
		t.Fatalf("force replace: %v", err)
	}
	raw, err := os.ReadFile(pub)
	if err != nil || string(raw) != "q" {
		t.Errorf("force replace left %q (err %v)", raw, err)
	}
	// No leftover temp artifacts beyond the two published files.
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 2 {
		t.Errorf("dir holds %d entries, want exactly 2", len(ents))
	}
}
