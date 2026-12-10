//go:build unix

package secretfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// secretfile_cleanup_test.go witnesses the post-publish controls: the
// temp-name cleanup failure is reported instead of discarded, a failing
// verification and a failing cleanup are both reported (the publish verdict
// is never replaced by the cleanup verdict), and the identity check judges
// the entry at the target as it stands rather than following a symlink
// planted there after the publish.

// setCleanupHook installs a post-publish cleanup-window hook for one test and
// restores the production nil on cleanup.
func setCleanupHook(t *testing.T, hook func(tmpName, path string)) {
	t.Helper()
	prev := cleanupTestHook
	cleanupTestHook = hook
	t.Cleanup(func() { cleanupTestHook = prev })
}

// TestWriteSecretCleanupFailureAfterPublish pins that a post-publish cleanup
// failure is reported, not swallowed: the temp directory turns read-only
// between the publish and the temp-name removal, so os.Remove(tmpName)
// refuses. The refusal names the operator's target path and never the hidden
// temp name, unwraps to the syscall cause, and does not carry the identity
// verdict (the publish itself verified fine). The published file is intact:
// right bytes, right mode. The cleanup genuinely failed, so the temp name is
// still in the directory beside the published secret. Mutation named:
// discarding the cleanup error (the old `_ = os.Remove` shape) turns the
// error assertion red here.
func TestWriteSecretCleanupFailureAfterPublish(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a permission-based cleanup failure needs a non-root account")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	var tmpName string
	setPublishHook(t, func(name, _ string) { tmpName = name })
	setCleanupHook(t, func(_, _ string) {
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Errorf("chmod dir read-only: %v", err)
		}
	})
	// Registered after t.TempDir so it runs before the temp-dir teardown (LIFO).
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	err := WriteSecret(path, []byte("real secret"), false)
	if err == nil {
		t.Fatal("a failing post-publish cleanup returned success")
	}
	assertPublishErrorNamesTarget(t, err, path, tmpName)
	if !strings.Contains(err.Error(), "temp cleanup failed") {
		t.Errorf("cleanup failure not reported as a cleanup failure: %v", err)
	}
	if !errors.Is(err, syscall.EACCES) {
		t.Errorf("cleanup failure does not unwrap to syscall.EACCES: %v", err)
	}
	if strings.Contains(err.Error(), "not the file that was written") {
		t.Errorf("identity verdict leaked into the cleanup failure: %v", err)
	}
	got, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatalf("read published file: %v", rerr)
	}
	if string(got) != "real secret" {
		t.Errorf("published content = %q, want %q", got, "real secret")
	}
	assertMode(t, path, 0o600)
	assertOnlyFiles(t, dir, "secret", filepath.Base(tmpName))
}

// TestWriteSecretCleanupAndVerifyFailuresBothReported pins that when both the
// identity check and the cleanup fail, the returned error carries BOTH
// causes: the attacker's swap between close and publish makes the identity
// check refuse, and the read-only directory makes the temp removal fail too.
// The publish verdict is never replaced by the cleanup verdict — both
// messages appear and the syscall cause still unwraps through the join.
// Mutation named: returning the cleanup error alone (the cleanup-first shape
// that masked the verification) turns the identity-message assertion red.
func TestWriteSecretCleanupAndVerifyFailuresBothReported(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a permission-based cleanup failure needs a non-root account")
	}
	dir := t.TempDir()
	bystander := filepath.Join(dir, "bystander")
	if err := os.WriteFile(bystander, []byte("attacker bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "secret")
	setPublishHook(t, swapTempWithSymlink(t, bystander))
	setCleanupHook(t, func(_, _ string) {
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Errorf("chmod dir read-only: %v", err)
		}
	})
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	err := WriteSecret(path, []byte("real secret"), false)
	if err == nil {
		t.Fatal("a swapped publish with a failing cleanup returned success")
	}
	if !strings.Contains(err.Error(), "not the file that was written") {
		t.Errorf("identity verdict masked by the cleanup failure: %v", err)
	}
	if !strings.Contains(err.Error(), "temp cleanup failed") {
		t.Errorf("cleanup failure not reported alongside the identity verdict: %v", err)
	}
	if !errors.Is(err, syscall.EACCES) {
		t.Errorf("joined error does not unwrap to syscall.EACCES: %v", err)
	}
}

// TestWriteSecretSymlinkedTargetIdentityRefused pins the Lstat half of the
// identity check: a symlink planted at the target after the publish does not
// satisfy the check, even though its referent shares the written inode.
//
// The inode arrangement that decides Stat vs Lstat: after the publish the
// target shares the temp's inode as a hardlink; the hook then removes the
// target entry and plants a symlink pointing back at the temp name. The temp
// name is still alive at verify time — the identity check runs before the
// temp cleanup. os.Stat(path) would follow the symlink to the temp name, see
// the written inode, and ACCEPT the symlink as the published file;
// os.Lstat(path) judges the symlink entry itself, never follows it, and
// REFUSES. Mutation named: reverting Lstat to Stat turns this test red (the
// symlink is accepted).
func TestWriteSecretSymlinkedTargetIdentityRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	setCleanupHook(t, func(tmpName, _ string) {
		if err := os.Remove(path); err != nil {
			t.Errorf("remove published entry: %v", err)
			return
		}
		if err := os.Symlink(tmpName, path); err != nil {
			t.Errorf("plant symlink at target: %v", err)
		}
	})

	err := WriteSecret(path, []byte("real secret"), false)
	if err == nil {
		t.Fatal("a symlink planted at the target after publish satisfied the identity check")
	}
	if !strings.Contains(err.Error(), "not the file that was written") {
		t.Errorf("refusal does not name the mismatch: %v", err)
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("refusal does not name the path %q: %v", path, err)
	}
}
