package iface

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// applySeq applies each argv in seq to r in order. It is a helper for pinning
// the exact sequence a recorder records.
func applySeq(r *RecorderRunner, seq ...[]string) {
	for _, argv := range seq {
		_ = r.Apply(argv)
	}
}

// TestNetconfRecorderGoldenSequence pins the exact argv order a recorder
// captures, matching the documented client apply sequence.
func TestNetconfRecorderGoldenSequence(t *testing.T) {
	var buf bytes.Buffer
	r := NewRecorderRunner(&buf)

	applySeq(r,
		[]string{"ip", "addr", "add", "10.77.0.2/32", "dev", "burrow0"},
		[]string{"ip", "link", "set", "burrow0", "up", "mtu", "1420"},
		[]string{"ip", "route", "add", "10.77.0.3/32", "dev", "burrow0"},
	)

	want := [][]string{
		{"ip", "addr", "add", "10.77.0.2/32", "dev", "burrow0"},
		{"ip", "link", "set", "burrow0", "up", "mtu", "1420"},
		{"ip", "route", "add", "10.77.0.3/32", "dev", "burrow0"},
	}
	if got := r.Commands(); !reflect.DeepEqual(got, want) {
		t.Fatalf("commands() =\n%v\nwant\n%v", got, want)
	}
	if n := r.ApplyCount(); n != len(want) {
		t.Fatalf("applyCount() = %d, want %d", n, len(want))
	}
}

// TestRecorderLogsExitOneOnError pins that the recorder logs exit=1 for a step
// that returns a queued error, in the canonical log format.
func TestRecorderLogsExitOneOnError(t *testing.T) {
	var buf bytes.Buffer
	r := NewRecorderRunner(&buf)
	r.QueueErr(0, errors.New("boom"))

	_ = r.Apply([]string{"ip", "addr", "add", "10.0.0.1/32", "dev", "t0"})

	const want = `netconf cmd="ip addr add 10.0.0.1/32 dev t0" exit=1`
	if got := buf.String(); got != want+"\n" {
		t.Fatalf("log = %q, want %q", got, want+"\n")
	}
}

// TestNetconfLogLineFormat pins the exact log-line format, including shell
// quoting for args that contain spaces and embedded single quotes, and the
// optional "output: <first line>" segment.
func TestNetconfLogLineFormat(t *testing.T) {
	cases := []struct {
		name     string
		argv     []string
		exitCode int
		output   string
		want     string
	}{
		{
			name:     "simple args, no output",
			argv:     []string{"ip", "addr", "add", "10.77.0.2/32", "dev", "burrow0"},
			exitCode: 0,
			want:     `netconf cmd="ip addr add 10.77.0.2/32 dev burrow0" exit=0`,
		},
		{
			name:     "arg with space is single-quoted",
			argv:     []string{"ip", "route", "add", "0.0.0.0/0", "dev", "my tun"},
			exitCode: 0,
			want:     `netconf cmd="ip route add 0.0.0.0/0 dev 'my tun'" exit=0`,
		},
		{
			name:     "output segment appended only when present",
			argv:     []string{"ip", "link", "set", "burrow0", "up"},
			exitCode: 1,
			output:   "Error: route does not exist",
			want:     `netconf cmd="ip link set burrow0 up" exit=1 output: Error: route does not exist`,
		},
		{
			name:     "embedded single quote is shell-escaped",
			argv:     []string{"sh", "-c", `echo 'hi'`},
			exitCode: 0,
			want:     `netconf cmd="sh -c 'echo '\\''hi'\\'''" exit=0`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cmdLogLine(tc.argv, tc.exitCode, tc.output)
			if got != tc.want {
				t.Fatalf("cmdLogLine(%v, %d, %q) =\n  %q\nwant\n  %q", tc.argv, tc.exitCode, tc.output, got, tc.want)
			}
		})
	}
}

// TestUndoLIFOAllSuccess pins the pure last-applied-first undo order when every
// undo command succeeds.
func TestUndoLIFOAllSuccess(t *testing.T) {
	var buf bytes.Buffer
	rec := NewRecorderRunner(&buf)
	stack := NewUndoStack(rec)

	stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "t0"})
	stack.Push([]string{"ip", "route", "del", "10.0.0.1/32", "dev", "t0"})
	stack.Push([]string{"ip", "link", "set", "t0", "down"})

	if failed, benign := stack.Undo(); failed != 0 || benign != 0 {
		t.Fatalf("Undo() failed,benign = %d,%d, want 0,0", failed, benign)
	}

	want := [][]string{
		{"ip", "link", "set", "t0", "down"},
		{"ip", "route", "del", "10.0.0.1/32", "dev", "t0"},
		{"ip", "addr", "del", "10.0.0.1/32", "dev", "t0"},
	}
	if got := rec.Commands(); !reflect.DeepEqual(got, want) {
		t.Fatalf("undo applies =\n%v\nwant\n%v", got, want)
	}
}

// TestUndoLIFOPartialFailure pins that Undo runs LIFO, continues past a failing
// command, and counts only the failures. It also pins that Undo never re-pushes
// (Len is unchanged by the walk).
func TestUndoLIFOPartialFailure(t *testing.T) {
	var buf bytes.Buffer
	rec := NewRecorderRunner(&buf)
	stack := NewUndoStack(rec)

	// Record three undo candidates (Push records, does not apply).
	stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "t0"})  // A (undone last)
	stack.Push([]string{"ip", "route", "del", "10.0.0.1/32", "dev", "t0"}) // B
	stack.Push([]string{"ip", "link", "set", "t0", "down"})                // C (undone first)
	if stack.Len() != 3 {
		t.Fatalf("Len() = %d, want 3", stack.Len())
	}

	// Undo runs C, B, A (LIFO). Fail the middle one (B = 2nd apply, index 1)
	// with a real error: it counts, and nothing is benign here.
	rec.QueueErr(1, errors.New("link down failed"))

	if failed, benign := stack.Undo(); failed != 1 || benign != 0 {
		t.Fatalf("Undo() failed,benign = %d,%d, want 1,0", failed, benign)
	}

	want := [][]string{
		{"ip", "link", "set", "t0", "down"},                // C, ok
		{"ip", "route", "del", "10.0.0.1/32", "dev", "t0"}, // B, fail
		{"ip", "addr", "del", "10.0.0.1/32", "dev", "t0"},  // A, ok
	}
	if got := rec.Commands(); !reflect.DeepEqual(got, want) {
		t.Fatalf("undo applies =\n%v\nwant\n%v", got, want)
	}
	if n := rec.ApplyCount(); n != 3 {
		t.Fatalf("applyCount() = %d, want 3", n)
	}
	if n := stack.Len(); n != 3 {
		t.Fatalf("Len() after Undo() = %d, want 3 (never re-pushes)", n)
	}
}

// TestNetconfIPNotFound pins the named error when argv[0] ("ip") is absent from
// PATH, and that apply logs one line with exit=-1 before returning it.
func TestNetconfIPNotFound(t *testing.T) {
	t.Setenv("PATH", "/no/such/path/for/test")

	var buf bytes.Buffer
	r := NewExecRunner(&buf)

	err := r.Apply([]string{"ip", "addr", "add", "10.0.0.1/32", "dev", "t0"})
	if err == nil {
		t.Fatal("expected an error when ip is absent from PATH")
	}
	const want = `netconf: "ip" not found on PATH`
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
	const wantLine = `netconf cmd="ip addr add 10.0.0.1/32 dev t0" exit=-1`
	if got := buf.String(); got != wantLine+"\n" {
		t.Fatalf("log = %q, want %q", got, wantLine+"\n")
	}
}

// TestExecRunnerRealApply exercises the production apply path end to end: a real
// child process, combined output captured, exit code mapped, first line in the
// returned error and in the log line.
func TestExecRunnerRealApply(t *testing.T) {
	var buf bytes.Buffer
	r := NewExecRunner(&buf)

	// sh -c 'echo hello; exit 3' prints "hello" to stdout and exits 3.
	err := r.Apply([]string{"sh", "-c", "echo hello; exit 3"})
	if err == nil {
		t.Fatal("expected an error for a non-zero exit")
	}
	const wantErr = `netconf: sh exit=3: hello`
	if err.Error() != wantErr {
		t.Fatalf("error = %q, want %q", err.Error(), wantErr)
	}
	const wantLine = `netconf cmd="sh -c 'echo hello; exit 3'" exit=3 output: hello`
	if got := buf.String(); got != wantLine+"\n" {
		t.Fatalf("log = %q, want %q", got, wantLine+"\n")
	}
}

// TestExecRunnerTimeoutAppendsReasonAndDuration pins the timeout form: a
// command killed by its timeout logs the pinned base line plus reason=timeout
// and a measured duration, so exit=-1 stops conflating a hang with a signal
// kill or an exec failure. The duration must reflect the timeout, not the
// command's nominal length.
func TestExecRunnerTimeoutAppendsReasonAndDuration(t *testing.T) {
	var buf bytes.Buffer
	r := NewExecRunner(&buf)
	r.timeout = 100 * time.Millisecond

	err := r.Apply([]string{"sh", "-c", "exec sleep 5"})
	if err == nil {
		t.Fatal("expected an error when the command outlives its timeout")
	}
	line := strings.TrimSuffix(buf.String(), "\n")
	const wantPrefix = `netconf cmd="sh -c 'exec sleep 5'" exit=-1 reason=timeout duration=`
	if !strings.HasPrefix(line, wantPrefix) {
		t.Fatalf("log = %q, want prefix %q", line, wantPrefix)
	}
	d, derr := time.ParseDuration(strings.TrimPrefix(line, wantPrefix))
	if derr != nil {
		t.Fatalf("duration field %q does not parse: %v", strings.TrimPrefix(line, wantPrefix), derr)
	}
	if d < 50*time.Millisecond || d > 4*time.Second {
		t.Errorf("duration = %s, want ~the 100ms timeout (proving the kill, not the sleep, was measured)", d)
	}
}

// TestExecRunnerSignaledAppendsReason pins the signal form: a command that
// dies on a signal (here, its own SIGTERM) logs reason=signaled — the other
// exit=-1 class the bare line conflated.
func TestExecRunnerSignaledAppendsReason(t *testing.T) {
	var buf bytes.Buffer
	r := NewExecRunner(&buf)

	err := r.Apply([]string{"sh", "-c", "kill -TERM $$"})
	if err == nil {
		t.Fatal("expected an error when the command dies on a signal")
	}
	const wantPrefix = `netconf cmd="sh -c 'kill -TERM $$'" exit=-1 reason=signaled duration=`
	line := strings.TrimSuffix(buf.String(), "\n")
	if !strings.HasPrefix(line, wantPrefix) {
		t.Fatalf("log = %q, want prefix %q", line, wantPrefix)
	}
}

// TestExecRunnerSignaledFrozenClockPinsZeroDuration pins the rounded-zero case
// deterministically: with a frozen clock the measured elapsed time is exactly
// zero, and the line must still carry the field as duration=0s. Before this
// fix a fast enough command dropped duration= entirely, so the companion
// signal test passed only on shells slow enough to round above zero.
func TestExecRunnerSignaledFrozenClockPinsZeroDuration(t *testing.T) {
	var buf bytes.Buffer
	r := NewExecRunner(&buf)
	frozen := time.Date(2026, time.December, 8, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return frozen }

	err := r.Apply([]string{"sh", "-c", "kill -TERM $$"})
	if err == nil {
		t.Fatal("expected an error when the command dies on a signal")
	}
	const want = `netconf cmd="sh -c 'kill -TERM $$'" exit=-1 reason=signaled duration=0s`
	if got := strings.TrimSuffix(buf.String(), "\n"); got != want {
		t.Fatalf("log = %q, want %q", got, want)
	}
}

// TestDryRunPrinterEmitsLinesMutatesNothing pins the dry-run output and that a
// dry-run apply never executes (a missing binary still returns nil).
func TestDryRunPrinterEmitsLinesMutatesNothing(t *testing.T) {
	var buf bytes.Buffer
	r := NewDryRunRunner(&buf)

	for _, argv := range [][]string{
		{"ip", "addr", "add", "10.0.0.1/32", "dev", "t0"},
		{"ip", "route", "add", "10.0.0.1/32", "dev", "t0"},
	} {
		if err := r.Apply(argv); err != nil {
			t.Fatalf("apply(%v) = %v, want nil", argv, err)
		}
	}
	// A missing binary: dry-run never execs, so it still returns nil.
	if err := r.Apply([]string{"/no/such/binary", "x"}); err != nil {
		t.Fatalf("dry-run apply(nonexistent) = %v, want nil (does not exec)", err)
	}

	const want = "up[dry-run]: ip addr add 10.0.0.1/32 dev t0\n" +
		"up[dry-run]: ip route add 10.0.0.1/32 dev t0\n" +
		"up[dry-run]: /no/such/binary x\n"
	if got := buf.String(); got != want {
		t.Fatalf("dry-run output =\n%q\nwant\n%q", got, want)
	}
}

// TestUndoStackCountsOnlyRealFailures pins the split at the stack itself: a walk
// where two undos hit the gone-device class and one fails for real reports one
// counted failure and two benign, and never stops early.
func TestUndoStackCountsOnlyRealFailures(t *testing.T) {
	var buf bytes.Buffer
	rec := NewRecorderRunner(&buf)
	stack := NewUndoStack(rec)
	stack.Push([]string{"ip", "addr", "del", "10.0.0.1/32", "dev", "cli0"})
	stack.Push([]string{"ip", "route", "del", "10.0.0.0/24", "dev", "cli0"})
	stack.Push([]string{"ip", "-6", "route", "del", "fd00::/128", "dev", "cli0"})

	// LIFO order: the v6 route del, the route del, the addr del.
	rec.QueueErr(0, errGoneDevice)
	rec.QueueErr(1, errEPerm)
	rec.QueueErr(2, errGoneDevice)

	failed, benign := stack.Undo()
	if failed != 1 || benign != 2 {
		t.Fatalf("Undo() failed,benign = %d,%d, want 1,2", failed, benign)
	}
	if n := rec.ApplyCount(); n != 3 {
		t.Errorf("applyCount() = %d, want 3 (the walk does not stop on a benign failure)", n)
	}
}
