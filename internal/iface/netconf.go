package iface

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// netconf.go holds the flow-agnostic command runner for the wg-quick
// style "up"/"down": it applies one network-configuration command (an argv
// such as ip addr add 10.77.0.2/32 dev burrow0), logs exactly one line per
// command, and rolls the applied commands back in LIFO order on failure.
//
// The client and server up flows compose the exact sequences of these runners;
// this file owns only the runner, the logging, and the undo list, not the
// client/server command order (that is up.go's job). The runner interface is
// deliberately small so the production ip exec, the test recorder, and the
// dry-run printer can all stand in for it.

// commandTimeout bounds a single apply. It is fixed, not operator-configurable:
// one ip command should never hang the up flow. It is a field on execRunner so
// a test can shrink it without waiting ten seconds.
const commandTimeout = 10 * time.Second

// NetconfRunner applies one network-configuration command and reports it. An
// argv is the program name followed by its arguments, so argv[0] is looked up
// on PATH and argv[1:] are the arguments passed to it, exactly as `argv` would
// be run from a shell:
//
//	["ip", "addr", "add", "10.77.0.2/32", "dev", "burrow0"]
//
// apply runs one command and logs one line; log writes one line in the
// canonical format so callers and the undo list share a single formatter.
type NetconfRunner interface {
	Apply(argv []string) error
	Log(argv []string, exitCode int, firstOutputLine string)
}

// firstLine returns the first line of b, split on the first '\n'. An empty or
// newline-leading input yields an empty string.
func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// cmdLogLine renders one command line in the exact format the up flow logs:
//
//	netconf cmd="<shell-quoted argv>" exit=<n> [output: <first line>]
//
// The trailing "output: <first line>" segment is present only when the command
// produced combined output; it is omitted otherwise.
func cmdLogLine(argv []string, exitCode int, firstOutputLine string) string {
	quoted := ShlexJoin(argv)
	if firstOutputLine == "" {
		return fmt.Sprintf(`netconf cmd=%q exit=%d`, quoted, exitCode)
	}
	return fmt.Sprintf(`netconf cmd=%q exit=%d output: %s`, quoted, exitCode, firstOutputLine)
}

// execRunner is the production NetconfRunner. It resolves argv[0] on PATH, runs
// the command with a fixed timeout, captures the combined stdout+stderr, logs
// one line, and returns an error naming the first output line on failure.
//
// It is safe for concurrent use: the combined buffer is guarded so the stdout
// and stderr copy goroutines exec spawns do not race the same buffer.
type execRunner struct {
	logw    io.Writer
	timeout time.Duration
	// now is the elapsed-time clock seam used for the logged duration: nil
	// means time.Now, and NewExecRunner leaves it nil. In-package tests may
	// set it — a frozen clock makes the rounded-zero duration case
	// deterministic instead of racing wall time.
	now func() time.Time
}

// clock reads the runner's elapsed-time seam, defaulting to time.Now.
func (r *execRunner) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// NewExecRunner returns an execRunner that logs to w and bounds each command by
// commandTimeout.
func NewExecRunner(w io.Writer) *execRunner {
	return &execRunner{logw: w, timeout: commandTimeout}
}

func (r *execRunner) Log(argv []string, exitCode int, firstOutputLine string) {
	_, _ = fmt.Fprintf(r.logw, "%s\n", cmdLogLine(argv, exitCode, firstOutputLine))
}

func (r *execRunner) Apply(argv []string) error {
	if len(argv) == 0 {
		return errors.New("netconf: empty command")
	}
	prog := argv[0]

	// Resolve argv[0] once on PATH. exec.CommandContext would fall back to the
	// shell's lookup too, but resolving up front lets us name the program the
	// operator asked for rather than the resolved path in the error.
	path, err := exec.LookPath(prog)
	if err != nil {
		r.Log(argv, -1, "")
		return fmt.Errorf("netconf: %q not found on PATH", prog)
	}

	ctx, cancel := context.WithTimeout(context.Background(), r.deadline())
	defer cancel()

	c := exec.CommandContext(ctx, path, argv[1:]...)
	c.Env = os.Environ()
	var out combinedBuffer
	c.Stdout = &out
	c.Stderr = &out

	start := r.clock()
	runErr := c.Run()
	code, _ := netconfExitCode(runErr)

	// The pinned default form is emitted byte-identically; the two classes
	// that surface as exit=-1 without a reported exit code append a reason and
	// the bounded run duration — always paired, so duration= is present even
	// when it rounds to zero (duration=0s) and the two classes never differ
	// in field shape on the line.
	line := cmdLogLine(argv, code, firstLine(out.bytes()))
	if reason := netconfFailureReason(runErr, ctx.Err()); reason != "" {
		line += " reason=" + reason
		line += " duration=" + r.clock().Sub(start).Round(time.Millisecond).String()
	}
	_, _ = fmt.Fprintln(r.logw, line)
	if runErr != nil {
		if line := firstLine(out.bytes()); line != "" {
			return fmt.Errorf("netconf: %s exit=%d: %s", prog, code, line)
		}
		return fmt.Errorf("netconf: %s exit=%d", prog, code)
	}
	return nil
}

// deadline returns the per-command timeout, defaulting to commandTimeout.
func (r *execRunner) deadline() time.Duration {
	if r.timeout <= 0 {
		return commandTimeout
	}
	return r.timeout
}

// combinedBuffer is a race-free writer backed by a bytes.Buffer, so exec's
// separate stdout and stderr copy goroutines can both write to it.
type combinedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (c *combinedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(p)
}

func (c *combinedBuffer) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Bytes()
}

// netconfExitCode maps an exec error to a numeric exit code: the process exit
// code for a normal non-zero exit, and -1 for a signal kill, a context timeout,
// or any other exec error. A nil error is an exit code of 0.
func netconfExitCode(err error) (int, error) {
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), err
	}
	return -1, err
}

// netconfFailureReason names the two classes that exit=-1 otherwise conflates
// on the log line: the command was killed by its timeout (reason=timeout) or
// died on a signal (reason=signaled). Every other line — success, a normal
// non-zero exit whose code is already printed, and the not-found-on-PATH exec
// failure the returned error already names — keeps the pinned default form
// byte-identically, so reason= appears ONLY on those two classes.
//
// The deadline kill surfaces as a signal death (os/exec answers "signal:
// killed" as an ExitError, not the context error, for this runner shape), so
// the context verdict — ctxErr, read after the run — discriminates the
// timeout; the errors.Is check covers forms where the context error does
// surface on the error itself. A signaled death with a live context is the
// other class.
func netconfFailureReason(runErr, ctxErr error) string {
	if runErr == nil {
		return ""
	}
	if ctxErr != nil || errors.Is(runErr, context.DeadlineExceeded) {
		return "timeout"
	}
	var ee *exec.ExitError
	if errors.As(runErr, &ee) && ee.ExitCode() == -1 {
		return "signaled"
	}
	return ""
}

// RecorderRunner is a test NetconfRunner. It records every argv it is applied
// with, returns a queued error for each step index, and re-logs in the
// canonical format to w. It never runs a real command.
type RecorderRunner struct {
	logw io.Writer

	mu        sync.Mutex
	order     [][]string
	errByStep []error
}

func NewRecorderRunner(w io.Writer) *RecorderRunner {
	return &RecorderRunner{logw: w}
}

// QueueErr makes step i return err on apply. A nil err clears any previous one.
func (r *RecorderRunner) QueueErr(step int, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.errByStep) <= step {
		r.errByStep = append(r.errByStep, nil)
	}
	r.errByStep[step] = err
}

func (r *RecorderRunner) Log(argv []string, exitCode int, firstOutputLine string) {
	_, _ = fmt.Fprintf(r.logw, "%s\n", cmdLogLine(argv, exitCode, firstOutputLine))
}

func (r *RecorderRunner) Apply(argv []string) error {
	r.mu.Lock()
	r.order = append(r.order, append([]string(nil), argv...))
	idx := len(r.order) - 1
	var stepErr error
	if idx < len(r.errByStep) {
		stepErr = r.errByStep[idx]
	}
	r.mu.Unlock()

	code := 0
	if stepErr != nil {
		code = 1
	}
	r.Log(argv, code, "")
	return stepErr
}

// commands returns a copy of the argvs applied so far, in order.
func (r *RecorderRunner) Commands() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.order))
	copy(out, r.order)
	return out
}

// applyCount returns how many times apply has been called.
func (r *RecorderRunner) ApplyCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.order)
}

// dryRunRunner is a NetconfRunner that logs each argv as an up[dry-run] line
// and never executes. It is the root-free preview of the up sequence.
type dryRunRunner struct {
	logw io.Writer
}

func NewDryRunRunner(w io.Writer) *dryRunRunner {
	return &dryRunRunner{logw: w}
}

func (r *dryRunRunner) Log(argv []string, exitCode int, firstOutputLine string) {
	_, _ = fmt.Fprintf(r.logw, "up[dry-run]: %s\n", ShlexJoin(argv))
}

func (r *dryRunRunner) Apply(argv []string) error {
	r.Log(argv, 0, "")
	return nil
}

// undoStack is the LIFO list of commands that roll back a partially-applied
// configuration. Push records a command after its apply succeeds; Undo runs the
// recorded commands last-applied-first, logging each like a normal apply, and
// reports how many failed without stopping, separating the failures that count
// against the teardown from the benign ones (see Undo).
type undoStack struct {
	runner NetconfRunner
	mu     sync.Mutex
	cmds   [][]string
	// phyDev is the physical egress device whose route dels are treated as
	// ESRCH-benign: an uplink change flushes the endpoint pin out from under
	// the session and the kernel answers the delete with ESRCH, which is the
	// same state the teardown was trying to reach. Empty (the default) means
	// no tolerance.
	phyDev string
	// tolerateMissingRoute marks the retained gap walk, whose commands are all
	// gap-coverage route dels (exception and blackhole halves): a missing route
	// there is the achieved state, never a real failure.
	tolerateMissingRoute bool
}

// NewUndoStack returns an undo stack that runs each undo command through runner.
// The runner must not push back onto the stack, so Undo never re-pushes.
func NewUndoStack(runner NetconfRunner) *undoStack {
	return &undoStack{runner: runner}
}

// Push records argv as an undo command. Call it after an apply succeeds so the
// command can be undone if a later command fails.
func (s *undoStack) Push(argv []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := append([]string(nil), argv...)
	s.cmds = append(s.cmds, c)
}

// Undo runs the recorded commands in reverse (LIFO) order. Each command is
// applied through the runner and logged like a normal apply; a failure does not
// stop the walk. It returns two counts: failures that count against the
// teardown, and failures that are benign because the device the command names
// is already gone (undoFailureBenign) — the kernel removed the addresses and
// routes with the interface, so those commands were asking for the state the
// teardown is trying to reach. Undo never re-pushes.
//
// Only the first count is a real failure: a missing interface is the goal
// state, while EPERM, an unusable ip binary, or a rejected argument means work
// the operator still has to do.
func (s *undoStack) Undo() (failed, benign int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.cmds) - 1; i >= 0; i-- {
		if err := s.runner.Apply(s.cmds[i]); err != nil {
			if UndoFailureBenign(err) {
				benign++
				continue
			}
			if s.toleratesRouteGone(s.cmds[i], err) {
				benign++
				continue
			}
			failed++
		}
	}
	return failed, benign
}

// Len returns the number of recorded undo commands.
func (s *undoStack) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cmds)
}

// SetPhysicalEgress names the physical egress device whose route deletes are
// ESRCH-benign in Undo. The per-session walk sets it to the endpoint pin's
// device; the link-up and live-TUN addr commands are never matched by it.
func (s *undoStack) SetPhysicalEgress(dev string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.phyDev = dev
}

// SetMissingRouteTolerant marks this stack's commands as gap-coverage route
// deletes whose absence is the achieved state: the retained gap walk sets it
// so that an exception or blackhole half the kernel flushed mid-session does
// not count against the teardown.
func (s *undoStack) SetMissingRouteTolerant() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tolerateMissingRoute = true
}

// routeDelCommand reports whether argv is an `ip route del ...` command.
func routeDelCommand(argv []string) bool {
	for i, f := range argv {
		if f == "route" && i+1 < len(argv) && argv[i+1] == "del" {
			return true
		}
	}
	return false
}

// physicalEgressRouteDel reports whether argv is an `ip route del` whose dev
// is the named physical egress device — the one per-session command whose
// absence after an uplink change is the goal state.
func physicalEgressRouteDel(argv []string, phyDev string) bool {
	if phyDev == "" || !routeDelCommand(argv) {
		return false
	}
	for i, f := range argv {
		if f == "dev" && i+1 < len(argv) && argv[i+1] == phyDev {
			return true
		}
	}
	return false
}

// toleratesRouteGone reports whether a failing undo command is a route the
// kernel already said is gone: ESRCH on an `ip route del` for a route on the
// physical egress (or on the retained gap stack, whose commands are all gap
// route dels) is the goal state, everything else still counts.
func (s *undoStack) toleratesRouteGone(argv []string, err error) bool {
	if !strings.Contains(err.Error(), "No such process") {
		return false
	}
	if !routeDelCommand(argv) {
		return false
	}
	if s.tolerateMissingRoute {
		return true
	}
	return physicalEgressRouteDel(argv, s.phyDev)
}

// ShlexJoin shells-quotes argv the way a POSIX shell would join it on one line:
// a token that needs no quoting is written verbatim, otherwise it is wrapped in
// single quotes with embedded single quotes escaped as '\” (the shell idiom).
func ShlexJoin(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shlexQuote(a)
	}
	return strings.Join(parts, " ")
}

// shlexQuote shells-quotes a single token.
func shlexQuote(s string) string {
	if simpleShellToken(s) {
		return s
	}
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		if r == '\'' {
			b.WriteString(`'\''`)
		} else {
			b.WriteRune(r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// simpleShellToken reports whether s can be written verbatim in a shell: every
// rune is a letter, digit, or one of the punctuation marks ip/config commands
// commonly use and that need no quoting.
func simpleShellToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
		case r == '_' || r == '-' || r == '.' || r == '/' || r == ':' || r == ',' ||
			r == '=' || r == ';' || r == '@' || r == '+' || r == '*' || r == '?' ||
			r == '#' || r == '$':
		default:
			return false
		}
	}
	return true
}
