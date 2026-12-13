package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/internal/conf"
	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/pkg/auth"
)

// "burrow check" is the offline identity read: it answers "what will the
// daemon decide about these bytes" without a daemon, a socket, or any new
// trust boundary — it reads one file the operator names and reports the same
// verdicts the running daemon would reach, produced by the SAME reporter
// (runner.RingKeyVerdicts) and the SAME bounded reader (auth.ReadKeyRingBounded)
// the daemon uses. A check command with its own parser is a second opinion
// waiting to disagree with the process it is checking.

// Exit classes. Each is a distinct supervisor-meaningful answer, mapped by the
// one exitCode function in main.go:
//
//	3 — the identity material is expired or revoked: nothing retried changes it.
//	4 — it is live now but the daemon will refuse it inside the warning window.
//	5 — a load the operator believes happened did not, or cannot, take effect.
const (
	exitCheckExpired  = 3
	exitCheckExpiring = 4
	exitCheckReload   = 5
)

// CheckExpiredError reports material the deciding clock already refuses.
type CheckExpiredError struct{ N int }

func (e *CheckExpiredError) Error() string {
	return fmt.Sprintf("%d identity key(s) the daemon refuses now", e.N)
}

// CheckExpiringError reports material that is live but will be refused inside
// the warning window.
type CheckExpiringError struct{ N int }

func (e *CheckExpiringError) Error() string {
	return fmt.Sprintf("%d identity key(s) refuse inside the warning window", e.N)
}

// CheckReloadError reports a load that cannot take effect: the daemon would
// keep serving its previous generation, so whatever the operator changed is
// not what is running.
type CheckReloadError struct{ Err error }

func (e *CheckReloadError) Error() string {
	return fmt.Sprintf("next key-ring load does not take effect: %v", e.Err)
}

func (e *CheckReloadError) Unwrap() error { return e.Err }

// newCheckCommand builds "burrow check <conf|ring|pin> <path>".
func newCheckCommand(stdout io.Writer) *cobra.Command {
	var expiryWarn time.Duration
	check := func(kind string, run func(path string, warn time.Duration) error) *cobra.Command {
		cmd := &cobra.Command{
			Use:   kind + " <path>",
			Short: checkShort[kind],
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				return run(args[0], expiryWarn)
			},
		}
		cmd.Flags().DurationVar(&expiryWarn, "expiry-warn", 0,
			"warn window ahead of a key's refusal instant (0 = 720h default; negative disables)")
		return cmd
	}
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Offline identity check: conf, key ring, or pin file (no daemon required)",
	}
	cmd.AddCommand(
		check("conf", func(p string, w time.Duration) error { return runCheckConf(p, w, stdout) }),
		check("ring", func(p string, w time.Duration) error { return runCheckRing(p, w, stdout) }),
		check("pin", func(p string, w time.Duration) error { return runCheckPin(p, w, stdout) }),
	)
	return cmd
}

var checkShort = map[string]string{
	"conf": "report the identity posture a server conf selects and check the ring it points at",
	"ring": "report the ring's shape, keys, verdicts, and expiry window",
	"pin":  "report the pinned server generations and their expiry state",
}

// warnWindow applies the same rule the daemon applies (runner's expiryWarn):
// zero selects the default, negative disables.
func warnWindow(w time.Duration) time.Duration {
	switch {
	case w < 0:
		return 0
	case w == 0:
		return runner.DefaultExpiryWarn
	default:
		return w
	}
}

// reportRing reads through the shared bounded reader and prints what the
// shared reporter decides. It returns the expired/expiring counts; the caller
// turns them into the exit class. The oversize refusal is returned verbatim:
// it already names the path, the byte count, and the cap.
func reportRing(path string, warn time.Duration, stdout io.Writer) (expired, expiring int, err error) {
	raw, err := auth.ReadKeyRingBounded(path)
	if err != nil {
		var oversize *auth.ErrKeyRingOversize
		if errors.As(err, &oversize) {
			return 0, 0, err
		}
		return 0, 0, fmt.Errorf("burrow: read key ring %s: %w", path, err)
	}
	shape := auth.ClassifyKeyRing(raw)
	if _, err := fmt.Fprintf(stdout, "burrow check ring: %s: %d bytes read, shape %s\n", path, len(raw), shape); err != nil {
		return 0, 0, err
	}
	if _, err := fmt.Fprintf(stdout, "burrow check ring: clock skew tolerance=%s applied outward on both ends\n", auth.IdentityClockSkew); err != nil {
		return 0, 0, err
	}
	if _, err := fmt.Fprintf(stdout, "burrow check ring: expiry warning window=%s\n", warn); err != nil {
		return 0, 0, err
	}
	switch shape {
	case auth.RingShapeV1:
		// Mirror the preflight/daemon rule exactly: a v1 document refuses at
		// load unless it is empty (no entry to name), in which case it loads
		// as an empty ring.
		if _, err := auth.ParseKeyRing(raw); err != nil {
			return 0, 0, fmt.Errorf("burrow: check ring %s: %w", path, err)
		}
		if _, err := fmt.Fprintf(stdout, "burrow check ring: %s: v1 document loads as an empty ring\n", path); err != nil {
			return 0, 0, err
		}
		return 0, 0, nil
	case auth.RingShapeV2, auth.RingShapeV3:
		// Both loadable shapes ride the same path: the daemon's own parser,
		// then the daemon's own verdict reporter. The detected version word
		// is printed exactly as the shape names it, so what the command
		// says and what the loader loaded can never diverge.
		ring, err := auth.ParseKeyRing(raw)
		if err != nil {
			return 0, 0, fmt.Errorf("burrow: check ring %s: %w", path, err)
		}
		if _, err := fmt.Fprintf(stdout, "burrow check ring: %s: %s ring parses: %d clients, ids: %s\n",
			path, shape, len(ring.IDs()), strings.Join(ring.IDs(), ", ")); err != nil {
			return 0, 0, err
		}
		now := time.Now()
		rows := runner.RingKeyVerdicts(ring, now, warn)
		for _, row := range rows {
			refuses := ""
			if row.RefusesAt != "" {
				refuses = " refuses_at=" + row.RefusesAt
			}
			extra := ""
			if row.Expiring {
				extra = " expiring_soon=true"
			}
			if _, err := fmt.Fprintf(stdout, "client=%s alg=%s selector=%s fingerprint=%s not_before=%s not_after=%s revoked=%t state=%s%s%s\n",
				row.ID, row.Alg, row.Selector, row.Fingerprint, row.NotBefore, row.NotAfter, row.Revoked, row.State, refuses, extra); err != nil {
				return 0, 0, err
			}
			switch {
			case row.State == runner.KeyStateRevoked || row.State == runner.KeyStateExpired || row.State == runner.KeyStateNotYetValid:
				expired++
			case row.Expiring:
				expiring++
			}
		}
		return expired, expiring, nil
	default:
		// Malformed: report the parser's refusal — the parser is the
		// daemon's parser, so its refusal text is the one the operator
		// would see at load.
		if _, perr := auth.ParseKeyRing(raw); perr != nil {
			return 0, 0, fmt.Errorf("burrow: check ring %s: malformed ring: %w", path, perr)
		}
		return 0, 0, fmt.Errorf("burrow: check ring %s: malformed ring", path)
	}
}

func runCheckRing(path string, warn time.Duration, stdout io.Writer) error {
	expired, expiring, err := reportRing(path, warnWindow(warn), stdout)
	if err != nil {
		return err
	}
	if expired > 0 {
		return &CheckExpiredError{N: expired}
	}
	if expiring > 0 {
		return &CheckExpiringError{N: expiring}
	}
	return nil
}

func runCheckConf(path string, warn time.Duration, stdout io.Writer) error {
	sc, err := conf.LoadServerConf(path)
	if err != nil {
		return err
	}
	enforce := sc.Daemon.RevocationEnforce
	if enforce != "next-rekey" {
		enforce = "load"
	}
	w := warnWindow(warn)
	if sc.Daemon.ExpiryWarn != 0 {
		w = warnWindow(sc.Daemon.ExpiryWarn)
	}
	if _, err := fmt.Fprintf(stdout, "burrow check conf: %s: revocation_enforce=%s expiry_warn=%s\n", path, enforce, w); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "burrow check conf: %s: client_key_file=%s\n", path, sc.Auth.ClientKeyFile); err != nil {
		return err
	}
	// The QKD posture is reported offline: the source mode, the credential's
	// presence (never its contents), and the bounded knobs. An api endpoint is
	// rendered but not probed — check never contacts the network.
	if err := reportQKDPosture(path, &sc.Shared.QKD, stdout); err != nil {
		return err
	}
	expired, expiring, err := reportRing(sc.Auth.ClientKeyFile, w, stdout)
	if err != nil {
		// The ring the daemon would load on the next SIGHUP cannot load: the
		// running generation stays, and the change the operator made does not
		// take effect. That is exactly exit class 5.
		if _, werr := fmt.Fprintf(stdout, "burrow check conf: %s: next key-ring load does not take effect\n", path); werr != nil {
			return werr
		}
		return &CheckReloadError{Err: err}
	}
	if expired > 0 {
		return &CheckExpiredError{N: expired}
	}
	if expiring > 0 {
		return &CheckExpiringError{N: expiring}
	}
	return nil
}

func runCheckPin(path string, warn time.Duration, stdout io.Writer) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("burrow: read pin file %s: %w", path, err)
	}
	entries, err := auth.ParsePinFileBytes(path, data)
	if err != nil {
		return err
	}
	w := warnWindow(warn)
	now := time.Now()
	if _, err := fmt.Fprintf(stdout, "burrow check pin: %s: %d pin generation(s) loaded\n", path, len(entries)); err != nil {
		return err
	}
	expired, expiring := 0, 0
	for _, e := range entries {
		expiry := "never"
		if e.HasNotAfter {
			expiry = e.NotAfter.UTC().Format(time.RFC3339)
			if !e.ValidAt(now) {
				expired++
				expiry += " state=expired"
			} else if w > 0 && e.NotAfter.Sub(now) <= w {
				expiring++
				expiry += " expiring_soon=true"
			} else {
				expiry += " state=valid"
			}
		} else {
			expiry += " state=valid"
		}
		if _, err := fmt.Fprintf(stdout, "fingerprint=%s expiry=%s\n", e.Fingerprint, expiry); err != nil {
			return err
		}
	}
	if expired > 0 {
		return &CheckExpiredError{N: expired}
	}
	if expiring > 0 {
		return &CheckExpiringError{N: expiring}
	}
	return nil
}
