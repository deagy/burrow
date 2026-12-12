package main

// rotate.go carries the rotation surface shared by identity-keygen and
// server-keygen: the --rotate and --validity flags, the invocation-conflict
// refusals they owe, the pre-write <path>.bak backup, and the operator result
// line. Both keygens write through the same staging/secretfile path, so
// rotation changes only what happens BEFORE that path (backup) and what is
// reported AFTER it (the fingerprint/selector/not_after line) — the atomic
// publish itself is untouched and there is no second writer.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/deagy/burrow/internal/secretfile"
	"github.com/deagy/burrow/pkg/auth"
	"github.com/spf13/pflag"
)

// rotateFlags is the shared --rotate/--validity flag pair. It is embedded in
// each keygen's options struct so both commands register identical flags with
// identical help, and the conflict rules live in one place.
type rotateFlags struct {
	// rotate generates a NEW key and writes it in place to the existing
	// destinations, keeping each previous file as <path>.bak. It is the
	// sanctioned in-place path: it skips the refuse-if-exists guard and
	// publishes with overwrite semantics internally.
	rotate bool
	// validity is the window the operator asks to be recorded for the new
	// key. Keygen is offline and writes no ring entry, so the command
	// cannot enforce the window itself: it prints the resulting
	// not_after=<RFC3339> timestamp so the operator copies the exact value
	// into the ring entry when adding the key (clients.json not_after). The
	// daemon's window judge then consumes THAT value; --validity itself is
	// consumed here, at the print.
	validity time.Duration
	// validityGiven distinguishes "--validity 0" (refused) from the flag
	// being absent, captured from Flags().Changed in each command's PreRunE.
	validityGiven bool
}

// register adds the rotation flags to a keygen command's flag set. The
// duration grammar is the one the whole binary uses — Go durations, exactly
// as the conf file documents them (8760h is one year). There is deliberately
// no third grammar and no day suffix, because nothing else shipped parses one.
func (r *rotateFlags) register(fl *pflag.FlagSet) {
	fl.BoolVar(&r.rotate, "rotate", false,
		"generate a new key in place at the existing destinations, keeping each previous file as <path>.bak (in place of --force; not with --retire)")
	fl.DurationVar(&r.validity, "validity", 0,
		"validity window for the new key (Go duration, e.g. 8760h for one year); prints not_after=<RFC3339> to record as the ring entry's not_after — keygen writes no ring entry itself")
}

// validateConflicts refuses invocations whose flags contradict each other
// before any file is touched. force names the command's --force, retire its
// --retire (false for server-keygen, which has none).
func (r *rotateFlags) validateConflicts(force, retire bool) error {
	if retire {
		if r.rotate {
			return fmt.Errorf("burrow: --retire edits the ring and generates nothing; --rotate belongs to generation — drop one")
		}
		if r.validityGiven {
			return fmt.Errorf("burrow: --retire edits the ring and generates nothing; --validity describes a generated key's window — drop one")
		}
		return nil
	}
	if r.rotate && force {
		return fmt.Errorf("burrow: --rotate writes in place and keeps each previous file as <path>.bak; --force is not needed with it — drop one")
	}
	if r.validityGiven && r.validity <= 0 {
		return fmt.Errorf("burrow: --validity must be a positive Go duration (for example 720h or 8760h), got %s", r.validity)
	}
	return nil
}

// backupForRotate copies each existing destination's current content to
// <path>.bak before a rotation publishes over it. It runs BEFORE any
// destination is written and refuses on the first failure, so a backup that
// cannot be taken never destroys the only good seed: either every old file is
// safely under its .bak name or nothing has been published. A destination
// that does not exist yet is simply skipped (a rotation onto a fresh path is
// an ordinary generation for that path). The .bak itself is published
// through the same atomic helper, so a crash mid-backup leaves the previous
// .bak or none, never a half-written one.
func backupForRotate(paths ...string) error {
	for _, path := range paths {
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("burrow: rotate backup: check %s: %w", path, err)
		}
		old, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("burrow: rotate backup: read %s: %w", path, err)
		}
		if err := secretfile.Write(path+".bak", old, info.Mode().Perm(), true); err != nil {
			return fmt.Errorf("burrow: rotate backup: write %s.bak: %w", path, err)
		}
	}
	return nil
}

// printKeygenOperatorLine reports the generated identity the way the rotation
// runbook reads it: the new bundle's SHA-384 fingerprint in the sha384: form
// the daemon and burrow check print, the new selector the handshake derives
// from these same public bytes, and — when --validity was given — the exact
// not_after timestamp to copy into the ring entry. Both values are computed
// from the NEW bundle, never the old one, and the seed is never printed.
func printKeygenOperatorLine(stderr io.Writer, bundle []byte, validity time.Duration, validityGiven bool) {
	line := fmt.Sprintf("keygen: fingerprint=sha384:%s selector=%s",
		auth.IdentityFingerprint(bundle),
		hex.EncodeToString(auth.IdentitySelector(bundle)))
	if validityGiven {
		line += fmt.Sprintf(" not_after=%s", time.Now().UTC().Add(validity).Format(time.RFC3339))
	}
	_, _ = fmt.Fprintln(stderr, line)
}
