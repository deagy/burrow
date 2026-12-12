package main

// retire.go is the operator's compromise-response action: take one key out of
// the ring while its sessions are still live. It is deliberately not part of
// the routine rotation runbook — an identity is normally left to age out on its
// own validity window — and it is the one action allowed to end sessions on
// purpose.
//
// The order of its output is the contract: the live-session count is read and
// printed before the ring file is touched, so the operator sees how many
// sessions the change is about to close before anything that closes them has
// happened. Those sessions close in the reconnectable class (the daemon's
// "key rotated" close, an authenticated end the client treats as a session to
// re-establish on its remaining key), never in the terminal revocation close:
// retirement removes a key that is still trusted enough to reconnect on
// another, so a retired client must come back, not stay down.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/deagy/burrow/internal/runner"
	"github.com/deagy/burrow/internal/secretfile"
	"github.com/deagy/burrow/pkg/auth"
)

// retireOptions holds the retirement flags. They live beside the identity flags
// because retirement edits the same ring the identity's public key is published
// into, and it needs no seed.
type retireOptions struct {
	id           string
	clientsFile  string
	fingerprint  string
	statusSocket string
}

// retireDocumentShape is the v3 ring document read as structure rather than as
// a ring: retirement edits one key out of one client's key list and must leave
// every other field of the file exactly as the operator wrote it, including the
// validity windows of the keys it is not touching.
type retireDocumentShape struct {
	Clients []map[string]any `json:"clients"`
}

// runRetire prints the live-session count for the id and then removes the
// retired key from the ring document.
//
// The count comes from the running daemon's status document — the control
// socket is a read by its own contract, so this command cannot ask the daemon to
// close anything. What it can do is make the next reload close them, and say
// out loud, before it edits the file, how many sessions that is.
func runRetire(ctx context.Context, opts *retireOptions, stdout io.Writer) error {
	if err := opts.validate(); err != nil {
		return err
	}
	live, err := countLiveSessions(ctx, opts.statusSocket, opts.id)
	if err != nil {
		return err
	}
	// Printed first, before the file is opened for writing: after this line the
	// operator can still walk away with the ring untouched.
	if _, err := fmt.Fprintf(stdout, "retire: id=%s live_sessions=%d\n", opts.id, live); err != nil {
		return err
	}

	raw, err := os.ReadFile(opts.clientsFile)
	if err != nil {
		return fmt.Errorf("retire: read key ring %s: %w", opts.clientsFile, err)
	}
	document, err := retireStripKey(raw, opts.id, opts.fingerprint)
	if err != nil {
		return err
	}
	// The write is atomic like every other ring edit in this build: the daemon
	// reloading during the rewrite sees either the old file or the new one.
	if err := secretfile.Write(opts.clientsFile, document, 0o644, true); err != nil {
		return fmt.Errorf("retire: write key ring %s: %w", opts.clientsFile, err)
	}
	_, _ = fmt.Fprintf(stdout,
		"retire: id=%s fingerprint=%s removed from %s; reload closes those %d session(s) as \"key rotated\" (reconnectable on the id's remaining key)\n",
		opts.id, opts.fingerprint, opts.clientsFile, live)
	return nil
}

// countLiveSessions asks the daemon's control socket how many sessions this id
// holds right now. The socket is read-only, so this is an observation and never
// a request to close.
func countLiveSessions(ctx context.Context, socketPath, id string) (int, error) {
	body, err := readStatusDocument(ctx, socketPath)
	if err != nil {
		return 0, err
	}
	var snap runner.StatusSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return 0, fmt.Errorf("retire: daemon sent an unreadable status document: %w", err)
	}
	if snap.Version != runner.StatusVersion {
		return 0, fmt.Errorf("retire: daemon sent an unreadable status document: version %d (expected %d)", snap.Version, runner.StatusVersion)
	}
	live := 0
	for _, session := range snap.Sessions {
		if session.Client == id {
			live++
		}
	}
	return live, nil
}

// retireStripKey removes the key with the given fingerprint from the id's key
// list and renders the document again.
//
// Two refusals keep the action honest about what it can close. A retired id must
// keep at least one key, because an id with no keys left is not rotated but
// removed, and that close is a different class than the one retirement owes. And
// the single-key ring shape has no key list to take one key out of, so retiring
// from it would mean removing the client.
func retireStripKey(raw []byte, id, fingerprint string) ([]byte, error) {
	var doc retireDocumentShape
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("retire: read key ring: %w", err)
	}
	if len(doc.Clients) == 0 {
		return nil, fmt.Errorf("retire: the key ring holds no client entries to retire from")
	}
	wanted, err := hex.DecodeString(fingerprint)
	if err != nil || len(wanted) != auth.IdentityBundleSize {
		return nil, fmt.Errorf("retire: --fingerprint must be the %d-byte identity bundle in hex (%d hex characters)", auth.IdentityBundleSize, auth.IdentityBundleSize*2)
	}
	for i, client := range doc.Clients {
		name, _ := client["id"].(string)
		if name != id {
			continue
		}
		keys, ok := client["keys"].([]any)
		if !ok {
			return nil, fmt.Errorf("retire: id %q is written in the single-key ring shape, which has no key to retire — remove the client instead", id)
		}
		kept := make([]any, 0, len(keys))
		removed := 0
		for _, key := range keys {
			object, ok := key.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("retire: id %q has a key entry that is not an object", id)
			}
			hexKey, _ := object["public_key"].(string)
			bundle, err := hex.DecodeString(hexKey)
			if err == nil && len(bundle) == len(wanted) && string(bundle) == string(wanted) {
				removed++
				continue
			}
			kept = append(kept, key)
		}
		if removed == 0 {
			return nil, fmt.Errorf("retire: id %q does not hold a key with fingerprint %s", id, fingerprint)
		}
		if len(kept) == 0 {
			return nil, fmt.Errorf("retire: id %q would be left with no key; that closes its sessions as a removed client, not as a rotated key — keep one key in the ring", id)
		}
		client["keys"] = kept
		doc.Clients[i] = client
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("retire: rewrite key ring: %w", err)
		}
		return append(out, '\n'), nil
	}
	return nil, fmt.Errorf("retire: key ring has no id %q", id)
}

// validate checks the retirement flags before the socket is dialed or the file
// is read.
func (o *retireOptions) validate() error {
	if len(o.id) < 1 || len(o.id) > 64 {
		return fmt.Errorf("burrow: --retire needs --id of 1..64 bytes, got %d", len(o.id))
	}
	if o.clientsFile == "" {
		return fmt.Errorf("burrow: --retire needs --clients-file with the ring to edit")
	}
	if o.statusSocket == "" {
		return fmt.Errorf("burrow: --retire needs --status-socket to count the live sessions it is about to close")
	}
	if _, err := hex.DecodeString(o.fingerprint); err != nil || len(o.fingerprint) != auth.IdentityBundleSize*2 {
		return fmt.Errorf("burrow: --retire needs --fingerprint: the %d-byte identity bundle in hex (%d characters)", auth.IdentityBundleSize, auth.IdentityBundleSize*2)
	}
	return nil
}
