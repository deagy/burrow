package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/deagy/burrow/pkg/etsi"
	"github.com/deagy/burrow/pkg/seedlayer"
)

// seedSourceOptions holds the seed-source flags.
//
// The QKD flags describe where the key comes from, the PQC flags describe the
// ML-KEM-1024 exchange, and --hash selects the HKDF hash the hybrid source
// combines the two halves with.
type seedSourceOptions struct {
	source string
	out    string

	kmeURL  string
	sae     string
	peerSAE string
	keyID   string
	kmeCA   string
	kmeCert string
	kmeKey  string

	// kmeSystemRoots is the explicit opt-in to verify the KME against the
	// operating system trust store instead of a pinned CA. Without
	// it, an https KME endpoint requires --kme-ca: an empty CA used to mean
	// "system roots", letting an on-path attacker holding ANY system-CA cert
	// for the KME hostname serve key material despite the docs saying the CA
	// file pins the KME.
	kmeSystemRoots bool

	// insecureHTTP lets the QKD KME endpoint be cleartext http. Off by
	// default: a cleartext key transport is refused by both the seed layer
	// and the ETSI client unless this flag is set.
	insecureHTTP bool

	role           string
	publicKeyFile  string
	privateKeyFile string
	ciphertextFile string
	fingerprint    string
	kem            string
	hash           string
	timeout        time.Duration
}

const seedSourceLong = `seed-source derives a tunnel seed and writes it to a file.

The seed comes from one of three sources:

  qkd     key material from a key management entity speaking ETSI GS QKD 014.
          An empty --key-id asks the KME to mint a new key for the peer SAE
          (the master side); a --key-id fetches the key the peer minted (the
          slave side).
  pqc     an ML-KEM-1024 shared secret. The public key, the private key, and
          the ciphertext are exchanged out of band as files.
  hybrid  both of the above, combined with HKDF. A missing half is an error:
          the source never silently downgrades.

The QKD half names both secure application entities: --sae is this side's
SAE ID and --peer-sae is the other side's, which appears in the URL path the
KME is asked for. The KME assigns the key ID on the request path, so the
operator copies it from the master's log or evidence file and passes it to the
slave with --key-id.

The seed file is written with mode 0600 and is what "burrow serve" and
"burrow dial" read with --seed-file. The optional evidence file records where
the seed came from; it never carries seed material, and neither do the logs.

The output and the evidence file must each name a file this run does not read
or write elsewhere: --out and --evidence-file are refused, before the seed is
fetched, when either names a key, ciphertext, KME TLS, or evidence file of the
same run.

Examples:
  burrow seed-source --source qkd --kme-url https://alicekme --sae enc-a --peer-sae enc-b --out seed.bin
  burrow seed-source --source qkd --kme-url https://bobkme --sae enc-b --peer-sae enc-a --key-id <uuid> --out seed.bin
  burrow seed-source --source pqc --role client --public-key-file server.public --fingerprint <sha384> --ciphertext-file client.ct --out seed.bin
  burrow seed-source --source hybrid --kme-url https://alicekme --sae enc-a --peer-sae enc-b --role server --private-key-file server.private --ciphertext-file client.ct --out seed.bin
`

// newSeedSourceCommand builds the seed-source subcommand.
func newSeedSourceCommand(ctx context.Context, shared *tunnelFlags, stderr io.Writer) *cobra.Command {
	opts := &seedSourceOptions{}

	cmd := &cobra.Command{
		Use:   "seed-source",
		Short: "Derive a tunnel seed from QKD key material, an ML-KEM-1024 exchange, or a hybrid",
		Long:  seedSourceLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSeedSource(ctx, shared, opts, stderr)
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&opts.source, "source", "", "seed source: qkd, pqc, or hybrid (required)")
	fl.StringVar(&opts.out, "out", "", "path of the seed file to write (required; written with mode 0600)")
	fl.StringVar(&opts.kmeURL, "kme-url", "", "base URL of the local key management entity (qkd and hybrid)")
	fl.StringVar(&opts.sae, "sae", "", "local secure application entity ID, the CN of the client certificate (qkd and hybrid)")
	fl.StringVar(&opts.peerSAE, "peer-sae", "", "peer secure application entity ID, named in the URL path (required for qkd and hybrid)")
	fl.StringVar(&opts.keyID, "key-id", "", "key ID to fetch from the KME; empty asks the KME to mint a new key (qkd and hybrid)")
	fl.StringVar(&opts.kmeCA, "kme-ca", "", "PEM file with the CA certificate that signs the KME certificate (qkd and hybrid; required for an https KME URL unless --kme-system-roots is set)")
	fl.StringVar(&opts.kmeCert, "kme-cert", "", "PEM client certificate presented to the KME (qkd and hybrid)")
	fl.StringVar(&opts.kmeKey, "kme-key", "", "PEM private key for the client certificate (qkd and hybrid)")
	fl.BoolVar(&opts.kmeSystemRoots, "kme-system-roots", false, "verify the https KME against the operating system trust store instead of a pinned --kme-ca (explicit opt-in; not combined with --kme-ca)")
	fl.BoolVar(&opts.insecureHTTP, "insecure-http", false, "allow a cleartext http:// KME endpoint (lab only; off by default)")
	fl.StringVar(&opts.role, "role", "", "pqc role: server or client (pqc and hybrid)")
	fl.StringVar(&opts.publicKeyFile, "public-key-file", "", "ML-KEM-1024 public key file (pqc client and hybrid)")
	fl.StringVar(&opts.privateKeyFile, "private-key-file", "", "ML-KEM-1024 private key file (pqc server and hybrid)")
	fl.StringVar(&opts.ciphertextFile, "ciphertext-file", "", "ML-KEM-1024 ciphertext file, exchanged out of band (pqc and hybrid)")
	fl.StringVar(&opts.fingerprint, "fingerprint", "", "pinned SHA-384 hex fingerprint of the public key (pqc client and hybrid)")
	fl.StringVar(&opts.kem, "kem", seedlayer.KEMMLKEM1024, "key encapsulation mechanism: only ML-KEM-1024 is supported")
	fl.StringVar(&opts.hash, "hash", seedlayer.HashSHA384, "HKDF hash for the hybrid source: sha384 or sha512")
	fl.DurationVar(&opts.timeout, "timeout", 10*time.Second, "timeout for the key fetch (0 = no timeout)")

	// The two flags the command cannot run without.
	_ = cmd.MarkFlagRequired("source")
	_ = cmd.MarkFlagRequired("out")

	return cmd
}

// runSeedSource validates the flags, fetches the seed, writes the seed file,
// and records the provenance.
//
// Every flag is validated before the first network call and before the first
// file is touched, so a mistyped invocation never leaves a half-written seed
// behind and never reaches the key management entity.
func runSeedSource(ctx context.Context, shared *tunnelFlags, opts *seedSourceOptions, stderr io.Writer) error {
	if err := opts.validate(); err != nil {
		return err
	}
	// --out and --evidence-file are both written, so neither may name
	// a file this invocation reads (the ML-KEM key or ciphertext the seed is
	// derived from) or the other one. Checked after flag validation and before
	// the fetch, so a refusal neither reaches the key management entity nor
	// truncates or replaces any file.
	if err := refuseCollidingDestinations(opts.destinations(shared.EvidenceFile)...); err != nil {
		return err
	}
	if opts.usesQKD() && strings.HasPrefix(strings.ToLower(opts.kmeURL), "http://") {
		if !opts.insecureHTTP {
			return fmt.Errorf("burrow: --kme-url %q is cleartext (http); pass --insecure-http to allow a cleartext key transport", opts.kmeURL)
		}
		_, _ = fmt.Fprintf(stderr, "warning: kme url %q uses plain http; use https outside a lab\n", opts.kmeURL)
	}

	seed, err := opts.fetch(ctx)
	if err != nil {
		return err
	}
	// The seed lives in this process for exactly as long as it takes to
	// write the file. The file is the only copy that leaves.
	defer seedlayer.Zeroize(seed)

	if err := writeSeedFile(opts.out, seed.Bytes); err != nil {
		return err
	}
	// The key material has now been consumed for this session.
	seedlayer.Zeroize(seed)

	rec := seedlayer.Record{
		Source:            opts.source,
		Method:            string(seed.Method),
		KeyID:             seed.KeyID,
		KeySourceID:       seed.KeySourceID,
		SessionID:         newSessionID(),
		KeyFingerprint:    seed.Fingerprint,
		Consumed:          seed.Consumed,
		FallbackUsed:      false,
		ComplianceProfile: complianceProfile(shared.Policy),
		Timestamp:         time.Now().UTC(),
	}
	if shared.EvidenceFile != "" {
		if err := writeEvidenceFile(shared.EvidenceFile, rec); err != nil {
			return err
		}
	}

	// The log names the source, the method, the key ID, and the fingerprint.
	// It never names the seed.
	_, _ = fmt.Fprintf(stderr, "source=%s method=%s key_id=%s fingerprint=%s\n",
		rec.Source, rec.Method, rec.KeyID, rec.KeyFingerprint)
	return nil
}

// usesQKD reports whether the source needs the key management entity.
func (o *seedSourceOptions) usesQKD() bool {
	return o.source == "qkd" || o.source == "hybrid"
}

// destinations lists the files this invocation writes, plus the files it reads
// that a write could clobber, each under the flag that names it. Only the paths
// the selected source and role actually touch are listed: the pqc server role
// never reads --public-key-file, and the pqc client role never reads
// --private-key-file, so an unrelated flag pointing at --out is not a collision
// for that role.
func (o *seedSourceOptions) destinations(evidenceFile string) []destination {
	dests := []destination{{label: "--out", path: o.out}}
	if evidenceFile != "" {
		dests = append(dests, destination{label: "--evidence-file", path: evidenceFile})
	}
	// The read-only KME TLS inputs join the collision set. They are never
	// written, but a --out or --evidence-file naming one of them would
	// truncate the certificate or key the run depends on before it reads it
	// back (same failure the ML-KEM inputs are guarded against).
	if o.usesQKD() {
		dests = append(dests,
			destination{label: "--kme-ca", path: o.kmeCA},
			destination{label: "--kme-cert", path: o.kmeCert},
			destination{label: "--kme-key", path: o.kmeKey})
	}
	if o.source == "pqc" || o.source == "hybrid" {
		switch o.role {
		case seedlayer.RoleServer:
			dests = append(dests,
				destination{label: "--private-key-file", path: o.privateKeyFile},
				destination{label: "--ciphertext-file", path: o.ciphertextFile})
		case seedlayer.RoleClient:
			dests = append(dests,
				destination{label: "--public-key-file", path: o.publicKeyFile},
				destination{label: "--ciphertext-file", path: o.ciphertextFile})
		}
	}
	return dests
}

// validate checks the flags before any network or file access.
func (o *seedSourceOptions) validate() error {
	switch o.source {
	case "qkd", "pqc", "hybrid":
	default:
		return fmt.Errorf("burrow: --source %q: want qkd, pqc, or hybrid", o.source)
	}
	if o.out == "" {
		return fmt.Errorf("burrow: --out is required")
	}
	if o.timeout < 0 {
		return fmt.Errorf("burrow: --timeout must be non-negative, got %s", o.timeout)
	}
	if o.usesQKD() {
		if err := o.validateQKD(); err != nil {
			return err
		}
	}
	if o.source == "pqc" || o.source == "hybrid" {
		if err := o.validatePQC(); err != nil {
			return err
		}
	}
	if o.source == "hybrid" && o.hash != seedlayer.HashSHA384 && o.hash != seedlayer.HashSHA512 {
		return fmt.Errorf("burrow: --hash %q: want sha384 or sha512", o.hash)
	}
	return nil
}

// validateQKD checks the key management entity flags.
//
// The peer SAE is required: it names the path the KME is asked for, so
// without it there is nothing to ask for. The key ID is optional: an empty
// one means the KME is asked to mint a key, and the ID it assigns comes back
// with the material.
func (o *seedSourceOptions) validateQKD() error {
	if o.kmeURL == "" {
		return fmt.Errorf("burrow: --kme-url is required for the %s source", o.source)
	}
	if o.peerSAE == "" {
		return fmt.Errorf("burrow: --peer-sae is required for the %s source", o.source)
	}
	if (o.kmeCert == "") != (o.kmeKey == "") {
		return fmt.Errorf("burrow: --kme-cert and --kme-key must be given together")
	}
	// The system trust store is an explicit choice, not the default.
	// Combining the opt-in with a pinned CA is a contradiction the operator
	// must resolve, not a precedence the CLI may guess.
	if o.kmeSystemRoots && o.kmeCA != "" {
		return fmt.Errorf("burrow: --kme-system-roots and --kme-ca must not be combined")
	}
	return nil
}

// validatePQC checks the ML-KEM-1024 flags.
func (o *seedSourceOptions) validatePQC() error {
	switch o.role {
	case seedlayer.RoleServer:
		if o.privateKeyFile == "" {
			return fmt.Errorf("burrow: --private-key-file is required for the pqc server role")
		}
		if o.ciphertextFile == "" {
			return fmt.Errorf("burrow: --ciphertext-file is required for the pqc server role")
		}
	case seedlayer.RoleClient:
		if o.publicKeyFile == "" {
			return fmt.Errorf("burrow: --public-key-file is required for the pqc client role")
		}
		if o.ciphertextFile == "" {
			return fmt.Errorf("burrow: --ciphertext-file is required for the pqc client role")
		}
		if o.fingerprint == "" {
			return fmt.Errorf("burrow: --fingerprint is required for the pqc client role")
		}
	case "":
		return fmt.Errorf("burrow: --role is required for the %s source: want %s or %s",
			o.source, seedlayer.RoleServer, seedlayer.RoleClient)
	default:
		return fmt.Errorf("burrow: --role %q: want %s or %s", o.role, seedlayer.RoleServer, seedlayer.RoleClient)
	}
	if o.kem != "" && !strings.EqualFold(o.kem, seedlayer.KEMMLKEM1024) {
		return fmt.Errorf("burrow: --kem %q: only %s is supported", o.kem, seedlayer.KEMMLKEM1024)
	}
	if o.fingerprint != "" {
		if _, err := hex.DecodeString(o.fingerprint); err != nil {
			return fmt.Errorf("burrow: --fingerprint must be hex: %w", err)
		}
	}
	return nil
}

// fetch produces the seed for the selected source.
//
// The fetch fails closed: a missing half, a KME error, or a fingerprint
// mismatch stops the command and no seed file is written.
func (o *seedSourceOptions) fetch(ctx context.Context) (*seedlayer.Seed, error) {
	switch o.source {
	case "qkd":
		return o.qkdSeed(ctx, seedlayer.NewSession())
	case "pqc":
		return seedlayer.PQCSeed(ctx, o.pqcConfig())
	case "hybrid":
		return o.hybridSeed(ctx)
	}
	return nil, fmt.Errorf("burrow: --source %q: want qkd, pqc, or hybrid", o.source)
}

// qkdSeed produces the QKD seed for this session.
//
// The KME client is built first, so the TLS material is loaded before the
// network is touched: a missing or broken certificate fails before the
// request. An empty key ID asks the KME to mint a key (the master side); a
// key ID fetches the key the peer minted (the slave side).
//
// One invocation is one session, so the session starts empty: the key ID is
// handed out once and only once.
func (o *seedSourceOptions) qkdSeed(ctx context.Context, session *seedlayer.Session) (*seedlayer.Seed, error) {
	kme, err := etsi.New(etsi.Config{
		BaseURL:      o.kmeURL,
		LocalSAE:     o.sae,
		PeerSAE:      o.peerSAE,
		CAFile:       o.kmeCA,
		CertFile:     o.kmeCert,
		KeyFile:      o.kmeKey,
		Timeout:      o.timeout,
		InsecureHTTP: o.insecureHTTP,
		SystemRoots:  o.kmeSystemRoots,
	})
	if err != nil {
		return nil, err
	}
	// The evidence record names the identity this side actually presented to
	// the KME, which the client resolves from its client certificate: taking it
	// from the client rather than from the flag keeps the record and the
	// handshake honest about the same SAE.
	cfg := o.qkdConfig()
	if id := kme.LocalSAE(); id != "" {
		cfg.SAEID = id
	}
	if o.keyID == "" {
		return session.QKDRequest(ctx, cfg, kme)
	}
	return session.QKDSeed(ctx, cfg, kme)
}

// hybridSeed combines a QKD key with an ML-KEM-1024 shared secret.
//
// Both halves are required. The halves are zeroized once the combined seed
// exists, so only the combined seed outlives the call.
func (o *seedSourceOptions) hybridSeed(ctx context.Context) (*seedlayer.Seed, error) {
	qkd, err := o.qkdSeed(ctx, seedlayer.NewSession())
	if err != nil {
		return nil, err
	}
	defer seedlayer.Zeroize(qkd)

	pqc, err := seedlayer.PQCSeed(ctx, o.pqcConfig())
	if err != nil {
		return nil, err
	}
	defer seedlayer.Zeroize(pqc)

	seed, err := seedlayer.HybridSeed(ctx, seedlayer.HybridConfig{
		QKD:  o.qkdConfig(),
		PQC:  o.pqcConfig(),
		Hash: o.hash,
	}, qkd, pqc)
	if err != nil {
		return nil, err
	}
	return seed, nil
}

// qkdConfig maps the flags onto the seed layer configuration.
func (o *seedSourceOptions) qkdConfig() seedlayer.QKDConfig {
	return seedlayer.QKDConfig{
		KMEURL:       o.kmeURL,
		SAEID:        o.sae,
		KeyID:        o.keyID,
		CAFile:       o.kmeCA,
		InsecureHTTP: o.insecureHTTP,
		Timeout:      o.timeout,
	}
}

// pqcConfig maps the flags onto the seed layer configuration.
func (o *seedSourceOptions) pqcConfig() seedlayer.PQCConfig {
	return seedlayer.PQCConfig{
		Role:           o.role,
		PublicKeyFile:  o.publicKeyFile,
		PrivateKeyFile: o.privateKeyFile,
		CiphertextFile: o.ciphertextFile,
		Fingerprint:    o.fingerprint,
		KEM:            o.kem,
		Timeout:        o.timeout,
	}
}

// writeSeedFile writes the seed atomically with mode 0600.
//
// It publishes through writeSecretFile, so the seed is never readable under
// looser permissions at any point of the write (the bytes go to a 0600 sibling
// temp, are fsynced, then move into place); there is no write-then-chmod window
// and a reader of an existing seed file never sees a truncated file. The seed
// file is regenerated each run, so the publish is unconditional (force).
func writeSeedFile(path string, data []byte) error {
	if err := writeSecretFile(path, data, true); err != nil {
		return fmt.Errorf("burrow: write seed file: %w", err)
	}
	return nil
}

// writeEvidenceFile writes the provenance record.
//
// The record names the source, the method, the key ID, and the fingerprint. It
// carries no seed material.
func writeEvidenceFile(path string, rec seedlayer.Record) error {
	f, err := openEvidenceFile(path, false)
	if err != nil {
		return err
	}
	if err := seedlayer.WriteRecord(f, rec); err != nil {
		_ = f.Close()
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("burrow: write evidence file: %w", err)
	}
	return nil
}

// openEvidenceFile opens the shared evidence file for writing (truncate for
// the seed-source record, append for the daemon's per-session records)
// without ever following a trailing symlink and never against a non-regular
// file: in a directory this process may write to, a planted
// symlink used to let a root-run daemon append — or seed-source truncate —
// some unrelated system file. O_NOFOLLOW fails the symlink open (ELOOP) and
// the fstat refuses FIFOs, devices, and directories that open otherwise
// succeeds on. O_NONBLOCK is set so a planted FIFO at the path cannot wedge
// the open: without it, opening a FIFO with no reader blocks before the
// regular-file check runs, and the block lands under the admission mutex on
// the session path. A second hard link at the path gets the same treatment as the
// symlink: the file is aliased to another name this process never chose, and
// writing it writes that name's content too, so the open refuses nlink > 1.
// Truncation deliberately does NOT ride the open (no O_TRUNC): the open
// happens, the fstat checks run, and only a file that passes every check is
// truncated through the SAME descriptor, so an aliased or swapped target is
// never already destroyed by the time the refusal is reached. The refusals
// carry the "burrow:" prefix already so callers
// propagate them unchanged; ordinary open failures keep the established
// wrap text.
func openEvidenceFile(path string, appendMode bool) (*os.File, error) {
	mode := os.O_WRONLY | os.O_CREATE | syscall.O_NONBLOCK
	if appendMode {
		mode |= os.O_APPEND
	}
	f, err := os.OpenFile(path, mode|oNoFollow, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("burrow: evidence file %s is a symlink; refusing to follow it", path)
		}
		if appendMode {
			return nil, fmt.Errorf("burrow: open evidence file: %w", err)
		}
		return nil, fmt.Errorf("burrow: write evidence file: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		if appendMode {
			return nil, fmt.Errorf("burrow: open evidence file: %w", err)
		}
		return nil, fmt.Errorf("burrow: write evidence file: %w", err)
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("burrow: evidence file %s is not a regular file; refusing to write through a special file", path)
	}
	if nlink := fileNlink(st); nlink > 1 {
		_ = f.Close()
		return nil, fmt.Errorf("burrow: evidence file %s has %d hard links; refusing to write through an aliased file", path, nlink)
	}
	if !appendMode {
		if err := f.Truncate(0); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("burrow: write evidence file: %w", err)
		}
	}
	return f, nil
}

// newSessionID returns an identifier for one seed-source invocation.
//
// The identifier is random and carries no key material: it ties an evidence
// record to one run without saying anything about the seed.
func newSessionID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// A session identifier that cannot be randomized is still better
		// than none at all.
		return fmt.Sprintf("s%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// complianceProfile names the compliance profile implied by the cipher policy
// the seed is meant for.
//
// Only the aesgcm policy is the CNSA profile; otp is explicitly non-CNSA, and
// plain carries no protection at all. The ruled wording is the PRD's own
// qualification: CNSA 2.0 key-establishment/symmetric, partial — HMAC-SHA256
// KDF/MAC and Ed25519 signatures are outside the CNSA 2.0 claim.
func complianceProfile(policy string) string {
	switch policy {
	case "aesgcm":
		return "CNSA 2.0 key-establishment/symmetric (partial: HMAC-SHA256 KDF/MAC, Ed25519)"
	case "otp":
		return "non-CNSA"
	default:
		return "none"
	}
}
