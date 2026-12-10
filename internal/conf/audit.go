package conf

// audit.go holds the file-governance audits for the conf path and anchor
// paths: the bytes-bound snapshot lexer, the conf/anchor/private-seed rulings
// that run at the point of use, and the stderr renderer. None of these pieces
// has anything to do with the conf schema itself — that lives in conf.go.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/deagy/burrow/internal/plat"
)

const maxAnchorBytes = 1 << 20

// ErrConfGovernance is the terminal refusal returned by auditConfGovernance
// when a conf that configures root-run hooks is writable outside root.
// It is a sentinel so the up path and its tests can name the
// governance refusal apart from a parse error.
var ErrConfGovernance = errors.New("conf writable outside root with hooks configured")

// governanceFile is the governance view of one on-disk file.
type governanceFile struct {
	Path  string
	Mode  os.FileMode
	Owner int
	// Loose: writable by someone who is neither root nor the effective user.
	Loose bool
	// Leaky: readable by group or other.
	Leaky bool
}

// governanceFromInfo derives the governance bits from already-obtained file
// metadata — an fstat of the open conf descriptor, or an os.Stat of a secret
// path. The bool reports whether the metadata carried what the ruling needs;
// a false must be failed closed on by the caller, never
// skipped as if it were compliant.
func governanceFromInfo(path string, info os.FileInfo) (governanceFile, bool) {
	owner, ok := plat.FileOwnerUID(info)
	if !ok {
		return governanceFile{Path: path}, false
	}
	mode := info.Mode().Perm()
	// Writable outside root means a group/other write bit, or an owner who is
	// neither root nor the effective user running the privileged flow.
	loose := mode&0o022 != 0 || (owner != 0 && owner != os.Geteuid())
	leaky := mode&0o044 != 0
	return governanceFile{Path: path, Mode: mode, Owner: owner, Loose: loose, Leaky: leaky}, true
}

// InspectGovernanceFile stats path and derives its governance bits. It is the
// pathname-based view, used for the secret files the audit only warns about
// (their own reader reports an absent file) and for the compatibility wrapper
// below. The privileged conf verdict does NOT come from here: it comes from
// the conf snapshot's fstat. The check is written for the
// privileged case: burrow `up` runs UpCmd/DownCmd through /bin/sh -c as root,
// so a conf writable by anyone but root is an execution grant a non-root user
// could silently use to run code as root, and a group/other-readable secret
// leaks the key.
func InspectGovernanceFile(path string) (governanceFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return governanceFile{}, err
	}
	gov, ok := governanceFromInfo(path, info)
	if !ok {
		return governanceFile{}, fmt.Errorf("governance: %s: unsupported file metadata", path)
	}
	return gov, nil
}

// confSnapshot is one conf file observed as a single immutable snapshot: the
// bytes were read and lexed from the same open descriptor the governance
// metadata (mode/owner) was taken from, so a pathname swap, chmod, or delete
// after the open cannot change what the privileged flow executes versus what
// the ownership check saw (the pre-fix audit re-STATed the
// pathname after parsing and refused only when that later stat succeeded and
// showed loose modes, so a stat failure passed and a swapped inode could run
// root hooks uninspected).
type confSnapshot struct {
	Path     string
	Gov      governanceFile
	GovErr   error // non-nil: the open descriptor's metadata was unavailable
	Sections []*IniSection
}

// OpenConfSnapshot opens path once, fstats the open file, reads its bytes
// from that same descriptor under the maxConfBytes bound, and lexes exactly
// those bytes. A failed open is an error like the legacy loader's. A failed
// fstat does not fail the load: it sets GovErr, which the privileged
// audit turns into a refusal — fail closed at the point of the security
// decision, not at the point of reading.
func OpenConfSnapshot(path string) (*confSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("conf: %s: read: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	snap := &confSnapshot{Path: path, Gov: governanceFile{Path: path}}
	if info, serr := f.Stat(); serr == nil {
		gv, ok := governanceFromInfo(path, info)
		if ok {
			snap.Gov = gv
		} else {
			snap.GovErr = errors.New("governance metadata unavailable")
		}
		if info.Size() > int64(maxConfBytes) {
			return nil, fmt.Errorf("conf: %s: conf file too large (%d bytes, max %d)",
				path, info.Size(), maxConfBytes)
		}
	} else {
		snap.GovErr = serr
	}
	// The bound lives on the READ, not on the stat: consuming at most
	// maxConfBytes+1 bytes from the fd is what guarantees the lexer's input
	// size even if the file grew after the stat or the stat was unavailable.
	data, err := io.ReadAll(io.LimitReader(f, int64(maxConfBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("conf: %s: read: %w", path, err)
	}
	if len(data) > maxConfBytes {
		return nil, fmt.Errorf("conf: %s: conf file too large (over max %d bytes)", path, maxConfBytes)
	}
	sections, err := parseINIFromBytes(path, data)
	if err != nil {
		return nil, err
	}
	snap.Sections = sections
	return snap, nil
}

// AuditConfSnapshot applies the governance ruling at the up/serve entry (NOT inside
// LoadClientConf/LoadServerConf, which `down` also calls and which must not
// refuse a teardown). The conf verdict comes from gov — the governance view
// fstat'ed from the descriptor the parsed bytes were read from — never from a
// later observation of the pathname. Metadata unavailable (govErr non-nil)
// REFUSES a privileged caller (the pre-fix path-based audit
// passed on a stat failure). It is pure of any writer: it returns the warning
// lines (the caller routes them to its own locked writer) and a terminal
// refusal error (the caller aborts startup), error last per Go convention.
// root is the caller's os.Geteuid()==0; off-root the whole audit is a no-op
// because a non-privileged process grants nothing it does not already hold.
// hasHooks is true when UpCmd or DownCmd is set, and secretPaths are the
// private key/identity files the conf names; a secret that cannot be stat'ed
// is skipped (its own reader reports the absence). A loose conf — writable by
// someone outside root — REFUSES unconditionally (root, hooks or not): the
// operator who configures the tunnel has made a trust decision the privileged
// path must not relay silently. Every other finding is a WARN.
func AuditConfSnapshot(gov governanceFile, govErr error, root, hasHooks bool, secretPaths []string) (warnings []string, refusal error) {
	if !root {
		return nil, nil
	}
	if govErr != nil {
		return nil, fmt.Errorf("burrow: conf %s: file metadata unavailable; refusing to start (%w; %v)",
			gov.Path, ErrConfGovernance, govErr)
	}
	if gov.Loose {
		line := fmt.Sprintf("burrow: conf %s: mode %04o owned by uid %d, writable outside root", gov.Path, gov.Mode, gov.Owner)
		if hasHooks {
			return nil, fmt.Errorf("%s; refusing to run root hooks (%w)", line, ErrConfGovernance)
		}
		return nil, fmt.Errorf("%s; refusing to start (%w)", line, ErrConfGovernance)
	}
	for _, sp := range secretPaths {
		if sp == "" {
			continue
		}
		if f, err := InspectGovernanceFile(sp); err == nil && f.Leaky {
			warnings = append(warnings, fmt.Sprintf("burrow: secret %s: mode %04o readable by group or other", f.Path, f.Mode))
		}
	}
	return warnings, nil
}

// auditConfGovernance is the pathname-based entry kept for tests and callers
// that hold only a path: it stats the path once and delegates to the
// snapshot core. A stat failure now yields the metadata REFUSAL,
// where the pre-fix audit passed.
func auditConfGovernance(confPath string, root, hasHooks bool, secretPaths []string) (warnings []string, refusal error) {
	gov, err := InspectGovernanceFile(confPath)
	if err != nil {
		gov = governanceFile{Path: confPath}
	}
	return AuditConfSnapshot(gov, err, root, hasHooks, secretPaths)
}

// errAnchorGovernance is the terminal refusal returned by auditTrustAnchors
// when a trust anchor a root-run flow authenticates against is writable
// outside root. It is a sentinel so callers and tests can name the anchor
// governance refusal apart from every other startup error, in the same style
// as ErrConfGovernance.
var errAnchorGovernance = errors.New("trust anchor writable outside root")

// ErrAnchorNotRegular names the refusal when an anchor path resolves to a
// non-regular file (a FIFO, device, socket, ...). It is a named error so
// startup and reload can fail fast with a distinct, greppable message instead
// of blocking on an open() of the wrong type.
var ErrAnchorNotRegular = errors.New("trust anchor is not a regular file")

// auditReadFailures records, per path, the failure the audited read itself
// hit — the error openAnchorFile returned — so a consumer whose map entry is
// absent can report the failure that actually happened instead of
// synthesising fs.ErrNotExist. The pre-fix audit dropped every ordinary
// failure (a permission error, an I/O error, a not-found open error) and the
// callers then reported "file does not exist" for every absent entry, losing
// both the cause and the path. Keyed by path; the mutex serialises the
// record, the read-back, and the clear. A record is overwritten
// on each failed audit and dropped on each successful audit, so a consumer
// reading right after its own audit call sees exactly that read's outcome —
// never a stale failure from an earlier audit of the same path.
var (
	auditReadFailuresMu sync.Mutex
	auditReadFailures   = make(map[string]error)
)

// recordAuditReadFailure records err as the audited-read failure for path.
// Every failure openAnchorFile returns is recorded BEFORE the audit's
// per-error branching decides whether to skip or refuse, so the recorded
// failure is the audited read's own error on every branch.
func recordAuditReadFailure(path string, err error) {
	auditReadFailuresMu.Lock()
	defer auditReadFailuresMu.Unlock()
	auditReadFailures[path] = err
}

// clearAuditReadFailure drops path's recorded failure: a path that audits
// successfully has no failure to report, and a stale record from an earlier
// failed audit must not survive into a later consumer's read-back.
func clearAuditReadFailure(path string) {
	auditReadFailuresMu.Lock()
	defer auditReadFailuresMu.Unlock()
	delete(auditReadFailures, path)
}

// AuditReadFailure returns the failure the audited read recorded for path, or
// nil when the path carries no recorded failure. Consumers of the audited
// bytes call it when their map entry is absent: the returned error is the
// audited read's own failure (a PathError naming the path), which they wrap
// and report instead of synthesising fs.ErrNotExist. A nil return means no
// failure was recorded for the path — a synthetic audit verdict that skipped
// without reading — and the consumer then falls back to fs.ErrNotExist,
// keeping the fail-closed posture.
func AuditReadFailure(path string) error {
	auditReadFailuresMu.Lock()
	defer auditReadFailuresMu.Unlock()
	return auditReadFailures[path]
}

// parentDirAudit refuses a world-writable parent directory at a point of
// use: a root-run flow authenticating against (or loading) a file it opened
// earlier is one link away from an attacker who can replace that file by
// renaming it away and dropping in their own. The check matches the
// existing path-vs-fd law — the file's bytes come from the fstat'd
// descriptor, but the parent is where a future re-open (reload, re-use) would
// resolve, so its writability is checked at the audit, not just at parse.
// Off root the check is a no-op, like every other verdict at this layer.
func parentDirAudit(path string, root bool) error {
	if !root {
		return nil
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("parent directory %s of %s: file metadata unavailable; refusing to assume it is safe", dir, path)
	}
	if !info.Mode().IsDir() {
		return fmt.Errorf("parent directory %s of %s is not a directory", dir, path)
	}
	gov, ok := governanceFromInfo(dir, info)
	if !ok {
		return fmt.Errorf("parent directory %s of %s: file metadata unavailable; refusing to assume it is safe", dir, path)
	}
	if gov.Loose {
		return fmt.Errorf("parent directory %s of %s is writable outside root", dir, path)
	}
	return nil
}

// AuditTrustAnchorsBytes is the byte-bound form of the trust-anchor audit:
// it reads each anchor from the descriptor it fstats and returns the bytes so
// the consumer parses exactly what was governed. A path that does not exist is
// skipped (its own reader reports the absence). Non-regular files are refused
// by name on both axes (a FIFO planted at the path is never read); on the
// privileged axis, metadata that cannot be inspected also refuses, fail-closed.
// Off root, the per-anchor verdict (loose/warn) is a no-op — a
// non-privileged process holds nothing extra to grant — but the bytes are
// always returned, so a consumer parses exactly what the audit saw. The
// returned map is keyed by path.
func AuditTrustAnchorsBytes(root bool, paths ...string) (warnings []string, audited map[string][]byte, refusal error) {
	audited = make(map[string][]byte, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		f, data, err := openAnchorFile(p)
		if err != nil {
			// Record the failure BEFORE the branching below decides whether
			// to skip or refuse: every absent entry a consumer sees is then
			// reported from the audited read's own error, never from a second,
			// unaudited observation of the path.
			recordAuditReadFailure(p, err)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, ErrAnchorNotRegular) {
				return nil, nil, fmt.Errorf("burrow: trust anchor %s: %w; refusing to assume it is safe (%w)", p, err, errAnchorGovernance)
			}
			if root {
				return nil, nil, fmt.Errorf("burrow: trust anchor %s: file metadata unavailable; refusing to assume it is safe (%w; %w)", p, errAnchorGovernance, err)
			}
			continue
		}
		if perr := parentDirAudit(p, root); perr != nil {
			return nil, nil, fmt.Errorf("burrow: trust anchor %s: %w (%w)", p, perr, errAnchorGovernance)
		}
		audited[p] = data
		// The read succeeded: drop any record from an earlier failed audit so
		// a consumer never sees a stale failure for a path that now audits clean.
		clearAuditReadFailure(p)
		if !root {
			continue
		}
		if f.Loose {
			return nil, nil, fmt.Errorf("burrow: trust anchor %s: mode %04o owned by uid %d, writable outside root; refusing to authenticate against it (%w)",
				f.Path, f.Mode, f.Owner, errAnchorGovernance)
		}
		if f.Mode&0o077 != 0 {
			warnings = append(warnings, fmt.Sprintf("burrow: trust anchor %s: mode %04o is looser than 0600", f.Path, f.Mode))
		}
	}
	return warnings, audited, nil
}

// auditTrustAnchors extends the governance ruling from the conf to the
// trust-anchor files the flow reads: the client key ring JSON and a pinned
// server key. Paths arrive from conf keys or from flags alike — the audit runs
// at the point of use on whatever path won, so neither path escapes it.
//
// The threat is the same one the conf ruling closes, one link over: a
// non-root writer of the ring a root daemon loads can have a key it chose
// authenticated at the next reload, and a non-root writer of a root client's
// pinned server key can have that client authenticate to an impostor. So a
// root-run flow REFUSES a loose anchor (group/other-writable, or owned by
// neither root nor the effective user) and a REFUSED run emits no warnings,
// matching the conf audit's shape; metadata that cannot be inspected also
// refuses, the established fail-closed precedent. An anchor that does not
// exist is skipped — its own reader reports the absence, exactly as the
// conf audit skips secrets it cannot stat. An anchor with any group or other
// bit above 0600 WARNS (it never passes silently): anchor content is public,
// so loose reads are advisory, loose writes are not. Off root the audit is a
// no-op: a non-privileged process grants nothing it does not already hold.
// Empty paths (flags not set) are skipped.
func auditTrustAnchors(root bool, paths ...string) (warnings []string, refusal error) {
	warnings, _, refusal = AuditTrustAnchorsBytes(root, paths...)
	return warnings, refusal
}

// openAnchorFile opens path once with O_NOFOLLOW|O_NONBLOCK, fstats the descriptor for
// the governance verdict, and reads its bytes from that same descriptor. The
// verdict therefore describes the exact bytes the flow would read: a pathname
// swap, chmod, or delete after the open cannot change what the audit saw
// (the pre-fix audit re-STATed the pathname and read the file separately, so
// a swapped inode could pass the check and be read uninspected). A failed
// open is an error like the legacy loader's; a failed fstat is an error too
// (the caller refuses). O_NONBLOCK and the S_ISREG fstat keep a FIFO planted
// at the path from wedging startup or reload on a blocking open and keep a
// non-regular file out of the governance verdict entirely. The bytes are read
// under maxAnchorBytes and returned to the caller, who parses exactly those.
func openAnchorFile(path string) (governanceFile, []byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|plat.NoFollow|plat.Nonblock, 0)
	if err != nil {
		return governanceFile{}, nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return governanceFile{}, nil, err
	}
	if !info.Mode().IsRegular() {
		return governanceFile{}, nil, fmt.Errorf("burrow: trust anchor %s is a non-regular file: %w", path, ErrAnchorNotRegular)
	}
	gov, ok := governanceFromInfo(path, info)
	if !ok {
		return governanceFile{}, nil, fmt.Errorf("governance: %s: unsupported file metadata", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxAnchorBytes)+1))
	if err != nil {
		return governanceFile{}, nil, err
	}
	return gov, data, nil
}

// AuditPrivateSeedsBytes is the byte-bound form of the private-seed audit:
// same contract as AuditTrustAnchorsBytes — non-regular files refused by name
// on both axes, missing files skipped, off-root verdicts a no-op — plus
// refusal of group/other-readable seeds on the privileged axis.
func AuditPrivateSeedsBytes(root bool, paths ...string) (warnings []string, audited map[string][]byte, refusal error) {
	audited = make(map[string][]byte, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		f, data, err := openAnchorFile(p)
		if err != nil {
			// Record the failure BEFORE the branching below decides whether
			// to skip or refuse, exactly as the trust-anchor loop does: every
			// absent entry a consumer sees is then reported from the audited
			// read's own error, never from a second, unaudited observation.
			recordAuditReadFailure(p, err)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, ErrAnchorNotRegular) {
				return nil, nil, fmt.Errorf("burrow: private seed %s: %w; refusing to use it (%w)", p, err, errAnchorGovernance)
			}
			if root {
				return nil, nil, fmt.Errorf("burrow: private seed %s: file metadata unavailable; refusing to assume it is safe (%w; %w)", p, errAnchorGovernance, err)
			}
			continue
		}
		if perr := parentDirAudit(p, root); perr != nil {
			return nil, nil, fmt.Errorf("burrow: private seed %s: %w (%w)", p, perr, errAnchorGovernance)
		}
		audited[p] = data
		// The read succeeded: drop any record from an earlier failed audit so
		// a consumer never sees a stale failure for a path that now audits clean.
		clearAuditReadFailure(p)
		if !root {
			continue
		}
		if f.Loose {
			return nil, nil, fmt.Errorf("burrow: private seed %s: mode %04o owned by uid %d, writable outside root; refusing to use it (%w)",
				f.Path, f.Mode, f.Owner, errAnchorGovernance)
		}
		if f.Leaky {
			return nil, nil, fmt.Errorf("burrow: private seed %s: mode %04o readable by group or other; refusing to use it (%w)",
				f.Path, f.Mode, errAnchorGovernance)
		}
	}
	return nil, audited, nil
}

// auditPrivateSeeds refuses a private seed — the server key file and the
// client identity file — that is group/other-readable or writable outside
// root. This is a distinct class from the public-anchor rule: anchor content
// is public, so a loose read is advisory, but a private seed is the key
// itself, so a loose read is a refusal. The refusal is terminal and carries
// errAnchorGovernance, the same sentinel the public-anchor refusal uses.
// Off root the audit is a no-op, exactly like the public-anchor audit.
func auditPrivateSeeds(root bool, paths ...string) (warnings []string, refusal error) {
	warnings, _, refusal = AuditPrivateSeedsBytes(root, paths...)
	return warnings, refusal
}

// TrustAnchorAudit is the call-site seam for auditTrustAnchors: every point
// that uses a PUBLIC anchor for authentication — the daemon key ring (startup
// and SIGHUP reload), a dial's pinned server key, a client's pinned server
// key — routes through it. Tests capture the audited paths (or install a
// synthetic refusal) through the seam; the root end-to-end refusal is pinned
// against the real function by BURROW_REQUIRE_ROOT.
var TrustAnchorAudit = auditTrustAnchors

// TrustAnchorAuditBytes is the byte-bound form of the trust-anchor seam.
var TrustAnchorAuditBytes = AuditTrustAnchorsBytes

// PrivateSeedAudit is the call-site seam for auditPrivateSeeds: every point
// that uses a PRIVATE seed — a daemon's server key file, a client's identity
// file — routes through it. The private-seed class refuses a group/other-
// readable seed (a loose read is a refusal, not a warning), distinct from the
// public-anchor warn rule. Tests capture the audited paths (or install a
// synthetic refusal) through the seam.
var PrivateSeedAudit = auditPrivateSeeds

// PrivateSeedAuditBytes is the byte-bound form of the private-seed seam.
var PrivateSeedAuditBytes = AuditPrivateSeedsBytes

// ConfGovernanceAudit is the call-site seam for AuditConfSnapshot: the up
// entry routes the conf's governance verdict through it, before any device,
// command, hook, or listener is touched. Tests capture the audit (or install
// a synthetic refusal) through the seam; off root the real audit is a no-op,
// so the seam is the only witness a root-free test has that the gate's refusal
// return actually aborts the up flow. The root end-to-end refusal is pinned
// against the real function by BURROW_REQUIRE_ROOT.
var ConfGovernanceAudit = AuditConfSnapshot

// lockedWriter serializes writes; mirrors the cmd-side daemon writer.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// RenderAuditWarnings prints governance warnings to stderr, serialized.
func RenderAuditWarnings(stderr io.Writer, warns []string) {
	lw := &lockedWriter{w: stderr}
	for _, w := range warns {
		_, _ = fmt.Fprintln(lw, w)
	}
}

// AuditAnchorsForRunBytes runs the trust-anchor audit for paths, renders the
// warnings to stderr, and returns the audited bytes keyed by path so the
// caller can parse exactly what was governed instead of reopening the path.
// The refusal is returned for the caller to propagate.
func AuditAnchorsForRunBytes(stderr io.Writer, paths ...string) (map[string][]byte, error) {
	warns, audited, refusal := TrustAnchorAuditBytes(os.Geteuid() == 0, paths...)
	if refusal != nil {
		return nil, refusal
	}
	RenderAuditWarnings(stderr, warns)
	return audited, nil
}

// AuditPrivateSeedsForRunBytes is the private-seed form of
// AuditAnchorsForRunBytes: same governance and warning rendering, plus the
// audited bytes keyed by path.
func AuditPrivateSeedsForRunBytes(stderr io.Writer, paths ...string) (map[string][]byte, error) {
	warns, audited, refusal := PrivateSeedAuditBytes(os.Geteuid() == 0, paths...)
	if refusal != nil {
		return nil, refusal
	}
	RenderAuditWarnings(stderr, warns)
	return audited, nil
}
