package conf

// conf.go holds the wg-quick-flavored INI conf parser for `burrow up`
// and `burrow down`: a hand-rolled lexer, the two typed conf structs
// (Client for a [Server] client, Server for a [Daemon] server), and
// the validation that reuses the flag structs and ValidateLifecycle while
// duplicating the small inline cobra-body rules (tun name charset, queue
// range, mtu) that the flag path also applies.
//
// Every parse/validation error is fatal and carries "<file>:<line>: <what>".
// The structs expose pointers to freshly built flag structs so the later
// start-serve/dial lane can drive the same serve/dial paths, plus the
// resolved address and allowed-IP set for the apply path.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// maxConfBytes caps a conf file's size. The lexer reads the whole file, so
// bound it so a pathological file cannot exhaust memory. 64 KiB covers every
// key in the conf tables many times over.
const maxConfBytes = 64 * 1024

// Tunnel holds the flags every subcommand shares. They are registered as
// persistent flags on the root command in cmd/burrow, so serve, dial, seed-source, and
// keygen all accept them.
type Tunnel struct {
	Policy       string
	SeedHex      string
	SeedFile     string
	Mtu          int
	Net          string
	ReadTimeout  time.Duration
	WriteTimeout time.Duration
	DialTimeout  time.Duration
	EvidenceFile string

	// Experimental allows the weaker otp/plain policies with authenticated
	// sessions (a daemon, or a dial carrying an identity).
	Experimental bool
	// AuthTimeout bounds the authenticated session's identity/KEM exchange.
	AuthTimeout time.Duration
	// AuthTimeoutSet records whether --auth-timeout was explicitly given. A
	// zero value on the flag path is honored as "disabled after the hello";
	// the conf path has no key for it and coerces unset (zero) to the flag
	// default at the point of use, so this state distinguishes the two.
	AuthTimeoutSet bool
	// PolicySet records whether --policy was explicitly given, which decides
	// whether v2 defaults to aesgcm or honors an explicit downgrade.
	PolicySet bool
	// MtuSet records whether --mtu was explicitly given (packet mode defaults
	// an unset --mtu to 1420 but rejects an explicit 0).
	MtuSet bool
	// Reconnect is the bounded-reconnect budget: how many consecutive
	// failed attempts an authenticated client may make before it exits 1
	// (0 = off, today's terminal-session behavior). ReconnectSet records
	// whether --reconnect was given at all, which is what the
	// authenticated-session rule and the flag-vs-conf reconciliation need: the
	// value 0 is both the default and a meaningful explicit "off".
	Reconnect    int
	ReconnectSet bool
	// QKD is the [Tunnel] QKD session-key surface (the owner's ruling of
	// 2026-12-09): where the session key comes from, the credential each
	// source names, the failure answer, and the two bounded interaction
	// knobs. The conf parsers fill it; the flag path (--qkd-file on dial,
	// --qkd-api/--qkd-channel on serve) writes the same fields so one shape
	// carries both paths.
	QKD QKD
	// DataPlane names the [Tunnel] data-plane mode for daemon sessions (the
	// owner's ruling of 2026-12-13): userspace (the default — DATA frames
	// ride the sealed session) or esp (the kernel ESP data plane). stdio
	// sessions do not read it. The conf parsers fill it; there is no flag
	// for it.
	DataPlane string
	// ESPOuterMTU optionally overrides the outer path MTU the ESP budget is
	// computed from (the owner's ruling of 2026-12-15). When set, the local
	// budget uses this value instead of the live route lookup to the outer
	// peer; when unset, the budget comes from the kernel FIB route at real
	// session open. ESPOuterMTUSet records whether it was given (conf or
	// flag), so an explicit value is distinguishable from the unset default.
	ESPOuterMTU    int
	ESPOuterMTUSet bool
}

// QKD holds the [Tunnel] QKD session-key surface, per the owner's ruling of
// 2026-12-09. Source selects where the session key comes from: off (the
// default — a session derives without a QKD key), file (the connecting side
// reads its key material from a credential file), api (the listening side
// fetches a keyed ID from a KME endpoint), channel (the listening side reads
// the key from a channel). The credential keys are role-gated: file is a
// connecting-side source, api and channel listening-side sources, so each
// parser refuses the other's credentials rather than accept a knob it would
// ignore. FailMode names the failure answer: fail-closed (the default — the
// session refuses) or degrade (explicit, the only opt-out). PollInterval and
// FetchDeadline bound the QKD interaction around the seed-layer defaults. The
// *Set fields record what was explicitly given, so a later consumer can tell
// an explicit degrade from the default posture and a conf value from a flag.
type QKD struct {
	Source        string
	File          string
	API           string
	Channel       string
	FailMode      string
	PollInterval  time.Duration
	FetchDeadline time.Duration

	SourceSet   bool
	FileSet     bool
	APISet      bool
	ChannelSet  bool
	FailModeSet bool
	PollSet     bool
	DeadlineSet bool
}

// Auth holds the authenticated-session identity flags.
type Auth struct {
	ClientKeyFile string
	ClientID      string
	IdentityFile  string
	// ServerKeyFile is the daemon's server identity seed path (--server-key-file,
	// required with --daemon).
	ServerKeyFile string
	// ServerKey is the dial side's pinned server identity public key path
	// (--server-key, required for an authenticated dial unless
	// --insecure-unpinned is set). The file holds the legacy 32-byte Ed25519
	// element pin: the client checks the presented identity's Ed25519 half
	// against it, so the identity presentation stays on the wire.
	ServerKey string
	// Pin is the path of a v2 pin file ([Server] Pin, client conf only):
	// multi-entry text where each line carries a full 2,624-byte server
	// identity bundle with its fingerprint and an optional expiry. A client
	// holding exactly one live entry verifies against the whole bundle and
	// asks the server to omit the presentation; several live entries keep
	// the presentation on and match against any entry.
	Pin string
	// TrustedFingerprints is the inline [Server] TrustedFingerprints list:
	// 96-lowercase-hex SHA-384 fingerprints of server identity bundles. The
	// client holds no bundle bytes, so the presentation must arrive and its
	// fingerprint must equal one of these.
	TrustedFingerprints []string
	// InsecureUnpinned opts an authenticated dial out of the pin requirement
	// (--insecure-unpinned on the flag path, [Server] InsecureUnpinned on the
	// conf path). Without it, an authenticated dial with no pin source is
	// refused; with it the dial runs unpinned exactly as it did before the
	// pin was required. It cannot be combined with a pin source.
	InsecureUnpinned bool
	// Suite is the key-agreement suite an authenticated dial asks the server
	// to run ([Server] Suite, --suite): "ml-kem" or "" for the ML-KEM-1024
	// default, "hybrid" to add the X25519 component. "" is the zero value so
	// an unset key leaves the wire default (suite 0x01) untouched; it is not
	// a value the conf itself may carry. A hybrid ask on a FIPS-only build
	// refuses at start-up, not per connection.
	Suite string
	// AllowedSuites is the daemon-side admission list ([Daemon] AllowedSuites,
	// --allow-suite): suite names the daemon accepts beyond ML-KEM-1024, which
	// is always admitted. Duplicates are collapsed and order is preserved, so
	// the parsed list reads as the operator wrote it.
	AllowedSuites []string
	// MinimumSecurity is the weakest suite the daemon accepts ([Daemon]
	// MinimumSecurity, --minimum-security): "" (unset, any admitted suite),
	// "ml-kem" or "hybrid". It is the operator's answer to "this estate runs
	// hybrid or nothing", enforced at admission before any key work.
	MinimumSecurity string
}

// Endpoint holds the flags that say where a tunnel side listens or
// connects.
type Endpoint struct {
	Addr  string
	Ports string
	Host  string
}

// Daemon holds the serve flags that only apply to daemon mode. Without
// --daemon the serve command stays one-shot, so these flags are inert.
type Daemon struct {
	Daemon          bool
	MaxClients      int
	ShutdownTimeout time.Duration
	// StatusSocket is the path of the Unix status control socket ("" = no
	// socket). It is a daemon-mode flag: without --daemon the serve command
	// refuses it rather than accepting an inert flag.
	StatusSocket string
	// ClientToClient, when true, forwards peer-addressed packets straight to
	// the destination client's queue instead of writing them to the server
	// TUN (the off path, so netfilter/routing decides). It is a
	// server-side knob (the daemon serves many clients; a one-shot serve has
	// no second peer to reach), so the flag is refused without --daemon and
	// the conf key is a [Daemon]-only key. Default false per the 2026-12
	// review ruling on client isolation.
	ClientToClient bool
	// ClientToClientSet reports whether the [Daemon] conf carried the
	// key at all, mirroring the Set state of the other conf-driven knobs.
	ClientToClientSet bool
	// RevocationEnforce selects when a live session loses an identity the
	// reloaded ring no longer accepts ([Daemon].RevocationEnforce): "load"
	// (the default) acts at the reload itself, "next-rekey" defers to the
	// session's next rekey. New authentications are refused under both. The
	// loader refuses any other value at the line that carried it; the empty
	// string is the unset state and behaves as "load".
	RevocationEnforce string
	// ExpiryWarn is how far ahead of a key's refusal instant the daemon warns
	// that the key is about to stop working ([Daemon].ExpiryWarn, default 30
	// days). It is a warning only — it fails nothing. The runner's own rule
	// applies to the value: zero selects the default, negative switches the
	// warning off.
	ExpiryWarn time.Duration
}

// Tun holds the packet-plane flags of serve and dial.
type Tun struct {
	Name     string
	Queue    int
	UpCmd    string
	DownCmd  string
	QueueSet bool
}

// Lifecycle carries the five authenticated-session-only lifecycle flags of
// one side plus the Changed state of each. The rekey and rekey-max defaults are
// non-zero, so the "lifecycle flags require authenticated sessions" rule cannot
// test the values: it needs the explicit-set state captured in the RunE
// closures.
type Lifecycle struct {
	// dial side.
	Rekey        time.Duration
	RekeySet     bool
	Keepalive    time.Duration
	KeepaliveSet bool
	DeadTimeout  time.Duration
	DeadSet      bool

	// serve --daemon side.
	RekeyMax    time.Duration
	RekeyMaxSet bool
	IdleTimeout time.Duration
	IdleSet     bool
}

// anySet reports whether any lifecycle flag was given explicitly.
func (lf *Lifecycle) anySet() bool {
	return lf.RekeySet || lf.KeepaliveSet || lf.DeadSet || lf.RekeyMaxSet || lf.IdleSet
}

// TunNameRE matches a legal interface name: 1..15 bytes of [a-zA-Z0-9._-].
var TunNameRE = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// identityFingerprintRE matches a server identity fingerprint as the pin file
// and TrustedFingerprints carry it: SHA-384 hex, 96 lowercase characters.
var identityFingerprintRE = regexp.MustCompile(`^[0-9a-f]{96}$`)

// ReconnectBudgetMax is the largest --reconnect / [Tunnel] Reconnect value.
// Anything larger is a typo, not a policy.
const ReconnectBudgetMax = 1000

// QKD knob defaults and bounds, per the owner's ruling of 2026-12-09: the poll
// interval and the fetch deadline start at the seed-layer session-QKD defaults
// (pkg/seedlayer/sessionqkd.go ships the same literals) and the conf bounds
// them around those defaults — zero, negative, and absurd values are refused by
// name, exact defaults pass. A negative value never reaches the bound check:
// getDuration refuses it first with the shared non-negative text.
const (
	DefaultQKDPollInterval  = 250 * time.Millisecond
	DefaultQKDFetchDeadline = 2 * time.Second
	QKDPollIntervalMin      = time.Millisecond
	QKDPollIntervalMax      = 30 * time.Second
	QKDFetchDeadlineMin     = time.Millisecond
	QKDFetchDeadlineMax     = 30 * time.Second
)

// QKDSource* and QKDFailMode* name the ruled [Tunnel] vocabulary (the owner's
// ruling of 2026-12-09): QKDSource selects where the session key comes from —
// off is the default (QKD mode is opt-in), file/api/channel are the three
// sources; QKDFailMode names the failure answer — fail-closed is the default,
// degrade is the explicit opt-out. Values outside the sets are refused by name
// at the line that carried them.
const (
	QKDSourceOff     = "off"
	QKDSourceFile    = "file"
	QKDSourceAPI     = "api"
	QKDSourceChannel = "channel"
	QKDFailClosed    = "fail-closed"
	QKDFailDegrade   = "degrade"
)

// DataPlane* names the ruled [Tunnel] data-plane vocabulary (the owner's
// ruling of 2026-12-13): DataPlane selects how DATA flows in a daemon
// session — userspace is the default (DATA frames ride the sealed session),
// esp moves DATA forwarding into the kernel's ESP data plane after the
// session establishes. stdio sessions do not read the key. Values outside
// the set are refused by name at the line that carried them, like QKDSource.
const (
	DataPlaneUserspace = "userspace"
	DataPlaneESP       = "esp"
)

// Default packets MTU is the --mtu applied in packet mode when the flag is unset.
const DefaultPacketMTU = 1420

// Flag defaults. The dead timeout derives 3x the effective keepalive interval
// when it is unset, so only the keepalive default is a literal here.
const (
	DefaultRekey     = time.Hour
	DefaultKeepalive = 30 * time.Second
	DefaultRekeyMax  = time.Hour
)

// --- INI lexer-lite ---------------------------------------------------------

// iniKey is one parsed "Key = value" line. value is verbatim to end of line
// with surrounding whitespace trimmed; the key is matched case-insensitively.
type iniKey struct {
	Key   string
	Value string
	Line  int
}

// ValidPolicyName reports whether name is an authorized policy value. Unknown
// values are rejected at load time, not silently accepted — a typo like
// "aesgmc" or a case variant like "AESGCM" would otherwise load as a policy
// name the daemon cannot honor. Mutation: drop this call and the tests redden.
func ValidPolicyName(name string) bool {
	switch name {
	case "plain", "otp", "aesgcm":
		return true
	}
	return false
}

// checkPolicyValid validates a [Server]/[Daemon] Policy key. pk.Line is the
// source line the key was declared on. Returns a conf-error if the value is
// outside plain|otp|aesgcm.
func checkPolicyValid(path string, pk iniKey, section string) error {
	if !ValidPolicyName(pk.Value) {
		return fmt.Errorf("conf: %s:%d: [%s].Policy %q is not one of plain|otp|aesgcm", path, pk.Line, section, pk.Value)
	}
	return nil
}

// The suite vocabulary the conf and the CLI flags share: ml-kem is the
// ML-KEM-1024-only suite every build runs, hybrid adds the combined key
// agreement. Both spellings are lowercase and exact; anything else is
// refused at parse time so a typo never reaches a session.
const (
	SuiteMLKem  = "ml-kem"
	SuiteHybrid = "hybrid"
)

// ValidSuiteName reports whether name is one of the suite vocabulary's values.
// Exported so the CLI flag validation speaks the same vocabulary the conf
// does, rather than re-spelling the pair in cmd/burrow.
func ValidSuiteName(name string) bool {
	switch name {
	case SuiteMLKem, SuiteHybrid:
		return true
	}
	return false
}

// SuiteID maps a suite name to its wire suite byte: "" means unset and yields
// 0 (the auth default of 0x01), ml-kem yields 0x01, hybrid yields 0x02.
// Anything outside the vocabulary is refused, naming the value and the allowed
// spellings.
func SuiteID(name string) (byte, error) {
	switch name {
	case "":
		return 0, nil
	case SuiteMLKem:
		return 0x01, nil
	case SuiteHybrid:
		return 0x02, nil
	default:
		return 0, fmt.Errorf("burrow: suite %q is not one of ml-kem|hybrid", name)
	}
}

// AllowedSuiteIDs maps a list of suite names to the daemon's allowlist bytes.
// Duplicates drop while the order holds, so a conf listing the same suite
// twice reads once and the first entry stays first in the refusal order. A 0
// (the unset name) is skipped: 0x01 is always admitted, so listing ml-kem adds
// nothing and is never required.
func AllowedSuiteIDs(names []string) ([]byte, error) {
	ids := make([]byte, 0, len(names))
	seen := make(map[byte]bool, len(names))
	for _, name := range names {
		id, err := SuiteID(name)
		if err != nil {
			return nil, err
		}
		if id == 0 || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, nil
}

// IniSection is one [Section] header with its ordered keys.
type IniSection struct {
	Name  string
	Line  int
	Keys  []iniKey
	byKey map[string]int // lowercased key -> index into Keys
}

// confSections indexes parsed sections by name while preserving input order so
// unknown-section errors can report the header line.
type confSections struct {
	order  []*IniSection
	byName map[string]*IniSection
}

func newConfSections(sections []*IniSection) *confSections {
	m := make(map[string]*IniSection, len(sections))
	order := make([]*IniSection, 0, len(sections))
	for _, s := range sections {
		lname := strings.ToLower(s.Name)
		if _, seen := m[lname]; !seen {
			order = append(order, s)
		}
		m[lname] = s
	}
	return &confSections{order: order, byName: m}
}

// get returns the section by name, matched case-insensitively. The conf format
// pins keys as case-insensitive and leaves sections unspecified; we extend the same
// case-insensitivity to section names (operator-friendly, and wg-quick itself is
// case-insensitive for section headers).
func (c *confSections) get(name string) (*IniSection, bool) {
	s, ok := c.byName[strings.ToLower(name)]
	return s, ok
}

// get returns the key (case-insensitive) from a section, or ok=false.
func (s *IniSection) get(key string) (iniKey, bool) {
	idx, ok := s.byKey[strings.ToLower(key)]
	if !ok {
		return iniKey{}, false
	}
	return s.Keys[idx], true
}

// ParseINI reads and lexes a conf file into ordered sections. It performs the
// structural checks: size cap, [Section] headers, "Key = value" lines, duplicate
// sections, and duplicate keys within a section. Unknown keys, missing required
// keys, and bad value types are checked by the callers.
//
// This is the pathname-based entry used by the non-privileged flows (`down`
// and the exported loaders). The privileged up/serve flow reads through
// OpenConfSnapshot instead, which lexes the bytes of one open descriptor so
// the governance verdict and the parsed bytes cannot name different files.
func ParseINI(path string) ([]*IniSection, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("conf: %s: read: %w", path, err)
	}
	if info.Size() > int64(maxConfBytes) {
		return nil, fmt.Errorf("conf: %s: conf file too large (%d bytes, max %d)",
			path, info.Size(), maxConfBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("conf: %s: read: %w", path, err)
	}
	return parseINIFromBytes(path, data)
}

// parseINIFromBytes lexes conf bytes already read from path. The caller owns
// the size bound (maxConfBytes); the lexer itself allocates in proportion to
// len(data).
func parseINIFromBytes(path string, data []byte) ([]*IniSection, error) {
	var sections []*IniSection
	cur := (func() *IniSection { return nil })()
	byName := map[string]*IniSection{}

	// lineNum is the honest 1-based line counter. It must NOT be derived from the
	// byte offset i: a multi-line file's later lines start at byte offsets well
	// past their line numbers, so "i+1" would report byte 44 as "line 45".
	lineNum := 0
	for i := 0; i < len(data); i++ {
		// Find the end of the next line (split on '\n', tolerate CRLF).
		j := i
		for j < len(data) && data[j] != '\n' {
			j++
		}
		lineNum++
		line := lineNum
		raw := string(data[i:j])
		// CRLF tolerance: drop a trailing '\r'.
		raw = strings.TrimSuffix(raw, "\r")
		i = j
		// The for loop's i++ then advances past the consumed '\n' (at index j)
		// to the first byte of the next line; the last line (no trailing '\n')
		// has j == len(data), so i becomes len(data)+1 and the loop ends.

		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue // blank line
		}
		if trimmed[0] == '#' || trimmed[0] == ';' {
			continue // full-line comment; values keep their own '#'
		}
		if strings.HasPrefix(trimmed, "[") {
			if !strings.HasSuffix(trimmed, "]") {
				return nil, fmt.Errorf("conf: %s:%d: section header must end with ']': %q",
					path, line, trimmed)
			}
			name := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			sec := &IniSection{Name: name, Line: line, byKey: map[string]int{}}
			sections = append(sections, sec)
			cur = sec
			lname := strings.ToLower(name)
			if _, ok := byName[lname]; ok {
				return nil, fmt.Errorf("conf: %s:%d: duplicate section [%s]", path, line, name)
			}
			byName[lname] = sec
			continue
		}
		// "Key = value": split on the first '='.
		eq := strings.IndexByte(trimmed, '=')
		if eq < 0 {
			return nil, fmt.Errorf("conf: %s:%d: expected \"Key = value\": %q", path, line, trimmed)
		}
		key := strings.TrimSpace(trimmed[:eq])
		value := strings.TrimSpace(trimmed[eq+1:])
		if key == "" {
			return nil, fmt.Errorf("conf: %s:%d: empty key", path, line)
		}
		if cur == nil {
			return nil, fmt.Errorf("conf: %s:%d: key before any [Section]", path, line)
		}
		if _, ok := cur.byKey[strings.ToLower(key)]; ok {
			return nil, fmt.Errorf("conf: %s:%d: duplicate key %s in [%s]", path, line, key, cur.Name)
		}
		idx := len(cur.Keys)
		cur.byKey[strings.ToLower(key)] = idx
		cur.Keys = append(cur.Keys, iniKey{Key: key, Value: value, Line: line})
	}

	return sections, nil
}

// checkKeys reports the first key in section that is not in the known set. Keys
// are matched case-insensitively, exactly like IniSection.get, so a conf may
// write "endpoint" or "ENDPOINT" and still match the "Endpoint" key.
//
// An unknown key is fatal — burrow never ignores a key it cannot read — but a
// refusal that is one typo away from working says so: when the unknown key
// closely matches a real key of the same section, or is a key an older build
// accepted and this one removed, the error names the candidate. The strictness
// is unchanged; only the message grows a pointer at the fix.
func checkKeys(path string, section *IniSection, known map[string]bool, sectionName string) error {
	for _, k := range section.Keys {
		low := strings.ToLower(k.Key)
		if _, ok := known[low]; !ok {
			hint := ""
			if note := retiredKeyNote(sectionName, low); note != "" {
				hint = " (" + note + ")"
			} else if cand := closestKey(low, known); cand != "" {
				hint = fmt.Sprintf(" (did you mean %q?)", cand)
			}
			return fmt.Errorf("conf: %s:%d: unknown key %s in [%s]%s", path, k.Line, k.Key, sectionName, hint)
		}
	}
	return nil
}

// retiredKeys are keys older builds accepted and this one removed, keyed by
// lowercased "[section]/key". They must NOT appear in the live known sets: a
// retired key stays fatal, the note only tells the operator why a key they
// wrote from older docs no longer exists.
var retiredKeys = map[string]string{
	"daemon/handshake": "retired: the handshake flag and this key were removed when the authenticated v2 handshake became the only one; delete the key",
	"daemon/legacyv2":  "retired: the LegacyV2 handshake window was removed when the post-quantum v4 handshake became the only one; delete the key",
	// QKDKeyMaxBytes came from older QKD docs and never bound here: the ETSI
	// adapter hard-caps a key at 32 bytes, so a 64 KiB cap is unreachable
	// fiction. The owner's ruling of 2026-12-09 dropped it permanently; it
	// stays fatal by name rather than join the live key set.
	"tunnel/qkdkeymaxbytes": "retired: QKDKeyMaxBytes was fiction from older QKD docs — this adapter hard-caps a key at 32 bytes, so no cap knob can ever bind; delete the key",
}

func retiredKeyNote(sectionName, key string) string {
	return retiredKeys[strings.ToLower(sectionName)+"/"+key]
}

// closestKey returns the known key nearest to key within a strict typo bound,
// or "" when nothing is close enough to claim. The bound scales with length —
// at most one edit for keys up to 4 characters, two from 5 on — so unrelated
// short keys never get a misleading suggestion. Ties break alphabetically, so
// the hint is deterministic.
func closestKey(key string, known map[string]bool) string {
	bound := 2
	if len(key) <= 4 {
		bound = 1
	}
	best, bestD := "", bound+1
	for k := range known {
		// The bound is the clamp: anything at or beyond it comes back as
		// bound+1 and never wins. Ties within the bound break
		// alphabetically, so map order cannot change the suggestion.
		d := editDistance(key, k, bound+1)
		if d < bestD || (d == bestD && best != "" && k < best) {
			best, bestD = k, d
		}
	}
	if bestD <= bound {
		return best
	}
	return ""
}

// editDistance is a Levenshtein distance with early exit: results at or above
// limit come back as limit, because callers only compare against a bound.
func editDistance(a, b string, limit int) int {
	if limit < 1 {
		return limit
	}
	la, lb := len(a), len(b)
	if abs(la-lb) >= limit {
		return limit
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		rowMin := cur[0]
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			m := prev[j] + 1 // deletion
			if cur[j-1]+1 < m {
				m = cur[j-1] + 1 // insertion
			}
			if prev[j-1]+cost < m {
				m = prev[j-1] + cost // substitution (and transposition via two subs)
			}
			cur[j] = m
			if m < rowMin {
				rowMin = m
			}
		}
		if rowMin >= limit {
			return limit
		}
		prev, cur = cur, prev
	}
	if prev[lb] >= limit {
		return limit
	}
	return prev[lb]
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// --- value parsers ----------------------------------------------------------

// parseBareIPv4 mirrors auth.parseTunIP: a canonical, non-IPv6-mapped IPv4.
// The client Address is a bare IPv4 that must equal the server-assigned IP.
func parseBareIPv4(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a valid IPv4 address", s)
	}
	a4 := a.Unmap()
	if !a4.Is4() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv4 address", s)
	}
	if a4.String() != s {
		return netip.Addr{}, fmt.Errorf("%q is not in canonical dotted-quad form", s)
	}
	return a4, nil
}

// parseCIDR parses a strict IPv4 CIDR prefix: canonical form with the host
// bits (below the prefix length) zero. netip.ParsePrefix allows host bits to
// be set, so the masked comparison enforces strictness. The 0..32 range is the
// IPv4 prefix-length range ParsePrefix enforces for IPv4 addresses.
func parseCIDR(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR prefix", s)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv4 CIDR prefix", s)
	}
	if p.Addr() != p.Masked().Addr() {
		return netip.Prefix{}, fmt.Errorf("%q has non-zero host bits for its prefix length", s)
	}
	return p, nil
}

// parseDeviceAddress parses the server Interface.Address CIDR. Unlike parseCIDR
// (used for AllowedIPs route entries), a device address legitimately carries a
// non-zero host part: 10.77.0.1/24 is the server's own device address on the
// 10.77.0.0/24 network, and wg-quick accepts it. The full address feeds `ip addr
// add` while the prefix feeds the netinfo record, so both are kept verbatim. Only
// a malformed prefix, a non-IPv4 address, or a prefix length outside 0..32 (which
// netip.ParsePrefix rejects for IPv4) is fatal.
func parseDeviceAddress(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR prefix", s)
	}
	if !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv4 CIDR prefix", s)
	}
	return p, nil
}

// parseAllowedIPs parses a comma-separated list of strict IPv4 CIDRs, preserving
// order. An empty list is valid (means "no explicit routes").
func parseAllowedIPs(value string) ([]netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty entry in AllowedIPs list")
		}
		cidr, err := parseCIDR(part)
		if err != nil {
			return nil, err
		}
		out = append(out, cidr)
	}
	return out, nil
}

// parseBareIPv6 mirrors parseBareIPv4 for the client Interface.Address6: a
// canonical, true IPv6. A plain IPv4 and the IPv4-mapped form (::ffff:x.x.x.x,
// which netip reports as Is6) are both rejected, and the text must be in netip's
// canonical form. The client Address6, when set, must equal the server-assigned
// tun6_ip — same equality rule as the v4 Address.
func parseBareIPv6(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%q is not a valid IPv6 address", s)
	}
	if !a.Is6() || a.Is4In6() {
		return netip.Addr{}, fmt.Errorf("%q is not an IPv6 address", s)
	}
	if a.String() != s {
		return netip.Addr{}, fmt.Errorf("%q is not in canonical form", s)
	}
	return a, nil
}

// parseCIDR6 mirrors parseCIDR for an AllowedIPs6 route entry: a strict IPv6
// CIDR in canonical form with the host bits (below the prefix length) zero.
// ::/0 is a valid entry (the v6 default route). A plain IPv4 prefix or the
// IPv4-mapped form is rejected.
func parseCIDR6(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR prefix", s)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv6 CIDR prefix", s)
	}
	if p.Addr() != p.Masked().Addr() {
		return netip.Prefix{}, fmt.Errorf("%q has non-zero host bits for its prefix length", s)
	}
	return p, nil
}

// parseAllowedIPv6s mirrors parseAllowedIPs for AllowedIPs6: a comma-separated
// list of strict IPv6 CIDRs, order preserved, an empty list meaning "no explicit
// v6 routes".
func parseAllowedIPv6s(value string) ([]netip.Prefix, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	parts := strings.Split(value, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("empty entry in AllowedIPs6 list")
		}
		cidr, err := parseCIDR6(part)
		if err != nil {
			return nil, err
		}
		out = append(out, cidr)
	}
	return out, nil
}

// parseDeviceAddress6 mirrors parseDeviceAddress for the server Interface.Address6:
// a strict-prefix parse that still ACCEPTS a non-zero host part (wg-quick device
// semantics: fd00::1/64 is the server's own address on fd00::/64). The full
// prefix feeds `ip addr add` while the prefix length feeds the netinfo record's
// prefix6, so both are kept verbatim. Only a malformed prefix, a non-IPv6
// address, or a non-IPv6 (plain IPv4 or IPv4-mapped) prefix is fatal.
func parseDeviceAddress6(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR prefix", s)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is not an IPv6 CIDR prefix", s)
	}
	return p, nil
}

// getDuration parses one optional duration key. It returns the value, its
// source line, whether the key was present, and a parse error (without the
// file:line prefix, which the caller adds).
//
// Negative durations are refused: every duration reachable
// from a conf key has a flag equivalent whose validator rejects negatives
// ("timeouts must be non-negative", "--shutdown-timeout must be
// non-negative", the lifecycle durations), but time.ParseDuration accepts
// them, so the conf path used to accept what the flag path refuses — a
// negative WriteTimeout disabled the write deadline it configured, and a
// negative ShutdownTimeout put the drain deadline in the past. Validating
// here keeps every conf duration at flag-path parity.
func getDuration(section *IniSection, key string) (time.Duration, int, bool, error) {
	k, ok := section.get(key)
	if !ok {
		return 0, 0, false, nil
	}
	d, err := time.ParseDuration(k.Value)
	if err != nil {
		return 0, k.Line, true, fmt.Errorf("%q: %w", k.Value, err)
	}
	if d < 0 {
		return 0, k.Line, true, fmt.Errorf("must be non-negative, got %s", d)
	}
	return d, k.Line, true, nil
}

// --- typed conf structs -----------------------------------------------------

// Client is a parsed+validated client (dial) conf. It holds pointers to
// freshly built flag structs so up.go can reuse the serve/dial paths, plus the
// resolved address and allowed-IP set for the apply path.
type Client struct {
	// Path is the conf the record was loaded from; the up path's policy-down
	// refusal names it.
	Path     string
	Shared   *Tunnel
	Auth     *Auth
	Endpoint *Endpoint
	Life     *Lifecycle
	Tun      *Tun

	// ExplicitPolicy reports whether [Server].Policy was set, so the caller can
	// warn on an explicit otp/plain downgrade.
	ExplicitPolicy bool
	Address        netip.Addr // [Interface].Address (zero if absent)
	AddressSet     bool
	AllowedIPs     []netip.Prefix // [Interface].AllowedIPs (nil if absent)
	// The v6 surface. Address6 (optional bare canonical IPv6) must
	// equal the server-assigned tun6_ip when set; AllowedIPs6 (optional CSV of
	// strict IPv6 CIDRs, order preserved) is the v6 route set. Absent v6 keys
	// reproduce the v4-only behavior exactly.
	Address6    netip.Addr // [Interface].Address6 (zero if absent)
	Address6Set bool
	AllowedIPs6 []netip.Prefix // [Interface].AllowedIPs6 (nil if absent)
}

// Server is a parsed+validated server (serve) conf.
type Server struct {
	// Path is the conf the record was loaded from; the up path's policy-down
	// refusal names it.
	Path     string
	Shared   *Tunnel
	Auth     *Auth
	Endpoint *Endpoint
	Life     *Lifecycle
	Tun      *Tun
	Daemon   *Daemon

	ExplicitPolicy bool
	Address        netip.Prefix // [Interface].Address (CIDR)
	Mtu            int          // [Interface].MTU (default 1420)
	// Address6 is the optional v6 device address the daemon applies to its TUN
	// and whose prefix every session's record carries as prefix6. Zero prefix
	// and Address6Set=false when the key is absent (v4-only daemon).
	Address6    netip.Prefix
	Address6Set bool
}

// Known key sets for each section, keyed by lowercased key name so checkKeys can
// match case-insensitively. A client (dial) and a server (serve) have different
// [Interface] key sets: a client has AllowedIPs (its route set) but no MTU (the
// device MTU is the server-assigned MTU), while a server owns its device MTU but
// has no AllowedIPs. The [Daemon] set holds only true Daemon keys; Tun/Address/
// MTU live in [Interface] on a server.
var (
	ifaceKeys = map[string]bool{
		"tun": true, "address": true, "allowedips": true, "upcmd": true, "downcmd": true,
		"address6": true, "allowedips6": true,
	}
	serverIfaceKeys = map[string]bool{
		"tun": true, "address": true, "mtu": true, "upcmd": true, "downcmd": true,
		"address6": true,
	}
	serverKeys = map[string]bool{
		"endpoint": true, "ports": true, "host": true, "policy": true,
		"clientid": true, "identityfile": true, "serverkey": true,
		"pin": true, "trustedfingerprints": true, "insecureunpinned": true,
		"suite": true,
		"rekey": true, "keepalive": true, "deadtimeout": true,
	}
	daemonKeys = map[string]bool{
		"listen": true, "ports": true, "host": true, "policy": true,
		"clientkeyfile": true, "serverkeyfile": true, "tunqueue": true, "maxclients": true,
		"shutdowntimeout": true, "rekeymax": true, "idletimeout": true, "statussocket": true,
		"client_to_client": true, "allowedsuites": true, "minimumsecurity": true,
	}
	// tunnelKeys is the shared [Tunnel] section key set: transport knobs
	// that are identical on a client (dial) and a server (serve) conf. It holds
	// WriteTimeout — the per-frame write deadline that --write-timeout
	// already sets on the flag path, now reachable from conf — and Reconnect,
	// the client-side reconnect budget --reconnect feeds. DataPlane is the
	// data-plane mode for daemon sessions (the owner's ruling of
	// 2026-12-13): userspace or esp, userspace by default. The QKD keys are
	// the session-key surface (the owner's ruling of 2026-12-09): source
	// selection, the per-source credential keys, the failure answer, and the
	// two bounded interaction knobs. QKDKeyMaxBytes is NOT in this set — it is
	// retired (see retiredKeys) and stays fatal by name.
	tunnelKeys = map[string]bool{
		"writetimeout": true,
		"reconnect":    true,
		"experimental": true,
		"dataplane":    true,
		// esp_outer_mtu optionally overrides the outer path MTU the ESP budget
		// is computed from (the owner's ruling of 2026-12-15). Validated
		// 68..65535 at parse time with a named error.
		"esp_outer_mtu":    true,
		"qkdsource":        true,
		"qkdfile":          true,
		"qkdapi":           true,
		"qkdchannel":       true,
		"qkdfailmode":      true,
		"qkdpollinterval":  true,
		"qkdfetchdeadline": true,
	}
)

// applyTunnelSection parses the optional shared [Tunnel] section into shared.
// It is absent in most confs, in which case WriteTimeout keeps its flag
// default of 0 (disabled). When present, the unknown-key machine applies as to
// any other section and WriteTimeout is parsed as a duration, the same value
// --write-timeout feeds. The default stays 0: a bounded Close removes the
// hang regardless, so a finite write deadline remains an explicit operator
// choice, not a silent policy change.
//
// Reconnect is parsed as an integer in 0..ReconnectBudgetMax, the
// same bound and the same default (0 = off) --reconnect carries. It is a client
// key: ServerConfFromSections refuses it on a [Daemon] conf rather than accept
// a knob the listening side would ignore.
//
// DataPlane names the data-plane mode for daemon sessions (the owner's ruling
// of 2026-12-13): userspace by default, esp from the ruled set. An out-of-set
// value refuses by name at the line that carried it, like QKDSource. stdio
// sessions do not read it, so there is no role gating here.
//
// The QKD session-key surface (the owner's ruling of 2026-12-09) is parsed by
// applyQKDSection: source selection, the per-source credential keys, the
// failure answer, and the two bounded interaction knobs, with coherence and
// boundary refusals. Role gating for the source values lives in the parsers'
// tails, like Reconnect.
func applyTunnelSection(path string, cs *confSections, shared *Tunnel) error {
	tun, ok := cs.get("Tunnel")
	if !ok {
		// The QKD defaults apply whether or not [Tunnel] is present: the mode
		// stays off, the failure answer stays fail-closed, and the bounded knobs
		// stay at the session-path defaults. DataPlane stays userspace, the
		// default data-plane mode (the owner's ruling of 2026-12-13). The other
		// [Tunnel] keys keep their flag defaults (WriteTimeout 0, Reconnect 0,
		// Experimental false), which are the struct's zero values, so nothing
		// else needs setting here.
		applyQKDDefaults(&shared.QKD)
		shared.DataPlane = DataPlaneUserspace
		return nil
	}
	if err := checkKeys(path, tun, tunnelKeys, "Tunnel"); err != nil {
		return err
	}
	tunSec := sectionReader{path: path, sec: tun, name: "Tunnel"}
	// WriteTimeout keeps its flag default of 0 (disabled): a bounded Close
	// removes the hang regardless, so a finite write deadline stays an explicit
	// operator choice, not a silent policy change.
	if wt, present, err := tunSec.duration("WriteTimeout", 0); err != nil {
		return err
	} else if present {
		shared.WriteTimeout = wt
	}
	// Experimental allows the weaker otp/plain policies with authenticated
	// sessions, the same opt-in the flag path's --experimental carries. It is
	// a bool (true or false); an out-of-set value refuses at load like every
	// other malformed key.
	if exp, present, err := tunSec.boolean("Experimental", "Experimental"); err != nil {
		return err
	} else if present {
		shared.Experimental = exp
	}
	// Reconnect is a client key: ServerConfFromSections refuses it on a
	// [Daemon] conf rather than accept a knob the listening side would ignore.
	if rec, present, line, err := tunSec.integer("Reconnect", 0); err != nil {
		return err
	} else if present {
		if rec < 0 || rec > ReconnectBudgetMax {
			return fmt.Errorf("conf: %s:%d: Reconnect must be 0..%d, got %d", path, line, ReconnectBudgetMax, rec)
		}
		shared.Reconnect = rec
		shared.ReconnectSet = true
	}
	// DataPlane names the data-plane mode for daemon sessions (the owner's
	// ruling of 2026-12-13): userspace by default, esp moves DATA forwarding
	// into the kernel's ESP data plane. stdio sessions do not read it, so
	// there is no role gating here; the consumers gate on the session kind.
	shared.DataPlane = DataPlaneUserspace
	if dp, dpLine, hasDP := tunSec.optional("DataPlane"); hasDP {
		switch dp {
		case DataPlaneUserspace, DataPlaneESP:
			shared.DataPlane = dp
		default:
			return fmt.Errorf("conf: %s:%d: DataPlane must be userspace or esp, got %q", path, dpLine, dp)
		}
	}
	// esp_outer_mtu optionally overrides the outer path MTU the ESP budget is
	// computed from (the owner's ruling of 2026-12-15). Validated against the
	// link-MTU bounds at parse time with a named error, mirroring Reconnect.
	if eom, present, line, err := tunSec.integer("esp_outer_mtu", 0); err != nil {
		return err
	} else if present {
		if eom < minDeviceMTU || eom > maxDeviceMTU {
			return fmt.Errorf("conf: %s:%d: esp_outer_mtu must be %d..%d, got %d", path, line, minDeviceMTU, maxDeviceMTU, eom)
		}
		shared.ESPOuterMTU = eom
		shared.ESPOuterMTUSet = true
	}
	// QKD session-key surface (the owner's ruling of 2026-12-09): source
	// selection, the per-source credential keys, the failure answer, and the
	// two bounded interaction knobs. Coherence refuses a credential key whose
	// source does not match it, and any QKD key written with the mode off or
	// absent. Role gating — file is a connecting-side source, api and channel
	// listening-side sources — lives in the two parsers' tails, like Reconnect.
	if err := applyQKDSection(path, tunSec, &shared.QKD); err != nil {
		return err
	}
	return nil
}

// applyQKDSection parses the [Tunnel] QKD session-key surface into qkd, per
// the owner's ruling of 2026-12-09. Source is parsed from the ruled set
// (off/file/api/channel), off by default; the credential keys are optional
// strings, refused by name when empty; FailMode is parsed from
// {fail-closed, degrade}, fail-closed by default; the two knobs are durations
// bounded around the seed-layer defaults, with boundary refusals naming the
// key, the bounds, and the value. Coherence refuses a credential key whose
// source does not match it, and any QKD key written with the mode off or
// absent — a knob with no effect is refused rather than accepted inert. The
// role gating (file connecting-side, api/channel listening-side) lives in the
// two parsers' tails, like Reconnect.
func applyQKDSection(path string, tunSec sectionReader, qkd *QKD) error {
	// Source: off is the default when absent; every present value must be from
	// the ruled set, refused by name at the line that carried it.
	src, srcLine, hasSrc := tunSec.optional("QKDSource")
	if hasSrc {
		switch src {
		case QKDSourceOff, QKDSourceFile, QKDSourceAPI, QKDSourceChannel:
			qkd.Source = src
			qkd.SourceSet = true
		default:
			return fmt.Errorf("conf: %s:%d: QKDSource must be off, file, api, or channel, got %q", path, srcLine, src)
		}
	} else {
		qkd.Source = QKDSourceOff
	}

	// Credential keys: one per source, each naming where the key material
	// comes from. A present-but-empty value refuses by name — a key that names
	// nothing is a typo, not an absence.
	fileVal, fileLine, hasFile := tunSec.optional("QKDFile")
	apiVal, apiLine, hasAPI := tunSec.optional("QKDAPI")
	chanVal, chanLine, hasChan := tunSec.optional("QKDChannel")
	if hasFile {
		if fileVal == "" {
			return fmt.Errorf("conf: %s:%d: QKDFile must name the key-material path", path, fileLine)
		}
		qkd.File = fileVal
		qkd.FileSet = true
	}
	if hasAPI {
		if apiVal == "" {
			return fmt.Errorf("conf: %s:%d: QKDAPI must name the KME endpoint", path, apiLine)
		}
		qkd.API = apiVal
		qkd.APISet = true
	}
	if hasChan {
		if chanVal == "" {
			return fmt.Errorf("conf: %s:%d: QKDChannel must name the key channel", path, chanLine)
		}
		qkd.Channel = chanVal
		qkd.ChannelSet = true
	}

	// FailMode: fail-closed is the default; degrade is the explicit opt-out. A
	// value outside the two is refused by name at the line that carried it.
	fm, fmLine, hasFM := tunSec.optional("QKDFailMode")
	if hasFM {
		if fm != QKDFailClosed && fm != QKDFailDegrade {
			return fmt.Errorf("conf: %s:%d: QKDFailMode must be fail-closed or degrade, got %q", path, fmLine, fm)
		}
		qkd.FailMode = fm
		qkd.FailModeSet = true
	} else {
		qkd.FailMode = QKDFailClosed
	}

	// The two bounded knobs: durations around the seed-layer defaults. A
	// negative value refuses with the shared non-negative text first; zero,
	// sub-minimum, and absurd values refuse here by name with the bounds.
	poll, pollLine, hasPoll, err := getDuration(tunSec.sec, "QKDPollInterval")
	if err != nil {
		return fmt.Errorf("conf: %s:%d: QKDPollInterval %s", path, pollLine, err)
	}
	deadline, deadlineLine, hasDeadline, err := getDuration(tunSec.sec, "QKDFetchDeadline")
	if err != nil {
		return fmt.Errorf("conf: %s:%d: QKDFetchDeadline %s", path, deadlineLine, err)
	}
	if hasPoll {
		if poll < QKDPollIntervalMin || poll > QKDPollIntervalMax {
			return fmt.Errorf("conf: %s:%d: QKDPollInterval must be %s..%s, got %s", path, pollLine, QKDPollIntervalMin, QKDPollIntervalMax, poll)
		}
		qkd.PollInterval = poll
		qkd.PollSet = true
	} else {
		qkd.PollInterval = DefaultQKDPollInterval
	}
	if hasDeadline {
		if deadline < QKDFetchDeadlineMin || deadline > QKDFetchDeadlineMax {
			return fmt.Errorf("conf: %s:%d: QKDFetchDeadline must be %s..%s, got %s", path, deadlineLine, QKDFetchDeadlineMin, QKDFetchDeadlineMax, deadline)
		}
		qkd.FetchDeadline = deadline
		qkd.DeadlineSet = true
	} else {
		qkd.FetchDeadline = DefaultQKDFetchDeadline
	}

	// Coherence, fail-closed intake: with the mode off or absent, every other
	// QKD key has no effect and is refused rather than accepted inert; the
	// refusal names the first offending key and points at the fix.
	if qkd.Source == QKDSourceOff {
		inert := ""
		switch {
		case hasFile:
			inert = "QKDFile"
		case hasAPI:
			inert = "QKDAPI"
		case hasChan:
			inert = "QKDChannel"
		case hasFM:
			inert = "QKDFailMode"
		case hasPoll:
			inert = "QKDPollInterval"
		case hasDeadline:
			inert = "QKDFetchDeadline"
		}
		if inert != "" {
			return fmt.Errorf("conf: %s: [Tunnel] %s has no effect with [Tunnel] QKDSource off or absent; set QKDSource (file, api, or channel) or drop the key", path, inert)
		}
		return nil
	}

	// Each source names exactly one credential key: a source missing its
	// credential, or a credential key under the wrong source, refuses by name.
	switch qkd.Source {
	case QKDSourceFile:
		if !hasFile {
			return fmt.Errorf("conf: %s:%d: QKDSource = file requires QKDFile; name the key-material path", path, srcLine)
		}
		if hasAPI {
			return fmt.Errorf("conf: %s:%d: QKDAPI requires [Tunnel] QKDSource = api; with QKDSource = file the key comes from QKDFile", path, apiLine)
		}
		if hasChan {
			return fmt.Errorf("conf: %s:%d: QKDChannel requires [Tunnel] QKDSource = channel; with QKDSource = file the key comes from QKDFile", path, chanLine)
		}
	case QKDSourceAPI:
		if !hasAPI {
			return fmt.Errorf("conf: %s:%d: QKDSource = api requires QKDAPI; name the KME endpoint", path, srcLine)
		}
		if hasFile {
			return fmt.Errorf("conf: %s:%d: QKDFile requires [Tunnel] QKDSource = file; with QKDSource = api the key is fetched by ID from QKDAPI", path, fileLine)
		}
		if hasChan {
			return fmt.Errorf("conf: %s:%d: QKDChannel requires [Tunnel] QKDSource = channel; with QKDSource = api the key is fetched by ID from QKDAPI", path, chanLine)
		}
	case QKDSourceChannel:
		if !hasChan {
			return fmt.Errorf("conf: %s:%d: QKDSource = channel requires QKDChannel; name the key channel", path, srcLine)
		}
		if hasFile {
			return fmt.Errorf("conf: %s:%d: QKDFile requires [Tunnel] QKDSource = file; with QKDSource = channel the key comes from QKDChannel", path, fileLine)
		}
		if hasAPI {
			return fmt.Errorf("conf: %s:%d: QKDAPI requires [Tunnel] QKDSource = api; with QKDSource = channel the key comes from QKDChannel", path, apiLine)
		}
	}
	return nil
}

// applyQKDDefaults sets the ruled QKD defaults on qkd: the mode stays off, the
// failure answer stays fail-closed, and the bounded knobs stay at the
// session-path defaults. The Set flags stay false — the defaults are the ruled
// posture, not an explicit operator choice. It is called whether or not the
// [Tunnel] section is present, so a conf with no [Tunnel] at all still reports
// the full default posture.
func applyQKDDefaults(qkd *QKD) {
	if qkd.Source == "" {
		qkd.Source = QKDSourceOff
	}
	if qkd.FailMode == "" {
		qkd.FailMode = QKDFailClosed
	}
	if qkd.PollInterval == 0 {
		qkd.PollInterval = DefaultQKDPollInterval
	}
	if qkd.FetchDeadline == 0 {
		qkd.FetchDeadline = DefaultQKDFetchDeadline
	}
}

// --- shared section walk ----------------------------------------------------

// sectionReader walks one already-lexed conf section, applying the required/
// optional key reads and the duration/integer/bool coercions that both
// ClientConfFromSections and ServerConfFromSections used to hand-roll. The
// refusal texts are copied verbatim from those readers, so folding them here is
// what makes the two parsers refuse identically; each parser still owns the
// order it reads its keys in and its own range/default/lifecycle validation
// tail.
type sectionReader struct {
	path string
	sec  *IniSection
	name string // section label in required-key errors ("Server"/"Daemon"/"Interface"/"Tunnel")
}

// required returns the value at key, or the shared "<file>: [<section>].<Key> is
// required" refusal.
func (r sectionReader) required(key string) (string, error) {
	if k, ok := r.sec.get(key); ok {
		return k.Value, nil
	}
	return "", fmt.Errorf("conf: %s: [%s].%s is required", r.path, r.name, key)
}

// requiredError is the same refusal, for keys whose required-check is deferred
// to the parser's tail so the other key checks keep their precedence.
func (r sectionReader) requiredError(key string) error {
	return fmt.Errorf("conf: %s: [%s].%s is required", r.path, r.name, key)
}

// optional returns the value at key, its source line, and whether the key was
// present. Callers compose their own value-specific refusal from the line.
func (r sectionReader) optional(key string) (value string, line int, ok bool) {
	k, ok := r.sec.get(key)
	return k.Value, k.Line, ok
}

// duration parses the duration at key, or returns def when the key is absent.
// A present-but-invalid value refuses with the shared duration text; present
// reports the key was given, so callers can set the matching *Set field.
func (r sectionReader) duration(key string, def time.Duration) (d time.Duration, present bool, err error) {
	d, line, ok, derr := getDuration(r.sec, key)
	if !ok {
		return def, false, nil
	}
	if derr != nil {
		return 0, true, fmt.Errorf("conf: %s:%d: %s %s", r.path, line, key, derr)
	}
	return d, true, nil
}

// integer parses the integer at key, or returns def when absent, refusing a bad
// value with the shared integer text. It also reports the source line so the
// caller can compose a range refusal, and whether the key was present.
func (r sectionReader) integer(key string, def int) (n int, present bool, line int, err error) {
	k, ok := r.sec.get(key)
	if !ok {
		return def, false, 0, nil
	}
	n, perr := strconv.Atoi(k.Value)
	if perr != nil {
		return 0, true, k.Line, fmt.Errorf("conf: %s:%d: %s %q: %w", r.path, k.Line, key, k.Value, perr)
	}
	return n, true, k.Line, nil
}

// boolean parses the bool at key, refusing a bad value with the shared bool
// text. display is the label the refusal names, normally the key as the docs
// spell it. present reports the key was given.
func (r sectionReader) boolean(key, display string) (b bool, present bool, err error) {
	k, ok := r.sec.get(key)
	if !ok {
		return false, false, nil
	}
	b, perr := strconv.ParseBool(k.Value)
	if perr != nil {
		return false, true, fmt.Errorf("conf: %s:%d: %s %q is not a bool (want true or false)", r.path, k.Line, display, k.Value)
	}
	return b, true, nil
}

// parseSectionValue parses the optional value at key in sec with parse,
// refusing a present-but-bad value with the shared
// "<file>:<line>: <Key> %q: <err>" text that every Address/Address6/AllowedIPs
// key carries across both conf parsers. It reports whether the key was present.
func parseSectionValue[T any](path string, sec *IniSection, key string, parse func(string) (T, error)) (T, bool, error) {
	var zero T
	k, ok := sec.get(key)
	if !ok {
		return zero, false, nil
	}
	v, err := parse(k.Value)
	if err != nil {
		return zero, false, fmt.Errorf("conf: %s:%d: %s %q: %w", path, k.Line, key, k.Value, err)
	}
	return v, true, nil
}

// confKind names the parts of the section walk that differ between a client
// (dial) conf and a server (serve) conf: the mode label the unknown-section
// refusal reports, the opposite role's section a conf must not carry, the role
// section a conf must carry, and the exact wording of the foreign-section
// refusal. Both parsers drive walkConfSections with one of the two values.
type confKind struct {
	mode       string // "client" / "server": the checkKnownSections label
	foreign    string // the section a conf must NOT carry ("Daemon" / "Server")
	role       string // the section a conf must carry ("Server" / "Daemon")
	foreignErr string // full text after "<file>: " for the foreign-section refusal
}

var (
	clientKind = confKind{
		mode:       "client",
		foreign:    "Daemon",
		role:       "Server",
		foreignErr: "client conf must not have a [Daemon] section",
	}
	serverKind = confKind{
		mode:       "server",
		foreign:    "Server",
		role:       "Daemon",
		foreignErr: "server conf must not have a [Server] section",
	}
)

// walkConfSections runs the section preflight both conf kinds share, in the
// order the hand-rolled parsers used it: refuse an unknown section, require
// [Interface], refuse the opposite role's section, then require the kind's own
// role section. It returns the ordered section index (for applyTunnelSection)
// plus the [Interface] and role sections, which each parser then walks with its
// own key set and validation tail.
func walkConfSections(path string, sections []*IniSection, k confKind) (*confSections, *IniSection, *IniSection, error) {
	cs := newConfSections(sections)
	if err := checkKnownSections(path, cs, k.mode); err != nil {
		return nil, nil, nil, err
	}
	iface, ok := cs.get("Interface")
	if !ok {
		return nil, nil, nil, fmt.Errorf("conf: %s: missing [Interface]", path)
	}
	if _, ok := cs.get(k.foreign); ok {
		return nil, nil, nil, fmt.Errorf("conf: %s: %s", path, k.foreignErr)
	}
	role, ok := cs.get(k.role)
	if !ok {
		return nil, nil, nil, fmt.Errorf("conf: %s: missing [%s]", path, k.role)
	}
	return cs, iface, role, nil
}

// LoadClientConf parses and validates a client (dial) conf.
func LoadClientConf(path string) (*Client, error) {
	sections, err := ParseINI(path)
	if err != nil {
		return nil, err
	}
	return ClientConfFromSections(path, sections)
}

// ClientConfFromSections validates an already-lexed client conf. The up path
// drives it from the fd-bound snapshot; the exported loader's
// behavior for other callers is unchanged.
func ClientConfFromSections(path string, sections []*IniSection) (*Client, error) {
	cs, iface, server, err := walkConfSections(path, sections, clientKind)
	if err != nil {
		return nil, err
	}
	srv := sectionReader{path: path, sec: server, name: "Server"}
	ifn := sectionReader{path: path, sec: iface, name: "Interface"}

	cc := &Client{
		Path:     path,
		Shared:   &Tunnel{Net: "tcp"},
		Auth:     &Auth{},
		Endpoint: &Endpoint{},
		Life:     &Lifecycle{},
		Tun:      &Tun{Queue: 256},
	}

	// Optional shared [Tunnel] section (WriteTimeout, QKD).
	if err := applyTunnelSection(path, cs, cc.Shared); err != nil {
		return nil, err
	}
	// QKD source role gating: file is a connecting-side source; api and channel
	// are listening-side sources the daemon fetches or reads. A client conf
	// that names them is refused rather than accepted inert, mirroring the
	// Reconnect refusal on the server side.
	switch cc.Shared.QKD.Source {
	case QKDSourceAPI, QKDSourceChannel:
		return nil, fmt.Errorf("conf: %s: [Tunnel] QKDSource = %s is a listening-side source; the connecting side mints its key from a file (QKDSource = file) or stays off", path, cc.Shared.QKD.Source)
	}

	if err := checkKeys(path, server, serverKeys, "Server"); err != nil {
		return nil, err
	}

	// Server.Endpoint / Server.Ports mutual exclusion (same rule as the flags).
	endpointVal, _, hasEndpoint := srv.optional("Endpoint")
	portsVal, _, hasPorts := srv.optional("Ports")
	if hasEndpoint && hasPorts {
		return nil, fmt.Errorf("conf: %s: Endpoint and Ports are mutually exclusive", path)
	}
	if !hasEndpoint && !hasPorts {
		return nil, fmt.Errorf("conf: %s: [Server] requires Endpoint or Ports", path)
	}
	if hasEndpoint {
		cc.Endpoint.Addr = endpointVal
	} else {
		cc.Endpoint.Ports = portsVal
		if host, _, hasHost := srv.optional("Host"); hasHost {
			cc.Endpoint.Host = host
		} else {
			cc.Endpoint.Host = "127.0.0.1"
		}
	}

	// Server.Policy (default aesgcm). Validated before it is loaded: an
	// out-of-set value is a hard conf error, not a silent policy downgrade.
	if pk, ok := server.get("Policy"); ok {
		if err := checkPolicyValid(path, pk, "Server"); err != nil {
			return nil, err
		}
		cc.Shared.Policy = pk.Value
		cc.Shared.PolicySet = true
		cc.ExplicitPolicy = true
	} else {
		cc.Shared.Policy = "aesgcm"
	}

	// Server.ClientID / Server.IdentityFile (both required).
	if id, err := srv.required("ClientID"); err != nil {
		return nil, err
	} else {
		cc.Auth.ClientID = id
	}
	if idf, err := srv.required("IdentityFile"); err != nil {
		return nil, err
	} else {
		cc.Auth.IdentityFile = idf
	}
	// Server.ServerKey: the pinned server identity public key the client
	// verifies every v2 session against. The value is a path; its readability
	// is checked when the flow loads it, like IdentityFile. It is required, but
	// the required-check runs last so a conf that omits several keys reports
	// the first structural problem first, matching the other key checks.
	if sk, _, ok := srv.optional("ServerKey"); ok {
		cc.Auth.ServerKey = sk
	}
	// Server.Pin: path of a v2 pin file, same load-time readability rule as
	// ServerKey. Exactly one of ServerKey / Pin / TrustedFingerprints may be
	// set; the tail check below resolves the pin source.
	if pin, _, ok := srv.optional("Pin"); ok {
		cc.Auth.Pin = pin
	}
	// Server.TrustedFingerprints: CSV of 96-lowercase-hex SHA-384 identity
	// fingerprints. Each entry is validated here so a malformed fingerprint
	// refuses with its conf line instead of failing at dial time.
	if tfs, tfLine, ok := srv.optional("TrustedFingerprints"); ok {
		parts := strings.Split(tfs, ",")
		fps := make([]string, 0, len(parts))
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				return nil, fmt.Errorf("conf: %s:%d: TrustedFingerprints has an empty entry; list comma-separated 96-character hex fingerprints", path, tfLine)
			}
			if !identityFingerprintRE.MatchString(part) {
				return nil, fmt.Errorf("conf: %s:%d: TrustedFingerprints entry %q must be 96 lowercase hex characters", path, tfLine, part)
			}
			fps = append(fps, part)
		}
		if len(fps) == 0 {
			return nil, fmt.Errorf("conf: %s:%d: TrustedFingerprints needs at least one fingerprint", path, tfLine)
		}
		cc.Auth.TrustedFingerprints = fps
	}
	// Server.InsecureUnpinned: the conf-path twin of --insecure-unpinned. It
	// admits a dial with no pin source; combined with one it is a contradiction.
	insecureUnpinned, _, err := srv.boolean("InsecureUnpinned", "InsecureUnpinned")
	if err != nil {
		return nil, err
	}
	cc.Auth.InsecureUnpinned = insecureUnpinned

	// Server.Suite: the conf-path twin of --suite. Unset stays "" so cmd
	// defaults the dial to the build's own suite; a set value must name one
	// of the two this build derives, refused by line so a typo never reaches
	// a session.
	if suite, suiteLine, ok := srv.optional("Suite"); ok {
		if !ValidSuiteName(suite) {
			return nil, fmt.Errorf("conf: %s:%d: [Server].Suite %q is not one of ml-kem|hybrid", path, suiteLine, suite)
		}
		cc.Auth.Suite = suite
	}

	// Server.Rekey / Keepalive / DeadTimeout (dial side lifecycle).
	if rekey, present, err := srv.duration("Rekey", DefaultRekey); err != nil {
		return nil, err
	} else {
		cc.Life.Rekey = rekey
		if present {
			cc.Life.RekeySet = true
		}
	}
	if ka, present, err := srv.duration("Keepalive", DefaultKeepalive); err != nil {
		return nil, err
	} else {
		cc.Life.Keepalive = ka
		if present {
			cc.Life.KeepaliveSet = true
		}
	}
	if dead, present, err := srv.duration("DeadTimeout", 0); err != nil {
		return nil, err
	} else {
		cc.Life.DeadTimeout = dead
		if present {
			cc.Life.DeadSet = true
		}
	}

	if err := checkKeys(path, iface, ifaceKeys, "Interface"); err != nil {
		return nil, err
	}

	// Interface.Tun (required).
	tunName, err := ifn.required("Tun")
	if err != nil {
		return nil, err
	}
	if len(tunName) > 15 || !TunNameRE.MatchString(tunName) {
		_, tunLine, _ := ifn.optional("Tun")
		// tun name charset: mirrors validateTun in tun_hook.go:64.
		return nil, fmt.Errorf("conf: %s:%d: --tun %q must be 1..15 bytes of [a-zA-Z0-9._-]", path, tunLine, tunName)
	}
	cc.Tun.Name = tunName

	// Interface.Address (optional bare IPv4).
	if addr, present, err := parseSectionValue(path, iface, "Address", parseBareIPv4); err != nil {
		return nil, err
	} else if present {
		cc.Address = addr
		cc.AddressSet = true
	}

	// Interface.AllowedIPs (optional CSV of strict CIDRs).
	if ipss, present, err := parseSectionValue(path, iface, "AllowedIPs", parseAllowedIPs); err != nil {
		return nil, err
	} else if present {
		cc.AllowedIPs = ipss
	}

	// Interface.Address6 (optional bare canonical IPv6). When set it must equal
	// the server-assigned tun6_ip; the equality check lives in the up client.
	if addr6, present, err := parseSectionValue(path, iface, "Address6", parseBareIPv6); err != nil {
		return nil, err
	} else if present {
		cc.Address6 = addr6
		cc.Address6Set = true
	}

	// Interface.AllowedIPs6 (optional CSV of strict IPv6 CIDRs).
	if ips6, present, err := parseSectionValue(path, iface, "AllowedIPs6", parseAllowedIPv6s); err != nil {
		return nil, err
	} else if present {
		cc.AllowedIPs6 = ips6
	}

	// Interface.UpCmd / DownCmd (optional hooks).
	if up, _, ok := ifn.optional("UpCmd"); ok {
		cc.Tun.UpCmd = up
	}
	if down, _, ok := ifn.optional("DownCmd"); ok {
		cc.Tun.DownCmd = down
	}

	// Reuse ValidateLifecycle (lifecycle.go) for the dial-side durations.
	// Its messages are flag-branded for the CLI; a conf load owns its brand,
	// so the message rides under conf: with the file named (the fuzzer found
	// the bare burrow:-branded leak through this seam).
	if err := ValidateLifecycle("dial", true, cc.Life); err != nil {
		return nil, fmt.Errorf("conf: %s: %v", path, strings.TrimPrefix(err.Error(), "burrow: "))
	}

	// Resolve the pin source (checked last so structural and earlier key
	// errors win, matching the other key checks' precedence). At most one of
	// ServerKey / Pin / TrustedFingerprints may be set; InsecureUnpinned is
	// the opt-out and cannot ride a pin; with neither the dial is refused
	// with the line naming both ways out.
	var pinSources []string
	if cc.Auth.ServerKey != "" {
		pinSources = append(pinSources, "ServerKey")
	}
	if cc.Auth.Pin != "" {
		pinSources = append(pinSources, "Pin")
	}
	if len(cc.Auth.TrustedFingerprints) > 0 {
		pinSources = append(pinSources, "TrustedFingerprints")
	}
	if len(pinSources) > 1 {
		return nil, fmt.Errorf("conf: %s: [Server] pin sources %s are mutually exclusive; set at most one", path, strings.Join(pinSources, ", "))
	}
	if len(pinSources) > 0 && cc.Auth.InsecureUnpinned {
		return nil, fmt.Errorf("conf: %s: [Server] InsecureUnpinned = true cannot be combined with a pinned identity (%s); drop the pin source or the opt-out", path, strings.Join(pinSources, ", "))
	}
	if len(pinSources) == 0 && !cc.Auth.InsecureUnpinned {
		return nil, fmt.Errorf("conf: %s: [Server] requires one pin source: ServerKey, Pin, or TrustedFingerprints; set [Server] InsecureUnpinned = true to admit a dial without a pin", path)
	}

	return cc, nil
}

// LoadServerConf parses and validates a server (serve) conf.
func LoadServerConf(path string) (*Server, error) {
	sections, err := ParseINI(path)
	if err != nil {
		return nil, err
	}
	return ServerConfFromSections(path, sections)
}

// ServerConfFromSections validates an already-lexed server conf. The up path
// drives it from the fd-bound snapshot; the exported loader's
// behavior for other callers is unchanged.
func ServerConfFromSections(path string, sections []*IniSection) (*Server, error) {
	cs, iface, daemon, err := walkConfSections(path, sections, serverKind)
	if err != nil {
		return nil, err
	}
	dmn := sectionReader{path: path, sec: daemon, name: "Daemon"}
	ifn := sectionReader{path: path, sec: iface, name: "Interface"}

	sc := &Server{
		Path:     path,
		Shared:   &Tunnel{Net: "tcp"},
		Auth:     &Auth{},
		Endpoint: &Endpoint{},
		Life:     &Lifecycle{},
		Tun:      &Tun{Queue: 256},
		Daemon:   &Daemon{},
	}

	// Optional shared [Tunnel] section (WriteTimeout, QKD).
	if err := applyTunnelSection(path, cs, sc.Shared); err != nil {
		return nil, err
	}
	// Reconnect is a client key. The listening side is reconnected to, it never
	// reconnects, so a [Daemon] conf that sets the key is
	// refused rather than accepted inert — the same stance serve takes against
	// --status-socket without --daemon.
	if sc.Shared.ReconnectSet {
		return nil, fmt.Errorf("conf: %s: [Tunnel] Reconnect is a client key; the listening side never reconnects", path)
	}
	// QKD source role gating: file is a connecting-side source; api and channel
	// are listening-side sources. A [Daemon] conf that names file is refused
	// rather than accepted inert — the same stance Reconnect takes here.
	if sc.Shared.QKD.Source == QKDSourceFile {
		return nil, fmt.Errorf("conf: %s: [Tunnel] QKDSource = file is a connecting-side source; the listening side fetches by key ID (QKDSource = api or channel) or stays off", path)
	}

	if err := checkKeys(path, daemon, daemonKeys, "Daemon"); err != nil {
		return nil, err
	}

	// Daemon.Listen / Daemon.Ports mutual exclusion.
	listenVal, _, hasListen := dmn.optional("Listen")
	portsVal, _, hasPorts := dmn.optional("Ports")
	if hasListen && hasPorts {
		return nil, fmt.Errorf("conf: %s: Listen and Ports are mutually exclusive", path)
	}
	if !hasListen && !hasPorts {
		return nil, fmt.Errorf("conf: %s: [Daemon] requires Listen or Ports", path)
	}
	if hasListen {
		sc.Endpoint.Addr = listenVal
	} else {
		sc.Endpoint.Ports = portsVal
		if host, _, hasHost := dmn.optional("Host"); hasHost {
			sc.Endpoint.Host = host
		} else {
			sc.Endpoint.Host = "127.0.0.1"
		}
	}

	// Daemon.Policy (default aesgcm). Validated before it is loaded: an
	// out-of-set value is a hard conf error, not a silent policy downgrade.
	if pk, ok := daemon.get("Policy"); ok {
		if err := checkPolicyValid(path, pk, "Daemon"); err != nil {
			return nil, err
		}
		sc.Shared.Policy = pk.Value
		sc.Shared.PolicySet = true
		sc.ExplicitPolicy = true
	} else {
		sc.Shared.Policy = "aesgcm"
	}

	// Daemon.ClientKeyFile (required).
	if ckf, err := dmn.required("ClientKeyFile"); err != nil {
		return nil, err
	} else {
		sc.Auth.ClientKeyFile = ckf
	}

	// Daemon.ServerKeyFile: the server identity seed the daemon signs every v2
	// session's proof with. A path; readability checked when the flow loads it,
	// like ClientKeyFile. Required, but the required-check runs last so the
	// other key checks keep their precedence.
	if skf, _, ok := dmn.optional("ServerKeyFile"); ok {
		sc.Auth.ServerKeyFile = skf
	}

	// Daemon.TunQueue (default 256; range 16..4096, same as --tun-queue at
	// main.go:295 and validateTun in tun_hook.go:74).
	if q, present, line, err := dmn.integer("TunQueue", 256); err != nil {
		return nil, err
	} else if present {
		if q < 16 || q > 4096 {
			return nil, fmt.Errorf("conf: %s:%d: TunQueue must be 16..4096, got %d", path, line, q)
		}
		sc.Tun.Queue = q
		sc.Tun.QueueSet = true
	}

	// Daemon.MaxClients (default 64) and ShutdownTimeout (default 10s).
	if mc, present, line, err := dmn.integer("MaxClients", 64); err != nil {
		return nil, err
	} else {
		sc.Daemon.MaxClients = mc
		if present && mc < 0 {
			return nil, fmt.Errorf("conf: %s:%d: MaxClients must be non-negative, got %d", path, line, mc)
		}
	}
	if sht, _, err := dmn.duration("ShutdownTimeout", 10*time.Second); err != nil {
		return nil, err
	} else {
		sc.Daemon.ShutdownTimeout = sht
	}

	// Daemon.RevocationEnforce (optional; absent = "load"). Which moment an
	// identity the reloaded ring no longer accepts is acted on for LIVE
	// sessions: "load" evicts at the reload that drops the identity,
	// "next-rekey" lets the session flow until its next rekey, which is then
	// refused. New authentications are refused under both. A value outside
	// the two is a typo that would silently decide who gets cut off and when,
	// so it is refused by name at the line that carried it. The comparison is
	// exact — the same strings the daemon runs and the status document
	// reports.
	if enforce, enforceLine, ok := dmn.optional("RevocationEnforce"); ok {
		switch enforce {
		case "load", "next-rekey":
			sc.Daemon.RevocationEnforce = enforce
		default:
			return nil, fmt.Errorf("conf: %s:%d: [Daemon].RevocationEnforce %q is not one of load|next-rekey", path, enforceLine, enforce)
		}
	}

	// Daemon.ExpiryWarn (optional; default 30 days). How far ahead of a key's
	// refusal instant the daemon warns — at start-up and at every reload —
	// that the key is about to stop working. A warning only: it fails no
	// load and closes no session. Zero selects the default again; a negative
	// duration switches the warning off.
	if ew, _, err := dmn.duration("ExpiryWarn", 30*24*time.Hour); err != nil {
		return nil, err
	} else {
		sc.Daemon.ExpiryWarn = ew
	}

	// Daemon.StatusSocket (optional; absent = no status control socket). The
	// lexer already trimmed the value, so a present-but-empty or whitespace-only
	// value arrives empty and is rejected: a socket path with nothing in it is a
	// typo, not a disabled socket (that is what omitting the key is for).
	if sock, sockLine, ok := dmn.optional("StatusSocket"); ok {
		if sock == "" {
			return nil, fmt.Errorf("conf: %s:%d: StatusSocket must not be empty", path, sockLine)
		}
		sc.Daemon.StatusSocket = sock
	}

	// Daemon.client_to_client (optional; absent = false per the 2026-12
	// review ruling on client isolation). A bool
	// (true or false); an out-of-set value refuses at load like every other
	// malformed key.
	if c2c, present, err := dmn.boolean("client_to_client", "client_to_client"); err != nil {
		return nil, err
	} else if present {
		sc.Daemon.ClientToClient = c2c
		sc.Daemon.ClientToClientSet = true
	}

	// Daemon.AllowedSuites (optional; absent = only the suite every build
	// runs). CSV of suite names; each entry is validated here so a typo
	// refuses with its conf line instead of silently widening or narrowing
	// what the daemon admits. Duplicates drop while the listing order holds.
	if asuites, asLine, ok := dmn.optional("AllowedSuites"); ok {
		parts := strings.Split(asuites, ",")
		names := make([]string, 0, len(parts))
		seen := make(map[string]bool, len(parts))
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				return nil, fmt.Errorf("conf: %s:%d: AllowedSuites has an empty entry; list comma-separated ml-kem|hybrid suite names", path, asLine)
			}
			if !ValidSuiteName(part) {
				return nil, fmt.Errorf("conf: %s:%d: AllowedSuites entry %q is not one of ml-kem|hybrid", path, asLine, part)
			}
			if seen[part] {
				continue
			}
			seen[part] = true
			names = append(names, part)
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("conf: %s:%d: AllowedSuites needs at least one suite name", path, asLine)
		}
		sc.Auth.AllowedSuites = names
	}
	// Daemon.MinimumSecurity (optional; absent = no floor beyond the
	// allowlist). The value must name a suite this build derives; an
	// out-of-set value refuses at load like every other malformed key.
	if minsec, msLine, ok := dmn.optional("MinimumSecurity"); ok {
		if !ValidSuiteName(minsec) {
			return nil, fmt.Errorf("conf: %s:%d: [Daemon].MinimumSecurity %q is not one of ml-kem|hybrid", path, msLine, minsec)
		}
		sc.Auth.MinimumSecurity = minsec
	}

	// Daemon.RekeyMax (default DefaultRekeyMax) and IdleTimeout (default 0).
	if rmax, present, err := dmn.duration("RekeyMax", DefaultRekeyMax); err != nil {
		return nil, err
	} else {
		sc.Life.RekeyMax = rmax
		if present {
			sc.Life.RekeyMaxSet = true
		}
	}
	if idle, present, err := dmn.duration("IdleTimeout", 0); err != nil {
		return nil, err
	} else {
		sc.Life.IdleTimeout = idle
		if present {
			sc.Life.IdleSet = true
		}
	}

	if err := checkKeys(path, iface, serverIfaceKeys, "Interface"); err != nil {
		return nil, err
	}

	// Interface.Tun (required).
	tunName, err := ifn.required("Tun")
	if err != nil {
		return nil, err
	}
	if len(tunName) > 15 || !TunNameRE.MatchString(tunName) {
		_, tunLine, _ := ifn.optional("Tun")
		return nil, fmt.Errorf("conf: %s:%d: --tun %q must be 1..15 bytes of [a-zA-Z0-9._-]", path, tunLine, tunName)
	}
	sc.Tun.Name = tunName

	// Interface.Address (required CIDR). A device address may carry a non-zero
	// host part (wg-quick semantics), so it uses parseDeviceAddress, not the
	// strict route-CIDR parser.
	if prefix, present, err := parseSectionValue(path, iface, "Address", parseDeviceAddress); err != nil {
		return nil, err
	} else if present {
		sc.Address = prefix
	} else {
		return nil, ifn.requiredError("Address")
	}

	// Interface.Address6 (optional v6 device CIDR). When set, upServer applies
	// it to the device and every session's record carries its prefix as prefix6
	// (for clients whose ring entry pins a tun6_ip). A device address may carry
	// a non-zero host part (wg-quick semantics), so it uses parseDeviceAddress6.
	if prefix6, present, err := parseSectionValue(path, iface, "Address6", parseDeviceAddress6); err != nil {
		return nil, err
	} else if present {
		sc.Address6 = prefix6
		sc.Address6Set = true
	}

	// Interface.MTU (default 1420; same validation as --mtu in main.go:408-414,
	// 519-521).
	if mtu, present, line, err := ifn.integer("MTU", DefaultPacketMTU); err != nil {
		return nil, err
	} else if present {
		if mtu < 0 {
			return nil, fmt.Errorf("conf: %s:%d: MTU must be non-negative, got %d", path, line, mtu)
		}
		if mtu == 0 {
			return nil, fmt.Errorf("conf: %s:%d: MTU must be positive with --tun, got 0", path, line)
		}
		// The same device-MTU gate the flag path and the key-ring reload run
		// (see assignment.go): the value is applied to the device AND
		// advertised to every client, so it must fit the record's 16-bit field,
		// clear the minimum IPv4 link MTU, and — when [Interface].Address6 asks
		// for an IPv6 address on the device — clear the 1280-byte IPv6 minimum
		// the kernel requires to keep that address.
		if err := ValidateDeviceMTU(mtu, sc.Address6Set); err != nil {
			return nil, fmt.Errorf("conf: %s:%d: MTU: %w", path, line, err)
		}
		sc.Shared.Mtu = mtu
		sc.Shared.MtuSet = true
		sc.Mtu = mtu
	} else {
		sc.Mtu = DefaultPacketMTU
	}

	// Interface.UpCmd / DownCmd (optional hooks).
	if up, _, ok := ifn.optional("UpCmd"); ok {
		sc.Tun.UpCmd = up
	}
	if down, _, ok := ifn.optional("DownCmd"); ok {
		sc.Tun.DownCmd = down
	}

	// Reuse ValidateLifecycle for the serve-side durations. Its messages are
	// flag-branded for the CLI; a conf load owns its brand, so the message
	// rides under conf: with the file named.
	if err := ValidateLifecycle("serve", true, sc.Life); err != nil {
		return nil, fmt.Errorf("conf: %s: %v", path, strings.TrimPrefix(err.Error(), "burrow: "))
	}

	// Daemon.ServerKeyFile is required (checked last so the other key checks
	// keep their precedence).
	if sc.Auth.ServerKeyFile == "" {
		return nil, dmn.requiredError("ServerKeyFile")
	}

	return sc, nil
}

// checkKnownSections reports the first section whose name is not one of
// Interface/Server/Daemon, so an unknown section is fatal before per-section
// key validation runs.
func checkKnownSections(path string, cs *confSections, mode string) error {
	allowed := map[string]bool{"interface": true, "server": true, "daemon": true, "tunnel": true}
	for _, s := range cs.order {
		if _, ok := allowed[strings.ToLower(s.Name)]; ok {
			continue
		}
		return fmt.Errorf("conf: %s:%d: unknown section [%s]", path, s.Line, s.Name)
	}
	return nil
}

// ValidateLifecycle checks the lifecycle flags before any network I/O. The
// unauthenticated rejection mirrors the auth-flag rule in runTunnel: a
// lifecycle flag on a legacy stdio path would be silently ignored by the peer,
// so it is an error. (This replaced the old --handshake v1 check.)
func ValidateLifecycle(mode string, auth bool, lf *Lifecycle) error {
	if !auth && lf.anySet() {
		return fmt.Errorf("burrow: lifecycle flags require authenticated sessions (--rekey --keepalive --dead-timeout --rekey-max --idle-timeout)")
	}
	if lf.Rekey < 0 || lf.Keepalive < 0 || lf.DeadTimeout < 0 || lf.RekeyMax < 0 || lf.IdleTimeout < 0 {
		return fmt.Errorf("burrow: lifecycle durations must be non-negative, got rekey=%s keepalive=%s dead-timeout=%s rekey-max=%s idle-timeout=%s",
			lf.Rekey, lf.Keepalive, lf.DeadTimeout, lf.RekeyMax, lf.IdleTimeout)
	}
	// --dead-timeout must exceed the effective keepalive so a live peer that
	// only answers pongs is never declared dead. A zero (unset or explicit)
	// dead-timeout derives 3x the keepalive instead and cannot violate this.
	if mode == "dial" && lf.DeadTimeout > 0 && lf.Keepalive > 0 && lf.DeadTimeout <= lf.Keepalive {
		return fmt.Errorf("burrow: --dead-timeout %s must be greater than --keepalive %s", lf.DeadTimeout, lf.Keepalive)
	}
	return nil
}

// Device-MTU constants for ValidateDeviceMTU.
const (
	// minDeviceMTU is the smallest MTU the daemon will apply and advertise:
	// the minimum IPv4 link MTU. Anything below it is not a link MTU the
	// kernel accepts on a tun device, and every fragment-averse path (the
	// packet codec caps frames at the MTU) silently loses traffic instead.
	minDeviceMTU = 68
	// minDevice6MTU is the minimum IPv6 link MTU. A device configured with an
	// IPv6 address below it loses that address: the kernel removes it rather
	// than keeping an address family it cannot send a minimum-sized packet on,
	// which is why the daemon refuses it instead of applying it.
	minDevice6MTU = 1280
	// maxDeviceMTU is the largest MTU the assignment record can carry: the
	// field is 16 bits wide, and a larger value used to be advertised as its
	// low 16 bits (65536 advertised 0) while the local stream cap stayed put.
	maxDeviceMTU = 65535
)

// Device-MTU and assignment refusals. Each carries the offending value; the
// callers add the path-specific prefix (the flag path keeps its --mtu wording,
// the conf path its conf: file:line: prefix) so the decision lives here and the
// wording stays where it is pinned.
var (
	ErrMTURange   = errors.New("mtu out of 1..65535 (the assignment record field is 16-bit)")
	ErrMTULinkMin = errors.New("mtu below the 68-byte minimum IPv4 link MTU")
	ErrMTU6Min    = errors.New("mtu below the 1280-byte IPv6 minimum with an IPv6 address assigned")
)

// ValidateDeviceMTU reports whether mtu is usable as the daemon's device MTU
// and as the value every session's assignment record advertises. hasV6 is
// whether the daemon configures an IPv6 address on that device: with one, the
// floor rises to the IPv6 minimum, because the kernel drops the v6 address
// instead of keeping it on a device whose MTU cannot carry a minimum-sized
// IPv6 packet — the daemon would keep advertising v6 guidance from a device
// that has no v6 address left.
func ValidateDeviceMTU(mtu int, hasV6 bool) error {
	if mtu < 1 || mtu > maxDeviceMTU {
		return fmt.Errorf("%w: %d", ErrMTURange, mtu)
	}
	if mtu < minDeviceMTU {
		return fmt.Errorf("%w: %d", ErrMTULinkMin, mtu)
	}
	if hasV6 && mtu < minDevice6MTU {
		return fmt.Errorf("%w: %d", ErrMTU6Min, mtu)
	}
	return nil
}
