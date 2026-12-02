package main

// conf.go holds the wg-quick-flavored INI conf parser for `burrow up`
// and `burrow down`: a hand-rolled lexer, the two typed conf structs
// (clientConf for a [Server] client, serverConf for a [Daemon] server), and
// the validation that reuses the flag structs and validateLifecycle from
// main.go/lifecycle.go while duplicating the small inline cobra-body rules
// (tun name charset, queue range, mtu) that the flag path also applies.
//
// Every parse/validation error is fatal and carries "<file>:<line>: <what>".
// The structs expose pointers to freshly built flag structs so the later up.go
// lane can drive the same serve/dial paths, plus the resolved address and
// allowed-IP set for the apply path.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// maxConfBytes caps a conf file's size. The lexer reads the whole file, so
// bound it so a pathological file cannot exhaust memory. 64 KiB covers every
// key in the conf tables many times over.
const maxConfBytes = 64 * 1024

// maxAnchorBytes caps an anchor file's size. Anchors are small (a public key,
// a seed, a ring), so a generous bound keeps the audit's read bounded without
// refusing a legitimate file.
const maxAnchorBytes = 1 << 20

// --- INI lexer-lite ---------------------------------------------------------

// iniKey is one parsed "Key = value" line. value is verbatim to end of line
// with surrounding whitespace trimmed; the key is matched case-insensitively.
type iniKey struct {
	key   string
	value string
	line  int
}

// validPolicyName reports whether name is an authorized policy value. Unknown
// values are rejected at load time, not silently accepted — a typo like
// "aesgmc" or a case variant like "AESGCM" would otherwise load as a policy
// name the daemon cannot honor. Mutation: drop this call and the tests redden.
func validPolicyName(name string) bool {
	switch name {
	case "plain", "otp", "aesgcm":
		return true
	}
	return false
}

// checkPolicyValid validates a [Server]/[Daemon] Policy key. pk.line is the
// source line the key was declared on. Returns a conf-error if the value is
// outside plain|otp|aesgcm.
func checkPolicyValid(path string, pk iniKey, section string) error {
	if !validPolicyName(pk.value) {
		return fmt.Errorf("conf: %s:%d: [%s].Policy %q is not one of plain|otp|aesgcm", path, pk.line, section, pk.value)
	}
	return nil
}

// iniSection is one [Section] header with its ordered keys.
type iniSection struct {
	name  string
	line  int
	keys  []iniKey
	byKey map[string]int // lowercased key -> index into keys
}

// confSections indexes parsed sections by name while preserving input order so
// unknown-section errors can report the header line.
type confSections struct {
	order  []*iniSection
	byName map[string]*iniSection
}

func newConfSections(sections []*iniSection) *confSections {
	m := make(map[string]*iniSection, len(sections))
	order := make([]*iniSection, 0, len(sections))
	for _, s := range sections {
		lname := strings.ToLower(s.name)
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
func (c *confSections) get(name string) (*iniSection, bool) {
	s, ok := c.byName[strings.ToLower(name)]
	return s, ok
}

// get returns the key (case-insensitive) from a section, or ok=false.
func (s *iniSection) get(key string) (iniKey, bool) {
	idx, ok := s.byKey[strings.ToLower(key)]
	if !ok {
		return iniKey{}, false
	}
	return s.keys[idx], true
}

// parseINI reads and lexes a conf file into ordered sections. It performs the
// structural checks: size cap, [Section] headers, "Key = value" lines, duplicate
// sections, and duplicate keys within a section. Unknown keys, missing required
// keys, and bad value types are checked by the callers.
//
// This is the pathname-based entry used by the non-privileged flows (`down`
// and the exported loaders). The privileged up/serve flow reads through
// openConfSnapshot instead, which lexes the bytes of one open descriptor so
// the governance verdict and the parsed bytes cannot name different files.
func parseINI(path string) ([]*iniSection, error) {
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
func parseINIFromBytes(path string, data []byte) ([]*iniSection, error) {
	var sections []*iniSection
	cur := (func() *iniSection { return nil })()
	byName := map[string]*iniSection{}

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
			sec := &iniSection{name: name, line: line, byKey: map[string]int{}}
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
			return nil, fmt.Errorf("conf: %s:%d: duplicate key %s in [%s]", path, line, key, cur.name)
		}
		idx := len(cur.keys)
		cur.byKey[strings.ToLower(key)] = idx
		cur.keys = append(cur.keys, iniKey{key: key, value: value, line: line})
	}

	return sections, nil
}

// checkKeys reports the first key in section that is not in the known set. Keys
// are matched case-insensitively, exactly like iniSection.get, so a conf may
// write "endpoint" or "ENDPOINT" and still match the "Endpoint" key.
//
// An unknown key is fatal — burrow never ignores a key it cannot read — but a
// refusal that is one typo away from working says so: when the unknown key
// closely matches a real key of the same section, or is a key an older build
// accepted and this one removed, the error names the candidate. The strictness
// is unchanged; only the message grows a pointer at the fix.
func checkKeys(path string, section *iniSection, known map[string]bool, sectionName string) error {
	for _, k := range section.keys {
		low := strings.ToLower(k.key)
		if _, ok := known[low]; !ok {
			hint := ""
			if note := retiredKeyNote(sectionName, low); note != "" {
				hint = " (" + note + ")"
			} else if cand := closestKey(low, known); cand != "" {
				hint = fmt.Sprintf(" (did you mean %q?)", cand)
			}
			return fmt.Errorf("conf: %s:%d: unknown key %s in [%s]%s", path, k.line, k.key, sectionName, hint)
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
func getDuration(section *iniSection, key string) (time.Duration, int, bool, error) {
	k, ok := section.get(key)
	if !ok {
		return 0, 0, false, nil
	}
	d, err := time.ParseDuration(k.value)
	if err != nil {
		return 0, k.line, true, fmt.Errorf("%q: %w", k.value, err)
	}
	if d < 0 {
		return 0, k.line, true, fmt.Errorf("must be non-negative, got %s", d)
	}
	return d, k.line, true, nil
}

// --- typed conf structs -----------------------------------------------------

// clientConf is a parsed+validated client (dial) conf. It holds pointers to
// freshly built flag structs so up.go can reuse the serve/dial paths, plus the
// resolved address and allowed-IP set for the apply path.
type clientConf struct {
	shared   *tunnelFlags
	auth     *authFlags
	endpoint *endpointFlags
	life     *lifecycleFlags
	tun      *tunFlags

	// explicitPolicy reports whether [Server].Policy was set, so the caller can
	// warn on an explicit otp/plain downgrade.
	explicitPolicy bool
	address        netip.Addr // [Interface].Address (zero if absent)
	addressSet     bool
	allowedIPs     []netip.Prefix // [Interface].AllowedIPs (nil if absent)
	// The v6 surface. address6 (optional bare canonical IPv6) must
	// equal the server-assigned tun6_ip when set; allowedIPs6 (optional CSV of
	// strict IPv6 CIDRs, order preserved) is the v6 route set. Absent v6 keys
	// reproduce the v4-only behavior exactly.
	address6    netip.Addr // [Interface].Address6 (zero if absent)
	address6Set bool
	allowedIPs6 []netip.Prefix // [Interface].AllowedIPs6 (nil if absent)
}

// serverConf is a parsed+validated server (serve) conf.
type serverConf struct {
	shared   *tunnelFlags
	auth     *authFlags
	endpoint *endpointFlags
	life     *lifecycleFlags
	tun      *tunFlags
	daemon   *daemonFlags

	explicitPolicy bool
	address        netip.Prefix // [Interface].Address (CIDR)
	mtu            int          // [Interface].MTU (default 1420)
	// address6 is the optional v6 device address the daemon applies to its TUN
	// and whose prefix every session's record carries as prefix6. Zero prefix
	// and address6Set=false when the key is absent (v4-only daemon).
	address6    netip.Prefix
	address6Set bool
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
		"rekey": true, "keepalive": true, "deadtimeout": true,
	}
	daemonKeys = map[string]bool{
		"listen": true, "ports": true, "host": true, "policy": true,
		"clientkeyfile": true, "serverkeyfile": true, "tunqueue": true, "maxclients": true,
		"shutdowntimeout": true, "rekeymax": true, "idletimeout": true, "statussocket": true,
	}
	// tunnelKeys is the shared [Tunnel] section key set: transport knobs
	// that are identical on a client (dial) and a server (serve) conf. It holds
	// WriteTimeout — the per-frame write deadline that --write-timeout
	// already sets on the flag path, now reachable from conf — and Reconnect,
	// the client-side reconnect budget --reconnect feeds.
	tunnelKeys = map[string]bool{
		"writetimeout": true,
		"reconnect":    true,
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
// Reconnect is parsed as an integer in 0..reconnectBudgetMax, the
// same bound and the same default (0 = off) --reconnect carries. It is a client
// key: serverConfFromSections refuses it on a [Daemon] conf rather than accept
// a knob the listening side would ignore.
func applyTunnelSection(path string, cs *confSections, shared *tunnelFlags) error {
	tun, ok := cs.get("Tunnel")
	if !ok {
		return nil
	}
	if err := checkKeys(path, tun, tunnelKeys, "Tunnel"); err != nil {
		return err
	}
	if d, line, ok, derr := getDuration(tun, "WriteTimeout"); ok {
		if derr != nil {
			return fmt.Errorf("conf: %s:%d: WriteTimeout %s", path, line, derr)
		}
		shared.writeTimeout = d
	}
	if k, ok := tun.get("Reconnect"); ok {
		n, perr := strconv.Atoi(k.value)
		if perr != nil {
			return fmt.Errorf("conf: %s:%d: Reconnect %q: %w", path, k.line, k.value, perr)
		}
		if n < 0 || n > reconnectBudgetMax {
			return fmt.Errorf("conf: %s:%d: Reconnect must be 0..%d, got %d", path, k.line, reconnectBudgetMax, n)
		}
		shared.reconnect = n
		shared.reconnectSet = true
	}
	return nil
}

// LoadClientConf parses and validates a client (dial) conf.
func LoadClientConf(path string) (*clientConf, error) {
	sections, err := parseINI(path)
	if err != nil {
		return nil, err
	}
	return clientConfFromSections(path, sections)
}

// clientConfFromSections validates an already-lexed client conf. The up path
// drives it from the fd-bound snapshot; the exported loader's
// behavior for other callers is unchanged.
func clientConfFromSections(path string, sections []*iniSection) (*clientConf, error) {
	cs := newConfSections(sections)
	if err := checkKnownSections(path, cs, "client"); err != nil {
		return nil, err
	}

	iface, ok := cs.get("Interface")
	if !ok {
		return nil, fmt.Errorf("conf: %s: missing [Interface]", path)
	}
	if _, ok := cs.get("Daemon"); ok {
		return nil, fmt.Errorf("conf: %s: client conf must not have a [Daemon] section", path)
	}
	server, ok := cs.get("Server")
	if !ok {
		return nil, fmt.Errorf("conf: %s: missing [Server]", path)
	}

	cc := &clientConf{
		shared:   &tunnelFlags{net: "tcp"},
		auth:     &authFlags{},
		endpoint: &endpointFlags{},
		life:     &lifecycleFlags{},
		tun:      &tunFlags{queue: 256},
	}

	// Optional shared [Tunnel] section (WriteTimeout).
	if err := applyTunnelSection(path, cs, cc.shared); err != nil {
		return nil, err
	}

	if err := checkKeys(path, server, serverKeys, "Server"); err != nil {
		return nil, err
	}

	// Server.Endpoint / Server.Pports mutual exclusion (same rule as the flags).
	endpointKey, hasEndpoint := server.get("Endpoint")
	portsKey, hasPorts := server.get("Ports")
	if hasEndpoint && hasPorts {
		return nil, fmt.Errorf("conf: %s: Endpoint and Ports are mutually exclusive", path)
	}
	if !hasEndpoint && !hasPorts {
		return nil, fmt.Errorf("conf: %s: [Server] requires Endpoint or Ports", path)
	}
	if hasEndpoint {
		cc.endpoint.addr = endpointKey.value
	} else {
		cc.endpoint.ports = portsKey.value
		if hk, hasHost := server.get("Host"); hasHost {
			cc.endpoint.host = hk.value
		} else {
			cc.endpoint.host = "127.0.0.1"
		}
	}

	// Server.Policy (default aesgcm). Validated before it is loaded: an
	// out-of-set value is a hard conf error, not a silent policy downgrade.
	if pk, ok := server.get("Policy"); ok {
		if err := checkPolicyValid(path, pk, "Server"); err != nil {
			return nil, err
		}
		cc.shared.policy = pk.value
		cc.shared.policySet = true
		cc.explicitPolicy = true
	} else {
		cc.shared.policy = "aesgcm"
	}

	// Server.ClientID / Server.IdentityFile (both required).
	if k, ok := server.get("ClientID"); ok {
		cc.auth.clientID = k.value
	} else {
		return nil, fmt.Errorf("conf: %s: [Server].ClientID is required", path)
	}
	if k, ok := server.get("IdentityFile"); ok {
		cc.auth.identityFile = k.value
	} else {
		return nil, fmt.Errorf("conf: %s: [Server].IdentityFile is required", path)
	}
	// Server.ServerKey: the pinned server identity public key the client
	// verifies every v2 session against. The value is a path; its readability
	// is checked when the flow loads it, like IdentityFile. It is required, but
	// the required-check runs last so a conf that omits several keys reports
	// the first structural problem first, matching the other key checks.
	if k, ok := server.get("ServerKey"); ok {
		cc.auth.serverKey = k.value
	}

	// Server.Rekey / Keepalive / DeadTimeout (dial side lifecycle).
	if d, line, ok, derr := getDuration(server, "Rekey"); ok {
		if derr != nil {
			return nil, fmt.Errorf("conf: %s:%d: Rekey %s", path, line, derr)
		}
		cc.life.rekey = d
		cc.life.rekeySet = true
	} else {
		cc.life.rekey = defaultRekey
	}
	if d, line, ok, derr := getDuration(server, "Keepalive"); ok {
		if derr != nil {
			return nil, fmt.Errorf("conf: %s:%d: Keepalive %s", path, line, derr)
		}
		cc.life.keepalive = d
		cc.life.keepaliveSet = true
	} else {
		cc.life.keepalive = defaultKeepalive
	}
	if d, line, ok, derr := getDuration(server, "DeadTimeout"); ok {
		if derr != nil {
			return nil, fmt.Errorf("conf: %s:%d: DeadTimeout %s", path, line, derr)
		}
		cc.life.deadTimeout = d
		cc.life.deadSet = true
	} else {
		cc.life.deadTimeout = 0
	}

	if err := checkKeys(path, iface, ifaceKeys, "Interface"); err != nil {
		return nil, err
	}

	// Interface.Tun (required).
	if k, ok := iface.get("Tun"); ok {
		name := k.value
		if len(name) > 15 || !tunNameRE.MatchString(name) {
			// tun name charset: mirrors validateTun in tun_hook.go:64.
			return nil, fmt.Errorf("conf: %s:%d: --tun %q must be 1..15 bytes of [a-zA-Z0-9._-]", path, k.line, name)
		}
		cc.tun.name = name
	} else {
		return nil, fmt.Errorf("conf: %s: [Interface].Tun is required", path)
	}

	// Interface.Address (optional bare IPv4).
	if k, ok := iface.get("Address"); ok {
		addr, aerr := parseBareIPv4(k.value)
		if aerr != nil {
			return nil, fmt.Errorf("conf: %s:%d: Address %q: %w", path, k.line, k.value, aerr)
		}
		cc.address = addr
		cc.addressSet = true
	}

	// Interface.AllowedIPs (optional CSV of strict CIDRs).
	if k, ok := iface.get("AllowedIPs"); ok {
		ipss, ierr := parseAllowedIPs(k.value)
		if ierr != nil {
			return nil, fmt.Errorf("conf: %s:%d: AllowedIPs %q: %w", path, k.line, k.value, ierr)
		}
		cc.allowedIPs = ipss
	}

	// Interface.Address6 (optional bare canonical IPv6). When set it must equal
	// the server-assigned tun6_ip; the equality check lives in the up client.
	if k, ok := iface.get("Address6"); ok {
		addr, aerr := parseBareIPv6(k.value)
		if aerr != nil {
			return nil, fmt.Errorf("conf: %s:%d: Address6 %q: %w", path, k.line, k.value, aerr)
		}
		cc.address6 = addr
		cc.address6Set = true
	}

	// Interface.AllowedIPs6 (optional CSV of strict IPv6 CIDRs).
	if k, ok := iface.get("AllowedIPs6"); ok {
		ipss, ierr := parseAllowedIPv6s(k.value)
		if ierr != nil {
			return nil, fmt.Errorf("conf: %s:%d: AllowedIPs6 %q: %w", path, k.line, k.value, ierr)
		}
		cc.allowedIPs6 = ipss
	}

	// Interface.UpCmd / DownCmd (optional hooks).
	if k, ok := iface.get("UpCmd"); ok {
		cc.tun.upCmd = k.value
	}
	if k, ok := iface.get("DownCmd"); ok {
		cc.tun.downCmd = k.value
	}

	// Reuse validateLifecycle (lifecycle.go) for the dial-side durations.
	if err := validateLifecycle("dial", true, cc.life); err != nil {
		return nil, err
	}

	// Server.ServerKey is required (checked last so structural and earlier key
	// errors win, matching the other key checks' precedence).
	if cc.auth.serverKey == "" {
		return nil, fmt.Errorf("conf: %s: [Server].ServerKey is required", path)
	}

	return cc, nil
}

// LoadServerConf parses and validates a server (serve) conf.
func LoadServerConf(path string) (*serverConf, error) {
	sections, err := parseINI(path)
	if err != nil {
		return nil, err
	}
	return serverConfFromSections(path, sections)
}

// serverConfFromSections validates an already-lexed server conf. The up path
// drives it from the fd-bound snapshot; the exported loader's
// behavior for other callers is unchanged.
func serverConfFromSections(path string, sections []*iniSection) (*serverConf, error) {
	cs := newConfSections(sections)
	if err := checkKnownSections(path, cs, "server"); err != nil {
		return nil, err
	}

	iface, ok := cs.get("Interface")
	if !ok {
		return nil, fmt.Errorf("conf: %s: missing [Interface]", path)
	}
	if _, ok := cs.get("Server"); ok {
		return nil, fmt.Errorf("conf: %s: server conf must not have a [Server] section", path)
	}
	daemon, ok := cs.get("Daemon")
	if !ok {
		return nil, fmt.Errorf("conf: %s: missing [Daemon]", path)
	}

	sc := &serverConf{
		shared:   &tunnelFlags{net: "tcp"},
		auth:     &authFlags{},
		endpoint: &endpointFlags{},
		life:     &lifecycleFlags{},
		tun:      &tunFlags{queue: 256},
		daemon:   &daemonFlags{},
	}

	// Optional shared [Tunnel] section (WriteTimeout).
	if err := applyTunnelSection(path, cs, sc.shared); err != nil {
		return nil, err
	}
	// Reconnect is a client key. The listening side is reconnected to, it never
	// reconnects, so a [Daemon] conf that sets the key is
	// refused rather than accepted inert — the same stance serve takes against
	// --status-socket without --daemon.
	if sc.shared.reconnectSet {
		return nil, fmt.Errorf("conf: %s: [Tunnel] Reconnect is a client key; the listening side never reconnects", path)
	}

	if err := checkKeys(path, daemon, daemonKeys, "Daemon"); err != nil {
		return nil, err
	}

	// Daemon.Listen / Daemon.Ports mutual exclusion.
	listenKey, hasListen := daemon.get("Listen")
	portsKey, hasPorts := daemon.get("Ports")
	if hasListen && hasPorts {
		return nil, fmt.Errorf("conf: %s: Listen and Ports are mutually exclusive", path)
	}
	if !hasListen && !hasPorts {
		return nil, fmt.Errorf("conf: %s: [Daemon] requires Listen or Ports", path)
	}
	if hasListen {
		sc.endpoint.addr = listenKey.value
	} else {
		sc.endpoint.ports = portsKey.value
		if hk, hasHost := daemon.get("Host"); hasHost {
			sc.endpoint.host = hk.value
		} else {
			sc.endpoint.host = "127.0.0.1"
		}
	}

	// Daemon.Policy (default aesgcm). Validated before it is loaded: an
	// out-of-set value is a hard conf error, not a silent policy downgrade.
	if pk, ok := daemon.get("Policy"); ok {
		if err := checkPolicyValid(path, pk, "Daemon"); err != nil {
			return nil, err
		}
		sc.shared.policy = pk.value
		sc.shared.policySet = true
		sc.explicitPolicy = true
	} else {
		sc.shared.policy = "aesgcm"
	}

	// Daemon.ClientKeyFile (required).
	if k, ok := daemon.get("ClientKeyFile"); ok {
		sc.auth.clientKeyFile = k.value
	} else {
		return nil, fmt.Errorf("conf: %s: [Daemon].ClientKeyFile is required", path)
	}

	// Daemon.ServerKeyFile: the server identity seed the daemon signs every v2
	// session's proof with. A path; readability checked when the flow loads it,
	// like ClientKeyFile. Required, but the required-check runs last so the
	// other key checks keep their precedence.
	if k, ok := daemon.get("ServerKeyFile"); ok {
		sc.auth.serverKeyFile = k.value
	}

	// Daemon.TunQueue (default 256; range 16..4096, same as --tun-queue at
	// main.go:295 and validateTun in tun_hook.go:74).
	if k, ok := daemon.get("TunQueue"); ok {
		n, ierr := strconv.Atoi(k.value)
		if ierr != nil {
			return nil, fmt.Errorf("conf: %s:%d: TunQueue %q: %w", path, k.line, k.value, ierr)
		}
		if n < 16 || n > 4096 {
			return nil, fmt.Errorf("conf: %s:%d: TunQueue must be 16..4096, got %d", path, k.line, n)
		}
		sc.tun.queue = n
		sc.tun.queueSet = true
	} else {
		sc.tun.queue = 256
	}

	// Daemon.MaxClients (default 64) and ShutdownTimeout (default 10s).
	if k, ok := daemon.get("MaxClients"); ok {
		n, ierr := strconv.Atoi(k.value)
		if ierr != nil {
			return nil, fmt.Errorf("conf: %s:%d: MaxClients %q: %w", path, k.line, k.value, ierr)
		}
		if n < 0 {
			return nil, fmt.Errorf("conf: %s:%d: MaxClients must be non-negative, got %d", path, k.line, n)
		}
		sc.daemon.maxClients = n
	} else {
		sc.daemon.maxClients = 64
	}
	if d, line, ok, derr := getDuration(daemon, "ShutdownTimeout"); ok {
		if derr != nil {
			return nil, fmt.Errorf("conf: %s:%d: ShutdownTimeout %s", path, line, derr)
		}
		sc.daemon.shutdownTimeout = d
	} else {
		sc.daemon.shutdownTimeout = 10 * time.Second
	}

	// Daemon.StatusSocket (optional; absent = no status control socket). The
	// lexer already trimmed the value, so a present-but-empty or whitespace-only
	// value arrives empty and is rejected: a socket path with nothing in it is a
	// typo, not a disabled socket (that is what omitting the key is for).
	if k, ok := daemon.get("StatusSocket"); ok {
		if k.value == "" {
			return nil, fmt.Errorf("conf: %s:%d: StatusSocket must not be empty", path, k.line)
		}
		sc.daemon.statusSocket = k.value
	}

	// Daemon.RekeyMax (default defaultRekeyMax) and IdleTimeout (default 0).
	if d, line, ok, derr := getDuration(daemon, "RekeyMax"); ok {
		if derr != nil {
			return nil, fmt.Errorf("conf: %s:%d: RekeyMax %s", path, line, derr)
		}
		sc.life.rekeyMax = d
		sc.life.rekeyMaxSet = true
	} else {
		sc.life.rekeyMax = defaultRekeyMax
	}
	if d, line, ok, derr := getDuration(daemon, "IdleTimeout"); ok {
		if derr != nil {
			return nil, fmt.Errorf("conf: %s:%d: IdleTimeout %s", path, line, derr)
		}
		sc.life.idleTimeout = d
		sc.life.idleSet = true
	} else {
		sc.life.idleTimeout = 0
	}

	if err := checkKeys(path, iface, serverIfaceKeys, "Interface"); err != nil {
		return nil, err
	}

	// Interface.Tun (required).
	if k, ok := iface.get("Tun"); ok {
		name := k.value
		if len(name) > 15 || !tunNameRE.MatchString(name) {
			return nil, fmt.Errorf("conf: %s:%d: --tun %q must be 1..15 bytes of [a-zA-Z0-9._-]", path, k.line, name)
		}
		sc.tun.name = name
	} else {
		return nil, fmt.Errorf("conf: %s: [Interface].Tun is required", path)
	}

	// Interface.Address (required CIDR). A device address may carry a non-zero
	// host part (wg-quick semantics), so it uses parseDeviceAddress, not the
	// strict route-CIDR parser.
	if k, ok := iface.get("Address"); ok {
		prefix, cerr := parseDeviceAddress(k.value)
		if cerr != nil {
			return nil, fmt.Errorf("conf: %s:%d: Address %q: %w", path, k.line, k.value, cerr)
		}
		sc.address = prefix
	} else {
		return nil, fmt.Errorf("conf: %s: [Interface].Address is required", path)
	}

	// Interface.Address6 (optional v6 device CIDR). When set, upServer applies
	// it to the device and every session's record carries its prefix as prefix6
	// (for clients whose ring entry pins a tun6_ip). A device address may carry
	// a non-zero host part (wg-quick semantics), so it uses parseDeviceAddress6.
	if k, ok := iface.get("Address6"); ok {
		prefix, cerr := parseDeviceAddress6(k.value)
		if cerr != nil {
			return nil, fmt.Errorf("conf: %s:%d: Address6 %q: %w", path, k.line, k.value, cerr)
		}
		sc.address6 = prefix
		sc.address6Set = true
	}

	// Interface.MTU (default 1420; same validation as --mtu in main.go:408-414,
	// 519-521).
	if k, ok := iface.get("MTU"); ok {
		n, ierr := strconv.Atoi(k.value)
		if ierr != nil {
			return nil, fmt.Errorf("conf: %s:%d: MTU %q: %w", path, k.line, k.value, ierr)
		}
		if n < 0 {
			return nil, fmt.Errorf("conf: %s:%d: MTU must be non-negative, got %d", path, k.line, n)
		}
		if n == 0 {
			return nil, fmt.Errorf("conf: %s:%d: MTU must be positive with --tun, got 0", path, k.line)
		}
		// The same device-MTU gate the flag path and the key-ring reload run
		// (see assignment.go): the value is applied to the device AND
		// advertised to every client, so it must fit the record's 16-bit field,
		// clear the minimum IPv4 link MTU, and — when [Interface].Address6 asks
		// for an IPv6 address on the device — clear the 1280-byte IPv6 minimum
		// the kernel requires to keep that address.
		if err := validateDeviceMTU(n, sc.address6Set); err != nil {
			return nil, fmt.Errorf("conf: %s:%d: MTU: %w", path, k.line, err)
		}
		sc.shared.mtu = n
		sc.shared.mtuSet = true
		sc.mtu = n
	} else {
		sc.mtu = defaultPacketMTU
	}

	// Interface.UpCmd / DownCmd (optional hooks).
	if k, ok := iface.get("UpCmd"); ok {
		sc.tun.upCmd = k.value
	}
	if k, ok := iface.get("DownCmd"); ok {
		sc.tun.downCmd = k.value
	}

	// Reuse validateLifecycle for the serve-side durations.
	if err := validateLifecycle("serve", true, sc.life); err != nil {
		return nil, err
	}

	// Daemon.ServerKeyFile is required (checked last so the other key checks
	// keep their precedence).
	if sc.auth.serverKeyFile == "" {
		return nil, fmt.Errorf("conf: %s: [Daemon].ServerKeyFile is required", path)
	}

	return sc, nil
}

// ErrConfGovernance is the terminal refusal returned by auditConfGovernance
// when a conf that configures root-run hooks is writable outside root.
// It is a sentinel so the up path and its tests can name the
// governance refusal apart from a parse error.
var ErrConfGovernance = errors.New("conf writable outside root with hooks configured")

// governanceFile is the governance view of one on-disk file.
type governanceFile struct {
	path  string
	mode  os.FileMode
	owner int
	// loose: writable by someone who is neither root nor the effective user.
	loose bool
	// leaky: readable by group or other.
	leaky bool
}

// governanceFromInfo derives the governance bits from already-obtained file
// metadata — an fstat of the open conf descriptor, or an os.Stat of a secret
// path. The bool reports whether the metadata carried what the ruling needs;
// a false must be failed closed on by the caller, never
// skipped as if it were compliant.
func governanceFromInfo(path string, info os.FileInfo) (governanceFile, bool) {
	owner, ok := fileOwnerUID(info)
	if !ok {
		return governanceFile{path: path}, false
	}
	mode := info.Mode().Perm()
	// Writable outside root means a group/other write bit, or an owner who is
	// neither root nor the effective user running the privileged flow.
	loose := mode&0o022 != 0 || (owner != 0 && owner != os.Geteuid())
	leaky := mode&0o044 != 0
	return governanceFile{path: path, mode: mode, owner: owner, loose: loose, leaky: leaky}, true
}

// inspectGovernanceFile stats path and derives its governance bits. It is the
// pathname-based view, used for the secret files the audit only warns about
// (their own reader reports an absent file) and for the compatibility wrapper
// below. The privileged conf verdict does NOT come from here: it comes from
// the conf snapshot's fstat. The check is written for the
// privileged case: burrow `up` runs UpCmd/DownCmd through /bin/sh -c as root,
// so a conf writable by anyone but root is an execution grant a non-root user
// could silently use to run code as root, and a group/other-readable secret
// leaks the key.
func inspectGovernanceFile(path string) (governanceFile, error) {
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
	path     string
	gov      governanceFile
	govErr   error // non-nil: the open descriptor's metadata was unavailable
	sections []*iniSection
}

// openConfSnapshot opens path once, fstats the open file, reads its bytes
// from that same descriptor under the maxConfBytes bound, and lexes exactly
// those bytes. A failed open is an error like the legacy loader's. A failed
// fstat does not fail the load: it sets govErr, which the privileged
// audit turns into a refusal — fail closed at the point of the security
// decision, not at the point of reading.
func openConfSnapshot(path string) (*confSnapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("conf: %s: read: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	snap := &confSnapshot{path: path, gov: governanceFile{path: path}}
	if info, serr := f.Stat(); serr == nil {
		gv, ok := governanceFromInfo(path, info)
		if ok {
			snap.gov = gv
		} else {
			snap.govErr = errors.New("governance metadata unavailable")
		}
		if info.Size() > int64(maxConfBytes) {
			return nil, fmt.Errorf("conf: %s: conf file too large (%d bytes, max %d)",
				path, info.Size(), maxConfBytes)
		}
	} else {
		snap.govErr = serr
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
	snap.sections = sections
	return snap, nil
}

// auditConfSnapshot applies the governance ruling at the up/serve entry (NOT inside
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
// is skipped (its own reader reports the absence). The conf-with-hooks loose
// case REFUSES (a real trust decision would be made silently); every other
// finding is a WARN.
func auditConfSnapshot(gov governanceFile, govErr error, root, hasHooks bool, secretPaths []string) (warnings []string, refusal error) {
	if !root {
		return nil, nil
	}
	if govErr != nil {
		return nil, fmt.Errorf("burrow: conf %s: file metadata unavailable; refusing to start (%w; %v)",
			gov.path, ErrConfGovernance, govErr)
	}
	if gov.loose {
		line := fmt.Sprintf("burrow: conf %s: mode %04o owned by uid %d, writable outside root", gov.path, gov.mode, gov.owner)
		if hasHooks {
			return nil, fmt.Errorf("%s; refusing to run root hooks (%w)", line, ErrConfGovernance)
		}
		warnings = append(warnings, line)
	}
	for _, sp := range secretPaths {
		if sp == "" {
			continue
		}
		if f, err := inspectGovernanceFile(sp); err == nil && f.leaky {
			warnings = append(warnings, fmt.Sprintf("burrow: secret %s: mode %04o readable by group or other", f.path, f.mode))
		}
	}
	return warnings, nil
}

// auditConfGovernance is the pathname-based entry kept for tests and callers
// that hold only a path: it stats the path once and delegates to the
// snapshot core. A stat failure now yields the metadata REFUSAL,
// where the pre-fix audit passed.
func auditConfGovernance(confPath string, root, hasHooks bool, secretPaths []string) (warnings []string, refusal error) {
	gov, err := inspectGovernanceFile(confPath)
	if err != nil {
		gov = governanceFile{path: confPath}
	}
	return auditConfSnapshot(gov, err, root, hasHooks, secretPaths)
}

// ErrAnchorGovernance is the terminal refusal returned by auditTrustAnchors
// when a trust anchor a root-run flow authenticates against is writable
// outside root. It is a sentinel so callers and tests can name the anchor
// governance refusal apart from every other startup error, in the same style
// as ErrConfGovernance.
var ErrAnchorGovernance = errors.New("trust anchor writable outside root")

// ErrAnchorNotRegular names the refusal when an anchor path resolves to a
// non-regular file (a FIFO, device, socket, ...). It is a named error so
// startup and reload can fail fast with a distinct, greppable message instead
// of blocking on an open() of the wrong type.
var ErrAnchorNotRegular = errors.New("trust anchor is not a regular file")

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
	if gov.loose {
		return fmt.Errorf("parent directory %s of %s is writable outside root", dir, path)
	}
	return nil
}

// auditTrustAnchorsBytes is the byte-bound form of the trust-anchor audit:
// it reads each anchor from the descriptor it fstats and returns the bytes so
// the consumer parses exactly what was governed. A path that does not exist is
// skipped (its own reader reports the absence). Non-regular files are refused
// by name on both axes (a FIFO planted at the path is never read); on the
// privileged axis, metadata that cannot be inspected also refuses, fail-closed.
// Off root, the per-anchor verdict (loose/warn) is a no-op — a
// non-privileged process holds nothing extra to grant — but the bytes are
// always returned, so a consumer parses exactly what the audit saw. The
// returned map is keyed by path.
func auditTrustAnchorsBytes(root bool, paths ...string) (warnings []string, audited map[string][]byte, refusal error) {
	audited = make(map[string][]byte, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		f, data, err := openAnchorFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, ErrAnchorNotRegular) {
				return nil, nil, fmt.Errorf("burrow: trust anchor %s: %w; refusing to assume it is safe (%w)", p, err, ErrAnchorGovernance)
			}
			if root {
				return nil, nil, fmt.Errorf("burrow: trust anchor %s: file metadata unavailable; refusing to assume it is safe (%w; %v)", p, ErrAnchorGovernance, err)
			}
			continue
		}
		if perr := parentDirAudit(p, root); perr != nil {
			return nil, nil, fmt.Errorf("burrow: trust anchor %s: %w (%w)", p, perr, ErrAnchorGovernance)
		}
		audited[p] = data
		if !root {
			continue
		}
		if f.loose {
			return nil, nil, fmt.Errorf("burrow: trust anchor %s: mode %04o owned by uid %d, writable outside root; refusing to authenticate against it (%w)",
				f.path, f.mode, f.owner, ErrAnchorGovernance)
		}
		if f.mode&0o077 != 0 {
			warnings = append(warnings, fmt.Sprintf("burrow: trust anchor %s: mode %04o is looser than 0600", f.path, f.mode))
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
	warnings, _, refusal = auditTrustAnchorsBytes(root, paths...)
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
	f, err := os.OpenFile(path, os.O_RDONLY|oNoFollow|oNonblock, 0)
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

// auditPrivateSeedsBytes is the byte-bound form of the private-seed audit:
// same contract as auditTrustAnchorsBytes — non-regular files refused by name
// on both axes, missing files skipped, off-root verdicts a no-op — plus
// refusal of group/other-readable seeds on the privileged axis.
func auditPrivateSeedsBytes(root bool, paths ...string) (warnings []string, audited map[string][]byte, refusal error) {
	audited = make(map[string][]byte, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		f, data, err := openAnchorFile(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if errors.Is(err, ErrAnchorNotRegular) {
				return nil, nil, fmt.Errorf("burrow: private seed %s: %w; refusing to use it (%w)", p, err, ErrAnchorGovernance)
			}
			if root {
				return nil, nil, fmt.Errorf("burrow: private seed %s: file metadata unavailable; refusing to assume it is safe (%w; %v)", p, ErrAnchorGovernance, err)
			}
			continue
		}
		if perr := parentDirAudit(p, root); perr != nil {
			return nil, nil, fmt.Errorf("burrow: private seed %s: %w (%w)", p, perr, ErrAnchorGovernance)
		}
		audited[p] = data
		if !root {
			continue
		}
		if f.loose {
			return nil, nil, fmt.Errorf("burrow: private seed %s: mode %04o owned by uid %d, writable outside root; refusing to use it (%w)",
				f.path, f.mode, f.owner, ErrAnchorGovernance)
		}
		if f.leaky {
			return nil, nil, fmt.Errorf("burrow: private seed %s: mode %04o readable by group or other; refusing to use it (%w)",
				f.path, f.mode, ErrAnchorGovernance)
		}
	}
	return nil, audited, nil
}

// auditPrivateSeeds refuses a private seed — the server key file and the
// client identity file — that is group/other-readable or writable outside
// root. This is a distinct class from the public-anchor rule: anchor content
// is public, so a loose read is advisory, but a private seed is the key
// itself, so a loose read is a refusal. The refusal is terminal and carries
// ErrAnchorGovernance, the same sentinel the public-anchor refusal uses.
// Off root the audit is a no-op, exactly like the public-anchor audit.
func auditPrivateSeeds(root bool, paths ...string) (warnings []string, refusal error) {
	warnings, _, refusal = auditPrivateSeedsBytes(root, paths...)
	return warnings, refusal
}

// trustAnchorAudit is the call-site seam for auditTrustAnchors: every point
// that uses a PUBLIC anchor for authentication — the daemon key ring (startup
// and SIGHUP reload), a dial's pinned server key, a client's pinned server
// key — routes through it. Tests capture the audited paths (or install a
// synthetic refusal) through the seam; the root end-to-end refusal is pinned
// against the real function by BURROW_REQUIRE_ROOT.
var trustAnchorAudit = auditTrustAnchors

var trustAnchorAuditBytes = auditTrustAnchorsBytes

// privateSeedAudit is the call-site seam for auditPrivateSeeds: every point
// that uses a PRIVATE seed — a daemon's server key file, a client's identity
// file — routes through it. The private-seed class refuses a group/other-
// readable seed (a loose read is a refusal, not a warning), distinct from the
// public-anchor warn rule. Tests capture the audited paths (or install a
// synthetic refusal) through the seam.
var privateSeedAudit = auditPrivateSeeds

var privateSeedAuditBytes = auditPrivateSeedsBytes

// renderAuditWarnings prints governance warnings to stderr, serialized.
func renderAuditWarnings(stderr io.Writer, warns []string) {
	lw := &lockedWriter{w: stderr}
	for _, w := range warns {
		_, _ = fmt.Fprintln(lw, w)
	}
}

// auditAnchorsForRunBytes runs the trust-anchor audit for paths, renders the
// warnings to stderr, and returns the audited bytes keyed by path so the
// caller can parse exactly what was governed instead of reopening the path.
// The refusal is returned for the caller to propagate.
func auditAnchorsForRunBytes(stderr io.Writer, paths ...string) (map[string][]byte, error) {
	warns, audited, refusal := trustAnchorAuditBytes(os.Geteuid() == 0, paths...)
	if refusal != nil {
		return nil, refusal
	}
	renderAuditWarnings(stderr, warns)
	return audited, nil
}

// auditPrivateSeedsForRunBytes is the private-seed form of
// auditAnchorsForRunBytes: same governance and warning rendering, plus the
// audited bytes keyed by path.
func auditPrivateSeedsForRunBytes(stderr io.Writer, paths ...string) (map[string][]byte, error) {
	warns, audited, refusal := privateSeedAuditBytes(os.Geteuid() == 0, paths...)
	if refusal != nil {
		return nil, refusal
	}
	renderAuditWarnings(stderr, warns)
	return audited, nil
}

// checkKnownSections reports the first section whose name is not one of
// Interface/Server/Daemon, so an unknown section is fatal before per-section
// key validation runs.
func checkKnownSections(path string, cs *confSections, mode string) error {
	allowed := map[string]bool{"interface": true, "server": true, "daemon": true, "tunnel": true}
	for _, s := range cs.order {
		if _, ok := allowed[strings.ToLower(s.name)]; ok {
			continue
		}
		return fmt.Errorf("conf: %s:%d: unknown section [%s]", path, s.line, s.name)
	}
	return nil
}
