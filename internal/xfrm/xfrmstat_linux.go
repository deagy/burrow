//go:build linux

package xfrm

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// The kernel xfrm_stat counter the ESP oversize-drop status surface reads. The
// pin is by the owner's ruling of 2026-12-15 and the discovery-first clause it
// carries: XfrmOutStateModeError counts outbound packets the xfrm state's mode
// rejects — an oversize packet the security association cannot encapsulate. The
// full kernel counter-name set was enumerated on the dev host (kernel
// 7.0.0-48-generic, 32 counters): XfrmOutStateModeError is the only outbound
// mode-rejection counter the kernel offers, so the pin is this one name. The
// name fails loudly when absent rather than silently reading zero, because a
// counter-name typo would otherwise masquerade as "no drops".
const xfrmOutStateModeError = "XfrmOutStateModeError"

// ErrXfrmStatCounterMissing is the named error returned when the pinned
// oversize counter is absent from the xfrm_stat file.
var ErrXfrmStatCounterMissing = errors.New("xfrm stat oversize counter missing")

// XfrmOversizeStats holds the pinned outbound oversize-drop counter read from
// the kernel xfrm_stat file.
type XfrmOversizeStats struct {
	ModeError uint64 // XfrmOutStateModeError
}

// Total returns the oversize-drop count: the single pinned counter, per the
// kernel-name discovery above.
func (s XfrmOversizeStats) Total() uint64 { return s.ModeError }

// ReadXfrmStatOversize reads the kernel xfrm_stat file at path and returns the
// pinned oversize counter. It asserts the counter name is present; its absence
// returns ErrXfrmStatCounterMissing wrapped with context, so a typo or an
// absent counter never silently reads zero. Production callers pass the
// netns-scoped path (/proc/net/xfrm_stat, or /proc/thread-self/net/xfrm_stat for
// a per-thread namespace view).
func ReadXfrmStatOversize(path string) (XfrmOversizeStats, error) {
	counters, err := readXfrmStatCounters(path)
	if err != nil {
		return XfrmOversizeStats{}, err
	}
	return extractOversize(counters, path)
}

// readXfrmStatCounters parses the "name value" lines of the xfrm_stat file into
// a map. Errors are wrapped with the path for context.
func readXfrmStatCounters(path string) (map[string]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("xfrm: read %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	counters := make(map[string]uint64)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		val, perr := strconv.ParseUint(fields[1], 10, 64)
		if perr != nil {
			return nil, fmt.Errorf("xfrm: read %s: counter %q value %q: %w", path, name, fields[1], perr)
		}
		counters[name] = val
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("xfrm: read %s: %w", path, err)
	}
	return counters, nil
}

// extractOversize asserts the pinned counter name is present and returns its
// value. A missing name fails loudly with ErrXfrmStatCounterMissing so a typo
// or absent counter is never mistaken for zero drops.
func extractOversize(counters map[string]uint64, path string) (XfrmOversizeStats, error) {
	modeErr, ok := counters[xfrmOutStateModeError]
	if !ok {
		return XfrmOversizeStats{}, fmt.Errorf("xfrm: read %s: counter %q absent: %w", path, xfrmOutStateModeError, ErrXfrmStatCounterMissing)
	}
	return XfrmOversizeStats{ModeError: modeErr}, nil
}
