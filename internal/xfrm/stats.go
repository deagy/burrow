//go:build linux

package xfrm

import (
	"errors"

	"github.com/vishvananda/netlink"
)

// ErrStateNotFound names a SA that the selector does not carry: the read-back
// found nothing matching, so there are no counters to keep. Callers treat it
// as "nothing to record", never as an install fault.
var ErrStateNotFound = errors.New("xfrm: state not found in selector")

// SAStats is one SA's cumulative kernel counters, read back from the kernel
// before a delete so the delete does not lose the counts (owner's ruling of
// 2026-12-13). Field names mirror the kernel's own counter names as netlink
// surfaces them: Bytes and Packets are the cumulative processed totals,
// ReplayWindow counts frames seen inside the replay window, Replay counts
// replay events, and Failed counts integrity-check failures. They are NOT
// renamed into lossy labels (e.g. "frames_lost") — the kernel's meaning is
// kept so /proc/net/xfrm_stat deltas can be cross-checked against them.
type SAStats struct {
	// ReqID and SPI identify the SA the counters belong to.
	ReqID int
	SPI   uint32
	// Bytes and Packets are the SA's cumulative processed totals.
	Bytes   uint64
	Packets uint64
	// ReplayWindow is the count of frames seen inside the replay window.
	ReplayWindow uint32
	// Replay is the count of replay events (duplicate frames the window caught).
	Replay uint32
	// Failed is the count of integrity-check failures on this SA.
	Failed uint32
}

// StateGetOne reads one SA's cumulative counters by exact identity (reqid +
// spi + ownership) from a full SAD dump, the same enumerate-and-match
// discipline DeleteSAOne uses (owner's ruling of 2026-12-13). The kernel
// carries per-SA statistics on every state it reports, so no second GETSA
// round-trip is needed. Returns ErrStateNotFound when the selector does not
// carry the SA; other errors are kernel read faults.
func (inst *Installer) StateGetOne(sel Selector, reqid int, spi uint32) (SAStats, error) {
	states, err := inst.handle.XfrmStateList(netlink.FAMILY_ALL)
	if err != nil {
		return SAStats{}, err
	}
	for i := range states {
		st := &states[i]
		if st.Reqid == reqid && uint32(st.Spi) == spi && sel.ownsIfid(st.Ifid) {
			return statsFromXfrmState(*st), nil
		}
	}
	return SAStats{}, ErrStateNotFound
}

// StateGetOwned reads the cumulative counters of every SA the selector carries,
// from the same full SAD dump ListSAs filters. Used at teardown: the session
// keeps its accumulated counts even though the kernel deletes the SAs.
func (inst *Installer) StateGetOwned(sel Selector) ([]SAStats, error) {
	states, err := inst.ListSAs(sel)
	if err != nil {
		return nil, err
	}
	out := make([]SAStats, 0, len(states))
	for i := range states {
		out = append(out, statsFromXfrmState(states[i]))
	}
	return out, nil
}

// statsFromXfrmState copies the kernel's per-SA counters into SAStats with the
// kernel's own names kept.
func statsFromXfrmState(st netlink.XfrmState) SAStats {
	return SAStats{
		ReqID:        st.Reqid,
		SPI:          uint32(st.Spi),
		Bytes:        st.Statistics.Bytes,
		Packets:      st.Statistics.Packets,
		ReplayWindow: st.Statistics.ReplayWindow,
		Replay:       st.Statistics.Replay,
		Failed:       st.Statistics.Failed,
	}
}
