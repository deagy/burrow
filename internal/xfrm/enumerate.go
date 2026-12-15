//go:build linux

package xfrm

import (
	"fmt"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
)

// ListSAs returns the kernel SAs the selector owns, filtered from a full SAD
// dump. It is the enumeration half of startup reconciliation: list by the
// ownership range, act only on what comes back (owner's ruling of 2026-12-13).
func (inst *Installer) ListSAs(sel Selector) ([]netlink.XfrmState, error) {
	states, err := inst.handle.XfrmStateList(nl.FAMILY_ALL)
	if err != nil {
		return nil, fmt.Errorf("xfrm: list SAs for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
	}
	owned := make([]netlink.XfrmState, 0, len(states))
	for i := range states {
		if selectorOwnsSA(sel, &states[i]) {
			owned = append(owned, states[i])
		}
	}
	return owned, nil
}

// ListPolicies returns the kernel policies the selector owns, filtered from a
// full policy dump with the same discipline as ListSAs.
func (inst *Installer) ListPolicies(sel Selector) ([]netlink.XfrmPolicy, error) {
	policies, err := inst.handle.XfrmPolicyList(nl.FAMILY_ALL)
	if err != nil {
		return nil, fmt.Errorf("xfrm: list policies for selector [%d, %d]: %w", sel.Lo, sel.Hi, err)
	}
	owned := make([]netlink.XfrmPolicy, 0, len(policies))
	for i := range policies {
		if selectorOwnsPolicy(sel, &policies[i]) {
			owned = append(owned, policies[i])
		}
	}
	return owned, nil
}
