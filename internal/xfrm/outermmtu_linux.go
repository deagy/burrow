//go:build linux

package xfrm

import (
	"fmt"
	"net"

	"github.com/vishvananda/netlink"
)

// OuterRouteMTU returns the MTU of the egress device the kernel routing table
// would use to reach dst, the outer ESP peer. It resolves the route with a FIB
// lookup (netlink RouteGet), falling back to the full route list when RouteGet
// errors, then reads the egress link's MTU. Errors are wrapped with context
// naming the destination and the failed step; the function never panics.
//
// Callers use this only at a real session open — never in dry-run or plan paths,
// which must stay deterministic and free of live netlink reads.
func OuterRouteMTU(dst net.IP) (int, error) {
	if len(dst) == 0 {
		return 0, fmt.Errorf("xfrm: outer route lookup: empty destination")
	}
	h, err := netlink.NewHandle()
	if err != nil {
		return 0, fmt.Errorf("xfrm: outer route lookup: open netlink handle: %w", err)
	}
	defer h.Close()

	routes, rerr := h.RouteGet(dst)
	if rerr != nil {
		// RouteGet is the authoritative FIB lookup. When it errors, fall back to
		// scanning the route list for the destination's address family.
		family := netlink.FAMILY_V4
		if dst.To4() == nil {
			family = netlink.FAMILY_V6
		}
		all, lerr := h.RouteList(nil, family)
		if lerr != nil {
			return 0, fmt.Errorf("xfrm: outer route lookup to %s: RouteGet: %w; RouteList: %v", dst, rerr, lerr)
		}
		if len(all) == 0 {
			return 0, fmt.Errorf("xfrm: outer route lookup to %s: RouteGet failed (%v) and no fallback route", dst, rerr)
		}
		routes = all
	} else if len(routes) == 0 {
		return 0, fmt.Errorf("xfrm: outer route lookup to %s: no route to destination", dst)
	}

	idx := routes[0].LinkIndex
	if idx == 0 {
		return 0, fmt.Errorf("xfrm: outer route lookup to %s: resolved route has no egress link", dst)
	}
	link, err := h.LinkByIndex(idx)
	if err != nil {
		return 0, fmt.Errorf("xfrm: outer route lookup to %s: read egress link %d: %w", dst, idx, err)
	}
	return link.Attrs().MTU, nil
}
