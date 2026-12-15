package xfrm

// ESP outer-MTU budget arithmetic. An ESP-encapsulated packet adds a fixed
// on-wire overhead on top of the inner (plaintext) packet, so the tun device
// MTU must be the outer path MTU minus that overhead. Each constant below
// cites the kernel rule or RFC that fixes its size; these are the sizes the
// shipped kernel-ESP data plane actually produces (the owner's ruling of
// 2026-12-15). The function is pure portable arithmetic — no netlink, no build
// tag — so every platform can compute the budget.

const (
	// espHeader is the ESP header: SPI (4 bytes) + sequence number (4 bytes).
	// RFC 4303 section 2.2.
	espHeader = 8

	// espICV is the integrity check value for a 128-bit AEAD algorithm. The
	// shipped cipher is aesgcm, i.e. rfc4106(gcm(aes)); RFC 4106 section 3.3
	// fixes ICV-128 at 16 bytes.
	espICV = 16

	// espPadTrailer is the block-alignment padding budget the kernel's
	// rfc4106(gcm(aes)) transform actually emits: padding plus the 2-byte
	// pad-length field plus the 1-byte next-header trailer, bounded by the GCM
	// block alignment the kernel observes. RFC 4303's theoretical worst case
	// (255 pad + 2) is documented elsewhere and is deliberately NOT budgeted
	// here — the budget uses the shipped transform's observed bound.
	espPadTrailer = 16

	// outerIPv4 and outerIPv6 are the outer IP header sizes the tunnel prepends.
	outerIPv4 = 20 // RFC 791 IPv4 header, no options.
	outerIPv6 = 40 // RFC 2460 IPv6 fixed header.

	// udpEncap is the UDP-encapsulation overhead: an 8-byte UDP header plus an
	// 8-byte non-ESP marker (RFC 3948 section 2.2) that rides when the ESP
	// packet is wrapped in UDP — the espinudp encap the shipped data plane uses.
	udpEncap = 16

	// espESN is the extended sequence number overhead. ESN is off in the shipped
	// topology, so it contributes 0; RFC 4303 section 2.3 would add 8 when it
	// were enabled.
	espESN = 0
)

// MTUBudget returns the largest inner (tun device) MTU that fits an
// ESP-encapsulated packet on an outer path of outerMTU bytes. outerIsV6 selects
// the 40-byte IPv6 outer header over the 20-byte IPv4 one; udpEncapOn adds the
// UDP + marker overhead when the ESP packet is wrapped in UDP. The result is
// outerMTU minus the summed ESP, outer-header, and encap overhead. Callers
// refuse — never clamp — when the result would breach a device-MTU floor.
func MTUBudget(outerMTU int, outerIsV6, udpEncapOn bool) int {
	overhead := espHeader + espICV + espPadTrailer + espESN
	if outerIsV6 {
		overhead += outerIPv6
	} else {
		overhead += outerIPv4
	}
	if udpEncapOn {
		overhead += udpEncap
	}
	return outerMTU - overhead
}
