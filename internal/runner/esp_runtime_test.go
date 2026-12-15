//go:build linux

package runner

// esp_runtime_test.go pins the daemon-side ESP runtime's pure decision
// helpers against the owner's ruling of 2026-12-13: the ownership-range base
// derivation, the TCP-port law, the drain classifier, the block allocator, and
// the NAT-T keepalive send. The rooted kernel witnesses live in
// esp_runtime_root_test.go; this file is the non-root half.
//
// Mutation targets (witness classes):
//   - edit espSelectorBase's multiplier and the disjointness pin reddens;
//   - drop the port-law refusal from espListeningPort and the unix-refusal
//     arm reddens;
//   - invert espDrainIsESP's SPI test and the classifier table reddens.

import (
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestEspSelectorBase pins the ownership-range derivation: base = 32 * (port
// mod 1024), and the widest possible range must stay strictly below the
// client's fixed [32768, 32799] band so two instances and the client can never
// collide on reqids.
func TestEspSelectorBase(t *testing.T) {
	cases := []struct{ port, want int }{
		{24100, 32 * (24100 % 1024)}, // 17536
		{24101, 32 * (24101 % 1024)}, // 17568
		{0, 0},
		{1024, 0},
		{1023, 32 * 1023}, // 32736: the widest base
	}
	for _, tc := range cases {
		got := espSelectorBase(tc.port)
		if got != tc.want {
			t.Errorf("espSelectorBase(%d) = %d, want %d", tc.port, got, tc.want)
		}
	}
	// The disjointness law: every base plus the instance width stays below the
	// client band's floor.
	for port := 0; port < 65536; port++ {
		base := espSelectorBase(port)
		top := base + espInstanceWidth - 1
		if top >= 32768 {
			t.Fatalf("port %d: range top %d collides with the client band [32768, 32799]", port, top)
		}
	}
	// Two distinct ports must yield distinct bases modulo the width, or the
	// ranges could overlap. Ports 24100 and 24101 differ by 1 mod 1024.
	if espSelectorBase(24100) == espSelectorBase(24101) {
		t.Fatal("ports 24100 and 24101 share a base; ranges would overlap")
	}
}

// TestEspListeningPort pins the TCP-port law: a parseable TCP address yields
// its port; a unix path, an empty string, an unparseable port, and an
// out-of-range port are all named refusals. An empty host (":4500") is a valid
// wildcard TCP bind.
func TestEspListeningPort(t *testing.T) {
	ok := []struct {
		addr string
		want int
	}{
		{"127.0.0.1:24100", 24100},
		{":4500", 4500},
		{"[::1]:24101", 24101},
	}
	for _, tc := range ok {
		got, err := espListeningPort(tc.addr)
		if err != nil {
			t.Errorf("espListeningPort(%q): unexpected refusal: %v", tc.addr, err)
			continue
		}
		if got != tc.want {
			t.Errorf("espListeningPort(%q) = %d, want %d", tc.addr, got, tc.want)
		}
	}
	refuse := []string{
		"/run/burrow.sock", // unix path: no host:port split
		"",                 // empty: no split
		"127.0.0.1:notaport",
		"127.0.0.1:0", // port 0 is not a listening port
		"127.0.0.1:70000",
	}
	for _, addr := range refuse {
		_, err := espListeningPort(addr)
		if err == nil {
			t.Errorf("espListeningPort(%q): expected a named refusal, got nil", addr)
		}
	}
}

// TestEspDrainClassifier pins the ruled drain classifier: a datagram is ESP-shaped
// when it carries at least 4 bytes whose first-4-byte big-endian value is
// nonzero (the SPI field). SPI == 0 — keepalives, stray senders — is ordinary
// UDP traffic and is never ESP.
func TestEspDrainClassifier(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
		want bool
	}{
		{"empty is not ESP", nil, false},
		{"three bytes is not ESP", []byte{1, 2, 3}, false},
		{"zero SPI is not ESP", []byte{0, 0, 0, 0, 0xff}, false},
		{"nonzero SPI is ESP", []byte{0x00, 0x00, 0x99, 0x01, 0xff}, true},
		{"keepalive byte alone is not ESP", []byte{0xff}, false},
		{"large SPI is ESP", []byte{0xff, 0xff, 0xff, 0xff}, true},
	}
	for _, tc := range cases {
		got := espDrainIsESP(tc.b)
		if got != tc.want {
			t.Errorf("%s: espDrainIsESP(%v) = %v, want %v", tc.name, tc.b, got, tc.want)
		}
	}
}

// FuzzEspDrainClassifier pins the classifier against arbitrary byte strings:
// the result must equal the first-4-byte big-endian test on every input of at
// least 4 bytes, and false on everything shorter.
func FuzzEspDrainClassifier(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0x00, 0x00, 0x99, 0x01})
	f.Add([]byte{0xff})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		got := espDrainIsESP(b)
		if len(b) < 4 {
			if got {
				t.Fatalf("short input %v classified as ESP", b)
			}
			return
		}
		spi := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		if got != (spi != 0) {
			t.Fatalf("input %v: classifier=%v, SPI!=0 is %v", b, got, spi != 0)
		}
	})
}

// TestEspBlockAllocator pins the per-session ownership allocator: eight blocks
// are handed out, the ninth is a named exhaustion refusal, and a released block
// is reused. Exhaustion is the named per-session refusal the ruling carries.
func TestEspBlockAllocator(t *testing.T) {
	inst := &espInstance{taken: [espMaxSessions]bool{}, peers: map[int]netip.Addr{}}
	seen := make(map[int]bool)
	for i := 0; i < espMaxSessions; i++ {
		block, err := inst.takeBlock()
		if err != nil {
			t.Fatalf("takeBlock %d: %v", i, err)
		}
		if block < 0 || block >= espMaxSessions {
			t.Fatalf("takeBlock %d returned out-of-range block %d", i, block)
		}
		if seen[block] {
			t.Fatalf("takeBlock %d handed out a duplicate block %d", i, block)
		}
		seen[block] = true
	}
	if _, err := inst.takeBlock(); err == nil {
		t.Fatal("the ninth takeBlock succeeded; the instance range must be exhausted")
	} else if !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("exhaustion refusal does not name exhaustion: %v", err)
	}
	inst.releaseBlock(0)
	block, err := inst.takeBlock()
	if err != nil {
		t.Fatalf("takeBlock after release: %v", err)
	}
	if block != 0 {
		t.Fatalf("released block 0 was not reused; got %d", block)
	}
	// releaseBlock is safe on an out-of-range index.
	inst.releaseBlock(-1)
	inst.releaseBlock(espMaxSessions)
}

// TestEspSendKeepalive pins the NAT-T keepalive send's v6-skip posture: the
// encap socket is AF_INET, so a v6 outer peer is skipped without a send (the
// call returns nil). The faithful v4 payload witness — a one-byte 0xFF datagram
// landing on a peer listening on port 4500 — lives in the rooted netns axis
// (esp_runtime_root_test.go), because port 4500 may be occupied in the host
// namespace and the encap socket's bind is a kernel-object operation.
func TestEspSendKeepalive(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("open sender socket: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()

	// A v6 peer is skipped: the call succeeds without sending.
	if err := espSendKeepalive(fd, netip.MustParseAddr("::1")); err != nil {
		t.Fatalf("v6 keepalive should be skipped: %v", err)
	}
	// An invalid peer is also skipped.
	if err := espSendKeepalive(fd, netip.Addr{}); err != nil {
		t.Fatalf("invalid peer keepalive should be skipped: %v", err)
	}
}
