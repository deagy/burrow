package main

// X3 (L3-11): the default-route guard must reproduce the endpoint's real
// pre-session path. Two defects are pinned here:
//
//   - An off-link endpoint is reached through a next hop; the pinned /32
//     must carry "via <gw>" (and its undo), because a /32 written "dev <dev>"
//     alone is installed on-link, ARPs for the endpoint on the egress device,
//     and the transport loses its route.
//   - The /32 must name the address the session socket actually carries: a
//     DNS endpoint resolves, and "ip route add localhost/32" is not a route.

import (
	"net"
	"strings"
	"testing"
)

// TestX3GuardPinCarriesNextHop pins the via form: the `ip -o route get` shim
// answers with a next hop, and both the applied and the undone /32 must
// reproduce it.
func TestX3GuardPinCarriesNextHop(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, phaseX3Base)
	sk := makeTestServerKey(t, dir)
	cc, err := LoadClientConf(writeUpClientConf(t, dir, addr, alice.seedPath, sk.pubPath,
		"AllowedIPs = 127.0.0.0/8"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	got := w6RunClient(t, cc, addr, alice, sk,
		`echo "127.0.0.1 via 10.99.0.1 dev eth-test proto kernel scope link src 10.99.0.2"`)
	host, _, _ := net.SplitHostPort(addr)
	if !containsLine(got, "ip route add "+host+"/32 via 10.99.0.1 dev eth-test") {
		t.Errorf("endpoint /32 lost the next hop (add):\n%v", got)
	}
	if !containsLine(got, "ip route del "+host+"/32 via 10.99.0.1 dev eth-test") {
		t.Errorf("endpoint /32 lost the next hop (del):\n%v", got)
	}
	for _, c := range got {
		if strings.HasPrefix(c, "ip route add "+host+"/32 dev") {
			t.Errorf("via-less on-link pin emitted for an off-link endpoint: %q", c)
		}
	}
}

// TestX3GuardPinsResolvedEndpointAddress runs the session against a
// "localhost" endpoint: the guard must pin the address the connected socket
// carries (127.0.0.1), not the conf string. The shim answers every route get
// with the same body, so the only signal is which host the probe and the
// /32 name.
func TestX3GuardPinsResolvedEndpointAddress(t *testing.T) {
	dir := t.TempDir()
	alice := makeTestIdentity(t, dir, "alice")
	addr := reserveAddr(t, phaseX3Base)
	sk := makeTestServerKey(t, dir)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	// The daemon listens on addr (127.0.0.1:port); the client endpoint names
	// it through the resolver.
	cc, err := LoadClientConf(writeUpClientConf(t, dir, "localhost:"+port, alice.seedPath, sk.pubPath,
		"AllowedIPs = 127.0.0.0/8"))
	if err != nil {
		t.Fatalf("load client conf: %v", err)
	}
	got := w6RunClient(t, cc, addr, alice, sk,
		`echo "127.0.0.1 dev eth-test scope link src 127.0.0.1"`)
	if !containsLine(got, "ip -o route get 127.0.0.1") {
		t.Errorf("egress probe did not name the resolved endpoint address:\n%v", got)
	}
	if !containsLine(got, "ip route add 127.0.0.1/32 dev eth-test") {
		t.Errorf("guard did not pin the resolved endpoint address:\n%v", got)
	}
	for _, c := range got {
		if strings.Contains(c, "localhost") {
			t.Errorf("conf endpoint string leaked into a route command: %q", c)
		}
	}
}
