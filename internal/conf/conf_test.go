package conf

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/deagy/burrow/pkg/seedlayer"
)

// writeConf writes content to a uniquely named file in a temp dir and returns
// its path. The file name carries no directory depth, so error strings report a
// stable "<name>:<line>" prefix.
func writeConf(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write conf %s: %v", name, err)
	}
	return path
}

// TestConfParse covers the full key-table round-trip for both shapes and the
// defaults applied when optional keys are absent.
func TestConfParse(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	const clientAll = `[Server]
Endpoint = 198.51.100.1:5000
Policy = otp
ClientID = alice
IdentityFile = /keys/alice.key
ServerKey = /keys/server.pub
Rekey = 1h
Keepalive = 30s
DeadTimeout = 90s

[Interface]
Tun = burrow0
Address = 10.77.0.2
AllowedIPs = 10.77.0.0/24, 11.0.0.0/8
UpCmd = route add default gw 10.0.0.1 # primary
DownCmd = route del default gw 10.0.0.1
`

	const serverAll = `[Daemon]
Listen = 0.0.0.0:5000
Policy = aesgcm
ClientKeyFile = /keys/clients.json
ServerKeyFile = /keys/server.key
TunQueue = 512
MaxClients = 32
ShutdownTimeout = 15s
RekeyMax = 2h
IdleTimeout = 45s

[Interface]
Tun = burrow0
Address = 10.77.0.1/24
MTU = 1420
UpCmd = up burrow0
DownCmd = down burrow0
`

	const clientDefaults = `[Server]
Endpoint = 198.51.100.1:5000
ClientID = alice
IdentityFile = /keys/alice.key
ServerKey = /keys/server.pub

[Interface]
Tun = burrow0
`

	const serverDefaults = `[Daemon]
Listen = 0.0.0.0:5000
ClientKeyFile = /keys/clients.json
ServerKeyFile = /keys/server.key

[Interface]
Tun = burrow0
Address = 10.77.0.1/24
`

	cases := []struct {
		name  string
		conf  string
		load  func(string) (any, error)
		check func(t *testing.T, v any)
	}{
		{
			name: "client all keys",
			conf: clientAll,
			load: clientLoad,
			check: func(t *testing.T, v any) {
				t.Helper()
				cc := v.(*Client)
				if cc.Endpoint.Addr != "198.51.100.1:5000" {
					t.Errorf("endpoint.addr = %q", cc.Endpoint.Addr)
				}
				if cc.Shared.Policy != "otp" {
					t.Errorf("policy = %q, want otp", cc.Shared.Policy)
				}
				if !cc.ExplicitPolicy {
					t.Error("explicitPolicy = false, want true (Policy set)")
				}
				if cc.Auth.ClientID != "alice" {
					t.Errorf("clientID = %q", cc.Auth.ClientID)
				}
				if cc.Auth.IdentityFile != "/keys/alice.key" {
					t.Errorf("identityFile = %q", cc.Auth.IdentityFile)
				}
				if cc.Auth.ServerKey != "/keys/server.pub" {
					t.Errorf("serverKey = %q", cc.Auth.ServerKey)
				}
				if cc.Life.Rekey != time.Hour {
					t.Errorf("rekey = %s, want 1h", cc.Life.Rekey)
				}
				if cc.Life.Keepalive != 30*time.Second {
					t.Errorf("keepalive = %s, want 30s", cc.Life.Keepalive)
				}
				if cc.Life.DeadTimeout != 90*time.Second {
					t.Errorf("deadTimeout = %s, want 90s", cc.Life.DeadTimeout)
				}
				if cc.Tun.Name != "burrow0" {
					t.Errorf("tun = %q", cc.Tun.Name)
				}
				if cc.Address != netip.MustParseAddr("10.77.0.2") {
					t.Errorf("address = %v, want 10.77.0.2", cc.Address)
				}
				if !cc.AddressSet {
					t.Error("addressSet = false, want true")
				}
				if len(cc.AllowedIPs) != 2 {
					t.Fatalf("allowedIPs len = %d, want 2", len(cc.AllowedIPs))
				}
				if cc.AllowedIPs[0] != netip.MustParsePrefix("10.77.0.0/24") {
					t.Errorf("allowedIPs[0] = %v, want 10.77.0.0/24", cc.AllowedIPs[0])
				}
				if cc.AllowedIPs[1] != netip.MustParsePrefix("11.0.0.0/8") {
					t.Errorf("allowedIPs[1] = %v, want 11.0.0.0/8", cc.AllowedIPs[1])
				}
				if cc.Tun.UpCmd != "route add default gw 10.0.0.1 # primary" {
					t.Errorf("upCmd = %q, want inline # preserved", cc.Tun.UpCmd)
				}
			},
		},
		{
			name: "server all keys",
			conf: serverAll,
			load: serverLoad,
			check: func(t *testing.T, v any) {
				t.Helper()
				sc := v.(*Server)
				if sc.Endpoint.Addr != "0.0.0.0:5000" {
					t.Errorf("endpoint.addr = %q", sc.Endpoint.Addr)
				}
				if sc.Shared.Policy != "aesgcm" {
					t.Errorf("policy = %q, want aesgcm", sc.Shared.Policy)
				}
				if sc.Auth.ClientKeyFile != "/keys/clients.json" {
					t.Errorf("clientKeyFile = %q", sc.Auth.ClientKeyFile)
				}
				if sc.Auth.ServerKeyFile != "/keys/server.key" {
					t.Errorf("serverKeyFile = %q", sc.Auth.ServerKeyFile)
				}
				if sc.Tun.Queue != 512 {
					t.Errorf("tun.queue = %d, want 512", sc.Tun.Queue)
				}
				if !sc.Tun.QueueSet {
					t.Error("queueSet = false, want true")
				}
				if sc.Daemon.MaxClients != 32 {
					t.Errorf("maxClients = %d, want 32", sc.Daemon.MaxClients)
				}
				if sc.Daemon.ShutdownTimeout != 15*time.Second {
					t.Errorf("shutdownTimeout = %s, want 15s", sc.Daemon.ShutdownTimeout)
				}
				if sc.Life.RekeyMax != 2*time.Hour {
					t.Errorf("rekeyMax = %s, want 2h", sc.Life.RekeyMax)
				}
				if sc.Life.IdleTimeout != 45*time.Second {
					t.Errorf("idleTimeout = %s, want 45s", sc.Life.IdleTimeout)
				}
				if sc.Tun.Name != "burrow0" {
					t.Errorf("tun = %q", sc.Tun.Name)
				}
				if sc.Address != netip.MustParsePrefix("10.77.0.1/24") {
					t.Errorf("address = %v, want 10.77.0.1/24", sc.Address)
				}
				if sc.Mtu != 1420 {
					t.Errorf("mtu = %d, want 1420", sc.Mtu)
				}
				if sc.Tun.UpCmd != "up burrow0" || sc.Tun.DownCmd != "down burrow0" {
					t.Errorf("hooks = %q/%q", sc.Tun.UpCmd, sc.Tun.DownCmd)
				}
			},
		},
		{
			name: "client defaults",
			conf: clientDefaults,
			load: clientLoad,
			check: func(t *testing.T, v any) {
				t.Helper()
				cc := v.(*Client)
				if cc.Shared.Policy != "aesgcm" {
					t.Errorf("policy = %q, want default aesgcm", cc.Shared.Policy)
				}
				if cc.ExplicitPolicy {
					t.Error("explicitPolicy = true, want false (Policy absent)")
				}
				if cc.Life.Rekey != DefaultRekey {
					t.Errorf("rekey = %s, want default %s", cc.Life.Rekey, DefaultRekey)
				}
				if cc.Life.Keepalive != DefaultKeepalive {
					t.Errorf("keepalive = %s, want default %s", cc.Life.Keepalive, DefaultKeepalive)
				}
				if cc.Life.DeadTimeout != 0 {
					t.Errorf("deadTimeout = %s, want 0", cc.Life.DeadTimeout)
				}
				if cc.AddressSet {
					t.Error("addressSet = true, want false")
				}
				if cc.AllowedIPs != nil {
					t.Errorf("allowedIPs = %v, want nil", cc.AllowedIPs)
				}
				if cc.Tun.Queue != 256 {
					t.Errorf("tun.queue = %d, want default 256", cc.Tun.Queue)
				}
			},
		},
		{
			name: "server defaults",
			conf: serverDefaults,
			load: serverLoad,
			check: func(t *testing.T, v any) {
				t.Helper()
				sc := v.(*Server)
				if sc.Shared.Policy != "aesgcm" {
					t.Errorf("policy = %q, want default aesgcm", sc.Shared.Policy)
				}
				if sc.Tun.Queue != 256 {
					t.Errorf("tun.queue = %d, want default 256", sc.Tun.Queue)
				}
				if sc.Daemon.MaxClients != 64 {
					t.Errorf("maxClients = %d, want default 64", sc.Daemon.MaxClients)
				}
				if sc.Daemon.ShutdownTimeout != 10*time.Second {
					t.Errorf("shutdownTimeout = %s, want default 10s", sc.Daemon.ShutdownTimeout)
				}
				if sc.Life.RekeyMax != DefaultRekeyMax {
					t.Errorf("rekeyMax = %s, want default %s", sc.Life.RekeyMax, DefaultRekeyMax)
				}
				if sc.Life.IdleTimeout != 0 {
					t.Errorf("idleTimeout = %s, want 0", sc.Life.IdleTimeout)
				}
				if sc.Mtu != DefaultPacketMTU {
					t.Errorf("mtu = %d, want default %d", sc.Mtu, DefaultPacketMTU)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "test.conf", tc.conf)
			v, err := tc.load(path)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if tc.check != nil {
				tc.check(t, v)
			}
		})
	}
}

// TestConfValidation covers unknown/duplicate/missing keys, bad types, the
// mode-section rule, and the client/server [Interface] key asymmetry.
func TestConfValidation(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	cases := []struct {
		name      string
		conf      string
		load      func(string) (any, error)
		wantErr   bool
		errSubstr string
	}{
		{
			name: "client unknown key",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\nFoo = bar\n",
			load: clientLoad, wantErr: true, errSubstr: "unknown key Foo in [Interface]",
		},
		{
			name: "client unknown section",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\n[Foo]\nBar = baz\n",
			load: clientLoad, wantErr: true, errSubstr: "unknown section [Foo]",
		},
		{
			name: "client duplicate key",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nClientID = bob\nIdentityFile = k\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "duplicate key ClientID in [Server]",
		},
		{
			name: "client duplicate section",
			conf: "[Server]\nEndpoint = a:5000\n[Server]\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "duplicate section [Server]",
		},
		{
			name: "client missing endpoint",
			conf: "[Server]\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "requires Endpoint or Ports",
		},
		{
			name: "client missing clientid",
			conf: "[Server]\nEndpoint = a:5000\nIdentityFile = k\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "ClientID is required",
		},
		{
			name: "client missing identityfile",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "IdentityFile is required",
		},
		{
			name: "client missing pin source",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "requires one pin source",
		},
		{
			name: "client missing tun",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nAddress = 10.77.0.2\n",
			load: clientLoad, wantErr: true, errSubstr: "Tun is required",
		},
		{
			name: "client missing interface",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n",
			load: clientLoad, wantErr: true, errSubstr: "missing [Interface]",
		},
		{
			name: "client missing server",
			conf: "[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "missing [Server]",
		},
		{
			name: "client both sections",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "must not have a [Daemon] section",
		},
		{
			name: "client endpoint and ports exclusive",
			conf: "[Server]\nEndpoint = a:5000\nPorts = 1,2\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "mutually exclusive",
		},
		{
			name: "client MTU unknown key",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\nAddress = 10.77.0.2\nMTU = 1420\n",
			load: clientLoad, wantErr: true, errSubstr: "unknown key MTU in [Interface]",
		},
		{
			name: "server unknown key",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nFoo = bar\n",
			load: serverLoad, wantErr: true, errSubstr: "unknown key Foo in [Interface]",
		},
		{
			// The handshake concept is gone from conf: daemons are
			// authenticated, so the retired [Daemon].Handshake key is rejected
			// through the standard unknown-key path (the key was removed when
			// daemons became authenticated-only).
			name: "server retired handshake key",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\nHandshake = v1\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "unknown key Handshake in [Daemon]",
		},
		{
			name: "server unknown section",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n[Foo]\nBar = baz\n",
			load: serverLoad, wantErr: true, errSubstr: "unknown section [Foo]",
		},
		{
			name: "server both sections",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "must not have a [Server] section",
		},
		{
			name: "server missing listen",
			conf: "[Daemon]\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "requires Listen or Ports",
		},
		{
			name: "server missing clientkeyfile",
			conf: "[Daemon]\nListen = b:5000\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "ClientKeyFile is required",
		},
		{
			name: "server missing serverkeyfile",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "ServerKeyFile is required",
		},
		{
			name: "server missing tun",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "Tun is required",
		},
		{
			name: "server missing address",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\n",
			load: serverLoad, wantErr: true, errSubstr: "Address is required",
		},
		{
			name: "server unknown allowedips",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nAllowedIPs = 10.0.0.0/24\n",
			load: serverLoad, wantErr: true, errSubstr: "unknown key AllowedIPs in [Interface]",
		},
		{
			name: "server bad cidr",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.0.0.0/33\n",
			load: serverLoad, wantErr: true, errSubstr: "is not a valid CIDR prefix",
		},
		{
			name: "server address ipv6 cidr",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 2001:db8::/64\n",
			load: serverLoad, wantErr: true, errSubstr: "not an IPv4 CIDR prefix",
		},
		{
			// wg-quick semantics: a device address may carry a non-zero host part
			// (the server's own address on its network), so 10.77.0.99/24 is valid.
			name: "server host-bits address accepted",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.99/24\n",
			load: serverLoad, wantErr: false,
		},
		{
			name: "client bad ipv4",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\nAddress = 10.0.0.0/24\n",
			load: clientLoad, wantErr: true, errSubstr: "not a valid IPv4 address",
		},
		{
			name: "client bare ipv6 rejected",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\nAddress = 2001:db8::1\n",
			load: clientLoad, wantErr: true, errSubstr: "not an IPv4 address",
		},
		{
			name: "client bad duration",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nRekey = 5x\n[Interface]\nTun = t\n",
			load: clientLoad, wantErr: true, errSubstr: "Rekey",
		},
		{
			name: "client bad tunqueue int",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nTunQueue = abc\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "TunQueue",
		},
		{
			name: "client tunqueue range",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nTunQueue = 5\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "16..4096",
		},
		{
			name: "client bad mtu int",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nMTU = abc\n",
			load: serverLoad, wantErr: true, errSubstr: "MTU",
		},
		{
			name: "client mtu zero",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nMTU = 0\n",
			load: serverLoad, wantErr: true, errSubstr: "must be positive with --tun, got 0",
		},
		{
			// The device MTU is applied to the TUN and advertised in every
			// client's assignment record, so the load refuses what the kernel
			// or the record cannot carry, instead of a daemon that comes up
			// half-configured.
			name: "server mtu under link minimum refused",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nMTU = 67\n",
			load: serverLoad, wantErr: true, errSubstr: "minimum IPv4 link MTU",
		},
		{
			name: "server mtu link minimum accepted",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nMTU = 68\n",
			load: serverLoad, wantErr: false,
		},
		{
			name: "server mtu above record field refused",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nMTU = 65536\n",
			load: serverLoad, wantErr: true, errSubstr: "16-bit",
		},
		{
			name: "server mtu record maximum accepted",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nMTU = 65535\n",
			load: serverLoad, wantErr: false,
		},
		{
			// The kernel removes an IPv6 address from a device whose MTU is
			// under the IPv6 minimum, so a v6 daemon below the floor would
			// advertise prefix6 from a device that has no v6 address.
			name: "server mtu under ipv6 minimum with address6 refused",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nAddress6 = fd00:b0::1/64\nMTU = 1200\n",
			load: serverLoad, wantErr: true, errSubstr: "1280",
		},
		{
			name: "server mtu ipv6 minimum with address6 accepted",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nAddress6 = fd00:b0::1/64\nMTU = 1280\n",
			load: serverLoad, wantErr: false,
		},
		{
			// The floor only applies when the device actually configures IPv6:
			// the same MTU with no Address6 stays legal.
			name: "server mtu under ipv6 minimum without address6 accepted",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = c\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nMTU = 1200\n",
			load: serverLoad, wantErr: false,
		},
		{
			name: "client bad tun charset",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = bad tun!\n",
			load: clientLoad, wantErr: true, errSubstr: "must be 1..15 bytes",
		},
		{
			name: "client bad allowedips cidr",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\nAllowedIPs = 10.0.0.0/33\n",
			load: clientLoad, wantErr: true, errSubstr: "AllowedIPs",
		},
		{
			name: "client allowedips empty entry",
			conf: "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\n[Interface]\nTun = t\nAllowedIPs = 10.0.0.0/24,\n",
			load: clientLoad, wantErr: true, errSubstr: "empty entry",
		},
		{
			name: "server maxclients negative",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nMaxClients = -1\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "MaxClients must be non-negative",
		},
		{
			name: "server maxclients bad int",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nMaxClients = x\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "MaxClients",
		},
		{
			name: "server bad shutdown timeout",
			conf: "[Daemon]\nListen = b:5000\nClientKeyFile = c\nShutdownTimeout = 5x\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, wantErr: true, errSubstr: "ShutdownTimeout",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "test.conf", tc.conf)
			_, err := tc.load(path)
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.errSubstr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.errSubstr)
			}
		})
	}
}

// TestConfErrorFormat verifies the error carries the "<file>:<line>" prefix.
func TestConfErrorFormat(t *testing.T) {
	// The duplicate ClientID is on line 4 of the file. The loader is handed the
	// full temp path, which ends in "/myconf", so the verbatim-path error string
	// "<path>:4: ..." contains "myconf:4:".
	conf := "[Server]\nEndpoint = a:5000\nClientID = alice\nClientID = bob\nIdentityFile = k\n[Interface]\nTun = t\n"
	path := writeConf(t, "myconf", conf)
	_, err := LoadClientConf(path)
	if err == nil {
		t.Fatal("expected error")
	}
	want := "myconf:4:"
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error = %q, want prefix %q", err.Error(), want)
	}
}

// TestConfComments verifies full-line # and ; comments are skipped and a value
// may contain a literal # (no inline comments).
func TestConfComments(t *testing.T) {
	conf := `# a leading comment
; another leading comment
[Server]
# comment inside a section
Endpoint = 198.51.100.1:5000
ClientID = alice
IdentityFile = /keys/alice.key
ServerKey = /keys/server.pub
[Interface]
Tun = burrow0
UpCmd = route add default gw 10.0.0.1 # keep the hash
`
	path := writeConf(t, "test.conf", conf)
	cc, err := LoadClientConf(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cc.Tun.UpCmd != "route add default gw 10.0.0.1 # keep the hash" {
		t.Errorf("upCmd = %q, want the # preserved", cc.Tun.UpCmd)
	}
}

// TestConfCRLF verifies CRLF line endings are tolerated.
func TestConfCRLF(t *testing.T) {
	conf := "[Server]\r\nEndpoint = 198.51.100.1:5000\r\nClientID = alice\r\nIdentityFile = /keys/alice.key\r\nServerKey = /keys/server.pub\r\n[Interface]\r\nTun = burrow0\r\n"
	path := writeConf(t, "test.conf", conf)
	cc, err := LoadClientConf(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cc.Auth.ClientID != "alice" {
		t.Errorf("clientID = %q, want alice", cc.Auth.ClientID)
	}
	if cc.Tun.Name != "burrow0" {
		t.Errorf("tun = %q, want burrow0", cc.Tun.Name)
	}
}

// TestConfOversized verifies the size cap rejects a file larger than 64 KiB.
func TestConfOversized(t *testing.T) {
	conf := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nBody = " + strings.Repeat("x", 70000) + "\n[Interface]\nTun = t\n"
	path := writeConf(t, "test.conf", conf)
	if _, err := LoadClientConf(path); err == nil {
		t.Fatal("expected oversized-file error, got nil")
	}
}

// TestConfCaseInsensitive verifies keys are matched case-insensitively.
func TestConfCaseInsensitive(t *testing.T) {
	conf := "[server]\nENDPOINT = 198.51.100.1:5000\nclientid = alice\nIDENTITYFILE = /keys/alice.key\nSERVERKEY = /keys/server.pub\n[interface]\nTUN = burrow0\n"
	path := writeConf(t, "test.conf", conf)
	cc, err := LoadClientConf(path)
	if err != nil {
		t.Fatalf("load (case-insensitive): %v", err)
	}
	if cc.Auth.ClientID != "alice" {
		t.Errorf("clientID = %q, want alice", cc.Auth.ClientID)
	}
	if cc.Tun.Name != "burrow0" {
		t.Errorf("tun = %q, want burrow0", cc.Tun.Name)
	}
}

// TestConfModeSection verifies the both/neither mode-section rules both ways.
func TestConfModeSection(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }
	const bothClient = `[Server]
Endpoint = a:5000
ClientID = alice
IdentityFile = k
[Daemon]
Listen = b:5000
ClientKeyFile = c
[Interface]
Tun = t
`
	const bothServer = `[Server]
Endpoint = a:5000
ClientID = alice
IdentityFile = k
[Daemon]
Listen = b:5000
ClientKeyFile = c
[Interface]
Tun = t
Address = 10.77.0.1/24
`
	cases := []struct {
		name      string
		conf      string
		load      func(string) (any, error)
		errSubstr string
	}{
		{
			name: "client has both Server and Daemon",
			conf: bothClient,
			load: clientLoad, errSubstr: "must not have a [Daemon] section",
		},
		{
			name: "server has both Server and Daemon",
			conf: bothServer,
			load: serverLoad, errSubstr: "must not have a [Server] section",
		},
		{
			name: "client neither Server nor Daemon",
			conf: "[Interface]\nTun = t\n",
			load: clientLoad, errSubstr: "missing [Server]",
		},
		{
			name: "server neither Server nor Daemon",
			conf: "[Interface]\nTun = t\nAddress = 10.77.0.1/24\n",
			load: serverLoad, errSubstr: "missing [Daemon]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "test.conf", tc.conf)
			_, err := tc.load(path)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.errSubstr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.errSubstr)
			}
		})
	}
}

// TestConfIPv6 covers the v6 conf surface: the client
// [Interface].Address6 / AllowedIPs6 and server [Interface].Address6 keys parse
// into the right typed fields, their absence leaves the v4-only zero values, and
// malformed v6 values fail with a precise, line-located message.
func TestConfIPv6(t *testing.T) {
	const clientBase = "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = pub\n[Interface]\nTun = t\n"

	t.Run("client address6 and allowedips6 parse", func(t *testing.T) {
		path := writeConf(t, "c.conf", clientBase+"Address6 = fd00::2\nAllowedIPs6 = fd00::/64,fd01::/64\n")
		cc, err := LoadClientConf(path)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if !cc.Address6Set {
			t.Fatal("address6Set = false, want true")
		}
		if cc.Address6 != netip.MustParseAddr("fd00::2") {
			t.Errorf("address6 = %v, want fd00::2", cc.Address6)
		}
		if len(cc.AllowedIPs6) != 2 {
			t.Fatalf("allowedIPs6 len = %d, want 2", len(cc.AllowedIPs6))
		}
		if cc.AllowedIPs6[0] != netip.MustParsePrefix("fd00::/64") {
			t.Errorf("allowedIPs6[0] = %v, want fd00::/64", cc.AllowedIPs6[0])
		}
		if cc.AllowedIPs6[1] != netip.MustParsePrefix("fd01::/64") {
			t.Errorf("allowedIPs6[1] = %v, want fd01::/64", cc.AllowedIPs6[1])
		}
	})

	t.Run("server address6 parses with host part", func(t *testing.T) {
		const conf = "[Daemon]\nListen = 0.0.0.0:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nAddress6 = fd00::1/64\n"
		path := writeConf(t, "s.conf", conf)
		sc, err := LoadServerConf(path)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if !sc.Address6Set {
			t.Fatal("address6Set = false, want true")
		}
		if sc.Address6 != netip.MustParsePrefix("fd00::1/64") {
			t.Errorf("address6 = %v, want fd00::1/64", sc.Address6)
		}
		if sc.Address6.Bits() != 64 {
			t.Errorf("address6.Bits() = %d, want 64", sc.Address6.Bits())
		}
	})

	t.Run("v6 keys absent leave v4-only zero values", func(t *testing.T) {
		path := writeConf(t, "c.conf", clientBase)
		cc, err := LoadClientConf(path)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if cc.Address6Set {
			t.Error("address6Set = true, want false")
		}
		if cc.Address6.IsValid() {
			t.Errorf("address6 = %v, want zero", cc.Address6)
		}
		if cc.AllowedIPs6 != nil {
			t.Errorf("allowedIPs6 = %v, want nil", cc.AllowedIPs6)
		}
	})

	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	cases := []struct {
		name      string
		conf      string
		load      func(string) (any, error)
		errSubstr string
	}{
		{
			name:      "client address6 is ipv4",
			conf:      clientBase + "Address6 = 10.0.0.2\n",
			load:      clientLoad,
			errSubstr: "Address6 \"10.0.0.2\": \"10.0.0.2\" is not an IPv6 address",
		},
		{
			name:      "client address6 is ipv4-mapped",
			conf:      clientBase + "Address6 = ::ffff:10.0.0.2\n",
			load:      clientLoad,
			errSubstr: "is not an IPv6 address",
		},
		{
			name:      "client address6 not canonical",
			conf:      clientBase + "Address6 = fd00:0:0:0:0:0:0:2\n",
			load:      clientLoad,
			errSubstr: "is not in canonical form",
		},
		{
			name:      "client address6 has prefix",
			conf:      clientBase + "Address6 = fd00::2/64\n",
			load:      clientLoad,
			errSubstr: "is not a valid IPv6 address",
		},
		{
			name:      "client allowedips6 empty entry",
			conf:      clientBase + "AllowedIPs6 = fd00::/64,,fd01::/64\n",
			load:      clientLoad,
			errSubstr: "empty entry in AllowedIPs6 list",
		},
		{
			name:      "client allowedips6 host bits",
			conf:      clientBase + "AllowedIPs6 = fd00::1/64\n",
			load:      clientLoad,
			errSubstr: "has non-zero host bits for its prefix length",
		},
		{
			name:      "client allowedips6 is ipv4 cidr",
			conf:      clientBase + "AllowedIPs6 = 10.0.0.0/8\n",
			load:      clientLoad,
			errSubstr: "is not an IPv6 CIDR prefix",
		},
		{
			name:      "server address6 not a prefix",
			conf:      "[Daemon]\nListen = 0.0.0.0:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nAddress6 = fd00::1\n",
			load:      serverLoad,
			errSubstr: "is not a valid CIDR prefix",
		},
		{
			name:      "server address6 is ipv4",
			conf:      "[Daemon]\nListen = 0.0.0.0:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\nAddress6 = 10.0.0.1/24\n",
			load:      serverLoad,
			errSubstr: "is not an IPv6 CIDR prefix",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "test.conf", tc.conf)
			_, err := tc.load(path)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.errSubstr) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.errSubstr)
			}
		})
	}
}

// TestConfTunnelWriteTimeout pins the write-timeout conf key: [Tunnel] WriteTimeout,
// reachable from both a client (dial) and a server (serve) conf, wired into the
// same shared.WriteTimeout field --write-timeout feeds. The default stays 0
// (disabled) when the key is absent, so a bounded Close carries revocation
// without a silent policy change. An unparseable value fails through the house
// "conf:" error format.
func TestConfTunnelWriteTimeout(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	clientHead := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n"
	serverHead := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"

	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		want    time.Duration
		wantErr []string // substrings that must ALL appear in the error
	}{
		{
			name: "client absent keeps default 0",
			conf: clientHead,
			load: clientLoad, want: 0,
		},
		{
			name: "server absent keeps default 0",
			conf: serverHead,
			load: serverLoad, want: 0,
		},
		{
			name: "client sets 2s",
			conf: clientHead + "[Tunnel]\nWriteTimeout = 2s\n",
			load: clientLoad, want: 2 * time.Second,
		},
		{
			name: "server sets 2s",
			conf: serverHead + "[Tunnel]\nWriteTimeout = 2s\n",
			load: serverLoad, want: 2 * time.Second,
		},
		{
			name: "explicit zero disables",
			conf: clientHead + "[Tunnel]\nWriteTimeout = 0\n",
			load: clientLoad, want: 0,
		},
		{
			name: "case-insensitive section and key",
			conf: clientHead + "[tunnel]\nWRITETIMEOUT = 7s\n",
			load: clientLoad, want: 7 * time.Second,
		},
		{
			name:    "bad duration is a conf error",
			conf:    clientHead + "[Tunnel]\nWriteTimeout = banana\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "WriteTimeout", `"banana"`},
		},
		{
			name:    "unknown key in [Tunnel] rejected",
			conf:    clientHead + "[Tunnel]\nReadTimeout = 1s\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "unknown key ReadTimeout in [Tunnel]"},
		},
		{
			name:    "duplicate WriteTimeout rejected",
			conf:    clientHead + "[Tunnel]\nWriteTimeout = 2s\nWriteTimeout = 3s\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "duplicate key WriteTimeout in [Tunnel]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "tunnel.conf", tc.conf)
			v, err := tc.load(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			var got time.Duration
			switch cc := v.(type) {
			case *Client:
				got = cc.Shared.WriteTimeout
			case *Server:
				got = cc.Shared.WriteTimeout
			default:
				t.Fatalf("unexpected conf type %T", v)
			}
			if got != tc.want {
				t.Errorf("shared.WriteTimeout = %s, want %s", got, tc.want)
			}
		})
	}
}

// Conf/flag consistency pins: every conf
// duration key has a flag equivalent whose validator refuses negatives, but
// the conf path used to accept them — a negative WriteTimeout disabled the
// write deadline it configured and a negative ShutdownTimeout put the drain
// deadline in the past. The conf parser now refuses them with flag-path
// parity, at the key's own file:line.

// writeConfFile writes one conf file in dir and returns its path.
func writeConfFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const clientConfHeader = "[Server]\nEndpoint = 127.0.0.1:5000\nClientID = alice\nIdentityFile = /keys/alice.key\n"
const clientConfFooter = "[Interface]\nTun = burrow0\n"
const serverConfHeader = "[Daemon]\nListen = 127.0.0.1:5000\nClientKeyFile = /keys/clients.json\n"
const serverConfFooter = "[Interface]\nTun = burrow0\nAddress = 10.77.0.1/24\n"

func TestConfNegativeDurationsRefused(t *testing.T) {
	cases := []struct {
		name  string
		load  func(string) (any, error)
		body  string
		key   string
		value string
		line  int
	}{
		{
			name:  "client Tunnel WriteTimeout",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  clientConfHeader + "[Tunnel]\nWriteTimeout = -5s\n" + clientConfFooter,
			key:   "WriteTimeout",
			value: "-5s",
			line:  6,
		},
		{
			name:  "client Server Rekey",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  clientConfHeader + "Rekey = -1h\n" + clientConfFooter,
			key:   "Rekey",
			value: "-1h0m0s",
			line:  5,
		},
		{
			name:  "client Server Keepalive",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  clientConfHeader + "Keepalive = -30s\n" + clientConfFooter,
			key:   "Keepalive",
			value: "-30s",
			line:  5,
		},
		{
			name:  "client Server DeadTimeout",
			load:  func(p string) (any, error) { return LoadClientConf(p) },
			body:  clientConfHeader + "DeadTimeout = -45s\n" + clientConfFooter,
			key:   "DeadTimeout",
			value: "-45s",
			line:  5,
		},
		{
			name:  "server Tunnel WriteTimeout",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  serverConfHeader + "[Tunnel]\nWriteTimeout = -5s\n" + serverConfFooter,
			key:   "WriteTimeout",
			value: "-5s",
			line:  5,
		},
		{
			name:  "server Daemon ShutdownTimeout",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  serverConfHeader + "ShutdownTimeout = -5s\n" + serverConfFooter,
			key:   "ShutdownTimeout",
			value: "-5s",
			line:  4,
		},
		{
			name:  "server Daemon RekeyMax",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  serverConfHeader + "RekeyMax = -2h\n" + serverConfFooter,
			key:   "RekeyMax",
			value: "-2h0m0s",
			line:  4,
		},
		{
			name:  "server Daemon IdleTimeout",
			load:  func(p string) (any, error) { return LoadServerConf(p) },
			body:  serverConfHeader + "IdleTimeout = -45s\n" + serverConfFooter,
			key:   "IdleTimeout",
			value: "-45s",
			line:  4,
		},
	}
	dir := t.TempDir()
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfFile(t, dir, fmt.Sprintf("neg-%d.conf", i), tc.body)
			_, err := tc.load(path)
			if err == nil {
				t.Fatalf("%s = %s accepted; the conf path must refuse what the flag path refuses", tc.key, tc.value)
			}
			want := fmt.Sprintf("conf: %s:%d: %s must be non-negative, got %s", path, tc.line, tc.key, tc.value)
			if err.Error() != want {
				t.Errorf("error =\n %q\nwant\n %q", err.Error(), want)
			}
		})
	}
}

// TestConfZeroDurationsStayLegal guards the other side of the boundary: 0
// keeps meaning "disabled" on the conf path exactly as it does on the flag
// path — only negatives are new refusals.
func TestConfZeroDurationsStayLegal(t *testing.T) {
	dir := t.TempDir()
	cc, err := LoadClientConf(writeConfFile(t, dir, "zero-client.conf",
		clientConfHeader+"ServerKey = /keys/server.pub\nRekey = 0s\n[Tunnel]\nWriteTimeout = 0s\n"+clientConfFooter))
	if err != nil {
		t.Fatalf("zero durations refused on the client conf: %v", err)
	}
	client := cc
	if client.Life.Rekey != 0*time.Second || !client.Life.RekeySet {
		t.Errorf("Rekey = %s set=%v, want 0 set", client.Life.Rekey, client.Life.RekeySet)
	}
	if client.Shared.WriteTimeout != 0*time.Second {
		t.Errorf("WriteTimeout = %s, want 0", client.Shared.WriteTimeout)
	}
	sc, err := LoadServerConf(writeConfFile(t, dir, "zero-server.conf",
		serverConfHeader+"ServerKeyFile = /keys/server.key\nShutdownTimeout = 0s\nIdleTimeout = 0s\n"+serverConfFooter))
	if err != nil {
		t.Fatalf("zero durations refused on the server conf: %v", err)
	}
	server := sc
	if server.Daemon.ShutdownTimeout != 0*time.Second {
		t.Errorf("ShutdownTimeout = %s, want 0", server.Daemon.ShutdownTimeout)
	}
	if server.Life.IdleTimeout != 0*time.Second || !server.Life.IdleSet {
		t.Errorf("IdleTimeout = %s set=%v, want 0 set", server.Life.IdleTimeout, server.Life.IdleSet)
	}
}

// TestConfPositiveDurationsUnchanged keeps the happy path byte-identical:
// every duration key still parses its positive values into the same fields.
func TestConfPositiveDurationsUnchanged(t *testing.T) {
	dir := t.TempDir()
	cc, err := LoadClientConf(writeConfFile(t, dir, "pos-client.conf",
		clientConfHeader+"ServerKey = /keys/server.pub\nRekey = 1h\nKeepalive = 30s\nDeadTimeout = 90s\n[Tunnel]\nWriteTimeout = 5s\n"+clientConfFooter))
	if err != nil {
		t.Fatal(err)
	}
	client := cc
	if client.Life.Rekey != time.Hour || client.Life.Keepalive != 30*time.Second ||
		client.Life.DeadTimeout != 90*time.Second || client.Shared.WriteTimeout != 5*time.Second {
		t.Errorf("positive client durations changed meaning: %+v", client.Life)
	}
	sc, err := LoadServerConf(writeConfFile(t, dir, "pos-server.conf",
		serverConfHeader+"ServerKeyFile = /keys/server.key\nShutdownTimeout = 15s\nRekeyMax = 2h\nIdleTimeout = 45s\n"+serverConfFooter))
	if err != nil {
		t.Fatal(err)
	}
	server := sc
	if server.Daemon.ShutdownTimeout != 15*time.Second || server.Life.RekeyMax != 2*time.Hour ||
		server.Life.IdleTimeout != 45*time.Second {
		t.Errorf("positive server durations changed meaning: %+v %+v", server.Daemon, server.Life)
	}
}

// FuzzConf drives the 866-LOC conf parser (LoadClientConf + LoadServerConf)
// with arbitrary file contents. It was added because the hand-written
// conf_test.go table only reaches the error classes somebody thought of; the
// fuzzer reaches the ones nobody did, which on this parser means the lexer
// (section headers, `Key = value` splitting, comment trimming) and the
// address/CIDR/duration validators.
//
// The invariants checked per input:
//
//   - No panic (the fuzzer treats a panic as a failure by itself, but the
//     parser's contract is that a malformed file always returns a `conf:`
//     error, never a crash, so this is restated as an assertion).
//   - Every error is loader-branded: it must start with "conf: ". The parser
//     builds its errors as `conf: <file>:<line>: <what>`; a validator that
//     escapes with a bare wrapped error would leave operators with a message
//     that does not name the file.
//   - Determinism: parsing the same bytes twice from the same path yields the
//     same outcome (success, or the identical error string). The parser must
//     not depend on map iteration order or on anything outside the file.
//
// The seed corpus lives in testdata/fuzz/FuzzConf/: hand-written seeds for
// each structural region of the grammar (client/server happy paths, every
// lexer and validator error class from conf_test.go), so `go test` re-runs
// them for free and `go test -fuzz` keeps growing from them.
func FuzzConf(f *testing.F) {
	// f.Add seeds duplicate the richest testdata entries so the target still
	// has meaningful inputs even if the corpus directory is pruned; the
	// testdata corpus carries the full hand-written set.
	f.Add([]byte("[Server]\nEndpoint = 198.51.100.1:5000\nClientID = alice\nIdentityFile = /keys/alice.key\nServerKey = /keys/server.pub\n\n[Interface]\nTun = burrow0\n"))
	f.Add([]byte("[Daemon]\nListen = 0.0.0.0:5000\nClientKeyFile = /keys/clients.json\nServerKeyFile = /keys/server.key\n\n[Interface]\nTun = burrow0\nAddress = 10.77.0.1/24\n"))
	f.Add([]byte(""))
	f.Add([]byte("[Interface]\nTun = "))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Keep one iteration cheap: the parser caps files at 64 KiB anyway,
		// and the fuzzer happily mutates into megabyte inputs whose only
		// interesting property (the size error) is covered by a seed.
		if len(data) > 4*1024 {
			t.Skip("oversized input")
		}

		path := filepath.Join(t.TempDir(), "burrow.conf")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write conf: %v", err)
		}

		loadClient := func(path string) error {
			_, err := LoadClientConf(path)
			return err
		}
		loadServer := func(path string) error {
			_, err := LoadServerConf(path)
			return err
		}
		checkLoad(t, "LoadClientConf", path, loadClient)
		checkLoad(t, "LoadServerConf", path, loadServer)
	})
}

// checkLoad runs one loader twice over path and asserts the per-input
// invariants: conf:-branded errors and byte-identical results across calls.
func checkLoad(t *testing.T, name, path string, load func(string) error) {
	t.Helper()

	outcome := func() string {
		err := load(path)
		if err == nil {
			return "<ok>"
		}
		return err.Error()
	}

	first := outcome()
	second := outcome()
	if first != second {
		t.Fatalf("%s not deterministic:\n first: %s\nsecond: %s", name, first, second)
	}
	if first == "<ok>" {
		return
	}
	if !strings.HasPrefix(first, "conf: ") {
		t.Fatalf("%s returned a non-conf:-branded error: %s", name, first)
	}
}

// TestConfTunnelExperimental pins the Experimental opt-in key: it mirrors the
// flag path's --experimental opt-in for the otp/plain policies with
// authenticated sessions. Absent keeps the zero default (false); an explicit
// true loads; an out-of-set value refuses at the key's file:line.
func TestConfTunnelExperimental(t *testing.T) {
	clientHead := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n"
	serverHead := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"

	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		want    bool
		wantErr []string
	}{
		{
			name: "client absent keeps false",
			conf: clientHead,
			load: func(p string) (any, error) { return LoadClientConf(p) }, want: false,
		},
		{
			name: "server absent keeps false",
			conf: serverHead,
			load: func(p string) (any, error) { return LoadServerConf(p) }, want: false,
		},
		{
			name: "client sets true",
			conf: clientHead + "[Tunnel]\nExperimental = true\n",
			load: func(p string) (any, error) { return LoadClientConf(p) }, want: true,
		},
		{
			name: "server sets true",
			conf: serverHead + "[Tunnel]\nExperimental = true\n",
			load: func(p string) (any, error) { return LoadServerConf(p) }, want: true,
		},
		{
			name: "explicit false stays false",
			conf: clientHead + "[Tunnel]\nExperimental = false\n",
			load: func(p string) (any, error) { return LoadClientConf(p) }, want: false,
		},
		{
			name: "case-insensitive key",
			conf: clientHead + "[tunnel]\nEXPERIMENTAL = true\n",
			load: func(p string) (any, error) { return LoadClientConf(p) }, want: true,
		},
		{
			name:    "out-of-set value is a conf error",
			conf:    clientHead + "[Tunnel]\nExperimental = maybe\n",
			load:    func(p string) (any, error) { return LoadClientConf(p) },
			wantErr: []string{"conf:", "Experimental", `"maybe"`, "not a bool"},
		},
		{
			name:    "duplicate Experimental rejected",
			conf:    clientHead + "[Tunnel]\nExperimental = true\nExperimental = false\n",
			load:    func(p string) (any, error) { return LoadClientConf(p) },
			wantErr: []string{"conf:", "duplicate key Experimental in [Tunnel]"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "experimental.conf", tc.conf)
			v, err := tc.load(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			var got bool
			switch cc := v.(type) {
			case *Client:
				got = cc.Shared.Experimental
			case *Server:
				got = cc.Shared.Experimental
			default:
				t.Fatalf("unexpected conf type %T", v)
			}
			if got != tc.want {
				t.Errorf("shared.Experimental = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestConfDaemonClientToClient pins the client_to_client opt-in key in the
// [Daemon] section (default false per the 2026-12 review ruling on client
// isolation): absent keeps false, an
// explicit true/false loads, an out-of-set value refuses at the key's
// file:line, and a client conf refuses the key outright.
func TestConfDaemonClientToClient(t *testing.T) {
	// serverHead carries the key in its single [Daemon] section; the cases
	// below swap the section body to add or replace the key.
	serverHead := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"

	withKey := func(body string) string {
		return strings.Replace(serverHead, "[Interface]", body+"[Interface]", 1)
	}

	cases := []struct {
		name    string
		conf    string
		want    bool
		wantSet bool
		wantErr []string
	}{
		{
			name: "absent keeps false",
			conf: serverHead,
			want: false,
		},
		{
			name:    "explicit true loads and sets",
			conf:    withKey("client_to_client = true\n"),
			want:    true,
			wantSet: true,
		},
		{
			name:    "explicit false stays false but sets",
			conf:    withKey("client_to_client = false\n"),
			want:    false,
			wantSet: true,
		},
		{
			name:    "case-insensitive key",
			conf:    withKey("CLIENT_TO_CLIENT = true\n"),
			want:    true,
			wantSet: true,
		},
		{
			name:    "out-of-set value is a conf error",
			conf:    withKey("client_to_client = maybe\n"),
			wantErr: []string{"conf:", "client_to_client", `"maybe"`, "not a bool"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "client_to_client.conf", tc.conf)
			sc, err := LoadServerConf(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if sc.Daemon.ClientToClient != tc.want {
				t.Errorf("Daemon.ClientToClient = %v, want %v", sc.Daemon.ClientToClient, tc.want)
			}
			if sc.Daemon.ClientToClientSet != tc.wantSet {
				t.Errorf("Daemon.ClientToClientSet = %v, want %v", sc.Daemon.ClientToClientSet, tc.wantSet)
			}
		})
	}

	t.Run("client conf refuses the key", func(t *testing.T) {
		path := writeConf(t, "client_to_client_client.conf",
			"[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n[Daemon]\nListen = b:5000\nclient_to_client = true\n")
		if _, err := LoadClientConf(path); err == nil {
			t.Fatal("load = nil error, want a client conf refusal")
		} else if !strings.Contains(err.Error(), "must not have a [Daemon] section") {
			t.Errorf("error = %q, want the client-conf [Daemon] refusal", err.Error())
		}
	})
}

// TestConfSuiteKeys pins the suite vocabulary on both conf surfaces: [Server]
// Suite names the suite a client dial asks for, [Daemon] AllowedSuites and
// MinimumSecurity set the admission posture. Values outside ml-kem|hybrid
// refuse at load naming the value; the CSV list refuses empty and out-of-set
// entries naming the list or entry; unset keys stay zero so cmd can default
// them.
func TestConfSuiteKeys(t *testing.T) {
	t.Run("client Suite", func(t *testing.T) {
		clientHead := "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n"
		clientTail := "[Interface]\nTun = t\n"
		withSuite := func(body string) string {
			return clientHead + body + clientTail
		}
		cases := []struct {
			name    string
			conf    string
			want    string
			wantErr []string
		}{
			{
				name: "absent stays empty",
				conf: clientHead + clientTail,
				want: "",
			},
			{
				name: "ml-kem loads verbatim",
				conf: withSuite("Suite = ml-kem\n"),
				want: "ml-kem",
			},
			{
				name: "hybrid loads verbatim",
				conf: withSuite("Suite = hybrid\n"),
				want: "hybrid",
			},
			{
				name:    "ML-KEM is not the vocabulary",
				conf:    withSuite("Suite = ML-KEM\n"),
				wantErr: []string{"conf:", "[Server].Suite", `"ML-KEM"`, "not one of ml-kem|hybrid"},
			},
			{
				name:    "unknown suite names the value",
				conf:    withSuite("Suite = kyber\n"),
				wantErr: []string{"conf:", "[Server].Suite", `"kyber"`, "not one of ml-kem|hybrid"},
			},
			{
				name:    "empty value is out of set",
				conf:    withSuite("Suite =\n"),
				wantErr: []string{"conf:", "[Server].Suite", `""`, "not one of ml-kem|hybrid"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := writeConf(t, "suite-client.conf", tc.conf)
				cc, err := LoadClientConf(path)
				if len(tc.wantErr) > 0 {
					if err == nil {
						t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
					}
					for _, sub := range tc.wantErr {
						if !strings.Contains(err.Error(), sub) {
							t.Errorf("error %q does not contain %q", err.Error(), sub)
						}
					}
					return
				}
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				if cc.Auth.Suite != tc.want {
					t.Errorf("Auth.Suite = %q, want %q", cc.Auth.Suite, tc.want)
				}
			})
		}
	})

	t.Run("daemon policy keys", func(t *testing.T) {
		serverHead := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"
		withKey := func(body string) string {
			return strings.Replace(serverHead, "[Interface]", body+"[Interface]", 1)
		}
		cases := []struct {
			name      string
			conf      string
			wantAllow []string
			wantMin   string
			wantErr   []string
		}{
			{
				name: "absent keys stay zero",
				conf: serverHead,
			},
			{
				name:      "single hybrid entry loads",
				conf:      withKey("AllowedSuites = hybrid\n"),
				wantAllow: []string{"hybrid"},
			},
			{
				name:      "CSV trims and keeps order",
				conf:      withKey("AllowedSuites = hybrid, ml-kem\n"),
				wantAllow: []string{"hybrid", "ml-kem"},
			},
			{
				name:      "duplicates drop, order holds",
				conf:      withKey("AllowedSuites = hybrid, hybrid, ml-kem, hybrid\n"),
				wantAllow: []string{"hybrid", "ml-kem"},
			},
			{
				name:    "empty entry names the list",
				conf:    withKey("AllowedSuites = hybrid,, ml-kem\n"),
				wantErr: []string{"conf:", "AllowedSuites has an empty entry", "ml-kem|hybrid"},
			},
			{
				name:    "out-of-set entry names the entry",
				conf:    withKey("AllowedSuites = hybrid, kyber\n"),
				wantErr: []string{"conf:", "AllowedSuites entry", `"kyber"`, "not one of ml-kem|hybrid"},
			},
			{
				name:    "bare comma is an empty entry",
				conf:    withKey("AllowedSuites = ,\n"),
				wantErr: []string{"conf:", "AllowedSuites has an empty entry"},
			},
			{
				name:    "minimum-security ml-kem loads",
				conf:    withKey("MinimumSecurity = ml-kem\n"),
				wantMin: "ml-kem",
			},
			{
				name:    "minimum-security hybrid loads",
				conf:    withKey("MinimumSecurity = hybrid\n"),
				wantMin: "hybrid",
			},
			{
				name:    "minimum-security out of set names the value",
				conf:    withKey("MinimumSecurity = strongest\n"),
				wantErr: []string{"conf:", "[Daemon].MinimumSecurity", `"strongest"`, "not one of ml-kem|hybrid"},
			},
			{
				name:    "minimum-security empty is out of set",
				conf:    withKey("MinimumSecurity =\n"),
				wantErr: []string{"conf:", "[Daemon].MinimumSecurity", `""`, "not one of ml-kem|hybrid"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				path := writeConf(t, "suite-daemon.conf", tc.conf)
				sc, err := LoadServerConf(path)
				if len(tc.wantErr) > 0 {
					if err == nil {
						t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
					}
					for _, sub := range tc.wantErr {
						if !strings.Contains(err.Error(), sub) {
							t.Errorf("error %q does not contain %q", err.Error(), sub)
						}
					}
					return
				}
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				if strings.Join(sc.Auth.AllowedSuites, ",") != strings.Join(tc.wantAllow, ",") {
					t.Errorf("Auth.AllowedSuites = %v, want %v", sc.Auth.AllowedSuites, tc.wantAllow)
				}
				if sc.Auth.MinimumSecurity != tc.wantMin {
					t.Errorf("Auth.MinimumSecurity = %q, want %q", sc.Auth.MinimumSecurity, tc.wantMin)
				}
			})
		}
	})

	t.Run("cross-surface refusals", func(t *testing.T) {
		// A client conf carries no [Daemon] section, so the daemon-only suite
		// keys refuse there; a daemon conf carries no [Server] section, so
		// Suite refuses there. The key tables reject before any value parse.
		if _, err := LoadClientConf(writeConf(t, "suite-cross-1.conf",
			"[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n[Daemon]\nListen = b:5000\nAllowedSuites = hybrid\nMinimumSecurity = hybrid\n")); err == nil {
			t.Fatal("client conf with daemon suite keys = nil error, want refusal")
		}
		if _, err := LoadServerConf(writeConf(t, "suite-cross-2.conf",
			"[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n[Server]\nEndpoint = a:5000\nSuite = hybrid\n")); err == nil {
			t.Fatal("daemon conf with Suite = nil error, want refusal")
		}
	})
}

// TestSuiteIDMapping pins the name-to-wire-byte mapping the CLI and conf
// paths share: unset stays 0 so the auth default of 0x01 stands, ml-kem is
// 0x01, hybrid is 0x02, and AllowedSuiteIDs drops duplicates and the unset
// name while preserving order.
func TestSuiteIDMapping(t *testing.T) {
	for _, tc := range []struct {
		name    string
		in      string
		want    byte
		wantErr bool
	}{
		{name: "unset", in: "", want: 0},
		{name: "ml-kem", in: "ml-kem", want: 0x01},
		{name: "hybrid", in: "hybrid", want: 0x02},
		{name: "unknown", in: " Hybrid", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SuiteID(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("SuiteID(%q) = nil error, want refusal", tc.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("SuiteID(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("SuiteID(%q) = 0x%02x, want 0x%02x", tc.in, got, tc.want)
			}
		})
	}
	ids, err := AllowedSuiteIDs([]string{"hybrid", "ml-kem", "hybrid"})
	if err != nil {
		t.Fatalf("AllowedSuiteIDs: %v", err)
	}
	if len(ids) != 2 || ids[0] != 0x02 || ids[1] != 0x01 {
		t.Errorf("AllowedSuiteIDs = %v, want [0x02 0x01] (duplicates drop, order holds)", ids)
	}
	// The unset name maps to 0 (the auth default) and is not an allowlist
	// entry: 0x01 is always admitted, so listing it adds nothing.
	ids, err = AllowedSuiteIDs([]string{"", "hybrid"})
	if err != nil {
		t.Fatalf("AllowedSuiteIDs: %v", err)
	}
	if len(ids) != 1 || ids[0] != 0x02 {
		t.Errorf("AllowedSuiteIDs = %v, want [0x02]", ids)
	}
	if _, err := AllowedSuiteIDs([]string{"kyber"}); err == nil {
		t.Error("AllowedSuiteIDs(kyber) = nil error, want refusal")
	}
}

// TestConfDaemonLegacyV2Refused pins the retirement of the LegacyV2 migration-
// window key: every spelling of the key in a [Daemon] section is refused at
// load as an unknown key naming the key and carrying the retired-key note,
// whatever its value (the value is never parsed — the key table rejects it
// first). A client conf refuses the [Daemon] section outright, as before.
func TestConfDaemonLegacyV2Refused(t *testing.T) {
	serverHead := "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"

	withKey := func(body string) string {
		return strings.Replace(serverHead, "[Interface]", body+"[Interface]", 1)
	}

	cases := []struct {
		name string
		conf string
		key  string
	}{
		{name: "explicit true", conf: withKey("LegacyV2 = true\n"), key: "LegacyV2"},
		{name: "explicit false", conf: withKey("LegacyV2 = false\n"), key: "LegacyV2"},
		{name: "case-insensitive key", conf: withKey("legacyv2 = true\n"), key: "legacyv2"},
		{name: "non-bool value still refused as the key", conf: withKey("LegacyV2 = maybe\n"), key: "LegacyV2"},
	}

	note := retiredKeyNote("Daemon", "legacyv2")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "legacyv2.conf", tc.conf)
			_, err := LoadServerConf(path)
			if err == nil {
				t.Fatal("load = nil error, want the retired-key refusal")
			}
			for _, sub := range []string{"unknown key " + tc.key + " in [Daemon]", note} {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}

	t.Run("client conf refuses the key", func(t *testing.T) {
		path := writeConf(t, "legacyv2_client.conf",
			"[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n[Daemon]\nListen = b:5000\nLegacyV2 = true\n")
		if _, err := LoadClientConf(path); err == nil {
			t.Fatal("load = nil error, want a client conf refusal")
		} else if !strings.Contains(err.Error(), "must not have a [Daemon] section") {
			t.Errorf("error = %q, want the client-conf [Daemon] refusal", err.Error())
		}
	})
}

// tunnelQKD extracts the QKD surface from a loaded conf, whichever shape it is.
func tunnelQKD(t *testing.T, v any) QKD {
	t.Helper()
	switch cc := v.(type) {
	case *Client:
		return cc.Shared.QKD
	case *Server:
		return cc.Shared.QKD
	default:
		t.Fatalf("unexpected conf type %T", v)
		return QKD{}
	}
}

const (
	qkdClientHead = "[Server]\nEndpoint = a:5000\nClientID = alice\nIdentityFile = k\nServerKey = s\n[Interface]\nTun = t\n"
	qkdServerHead = "[Daemon]\nListen = b:5000\nClientKeyFile = c\nServerKeyFile = s\n[Interface]\nTun = t\nAddress = 10.77.0.1/24\n"
)

// TestConfTunnelQKDDefaults pins the default QKD posture when [Tunnel] carries
// no QKD keys on either conf shape: the source is off, the failure mode is
// fail-closed, and the bounded knobs keep the session-path defaults (poll
// interval 250ms, fetch deadline 2s). The owner's ruling of 2026-12-09: mode
// defaults off and failure defaults fail-closed.
func TestConfTunnelQKDDefaults(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	cases := []struct {
		name string
		conf string
		load func(string) (any, error)
	}{
		{"client absent", qkdClientHead, clientLoad},
		{"server absent", qkdServerHead, serverLoad},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "qkd-defaults.conf", tc.conf)
			v, err := tc.load(path)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			qkd := tunnelQKD(t, v)
			if qkd.Source != QKDSourceOff {
				t.Errorf("Source = %q, want %q", qkd.Source, QKDSourceOff)
			}
			if qkd.FailMode != QKDFailClosed {
				t.Errorf("FailMode = %q, want %q", qkd.FailMode, QKDFailClosed)
			}
			if qkd.PollInterval != DefaultQKDPollInterval {
				t.Errorf("PollInterval = %s, want %s", qkd.PollInterval, DefaultQKDPollInterval)
			}
			if qkd.FetchDeadline != DefaultQKDFetchDeadline {
				t.Errorf("FetchDeadline = %s, want %s", qkd.FetchDeadline, DefaultQKDFetchDeadline)
			}
			if qkd.SourceSet || qkd.FailModeSet || qkd.PollSet || qkd.DeadlineSet {
				t.Errorf("absent keys must not report Set flags: %+v", qkd)
			}
		})
	}
}

// TestConfTunnelQKDSourceValues pins the ruled source vocabulary: the four
// names load on the right role, an out-of-set value is refused by name, an
// explicit off loads, and a duplicate is refused by the key machinery.
func TestConfTunnelQKDSourceValues(t *testing.T) {
	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		want    string
		wantErr []string
	}{
		{
			name: "client file loads",
			conf: qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = keys/session.key\n",
			load: func(path string) (any, error) { return LoadClientConf(path) },
			want: QKDSourceFile,
		},
		{
			name: "server api loads",
			conf: qkdServerHead + "[Tunnel]\nQKDSource = api\nQKDAPI = https://kme.example/id\n",
			load: func(path string) (any, error) { return LoadServerConf(path) },
			want: QKDSourceAPI,
		},
		{
			name: "server channel loads",
			conf: qkdServerHead + "[Tunnel]\nQKDSource = channel\nQKDChannel = /run/qkd/channel\n",
			load: func(path string) (any, error) { return LoadServerConf(path) },
			want: QKDSourceChannel,
		},
		{
			name: "explicit off loads",
			conf: qkdClientHead + "[Tunnel]\nQKDSource = off\n",
			load: func(path string) (any, error) { return LoadClientConf(path) },
			want: QKDSourceOff,
		},
		{
			name:    "out-of-set value refused by name",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = banana\n",
			load:    func(path string) (any, error) { return LoadClientConf(path) },
			wantErr: []string{"conf:", "QKDSource", `"banana"`},
		},
		{
			name:    "duplicate refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDSource = api\n",
			load:    func(path string) (any, error) { return LoadClientConf(path) },
			wantErr: []string{"conf:", "duplicate key QKDSource"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "qkd-source.conf", tc.conf)
			v, err := tc.load(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			qkd := tunnelQKD(t, v)
			if qkd.Source != tc.want {
				t.Errorf("Source = %q, want %q", qkd.Source, tc.want)
			}
			if !qkd.SourceSet {
				t.Errorf("explicit source must report SourceSet")
			}
		})
	}
}

// tunnelDataPlane extracts the data-plane mode from a loaded conf, whichever
// shape it is.
func tunnelDataPlane(t *testing.T, v any) string {
	t.Helper()
	switch cc := v.(type) {
	case *Client:
		return cc.Shared.DataPlane
	case *Server:
		return cc.Shared.DataPlane
	default:
		t.Fatalf("unexpected conf type %T", v)
		return ""
	}
}

// TestConfTunnelDataPlane pins the ruled data-plane vocabulary (the owner's
// ruling of 2026-12-13): userspace is the default on both conf shapes whether
// [Tunnel] is absent or carries no DataPlane key, both ruled values load, an
// out-of-set value is refused by name at the line that carried it, and a
// duplicate is refused by the key machinery. stdio sessions do not read the
// key, so there is no role gating: both shapes accept it.
func TestConfTunnelDataPlane(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		want    string
		wantErr []string
	}{
		{
			name: "client absent section stays userspace",
			conf: qkdClientHead,
			load: clientLoad,
			want: DataPlaneUserspace,
		},
		{
			name: "server absent section stays userspace",
			conf: qkdServerHead,
			load: serverLoad,
			want: DataPlaneUserspace,
		},
		{
			name: "client section without the key stays userspace",
			conf: qkdClientHead + "[Tunnel]\nReconnect = 2\n",
			load: clientLoad,
			want: DataPlaneUserspace,
		},
		{
			name: "server section without the key stays userspace",
			conf: qkdServerHead + "[Tunnel]\nWriteTimeout = 5s\n",
			load: serverLoad,
			want: DataPlaneUserspace,
		},
		{
			name: "client explicit userspace loads",
			conf: qkdClientHead + "[Tunnel]\nDataPlane = userspace\n",
			load: clientLoad,
			want: DataPlaneUserspace,
		},
		{
			name: "client esp loads",
			conf: qkdClientHead + "[Tunnel]\nDataPlane = esp\n",
			load: clientLoad,
			want: DataPlaneESP,
		},
		{
			name: "server esp loads",
			conf: qkdServerHead + "[Tunnel]\nDataPlane = esp\n",
			load: serverLoad,
			want: DataPlaneESP,
		},
		{
			name:    "out-of-set value refused by name",
			conf:    qkdClientHead + "[Tunnel]\nDataPlane = banana\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "DataPlane", `"banana"`},
		},
		{
			name:    "duplicate refused",
			conf:    qkdClientHead + "[Tunnel]\nDataPlane = esp\nDataPlane = userspace\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "duplicate key DataPlane"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "dataplane.conf", tc.conf)
			v, err := tc.load(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if got := tunnelDataPlane(t, v); got != tc.want {
				t.Errorf("DataPlane = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestConfTunnelQKDCredentialCoherence pins the fail-closed intake: a source
// requires its own credential, a credential that does not match the source is
// refused by name, and any QKD key set with the source off or absent is refused
// as inert rather than accepted silently.
func TestConfTunnelQKDCredentialCoherence(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }
	serverLoad := func(path string) (any, error) { return LoadServerConf(path) }

	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		wantErr []string
	}{
		{
			name:    "file source without QKDFile refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "QKDSource = file requires QKDFile"},
		},
		{
			name:    "api source without QKDAPI refused",
			conf:    qkdServerHead + "[Tunnel]\nQKDSource = api\n",
			load:    serverLoad,
			wantErr: []string{"conf:", "QKDSource = api requires QKDAPI"},
		},
		{
			name:    "channel source without QKDChannel refused",
			conf:    qkdServerHead + "[Tunnel]\nQKDSource = channel\n",
			load:    serverLoad,
			wantErr: []string{"conf:", "QKDSource = channel requires QKDChannel"},
		},
		{
			name:    "api credential with file source refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDAPI = https://kme.example/id\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "QKDAPI requires [Tunnel] QKDSource = api"},
		},
		{
			name:    "file credential with api source refused",
			conf:    qkdServerHead + "[Tunnel]\nQKDSource = api\nQKDAPI = https://kme.example/id\nQKDFile = k\n",
			load:    serverLoad,
			wantErr: []string{"conf:", "QKDFile requires [Tunnel] QKDSource = file"},
		},
		{
			name:    "credential with source absent refused as inert",
			conf:    qkdClientHead + "[Tunnel]\nQKDFile = k\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "has no effect with [Tunnel] QKDSource off or absent"},
		},
		{
			name:    "fail-mode with source off refused as inert",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = off\nQKDFailMode = degrade\n",
			load:    clientLoad,
			wantErr: []string{"conf:", "has no effect with [Tunnel] QKDSource off or absent"},
		},
		{
			name:    "empty credential value refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = \n",
			load:    clientLoad,
			wantErr: []string{"conf:", "QKDFile must name the key-material path"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "qkd-coherence.conf", tc.conf)
			_, err := tc.load(path)
			if err == nil {
				t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
			}
			for _, sub := range tc.wantErr {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}

// TestConfTunnelQKDKeyMaxBytesRefused pins the permanent drop: QKDKeyMaxBytes
// is refused by name on both conf shapes, with the retired note explaining why
// a cap knob can never bind (the adapter hard-caps a key at 32 bytes).
func TestConfTunnelQKDKeyMaxBytesRefused(t *testing.T) {
	cases := []struct {
		name string
		conf string
		load func(string) (any, error)
	}{
		{
			name: "client refused",
			conf: qkdClientHead + "[Tunnel]\nQKDKeyMaxBytes = 65536\n",
			load: func(path string) (any, error) { return LoadClientConf(path) },
		},
		{
			name: "server refused",
			conf: qkdServerHead + "[Tunnel]\nQKDKeyMaxBytes = 65536\n",
			load: func(path string) (any, error) { return LoadServerConf(path) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "qkd-cap.conf", tc.conf)
			_, err := tc.load(path)
			if err == nil {
				t.Fatal("load = nil error, want refusal naming QKDKeyMaxBytes")
			}
			for _, sub := range []string{"conf:", "QKDKeyMaxBytes", "unknown key", "32 bytes"} {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}

// TestConfTunnelQKDUnknownKeyRefused pins that an unknown QKD-shaped key is
// fatal by name rather than silently accepted: the intake is fail-closed, so a
// typo or an older key must not ride through a valid conf.
func TestConfTunnelQKDUnknownKeyRefused(t *testing.T) {
	path := writeConf(t, "qkd-unknown.conf", qkdClientHead+"[Tunnel]\nQKDExtraThing = x\n")
	_, err := LoadClientConf(path)
	if err == nil {
		t.Fatal("load = nil error, want unknown-key refusal")
	}
	for _, sub := range []string{"conf:", "unknown key QKDExtraThing in [Tunnel]"} {
		if !strings.Contains(err.Error(), sub) {
			t.Errorf("error %q does not contain %q", err.Error(), sub)
		}
	}
}

// TestConfTunnelQKDKnobBounds pins the bounded knobs: the exact defaults load,
// the bounds refuse zero, negatives, values below the floor, and absurd values
// above the ceiling, while the boundary values themselves load.
func TestConfTunnelQKDKnobBounds(t *testing.T) {
	cases := []struct {
		name    string
		conf    string
		want    time.Duration
		wantErr []string
	}{
		{
			name: "poll exact default loads",
			conf: qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDPollInterval = 250ms\n",
			want: 250 * time.Millisecond,
		},
		{
			name: "deadline exact default loads",
			conf: qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFetchDeadline = 2s\n",
			want: 2 * time.Second,
		},
		{
			name:    "poll zero refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDPollInterval = 0\n",
			wantErr: []string{"conf:", "QKDPollInterval", "1ms..30s"},
		},
		{
			name:    "poll negative refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDPollInterval = -1s\n",
			wantErr: []string{"conf:", "QKDPollInterval", "must be non-negative"},
		},
		{
			name:    "poll below floor refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDPollInterval = 500us\n",
			wantErr: []string{"conf:", "QKDPollInterval", "1ms..30s"},
		},
		{
			name:    "poll absurd ceiling refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDPollInterval = 1h\n",
			wantErr: []string{"conf:", "QKDPollInterval", "1ms..30s"},
		},
		{
			name: "poll floor boundary loads",
			conf: qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDPollInterval = 1ms\n",
			want: time.Millisecond,
		},
		{
			name: "poll ceiling boundary loads",
			conf: qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDPollInterval = 30s\n",
			want: 30 * time.Second,
		},
		{
			name:    "deadline zero refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFetchDeadline = 0\n",
			wantErr: []string{"conf:", "QKDFetchDeadline", "1ms..30s"},
		},
		{
			name:    "deadline negative refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFetchDeadline = -5s\n",
			wantErr: []string{"conf:", "QKDFetchDeadline", "must be non-negative"},
		},
		{
			name:    "deadline absurd ceiling refused",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFetchDeadline = 60s\n",
			wantErr: []string{"conf:", "QKDFetchDeadline", "1ms..30s"},
		},
		{
			name: "deadline ceiling boundary loads",
			conf: qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFetchDeadline = 30s\n",
			want: 30 * time.Second,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "qkd-knobs.conf", tc.conf)
			v, err := LoadClientConf(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			qkd := tunnelQKD(t, v)
			var got time.Duration
			if strings.Contains(tc.conf, "QKDPollInterval") {
				got = qkd.PollInterval
			} else {
				got = qkd.FetchDeadline
			}
			if got != tc.want {
				t.Errorf("knob = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestConfTunnelQKDFailModeVocabulary pins the failure-mode surface: the
// default is fail-closed, degrade loads only as an explicit named value on a
// conf that carries a source, and an out-of-set value is refused by name.
func TestConfTunnelQKDFailModeVocabulary(t *testing.T) {
	clientLoad := func(path string) (any, error) { return LoadClientConf(path) }

	cases := []struct {
		name    string
		conf    string
		want    string
		wantSet bool
		wantErr []string
	}{
		{
			name: "default fail-closed",
			conf: qkdClientHead,
			want: QKDFailClosed,
		},
		{
			name:    "explicit degrade loads with a source",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFailMode = degrade\n",
			want:    QKDFailDegrade,
			wantSet: true,
		},
		{
			name:    "explicit fail-closed loads with a source",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFailMode = fail-closed\n",
			want:    QKDFailClosed,
			wantSet: true,
		},
		{
			name:    "out-of-set refused by name",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\nQKDFailMode = ignore\n",
			wantErr: []string{"conf:", "QKDFailMode", `"ignore"`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "qkd-failmode.conf", tc.conf)
			v, err := clientLoad(path)
			if len(tc.wantErr) > 0 {
				if err == nil {
					t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
				}
				for _, sub := range tc.wantErr {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("error %q does not contain %q", err.Error(), sub)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			qkd := tunnelQKD(t, v)
			if qkd.FailMode != tc.want {
				t.Errorf("FailMode = %q, want %q", qkd.FailMode, tc.want)
			}
			if qkd.FailModeSet != tc.wantSet {
				t.Errorf("FailModeSet = %v, want %v", qkd.FailModeSet, tc.wantSet)
			}
		})
	}
}

// TestConfTunnelQKDRoleGating pins the role split: a client conf refuses the
// listening-side sources and a server conf refuses the connecting-side source,
// each refusal naming the source and pointing at the other side's route.
func TestConfTunnelQKDRoleGating(t *testing.T) {
	cases := []struct {
		name    string
		conf    string
		load    func(string) (any, error)
		wantErr []string
	}{
		{
			name:    "client refuses api",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = api\nQKDAPI = https://kme.example/id\n",
			load:    func(path string) (any, error) { return LoadClientConf(path) },
			wantErr: []string{"conf:", "listening-side source"},
		},
		{
			name:    "client refuses channel",
			conf:    qkdClientHead + "[Tunnel]\nQKDSource = channel\nQKDChannel = /run/qkd/channel\n",
			load:    func(path string) (any, error) { return LoadClientConf(path) },
			wantErr: []string{"conf:", "listening-side source"},
		},
		{
			name:    "server refuses file",
			conf:    qkdServerHead + "[Tunnel]\nQKDSource = file\nQKDFile = k\n",
			load:    func(path string) (any, error) { return LoadServerConf(path) },
			wantErr: []string{"conf:", "connecting-side source"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConf(t, "qkd-role.conf", tc.conf)
			_, err := tc.load(path)
			if err == nil {
				t.Fatalf("load = nil error, want error containing %q", tc.wantErr)
			}
			for _, sub := range tc.wantErr {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q does not contain %q", err.Error(), sub)
				}
			}
		})
	}
}

// TestConfQKDDefaultsMatchSeedlayer pins that the conf-side defaults are the
// session-path defaults: the bounded knobs in conf and the constants the QKD
// session code ships are one pair of numbers, not two drifting copies.
func TestConfQKDDefaultsMatchSeedlayer(t *testing.T) {
	if DefaultQKDPollInterval != seedlayer.DefaultQKDPollInterval {
		t.Errorf("conf poll default %s != seedlayer %s", DefaultQKDPollInterval, seedlayer.DefaultQKDPollInterval)
	}
	if DefaultQKDFetchDeadline != seedlayer.DefaultQKDFetchDeadline {
		t.Errorf("conf deadline default %s != seedlayer %s", DefaultQKDFetchDeadline, seedlayer.DefaultQKDFetchDeadline)
	}
}
