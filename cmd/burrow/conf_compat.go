package main

// conf_compat.go keeps the cmd call sites reading the way they always did:
// these aliases map the old, cmd-internal conf types onto the exported types
// in internal/conf, and the aliased constructors are the only difference from
// the original single-file layout. Behavior is identical; only the home of the
// definitions moved.

import (
	"github.com/deagy/burrow/internal/conf"
)

type (
	tunnelFlags    = conf.Tunnel
	authFlags      = conf.Auth
	endpointFlags  = conf.Endpoint
	lifecycleFlags = conf.Lifecycle
	tunFlags       = conf.Tun
	daemonFlags    = conf.Daemon
	clientConf     = conf.Client
	serverConf     = conf.Server
)

// The conf parser/validator entry points other cmd files call by name.
var (
	parseINI               = conf.ParseINI
	validPolicyName        = conf.ValidPolicyName
	LoadClientConf         = conf.LoadClientConf
	LoadServerConf         = conf.LoadServerConf
	clientConfFromSections = conf.ClientConfFromSections
	serverConfFromSections = conf.ServerConfFromSections
	applyTunnelSection     = conf.ApplyTunnelSection
	checkKnownSections     = conf.CheckKnownSections
	validateLifecycle      = conf.ValidateLifecycle
	validateDeviceMTU      = conf.ValidateDeviceMTU
)

// The tun-hook validator stays in cmd (it reads flags that the conf path does
// not know about); the defaults and constants it uses live in internal/conf.
const (
	defaultPacketMTU   = conf.DefaultPacketMTU
	defaultRekey       = conf.DefaultRekey
	defaultKeepalive   = conf.DefaultKeepalive
	defaultRekeyMax    = conf.DefaultRekeyMax
	reconnectBudgetMax = conf.ReconnectBudgetMax
	minDeviceMTU       = conf.MinDeviceMTU
	minDevice6MTU      = conf.MinDevice6MTU
	maxDeviceMTU       = conf.MaxDeviceMTU
)

var (
	errMTURange   = conf.ErrMTURange
	errMTULinkMin = conf.ErrMTULinkMin
	errMTU6Min    = conf.ErrMTU6Min
)

// tunNameRE is the tun name charset the conf path mirrors from validateTun;
// the regex itself lives in internal/conf.
var tunNameRE = conf.TunNameRE
