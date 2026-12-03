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

// The conf/anchor/seed governance audit layer lives in internal/conf; keep
// the lowercase names resolving in package main. A var alias for sentinel
// errors shares the single error value. The four seam vars are NOT aliased —
// a var alias would copy, not share — call sites read the exported seams
// directly.
type (
	governanceFile = conf.GovernanceFile
	confSnapshot   = conf.ConfSnapshot
	iniSection     = conf.IniSection
)

var (
	maxConfBytes                 = conf.MaxConfBytes
	ErrConfGovernance            = conf.ErrConfGovernance
	ErrAnchorGovernance          = conf.ErrAnchorGovernance
	ErrAnchorNotRegular          = conf.ErrAnchorNotRegular
	governanceFromInfo           = conf.GovernanceFromInfo
	inspectGovernanceFile        = conf.InspectGovernanceFile
	openConfSnapshot             = conf.OpenConfSnapshot
	auditConfSnapshot            = conf.AuditConfSnapshot
	auditConfGovernance          = conf.AuditConfGovernance
	parentDirAudit               = conf.ParentDirAudit
	auditTrustAnchors            = conf.AuditTrustAnchors
	auditTrustAnchorsBytes       = conf.AuditTrustAnchorsBytes
	auditPrivateSeeds            = conf.AuditPrivateSeeds
	auditPrivateSeedsBytes       = conf.AuditPrivateSeedsBytes
	renderAuditWarnings          = conf.RenderAuditWarnings
	auditAnchorsForRunBytes      = conf.AuditAnchorsForRunBytes
	auditPrivateSeedsForRunBytes = conf.AuditPrivateSeedsForRunBytes
)
