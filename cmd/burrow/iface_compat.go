package main

import "github.com/deagy/burrow/internal/iface"

// iface_compat.go is the migration alias layer: engine identifiers that
// still appear in cmd-side callers (cobra shell, flag-path dial/serve, and
// the tests that intentionally stay in package main) are aliased to their
// internal/iface counterparts. These are pure re-exports; the engine
// implementations live in internal/iface.

// Types.
type (
	netconfRunner  = iface.NetconfRunner
	execRunner     = iface.ExecRunner
	recorderRunner = iface.RecorderRunner
	dryRunRunner   = iface.DryRunRunner
	undoStack      = iface.UndoStack
	egressRoute    = iface.EgressRoute
	egressResolver = iface.EgressResolver
)

// Constructors and engine helpers used by cmd-side callers.
var (
	newExecRunner            = iface.NewExecRunner
	newRecorderRunner        = iface.NewRecorderRunner
	newDryRunRunner          = iface.NewDryRunRunner
	newUndoStack             = iface.NewUndoStack
	upClient                 = iface.UpClient
	upServer                 = iface.UpServer
	verifyDefaultSelection   = iface.VerifyDefaultSelection
	openDevice               = iface.OpenDevice
	undoTeardown             = iface.UndoTeardown
	undoFailureBenign        = iface.UndoFailureBenign
	downClientRoutes         = iface.DownClientRoutes
	downTunName              = iface.DownTunName
	routeNotPresent          = iface.RouteNotPresent
	linkNotPresent           = iface.LinkNotPresent
	shlexJoin                = iface.ShlexJoin
	defaultEgress            = iface.DefaultEgress
	clientIdentityLog        = iface.ClientIdentityLog
	formatNetinfoLine        = iface.FormatNetinfoLine
	closeLogged              = iface.CloseLogged
	loadServerPublicKeyBytes = iface.LoadServerPublicKeyBytes
)

// gapDenyMetric is a re-export of the engine's deny-coverage metric.
var gapDenyMetric = iface.GapDenyMetric
