package main

// runner_compat.go keeps the cmd call sites reading the way they always did:
// these aliases map the old cmd-internal runner types and entry points onto
// the exported types in internal/runner. Behavior is identical; only the home
// of the definitions moved. Seam vars that cmd tests SWAP directly
// (runner.OpenTun, runner.DaemonSignalWatcher, runner.ReloadSwapHook) are NOT
// aliased here -- call sites read the exported seams directly.

import (
	"github.com/deagy/burrow/internal/runner"
)

type (
	netinfoRecord      = runner.NetinfoRecord
	sessionOutcome     = runner.SessionOutcome
	sessionStage       = runner.SessionStage
	stdioRelay         = runner.StdioRelay
	reconnectLoop      = runner.ReconnectLoop
	reconnectPolicy    = runner.ReconnectPolicy
	clientLifecycle    = runner.ClientLifecycle
	ioStopCloser       = runner.IoStopCloser
	ioStoppable        = runner.IoStoppable
	tunDevice          = runner.TunDevice
	lockedReader       = runner.LockedReader
	lockedWriter       = runner.LockedWriter
	planeWatch         = runner.PlaneWatch
	handshakeAdmission = runner.HandshakeAdmission
	keyRingHolder      = runner.KeyRingHolder
	daemonRunner       = runner.DaemonRunner
	statusMeta         = runner.StatusMeta
	liveSession        = runner.LiveSession
	statusSnapshot     = runner.StatusSnapshot
	statusSession      = runner.StatusSession
	statusKeyRing      = runner.StatusKeyRing
	reconnectFlag      = runner.ReconnectFlag
)

const (
	stageLocal   = runner.StageLocal
	stageDial    = runner.StageDial
	stageAuth    = runner.StageAuth
	stageRecord  = runner.StageRecord
	stageSession = runner.StageSession
)

const (
	authTimeoutZeroDaemonMsg = runner.AuthTimeoutZeroDaemonMsg
	reconnectAuthRequiredMsg = runner.ReconnectAuthRequiredMsg
	reconnectClientOnlyMsg   = runner.ReconnectClientOnlyMsg
	statusVersion            = runner.StatusVersion
	statusSocketPathMax      = runner.StatusSocketPathMax
	statusWriteDeadline      = runner.StatusWriteDeadline
	statusResponseMax        = runner.StatusResponseMax
)

var (
	completion               = runner.Completion
	composeRekeyBinder       = runner.ComposeRekeyBinder
	wrapStdoutCopyErr        = runner.WrapStdoutCopyErr
	clientSessionEnd         = runner.ClientSessionEnd
	decodeNetinfo            = runner.DecodeNetinfo
	startClientLifecycle     = runner.StartClientLifecycle
	truncatedField           = runner.TruncatedField
	closeErrField            = runner.CloseErrField
	streamErrField           = runner.StreamErrField
	spoofedField             = runner.SpoofedField
	evictField               = runner.EvictField
	buildStampSuffix         = runner.BuildStampSuffix
	newSessionID             = runner.NewSessionID
	openEvidenceFile         = runner.OpenEvidenceFile
	complianceProfile        = runner.ComplianceProfile
	zeroizePrivateKey        = runner.ZeroizePrivateKey
	loadServerKeySeed        = runner.LoadServerKeySeed
	loadServerKeySeedBytes   = runner.LoadServerKeySeedBytes
	interruptOnContext       = runner.InterruptOnContext
	closeTransportOnContext  = runner.CloseTransportOnContext
	newReconnectPolicy       = runner.NewReconnectPolicy
	newReconnectLoop         = runner.NewReconnectLoop
	newStdioRelay            = runner.NewStdioRelay
	newPlaneWatch            = runner.NewPlaneWatch
	newHandshakeAdmission    = runner.NewHandshakeAdmission
	newKeyRingHolder         = runner.NewKeyRingHolder
	startDaemonServices      = runner.StartDaemonServices
	serveStatusSocket        = runner.ServeStatusSocket
	statusLockPath           = runner.StatusLockPath
	acquireStatusLock        = runner.AcquireStatusLock
	removeSocketPathIfOurs   = runner.RemoveSocketPathIfOurs
	ErrStatusSocketNotSocket = runner.ErrStatusSocketNotSocket
	runDaemonLifecycle       = runner.RunDaemonLifecycle
	serveDaemonAuth          = runner.ServeDaemonAuth
	openTunDevice            = runner.OpenTunDevice
	validateTun              = runner.ValidateTun
	checkAssignments         = runner.CheckAssignments
	runHook                  = runner.RunHook
	loadKeyRingHashed        = runner.LoadKeyRingHashed
	loadKeyRingHashedBytes   = runner.LoadKeyRingHashedBytes
	requireRingTunIPs        = runner.RequireRingTunIPs
)
