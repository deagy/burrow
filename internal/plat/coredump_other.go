//go:build !linux

package plat

// SuppressCoreDump is a no-op off linux: the dumpable flag and the core-size
// limit it pairs with are Linux controls, and the best-effort contract means
// a platform without them starts unchanged. The zero posture renders as
// unsupported in the startup line, so the log never claims a suppression the
// platform could not perform.
func SuppressCoreDump() CoreDumpPosture {
	return CoreDumpPosture{}
}

// postureValue names off-platform outcomes: nothing is attempted here, so no
// value is ever "suppressed" — an honest unsupported beats an implied guard.
func postureValue(error) string {
	return "unsupported"
}
