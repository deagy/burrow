package iface

import (
	"errors"
	"os"
)

// rootAxisEnv is the environment variable that forces a root-gated test to
// fail instead of skip.
const rootAxisEnv = "BURROW_REQUIRE_ROOT"

// requireRootRequested reports whether the root axis is required.
func requireRootRequested() bool { return os.Getenv(rootAxisEnv) == "1" }

// errGoneDevice and errEPerm are the two undo failure classes as the production
// execRunner words them: the kernel saying the interface is gone (which the
// teardown wanted anyway) and a real failure the operator must act on.
var (
	errGoneDevice = errors.New(`netconf: ip exit=2: Cannot find device "cli0"`)
	errEPerm      = errors.New("netconf: ip exit=2: RTNETLINK answers: Operation not permitted")
)
