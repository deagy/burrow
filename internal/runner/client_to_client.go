package runner

import (
	"fmt"

	"github.com/deagy/burrow/internal/conf"
)

// ClientToClientFlag is one observation of the --client-to-client flag: the
// value and whether the flag was given at all. The "given at all" half is
// what the [Daemon] conf reconciliation needs, because the value false is
// both the default and a meaningful explicit "off" — the same shape as
// ReconnectFlag.
type ClientToClientFlag struct {
	Value bool
	Set   bool
}

// ResolveDaemon reconciles the --client-to-client flag with a [Daemon] conf's
// client_to_client key into the resolved daemon value: conf-path-only,
// flag-path-only, or both equal. A disagreement is fatal before the daemon
// starts, the same fail-closed stance the reconnect flag takes against the
// [Tunnel] Reconnect key. An unset flag leaves the conf's own value; a set
// flag must equal the conf key when both are present, and otherwise wins.
func (r ClientToClientFlag) ResolveDaemon(path string, d *conf.Daemon) error {
	if !r.Set {
		return nil
	}
	if d.ClientToClientSet && d.ClientToClient != r.Value {
		return fmt.Errorf("burrow: --client-to-client %t conflicts with [Daemon] client_to_client %t in %s", r.Value, d.ClientToClient, path)
	}
	d.ClientToClient = r.Value
	return nil
}
