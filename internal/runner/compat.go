package runner

import "github.com/deagy/burrow/internal/conf"

// The tun-hook validator and reconnect loop use the conf constants it shares.
const reconnectBudgetMax = conf.ReconnectBudgetMax

var tunNameRE = conf.TunNameRE
