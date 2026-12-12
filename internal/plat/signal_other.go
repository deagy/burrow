//go:build !unix

package plat

import "os"

// IdentityReloadSignal is nil off unix: the signal a client would watch to
// re-read its pinned server-identity generation does not exist here, so there
// is nothing to watch. No shutdown signal is substituted — a reload firing on
// termination would be worse than no reload at all, because it would swap the
// trusted generation on the way out.
var IdentityReloadSignal os.Signal

// WatchIdentityReload reports false off unix and registers nothing. The caller
// keeps the generation it loaded at start, so a pin change needs a client
// restart; stop is a no-op so the caller's cleanup path stays uniform across
// platforms.
func WatchIdentityReload(c chan<- os.Signal) (stop func(), ok bool) {
	return func() {}, false
}
