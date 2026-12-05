// Package plat holds the build-tag seams for the platform facts Burrow's
// file governance asks about: the open flags that refuse trailing symlinks
// and FIFOs, the stat metadata that proves file ownership, identity, and
// hard-link count, and the connect-refused classification. Each fact has
// exactly one implementation here: a package that needs it imports this one
// instead of carrying a per-package copy of the same unix/non-unix pair.
// Behavior is the sum of the seams the conf and runner packages previously
// carried, unchanged.
package plat

import "errors"

// ErrUnprovableIdentity names a file-identity comparison that cannot be
// proven on this platform — the status-socket ownership check fails closed
// on it instead of silently treating every path as foreign.
var ErrUnprovableIdentity = errors.New("file identity unprovable on this platform")
