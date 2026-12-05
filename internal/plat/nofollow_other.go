//go:build !unix

package plat

// NoFollow is unavailable off unix; the regular-file fstat at the caller is
// the remaining guard there.
const NoFollow = 0

// Nonblock is unavailable off unix; the fstat regular-file check at the
// caller is the remaining guard.
const Nonblock = 0
