//go:build !unix

package main

// oNoFollow is unavailable off unix; the regular-file fstat in
// openEvidenceFile is the remaining guard there.
const oNoFollow = 0

// oNonblock is unavailable off unix; the fstat regular-file check in
// openAnchorFile is the remaining guard.
const oNonblock = 0
