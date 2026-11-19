//go:build !unix

package main

// oNoFollow is unavailable off unix; the regular-file fstat in
// openEvidenceFile is the remaining guard there (X6/L2-6).
const oNoFollow = 0
