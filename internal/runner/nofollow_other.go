//go:build !unix

package runner

// oNoFollow is unavailable off unix; the regular-file fstat in
// OpenEvidenceFile is the remaining guard there.
const oNoFollow = 0
