package seedlayer

import (
	"context"
	"errors"
	"fmt"
)

// ErrHybridMethod means a hybrid half does not carry the method its position
// requires: the first half has to come from the QKD source and the second from
// the PQC source. Halves that are swapped, or that came from somewhere else,
// would put the wrong provenance on the record (W5d).
var ErrHybridMethod = errors.New("seedlayer: hybrid seed has the wrong method for its position")

// ErrHybridLength means a hybrid half is not exactly SeedLen bytes. Every
// producer in this package normalizes to SeedLen, so a half of another length
// means a normalization step was skipped rather than that the source is merely
// generous (W5d).
var ErrHybridLength = errors.New("seedlayer: hybrid seed is not exactly 32 bytes")

// checkHybridHalf validates one half of a hybrid combination against what its
// position requires.
func checkHybridHalf(position string, want Method, seed *Seed) error {
	if len(seed.Bytes) != SeedLen {
		return fmt.Errorf("seedlayer: hybrid %s seed holds %d bytes, want %d: %w",
			position, len(seed.Bytes), SeedLen, ErrHybridLength)
	}
	if seed.Method != want {
		return fmt.Errorf("seedlayer: hybrid %s seed method is %q, want %q: %w",
			position, seed.Method, want, ErrHybridMethod)
	}
	return nil
}

// HybridSeed combines a QKD seed and a PQC seed into a single tunnel seed.
//
// Both halves are required, in their own position, at their own length, and
// with their own method: a hybrid seed whose QKD half is not MethodQKD or whose
// PQC half is not MethodPQC means a caller wired the sources the wrong way
// round, or passed a seed that came from somewhere else entirely, and the
// provenance the record carries would be a lie. A half that is longer than
// SeedLen is rejected rather than truncated, because every producer in this
// package already normalizes to exactly SeedLen and a longer half means a step
// was skipped (W5d). There is no silent downgrade to a single source. The halves
// are combined as one HKDF keying material, so the result is not merely one half
// of the input.
//
// The KDF is HKDF-SHA-384 by default and HKDF-SHA-512 when cfg.Hash is
// "sha512"; any other hash name selects SHA-384. The domain-separation label
// is the package default unless cfg.Info overrides it.
//
// The returned seed keeps the provenance of both halves: the QKD key ID and
// the PQC public-key fingerprint.
func HybridSeed(ctx context.Context, cfg HybridConfig, qkd *Seed, pqc *Seed) (*Seed, error) {
	if qkd == nil {
		return nil, fmt.Errorf("seedlayer: hybrid requires a qkd seed")
	}
	if pqc == nil {
		return nil, fmt.Errorf("seedlayer: hybrid requires a pqc seed")
	}
	if qkd.Consumed {
		return nil, fmt.Errorf("seedlayer: hybrid qkd seed is already consumed")
	}
	if pqc.Consumed {
		return nil, fmt.Errorf("seedlayer: hybrid pqc seed is already consumed")
	}
	// Position and method are checked before anything is derived: the two
	// halves are not interchangeable, and the record names them apart.
	if err := checkHybridHalf("qkd", MethodQKD, qkd); err != nil {
		return nil, err
	}
	if err := checkHybridHalf("pqc", MethodPQC, pqc); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("seedlayer: hybrid: %w", err)
	}
	info := cfg.Info
	if info == "" {
		info = seedInfo
	}
	material := make([]byte, 0, len(qkd.Bytes)+len(pqc.Bytes))
	material = append(material, qkd.Bytes...)
	material = append(material, pqc.Bytes...)
	// material is this call's own copy of both halves, so it is the only buffer
	// here that the package owns and may clear. The halves themselves belong to
	// the caller, who zeroizes them; the key material a KME hands the seed layer
	// is the client's buffer for the same reason (W5d).
	defer clear(material)
	seedBytes, err := deriveBytes(cfg.Hash, material, info)
	if err != nil {
		return nil, fmt.Errorf("seedlayer: hybrid: %w", err)
	}
	keySourceID := qkd.KeySourceID
	if keySourceID == "" {
		keySourceID = cfg.QKD.SAEID
	}
	if keySourceID == "" {
		keySourceID = pqc.KeySourceID
	}
	return &Seed{
		Bytes:       seedBytes,
		KeyID:       qkd.KeyID,
		KeySourceID: keySourceID,
		Method:      MethodHybrid,
		Fingerprint: pqc.Fingerprint,
	}, nil
}
