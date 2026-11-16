package seedlayer

import (
	"context"
	"fmt"
)

// HybridSeed combines a QKD seed and a PQC seed into a single tunnel seed.
//
// Both halves are required: if either is missing the call fails. There is no
// silent downgrade to a single source. The halves are combined as one HKDF
// keying material, so the result is not merely one half of the input.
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
	if len(qkd.Bytes) < SeedLen {
		return nil, fmt.Errorf("seedlayer: hybrid qkd seed: %w", ErrShortMaterial)
	}
	if len(pqc.Bytes) < SeedLen {
		return nil, fmt.Errorf("seedlayer: hybrid pqc seed: %w", ErrShortMaterial)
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
