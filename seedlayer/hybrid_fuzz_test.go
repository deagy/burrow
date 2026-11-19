package seedlayer

import (
	"bytes"
	"context"
	"testing"
)

// FuzzHybridSeed feeds the hybrid combination arbitrary shapes: halves of any
// length, methods of any spelling. The combination takes provenance on trust, so
// the shape guards are what keep a record from naming a source that was never
// there (W5d). Whatever comes in, three things must hold: the call does not
// panic, it either returns an error or a seed of exactly SeedLen bytes, and it
// never consumes or rewrites a half the caller still owns.
func FuzzHybridSeed(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0x11}, SeedLen), bytes.Repeat([]byte{0x22}, SeedLen), string(MethodQKD), string(MethodPQC))
	f.Add(bytes.Repeat([]byte{0x11}, SeedLen), bytes.Repeat([]byte{0x22}, SeedLen), string(MethodPQC), string(MethodQKD))
	f.Add([]byte(nil), []byte(nil), "", "")
	f.Add(bytes.Repeat([]byte{0x33}, SeedLen-1), bytes.Repeat([]byte{0x44}, SeedLen), string(MethodQKD), string(MethodPQC))
	f.Add(bytes.Repeat([]byte{0x55}, SeedLen+1), bytes.Repeat([]byte{0x66}, SeedLen), string(MethodQKD), string(MethodPQC))
	f.Add(bytes.Repeat([]byte{0x77}, 2*SeedLen), bytes.Repeat([]byte{0x88}, 2*SeedLen), string(MethodQKD), string(MethodPQC))
	f.Add(bytes.Repeat([]byte{0x99}, SeedLen), bytes.Repeat([]byte{0xAA}, SeedLen), string(MethodHybrid), string(MethodPQC))
	f.Add(bytes.Repeat([]byte{0xBB}, SeedLen), bytes.Repeat([]byte{0xCC}, SeedLen), "QKD", "pqc(ml-kem-1024)")
	f.Add(bytes.Repeat([]byte{0xDD}, SeedLen), bytes.Repeat([]byte{0xEE}, SeedLen), "qkd\n", "pqc(ML-KEM-1024)\x00")

	f.Fuzz(func(t *testing.T, qkdBytes, pqcBytes []byte, qkdMethod, pqcMethod string) {
		qkd := &Seed{Bytes: append([]byte(nil), qkdBytes...), Method: Method(qkdMethod)}
		pqc := &Seed{Bytes: append([]byte(nil), pqcBytes...), Method: Method(pqcMethod)}
		qkdCopy := append([]byte(nil), qkd.Bytes...)
		pqcCopy := append([]byte(nil), pqc.Bytes...)

		seed, err := HybridSeed(context.Background(), HybridConfig{}, qkd, pqc)
		if err != nil {
			if seed != nil {
				t.Fatalf("HybridSeed returned %d bytes alongside the error %v", len(seed.Bytes), err)
			}
		} else {
			if len(seed.Bytes) != SeedLen {
				t.Fatalf("HybridSeed returned %d bytes, want %d", len(seed.Bytes), SeedLen)
			}
			if seed.Method != MethodHybrid {
				t.Fatalf("method = %q, want %q", seed.Method, MethodHybrid)
			}
		}

		// The halves belong to the caller: a combination, successful or not,
		// leaves them exactly as they were handed over.
		if !bytes.Equal(qkd.Bytes, qkdCopy) || qkd.Consumed {
			t.Fatalf("the qkd half was modified or consumed (err %v)", err)
		}
		if !bytes.Equal(pqc.Bytes, pqcCopy) || pqc.Consumed {
			t.Fatalf("the pqc half was modified or consumed (err %v)", err)
		}
	})
}
