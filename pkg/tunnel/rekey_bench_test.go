// Benchmark for the rekey epoch's crypto work, run for the phase closeout:
// one full rekey epoch measured on both planes — the initiator's fresh
// ML-KEM-1024 keygen plus decapsulation and (hybrid only) its X25519
// ephemeral pair and shared secret, then the responder's encapsulation and
// shared secret, then each side's deriveRekeySeed call (contract §5: the
// rekey seed chains on the previous session seed for 0x02). This is the
// crypto the epoch pays per rotation, not the full wire round-trip; the
// existing rekey tests cover the wire shape.
//
// This benchmark is documentation-through-measurement, not gates: nothing in
// the test suite asserts on its numbers.
package tunnel

import (
	"crypto/mlkem"
	"testing"

	"github.com/deagy/burrow/internal/hybrid"
)

// BenchmarkV4RekeyEpoch measures one rekey epoch's crypto for each suite:
// 0x01 (ML-KEM-1024 alone) and 0x02 (the opt-in hybrid, which adds the
// X25519 member and previous-seed chaining per `PRDs/pq-wire-contract-
// 2026-12-09.md` §5).
func BenchmarkV4RekeyEpoch(b *testing.B) {
	b.Run("0x01", func(b *testing.B) { runRekeyEpochBench(b, rekeySuiteIDMLKEM) })
	b.Run("0x02", func(b *testing.B) { runRekeyEpochBench(b, rekeySuiteIDHybrid) })
}

func runRekeyEpochBench(b *testing.B, suite byte) {
	nonce := make([]byte, rekeyNonceSize)
	var binder [rekeyBinderSize]byte
	var prevSeed []byte
	if suite == rekeySuiteIDHybrid {
		// Chained rekeys carry the previous session seed (contract §5).
		prevSeed = make([]byte, rekeySeedSize)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		// Initiator plane: fresh ML-KEM-1024 keygen, then decapsulation of
		// the responder's ciphertext.
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			b.Fatalf("rekey keygen: %v", err)
		}
		kemPub := dk.EncapsulationKey().Bytes()
		ek, err := mlkem.NewEncapsulationKey1024(kemPub)
		if err != nil {
			b.Fatalf("rekey encapsulation key: %v", err)
		}
		kemSSResp, kemCT := ek.Encapsulate()
		if len(kemSSResp) != rekeySeedSize || len(kemCT) != kem1024CiphertextSize {
			b.Fatalf("rekey encapsulation sizes %d/%d", len(kemSSResp), len(kemCT))
		}
		kemSSInit, err := dk.Decapsulate(kemCT)
		if err != nil {
			b.Fatalf("rekey decapsulate: %v", err)
		}

		// Hybrid plane: both sides contribute an X25519 ephemeral pair and
		// derive the shared secret.
		var xSSInit, xSSResp []byte
		if suite == rekeySuiteIDHybrid {
			xPrivInit, err := hybrid.GenerateKey()
			if err != nil {
				b.Fatalf("initiator x25519 keygen: %v", err)
			}
			xPrivResp, err := hybrid.GenerateKey()
			if err != nil {
				b.Fatalf("responder x25519 keygen: %v", err)
			}
			xSSInit, err = hybrid.SharedSecret(xPrivInit, xPrivResp.PublicKey().Bytes(), suite)
			if err != nil {
				b.Fatalf("initiator shared secret: %v", err)
			}
			xSSResp, err = hybrid.SharedSecret(xPrivResp, xPrivInit.PublicKey().Bytes(), suite)
			if err != nil {
				b.Fatalf("responder shared secret: %v", err)
			}
		}

		// Both sides derive the epoch's new session seed.
		seedInit, err := deriveRekeySeed(suite, kemSSInit, xSSInit, prevSeed, nonce, nonce, 1, binder)
		if err != nil {
			b.Fatalf("initiator rekey seed: %v", err)
		}
		seedResp, err := deriveRekeySeed(suite, kemSSResp, xSSResp, prevSeed, nonce, nonce, 1, binder)
		if err != nil {
			b.Fatalf("responder rekey seed: %v", err)
		}
		if len(seedInit) != len(seedResp) {
			b.Fatalf("epoch seeds diverged: %d vs %d bytes", len(seedInit), len(seedResp))
		}
	}
}
