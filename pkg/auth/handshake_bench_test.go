// Benchmarks for the v4 accept path, run for the phase closeout: the
// ML-DSA-87 half of the flight-3 signature pair the server verifies, measured
// alone and under concurrent-handshake saturation at the depth the daemon's
// admission control allows (contract §3, §4), plus full round-trip handshake
// latency at that depth for both declared suites — the default ML-KEM-1024
// suite (0x01) and the opt-in hybrid suite (0x02, `PRDs/pq-wire-contract-
// 2026-12-09.md` §1, §5). The accept path derives client identity keys on
// every exchange (no client-side key cache), so round-trip times include
// identity key generation; the pure-verify benches isolate the verification
// cost the admission budget is spent on.
//
// These functions are documentation-through-measurement, not gates: nothing
// in the test suite asserts on their numbers.
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"math"
	"net"
	"sort"
	"sync"
	"testing"
	"time"
)

// v4SaturationDepth is the depth at which the daemon's handshake admission
// saturates: the admission limit is max(2*maxClients, handshakeAdmissionFloor)
// with a floor of 64, so a configured daemon admits at least this many
// concurrent pre-auth handshakes (internal/runner/auth_admission.go). The
// benches drive exactly this many concurrent full exchanges.
const v4SaturationDepth = 64

// benchServerSeed is the fixed server identity seed for the bench exchanges.
var benchServerSeed = v4TestSeed(201)

// skipWithoutMLDSA skips the bench when this Go toolchain cannot build
// ML-DSA-87 keys (same posture as the known-answer tests).
func skipWithoutMLDSA(b *testing.B) {
	b.Helper()
	if _, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), v4TestSeed(9)); err != nil {
		b.Skipf("crypto/mldsa unavailable: %v", err)
	}
}

// benchIdentity is one pre-generated client identity for the saturation
// benches: the master seed the client re-derives from on each exchange (as
// the real accept path does), its registered client ID, and the public halves
// the verify benches measure against.
type benchIdentity struct {
	clientID string
	seed     []byte
	mlPub    *mldsa.PublicKey
	edPub    ed25519.PublicKey
}

// v4BenchPool is a full saturation-depth set of client identities plus the
// v2 ring registering all of them.
type v4BenchPool struct {
	ids  []benchIdentity
	ring *KeyRingV2
}

// benchPool builds the identity pool once per benchmark run — identity key
// generation is amortized across the benches.
var benchPool = sync.OnceValues(func() (*v4BenchPool, error) {
	pool := &v4BenchPool{ids: make([]benchIdentity, 0, v4SaturationDepth), ring: &KeyRingV2{byID: make(map[string]ringV2Entry, v4SaturationDepth)}}
	ring := pool.ring
	for i := range v4SaturationDepth {
		seed := v4TestSeed(byte(i + 1))
		id, err := deriveV4Identity(seed)
		if err != nil {
			return nil, fmt.Errorf("bench pool identity %d: %w", i, err)
		}
		clientID := fmt.Sprintf("bench-client-%02d", i)
		ring.byID[clientID] = ringV2Entry{alg: ringV2Suite, bundle: id.bundle}
		ring.ids = append(ring.ids, clientID)
		pool.ids = append(pool.ids, benchIdentity{
			clientID: clientID,
			seed:     seed,
			mlPub:    id.mlDSA.Public().(*mldsa.PublicKey),
			edPub:    id.ed25519.Public().(ed25519.PublicKey),
		})
	}
	sort.Strings(ring.ids)
	return pool, nil
})

// benchV1Ring is the non-nil v1 ring ServerEstablish requires; the v4 path
// never consults it.
var benchV1Ring = sync.OnceValues(func() (*KeyRing, error) { return NewKeyRing(nil) })

// benchAllowedSuites returns the server allowlist for a bench suite cell: the
// hybrid cell admits 0x02 on top of the always-admitted 0x01; the ML-KEM cell
// leaves the allowlist unset, which is 0x01 alone.
func benchAllowedSuites(suite byte) []byte {
	if suite == suiteIDHybrid {
		return []byte{suiteIDMLKEM1024, suiteIDHybrid}
	}
	return nil
}

// benchHandshake runs one full v4 exchange (client and server over net.Pipe),
// the same calls the daemon's accept path drives per connection. suite is the
// suite byte the client declares; the server admits it within its allowlist
// policy (there is no negotiation on the wire).
func benchHandshake(id benchIdentity, ring *KeyRingV2, suite byte) error {
	v1, err := benchV1Ring()
	if err != nil {
		return fmt.Errorf("v1 ring: %w", err)
	}
	clientConn, serverConn := net.Pipe()
	serverErrCh := make(chan error, 1)
	go func() {
		_, err := ServerEstablish(context.Background(), serverConn, ServerConfig{
			KeyRing:              v1,
			KeyRingV2:            ring,
			ServerPrivateKeySeed: benchServerSeed,
			AllowedSuites:        benchAllowedSuites(suite),
		})
		serverErrCh <- err
	}()
	_, clientErr := ClientEstablish(context.Background(), clientConn, ClientConfig{
		ClientID:       id.clientID,
		PrivateKeySeed: id.seed,
		Suite:          suite,
	})
	if clientErr != nil {
		// A client that died mid-flight must unblock a server parked on a
		// read before its result is collected. The reported outcome is the
		// client failure; the drained server error rides along as context
		// rather than being silently dropped.
		_ = clientConn.Close()
		serverErr := <-serverErrCh
		return fmt.Errorf("client: %w (server: %v)", clientErr, serverErr)
	}
	serverErr := <-serverErrCh
	_ = clientConn.Close()
	_ = serverConn.Close()
	if serverErr != nil {
		return fmt.Errorf("server: %w", serverErr)
	}
	return nil
}

// benchSignedTranscript returns one transcript-shaped message and the hybrid
// signature pair a pool identity casts over it, for the verify benches.
func benchSignedTranscript(b *testing.B, id benchIdentity) ([]byte, []byte) {
	b.Helper()
	priv, err := deriveV4Identity(id.seed)
	if err != nil {
		b.Fatalf("derive bench signer: %v", err)
	}
	message := v4SignedMessage(authInfoV4Client, []byte("burrow: v4 closeout bench transcript"))
	pair, err := priv.signPair(message)
	if err != nil {
		b.Fatalf("sign bench transcript: %v", err)
	}
	return message, pair
}

// BenchmarkMLDSA87Verify measures the isolated ML-DSA-87 verification the
// server performs on the flight-3 signature pair (contract §2 pair order:
// the first 4,627 bytes).
func BenchmarkMLDSA87Verify(b *testing.B) {
	skipWithoutMLDSA(b)
	pool, err := benchPool()
	if err != nil {
		b.Fatalf("bench pool: %v", err)
	}
	ids := pool.ids
	message, pair := benchSignedTranscript(b, ids[0])
	mlSig := pair[:mldsa.MLDSA87().SignatureSize()]
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := mldsa.Verify(ids[0].mlPub, message, mlSig, nil); err != nil {
			b.Fatalf("ML-DSA-87 verify: %v", err)
		}
	}
}

// BenchmarkV4SignaturePairVerify measures the full hybrid verification of one
// flight-3 signature pair (ML-DSA-87 then Ed25519), the server's actual
// verification step.
func BenchmarkV4SignaturePairVerify(b *testing.B) {
	skipWithoutMLDSA(b)
	pool, err := benchPool()
	if err != nil {
		b.Fatalf("bench pool: %v", err)
	}
	ids := pool.ids
	message, pair := benchSignedTranscript(b, ids[0])
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		mlOK, edOK, err := verifyV4SignaturePair(ids[0].mlPub, ids[0].edPub, message, pair)
		if err != nil {
			b.Fatalf("verify pair: %v", err)
		}
		if !mlOK || !edOK {
			b.Fatalf("honest pair failed: ml-dsa=%v ed25519=%v", mlOK, edOK)
		}
	}
}

// BenchmarkV4HandshakeRound runs rounds of v4SaturationDepth concurrent full
// v4 exchanges — the accept path at the admission floor — for each declared
// suite: the default ML-KEM-1024 suite (0x01) and the opt-in hybrid suite
// (0x02), and reports the mean handshake latency, the mean of the per-round
// p99 handshake latency, and the achieved handshake throughput per cell.
func BenchmarkV4HandshakeRound(b *testing.B) {
	b.Run("0x01", func(b *testing.B) { runHandshakeRoundBench(b, suiteIDMLKEM1024) })
	b.Run("0x02", func(b *testing.B) {
		if fipsOnlyMode() {
			b.Skip("suite 0x02 is refused by a fips140-only build (contract §1)")
		}
		runHandshakeRoundBench(b, suiteIDHybrid)
	})
}

func runHandshakeRoundBench(b *testing.B, suite byte) {
	skipWithoutMLDSA(b)
	pool, err := benchPool()
	if err != nil {
		b.Fatalf("bench pool: %v", err)
	}
	ids := pool.ids
	ring := pool.ring
	var rounds int
	var sumLatency, sumP99, sumRound time.Duration
	var failures []error
	for b.Loop() {
		latencies := make([]time.Duration, v4SaturationDepth)
		errs := make([]error, v4SaturationDepth)
		start := time.Now()
		var wg sync.WaitGroup
		for i := range v4SaturationDepth {
			wg.Add(1)
			go func() {
				defer wg.Done()
				t0 := time.Now()
				errs[i] = benchHandshake(ids[i], ring, suite)
				latencies[i] = time.Since(t0)
			}()
		}
		wg.Wait()
		round := time.Since(start)

		var total time.Duration
		for i, err := range errs {
			if err != nil {
				failures = append(failures, fmt.Errorf("round %d client %s: %w", rounds, ids[i].clientID, err))
				continue
			}
			total += latencies[i]
		}
		sort.Slice(latencies, func(a, c int) bool { return latencies[a] < latencies[c] })
		// Nearest-rank p99 over the round's 64 samples: ceil(0.99*n) is the
		// 64th sample — the worst handshake of the round, a conservative
		// upper bound rather than an interpolated estimate.
		p99Index := int(math.Ceil(0.99*float64(v4SaturationDepth))) - 1
		if p99Index >= v4SaturationDepth {
			p99Index = v4SaturationDepth - 1
		}
		rounds++
		sumLatency += total
		sumP99 += latencies[p99Index]
		sumRound += round
	}
	if len(failures) > 0 {
		for _, err := range failures {
			b.Errorf("saturated handshake: %v", err)
		}
		return
	}
	// Report the raw stats directly rather than via ReportMetric: these are
	// per-round aggregates, and the harness's per-op division would blur
	// them. The closeout doc quotes the logged numbers verbatim.
	meanHandshake := float64(sumLatency) / float64(rounds*v4SaturationDepth) / float64(time.Millisecond)
	meanP99 := float64(sumP99) / float64(rounds) / float64(time.Millisecond)
	meanRound := sumRound.Seconds() / float64(rounds)
	throughput := float64(rounds*v4SaturationDepth) / sumRound.Seconds()
	b.Logf("rounds: %d", rounds)
	b.Logf("mean handshake latency: %.3f ms", meanHandshake)
	b.Logf("mean per-round p99 (worst handshake of the round): %.3f ms", meanP99)
	b.Logf("mean round wall time: %.3f ms", meanRound*1000)
	b.Logf("handshake throughput at depth %d: %.1f handshakes/s", v4SaturationDepth, throughput)
}

// BenchmarkV4VerifyUnderSaturatedLoad measures one ML-DSA-87 verification
// while v4SaturationDepth background goroutines keep casting continuous full
// v4 exchanges — the verification cost the server pays when the accept path
// is pinned at the admission floor.
func BenchmarkV4VerifyUnderSaturatedLoad(b *testing.B) {
	skipWithoutMLDSA(b)
	pool, err := benchPool()
	if err != nil {
		b.Fatalf("bench pool: %v", err)
	}
	ids := pool.ids
	ring := pool.ring
	message, pair := benchSignedTranscript(b, ids[0])
	mlSig := pair[:mldsa.MLDSA87().SignatureSize()]

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var loadWG sync.WaitGroup
	loadWG.Add(v4SaturationDepth)
	for i := range v4SaturationDepth {
		go func() {
			defer loadWG.Done()
			for ctx.Err() == nil {
				if err := benchHandshake(ids[i], ring, suiteIDMLKEM1024); err != nil && ctx.Err() == nil {
					b.Errorf("load handshake: %v", err)
					return
				}
			}
		}()
	}
	defer func() {
		cancel()
		loadWG.Wait()
	}()
	// Let the background load reach saturation before measuring.
	time.Sleep(2 * time.Second)

	b.ResetTimer()
	for b.Loop() {
		if err := mldsa.Verify(ids[0].mlPub, message, mlSig, nil); err != nil {
			b.Fatalf("ML-DSA-87 verify under load: %v", err)
		}
	}
}
