# AG-activate closeout numbers — 2026-12-10

Documentation-through-measurement for phase AG-activate (PQR-22: these numbers
are a record, not a gate; nothing asserts on them). Benchmarks live in
`pkg/auth/handshake_bench_test.go` and are run manually with
`go test -run NONE -bench … ./pkg/auth` under the pinned toolchain
(`env -u GOROOT GOTOOLCHAIN=local PATH=/home/deagy/.goenv/versions/1.27.5/bin:/usr/bin:/bin`).

## What was measured

1. **ML-DSA-87 verification cost, alone** — the server's flight-3
   verification half (`BenchmarkMLDSA87Verify`, `mldsa.Verify` over the
   4,627-byte ML-DSA signature) and the full hybrid pair the server actually
   casts (`BenchmarkV4SignaturePairVerify`, ML-DSA-87 then Ed25519 via
   `verifyV4SignaturePair`).
2. **ML-DSA-87 verification under concurrent-handshake saturation** —
   `BenchmarkV4VerifyUnderSaturatedLoad`: 64 background goroutines keep
   casting continuous full v4 exchanges while one verification is timed per
   op, showing what the server's verification costs when the accept path is
   pinned.
3. **Full round-trip handshake latency at saturation depth** —
   `BenchmarkV4HandshakeRound`: rounds of 64 concurrent full v4 exchanges
   (client + server over `net.Pipe`, the same `ClientEstablish`/
   `ServerEstablish` calls the daemon accept path drives), reporting mean
   handshake latency, the mean per-round p99, and throughput.

### Saturation depth — deviation note

The brief named a `--max-handshakes` flag; **no such flag exists** in this
build (`MaxHandshakes` appears only in PRD prose). The real admission control
is `internal/runner.NewHandshakeAdmission(maxClients)`: the concurrent
pre-auth handshake limit is `max(2*maxClients, handshakeAdmissionFloor)` with
a floor of **64**. The benches saturate at depth 64 — the floor — which is
the admission depth any configured daemon admits.

### Interpretation notes

- Round-trip times include client identity derivation: the accept path
  derives the client's v4 identity keys on every exchange (no client-side
  key cache), so handshake latency carries ML-DSA-87 key generation plus
  signing, KEM, and server verification together. The pure-verify benches
  isolate the verification half.
- p99 over a round of 64 samples uses nearest rank: `ceil(0.99*64)` is the
  64th sample, i.e. the **worst handshake of the round** — a conservative
  upper bound, not an interpolated estimate.
- The host had background load at measurement time (load average 3.09 at
  collection); numbers are indicative, not a calibrated benchmark suite.

## Results

| Measurement | Value | Notes |
|---|---|---|
| ML-DSA-87 verify, alone | 1.06 ms/op | 3,621 ops over 3 s, 0 allocs |
| Hybrid pair verify (ML-DSA-87 + Ed25519) | 1.25 ms/op | 2,473 ops over 3 s, 0 allocs |
| ML-DSA-87 verify under saturation load (64 concurrent full exchanges) | 4.72 ms/op | ~4.5× the alone cost — CPU contention at the admission floor |
| Full round-trip handshake, mean latency (depth 64) | 161.3 ms | 20 rounds × 64 concurrent exchanges |
| Full round-trip handshake, per-round p99 (worst of round) | 266.6 ms | mean over 20 rounds |
| Handshake throughput at depth 64 | 235.7 handshakes/s | 8 vCPU host |

## Environment

Collected on the measurement host at run time (raw output appended below).

## Raw command output

### `uname` / `lscpu` / `nproc` / `go version` / `go env` / `uptime`

```text
=== ENVIRONMENT ===
Linux 6.18.33.1-microsoft-standard-WSL2 aarch64
CPU(s):                                  8
Model name:                              -
Core(s) per socket:                      8
Socket(s):                               1
8
go version go1.27.5 linux/arm64

-buildvcs=false

 22:53:01 up  1:27,  1 user,  load average: 3.09, 2.24, 1.92
```

### `go test -run NONE -v -bench "BenchmarkMLDSA87Verify$|BenchmarkV4SignaturePairVerify$" -benchtime=3s -benchmem ./pkg/auth`

```text
goos: linux
goarch: arm64
pkg: github.com/deagy/burrow/pkg/auth
BenchmarkMLDSA87Verify-8           	    3621	   1061683 ns/op	       0 B/op	       0 allocs/op
BenchmarkV4SignaturePairVerify
BenchmarkV4SignaturePairVerify-8   	    2473	   1245795 ns/op	       0 B/op	       0 allocs/op
PASS
ok  	github.com/deagy/burrow/pkg/auth	7.075s
exit=0
```

### `go test -run NONE -v -bench "BenchmarkV4HandshakeRound$" -benchtime=20x ./pkg/auth`

```text
goos: linux
goarch: arm64
pkg: github.com/deagy/burrow/pkg/auth
BenchmarkV4HandshakeRound
    handshake_bench_test.go:257: rounds: 20
    handshake_bench_test.go:258: mean handshake latency: 161.303 ms
    handshake_bench_test.go:259: mean per-round p99 (worst handshake of the round): 266.645 ms
    handshake_bench_test.go:260: mean round wall time: 271.536 ms
    handshake_bench_test.go:261: handshake throughput at depth 64: 235.7 handshakes/s
BenchmarkV4HandshakeRound-8   	      20	 271562454 ns/op
PASS
ok  	github.com/deagy/burrow/pkg/auth	5.585s
exit=0
```

### `go test -run NONE -v -bench "BenchmarkV4VerifyUnderSaturatedLoad$" -benchtime=5s ./pkg/auth`

```text
goos: linux
goarch: arm64
pkg: github.com/deagy/burrow/pkg/auth
BenchmarkV4VerifyUnderSaturatedLoad
BenchmarkV4VerifyUnderSaturatedLoad-8   	    1357	   4723948 ns/op
PASS
ok  	github.com/deagy/burrow/pkg/auth	8.717s
exit=0
```
