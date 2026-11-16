---
created: 2026-11-13
updated: 2026-11-13
status: done — D0–D3 implemented and gate verified 2026-11-13
project: burrow
phase: D
parent: SPEC.md
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race ./... && make fuzz"
---

# burrow — Phase D: hardening fixes

## North star

Make the existing `burrow` tunnel **safe against hostile handshake and framing input**, make **handshake policy agreement symmetric**, **authenticate the EOF frame**, remove the **OTP pad-reuse** weakness, and make **framing and CLI behavior explicit and tested** — without changing the `expand` determinism contract, the stdlib-only non-goal, or the `plain`/`otp`/`aesgcm` policy model.

## Grounding: current state (verified 2026-11-13)

The Phase A–C gate is green: `gofmt -l .` is empty, `go vet ./...` is clean, and `go test -race ./...` passes all four packages. The review found three confirmed bugs and several hardening gaps:

1. `tunnel/conn.go:434–438` — `readName` converts an 8-byte length to `int`, so a peer sending `length >= 2^63` makes `make([]byte, n)` panic.
2. `tunnel/conn.go:143–147` — the oversized-frame drain uses `int64(length)`; `length >= 2^63` becomes negative and `io.LimitReader` drains nothing.
3. `tunnel/conn.go:258–260` — `Handshake` rejects an empty seed even for `plain`, although `plain` ignores the seed and `Make("plain", nil)` succeeds.
4. `tunnel/conn.go:287–289` and `305–324` — the client verifies `mac2` but not the server’s policy name; the client reports success while the server returns `ErrHandshake` on a policy mismatch.
5. `tunnel/conn.go:149–155` / `213–230` — `opEOF` is not authenticated; `aesgcm` protects only the DATA-frame header.
6. `tunnel/otp.go:26–31` — OTP derives `Expand(seed, len(data))` per frame, so every frame restarts the pad at offset 0 and reuses the same pad prefix.
7. `tunnel/conn.go:179–182` — `Write` frames `len(p)+frameOverhead`, not the actual `len(ct)`; a custom expanding cipher without `Overheader` desyncs the stream.
8. `cmd/burrow/main.go:64, 119–120, 167–168` — `--mtu` is not validated and forwarder errors are discarded, so data can be dropped silently.

Documentation is also stale: `PROJECT-OVERVIEW.md:145` says Phase C is “in progress,” `SPEC.md` and `SPEC-B.md` still say `status: draft`, the Makefile fuzz command `go test -fuzz=Fuzz -fuzztime=10s ./...` fails with `cannot use -fuzz flag with multiple packages`, and `tunnel/README.md:184` is not compilable.

## Decisions

### D-1. Handshake seed contract
Allow an empty seed for `plain`; require a non-empty seed for `otp` and `aesgcm`. For `plain`, derive a fixed 32-byte zero MAC key. Key confirmation for `plain` is protocol hygiene, not a security boundary. This matches `Make("plain", nil)` and the CLI’s current `--seed` documentation.

### D-2. Symmetric handshake name exchange
The handshake becomes:

```
Client -> Server:
  [8B len][client policy name]
  [32B nonce]
  [32B mac1 = HMAC(key, clientName || nonce)]

Server -> Client:
  [8B len][server policy name]
  [32B mac2 = HMAC(key, mac1 || serverName)]
```

Both sides compare the advertised name to the cipher they installed. The server writes its name and `mac2` before checking the client, so the client never blocks; the client reads both before checking, so a policy mismatch does not leave a frame unread. Both ends return `ErrHandshake` on mismatch.

### D-3. Authenticated EOF frame
Make the EOF frame an authenticated empty-plaintext frame:

```
EOF frame: [8B length = cipher overhead][0x01][ct = Encrypt(empty)]
```

For `plain`/`otp` the overhead is 0, so the frame is the existing 9-byte `[0][0x01]`. For `aesgcm` it is 28 bytes, and `readFrame` decrypts the `ct` and requires the plaintext to be empty. A forged `[0, opEOF]` under `aesgcm` is rejected as `ErrProtocol`/`ErrAuthFailed`, not accepted as a clean EOF.

### D-4. Continuous OTP stream
Replace per-frame OTP reset with a continuous keystream:

- Add `expand.Keystream` (`NewKeystream(seed)`, `Next(n)`).
- Add `otp.Stream` (`NewStream(seed)`, `Transform(data)`), which advances the pad.
- The tunnel’s `otpCipher` holds one enc stream and one dec stream, so `Encrypt` and `Decrypt` each advance independently; this is safe because `Conn.Write` and `Conn.Read` are already serialized by `writeMu`/`readMu`.
- Keep the standalone `otp.Transform`/`Encrypt`/`Decrypt` stateless for callers who want one-shot transforms; document the difference.

### D-5. Mandatory cipher overhead
Add `Overhead() int` to the `Cipher` interface. `plain`/`otp` return 0; `aesgcm` returns 28. `Conn.Write` computes `hdrLen = len(p) + cipher.Overhead()`, calls `Encrypt(p, hdr)`, and verifies `len(ct) == hdrLen`. If the cipher’s actual ciphertext length differs, return `ErrCipherFraming` before writing instead of desynchronizing the receiver.

### D-6. Seed/cipher coupling
`SetSeed` is handshake-only. Add `NewConnWithPolicy(rw io.ReadWriter, policy *Policy, name string, seed []byte, isClient bool) (*Conn, error)` so the cipher and handshake seed are built from the same seed. Document `NewConn` as a low-level constructor that requires the caller to build the cipher from the same seed.

### D-7. Wire compatibility
The handshake and EOF wire layouts change. No version byte is added; old and new peers will fail cleanly at the handshake or at `ErrProtocol` for EOF. This is acceptable for a personal, undeployed tool; a version byte is an open question.

## Acceptance criteria

| ID | Criterion | PARTIAL means | Verify method |
|---|---|---|---|
| AC-D1 | `readName` accepts only raw lengths `0..8`; any header with `>=2^63` returns an error and never panics. | Rejects `9..MaxInt64` but still panics on high-bit values. | `go test -race -run 'TestReadName' ./tunnel` with `1<<63`, `1<<64-1`, and normal lengths. |
| AC-D2 | `readFrame` handles oversized lengths `maxFrame+1`, `1<<40`, `1<<63`, and `MaxUint64` without a length-sized allocation, `int64` overflow, or panic; lengths `<= MaxInt64` are drained, `> MaxInt64` return `ErrFrameTooLarge` with a documented close/retry requirement; `maxFrame+1` still drains enough for the sender’s `Write` to complete. | Panics or overflows `int64`, or drains a `1<<63` length through a negative `int64`. | `TestOversizedLengths` and `TestWriteTooLarge` (renamed from `TestFrameTooLarge` in Phase E). |
| AC-D3 | `plain` handshake succeeds with an empty seed; `burrow serve --policy plain` without a seed handshakes and forwards. | `Make("plain", nil)` succeeds but `Handshake` errors. | `TestPlainHandshakeNoSeed`; `TestRunPlainNoSeed`. |
| AC-D4 | A policy mismatch returns `ErrHandshake` on **both** client and server; the client does not proceed to data. | Only the server detects the mismatch. | `TestConnHandshakePolicyMismatch` asserts both errors. |
| AC-D5 | Under `aesgcm`, `CloseWrite` emits a length-28 authenticated EOF frame; a forged `[0, opEOF]` is rejected; `plain`/`otp` EOF still works. | Only DATA-frame headers are authenticated; forged EOF is accepted. | `TestAEADEOF`, `TestForgedEOF`, and `TestEOFAfterData` across all policies. |
| AC-D6 | Two `otp` frames of identical plaintext produce different ciphertext; a multi-frame OTP stream round-trips byte-for-byte. | Same plaintext frames still produce equal ciphertext. | `TestOTPFrameUniqueness`, `TestOTPStreamRoundTrip`. |
| AC-D7 | `Write` header length equals the actual `len(ct)`; a custom expanding cipher that implements `Overhead` works; a cipher whose `Overhead()` is 0 but whose `Encrypt` returns extra bytes returns `ErrCipherFraming` instead of desyncing. | Built-ins work; custom cipher desyncs. | `TestCustomCipherFraming`, `TestFrameLengthMatchesCT`. |
| AC-D8 | CLI rejects `--mtu > MaxFrame-overhead` and negative `--mtu`; forwarder/`CloseWrite` errors are returned and the process exits nonzero. | Over-max `--mtu` is rejected but forwarder errors are still ignored. | `TestRunRejectsOverMaxMTU`, `TestRunNegativeMTU`, `TestRunPropagatesForwarderError`. |
| AC-D9 | `NewConnWithPolicy` cannot build a cipher from seed A and a handshake seed B; `Policy.Register` rejects names longer than 8; `Handshake` is serialized with `Read`/`Write`. | Docs only; API still permits mismatches. | `TestNewConnWithPolicy`, `TestRegisterLongName`, `TestHandshakeConcurrent`. |
| AC-D10 | Malformed `opEOF` frames and unknown opcodes drain their body before `ErrProtocol`, so a retried read remains aligned. | Returns `ErrProtocol` but leaves the body in the stream. | `TestMalformedEOF`, `TestUnknownOpcodeDrain`. |
| AC-D11 | Documentation and status match the code: Phase C is done in `PROJECT-OVERVIEW.md`; `SPEC.md`/`SPEC-B.md` status is current; `make fuzz` exits 0; the README example compiles; `.md` files list `ListenUnix`/`DialUnix`/`ForwardChunked`/`MaxFrame`. | Some docs updated, fuzz command still broken. | `make fuzz`; compile the README snippet in a temp `go test`; `grep`. |
| AC-D12 | Final gate: `gofmt -l .` empty, `go vet ./...` clean, `go test -race ./...` green, individual fuzz targets pass. | Code green but docs/fuzz broken. | `gofmt -l .`, `go vet ./...`, `go test -race ./...`, `go test -fuzz=FuzzExpand -fuzztime=10s .`, `go test -fuzz=FuzzTunnelRoundTrip -fuzztime=10s ./tunnel`. |

## Tasks

| ID | Task | Covers |
|---|---|---|
| T-D01 | Guard `readName` before `int`/`make`; add raw-length check and tests. | AC-D1 |
| T-D02 | Replace the oversized drain with a bounded/safe drain helper; add `1<<40`, `1<<63`, `MaxUint64` tests. | AC-D2 |
| T-D03 | Allow empty seed for `plain` handshake; update CLI seed guard and docs. | AC-D3 |
| T-D04 | Add server-name exchange and `mac2` binding; update handshake tests. | AC-D4 |
| T-D05 | Make EOF an authenticated empty frame; update `writeControlEOF`/`readFrame`. | AC-D5 |
| T-D06 | Add `expand.Keystream` and `otp.Stream`; make `tunnel/otp.go` stateful per direction. | AC-D6 |
| T-D07 | Add `Overhead()` to `Cipher`; verify `len(ct)` in `Write`; update `plain`/`otp`/`aesgcm`. | AC-D7 |
| T-D08 | Export `MaxFrame`; validate `--mtu`; propagate forwarder errors in `serve`/`dial`; switch to `flag.ContinueOnError`. | AC-D8 |
| T-D09 | Add `NewConnWithPolicy`; validate `Policy.Register` name length; guard `Handshake` with read/write mutexes. | AC-D9 |
| T-D10 | Drain malformed control bodies before returning `ErrProtocol`. | AC-D10 |
| T-D11 | Add regression tests listed in AC-D1–D10; update `TestOTPCipher`, `TestAEADOverhead`, `TestFrameOverheadCached`, `FuzzTunnelRoundTrip` to one cipher per side. | AC-D1–D10 |
| T-D12 | Update `PROJECT-OVERVIEW.md`, `SPEC.md`, `SPEC-B.md`, `tunnel/README.md`, `README.md`, `Makefile`; split fuzz targets. | AC-D11 |
| T-D13 | Run the final gate and record the evidence. | AC-D12 |

## Traceability

Status is `pending` until the task is built and a PASS row exists.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-D1 | T-D01 | `TestReadName` | verified |
| AC-D2 | T-D02 | `TestOversizedLengths`, `TestWriteTooLarge` | verified |
| AC-D3 | T-D03 | `TestPlainHandshakeNoSeed`, `TestRunPlainNoSeed` | verified |
| AC-D4 | T-D04 | `TestConnHandshakePolicyMismatch` | verified |
| AC-D5 | T-D05 | `TestAEADEOF`, `TestForgedEOF`, `TestEOFAfterData` | verified |
| AC-D6 | T-D06 | `TestOTPFrameUniqueness`, `TestOTPStreamRoundTrip` | verified |
| AC-D7 | T-D07 | `TestCustomCipherFraming`, `TestFrameLengthMatchesCT` | verified |
| AC-D8 | T-D08 | `TestRunRejectsOverMaxMTU`, `TestRunNegativeMTU`, `TestRunPropagatesForwarderError` | verified |
| AC-D9 | T-D09 | `TestNewConnWithPolicy`, `TestRegisterLongName`, `TestHandshakeConcurrent` | verified |
| AC-D10 | T-D10 | `TestMalformedEOF`, `TestUnknownOpcodeDrain` | verified |
| AC-D11 | T-D12 | `make fuzz`, README compile check, doc grep | verified |
| AC-D12 | T-D13 | gate commands | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| D0 | Handshake/framing safety: `readName`, oversized drain, plain seed, client-side mismatch | AC-D1–D4 | `go test -race ./tunnel` passes the new handshake/framing tests. |
| D1 | Protocol/crypto: authenticated EOF, continuous OTP, exact `len(ct)` framing | AC-D5–D7 | `TestAEADEOF`, `TestOTPStreamRoundTrip`, `TestCustomCipherFraming` pass under `-race`. |
| D2 | API/CLI: `NewConnWithPolicy`, `Register` length, handshake locking, `--mtu`, error propagation, flag parsing | AC-D8–D10 | CLI tests pass; malformed-frame drain test passes. |
| D3 | Tests, docs, status, fuzz command, final gate | AC-D11–D12 | `gofmt`/`vet`/`test -race` clean; `make fuzz` exits 0; docs match code. |

## Per-file implementation notes

### `tunnel/conn.go`
- `readName`: read `raw := binary.BigEndian.Uint64(b[:])`; reject `raw > nameField` before converting to `int`; then `n := int(raw)`.
- `readFrame`: add a `drainBody(length uint64)` helper. For `length > uint64(c.maxFrame)`, drain in bounded chunks; if `length > math.MaxInt64`, return `ErrFrameTooLarge` without a full drain (document that the caller must close/retry). When `c.nc != nil`, use a bounded read deadline for the drain; clear it afterward.
- `readFrame` `opEOF`: require `length == uint64(c.frameOverhead)`, read `ct`, call `cipher.Decrypt(ct, hdr[:])`, require `len(pt) == 0`, set `eofSeen`, return `io.EOF`.
- `writeControlEOF`: build `hdr` with `length = cipher.Overhead()` and `opEOF`; call `cipher.Encrypt(nil, hdr[:])`; verify `len(ct) == length`; write header + `ct`; flush.
- `Write`: `hdrLen := len(p) + c.cipher.Overhead()`; set header length; `ct := c.cipher.Encrypt(p, hdr[:])`; if `len(ct) != hdrLen`, return `ErrCipherFraming`; write header + `ct`; flush.
- `Handshake`: use the symmetric exchange in D-2; `handshakeKey` handles empty seed for `plain`; hold `readMu`/`writeMu` (or a `handshakeMu` plus both) during the exchange.
- `SetSeed`: rename/document as `SetHandshakeSeed`; keep `SetSeed` for compatibility only if needed. Add `NewConnWithPolicy`.
- Export `MaxFrame = 16 << 20`; keep the internal `maxFrame` alias.

### `tunnel/cipher.go`
- `Cipher` interface: add `Overhead() int`; `plain`/`otp` return 0, `aesgcm` returns 28.
- Remove/retire the `Overheader` type assertion; keep `Overheader` as a deprecated alias if external users depend on it.
- `Register`: reject `len(name) > nameField`.

### `tunnel/aesgcm.go`
- Keep the AES-256-GCM policy; expose `Overhead() int { return aeadOverhead }`.
- No nonce/key change.

### `tunnel/plain.go`, `tunnel/otp.go`
- Add `Overhead() int { return 0 }`.
- `otpCipher`: hold `enc *otp.Stream`, `dec *otp.Stream`; `Encrypt` uses `enc.Transform(pt)`, `Decrypt` uses `dec.Transform(ct)`.
- Do not share one stateful `otpCipher` across two `Conn` sides; `newPair`, `FuzzTunnelRoundTrip`, and `TestAEAD*` should build one cipher per side.

### `expand.go`
- Add `Keystream` and `Next(n)`; reuse it in `expand`, `ExpandWithInfo`, and `ExpandInto` so the block construction stays identical.
- Keep `Expand`, `ExpandWithInfo`, `ExpandString`, `ExpandInto` signatures and determinism golden vectors unchanged.

### `otp/otp.go`
- Add `Stream`/`NewStream` for continuous pads; keep `Transform`, `Encrypt`, `Decrypt`, `SafeTransform` stateless and unchanged.

### `cmd/burrow/main.go`
- `--mtu`: reject negative values and values above `tunnel.MaxFrame - overhead` for the chosen policy.
- `serve`/`dial`: capture `ForwardChunked` and `CloseWrite` errors and return them after `io.Copy`; do not discard them.
- Replace `flag.ExitOnError` with `flag.ContinueOnError` and `fs.SetOutput(stderr)`; return parse errors from `run`.
- Seed guard: allow empty seed only for `plain`.

### `Makefile`
- Split fuzz:
  ```
  fuzz:
      go test -fuzz=FuzzExpand -fuzztime=10s .
      go test -fuzz=FuzzTunnelRoundTrip -fuzztime=10s ./tunnel
  ```
- Update `PROJECT-OVERVIEW.md`’s fuzz command to match.

### Docs
- `PROJECT-OVERVIEW.md`: mark Phase C done; correct the CLI surface; remove “Both are pure functions” for `aesgcm`; correct the concurrency wording; describe authenticated EOF and OTP streaming.
- `SPEC.md`: set status to `draft — Phase A–C done; Phase D not started` and add the Phase D row.
- `SPEC-B.md`: set status to `draft — Phase B implemented; Phase D supersedes §7a wire details`; remove pre-implementation code or mark it historical; correct the “opcode authentication is Phase C+ non-goal” statement.
- `tunnel/README.md`: fix the handshake layout, the “either side” claim, the compilable example, and the public signatures; add `ListenUnix`, `DialUnix`, `ForwardChunked`, `MaxFrame`.
- `README.md`: either declare it expand-only or add `otp`, `tunnel`, and `cmd/burrow`.
- `SPEC-B.md` AC-B-DOC: either narrow the grep to Go sources or reword `tunnel/README.md` to avoid the literal “length-preserving.”

## Risks and open questions

1. **Wire compatibility.** The handshake and EOF layouts change. No version byte; old peers fail at handshake or `ErrProtocol`. Acceptable for an undeployed tool; add a version byte later if needed.
2. **OTP semantics.** Continuous pad changes the tunnel `otp` policy from stateless to stateful. Standalone `otp.Transform` remains stateless; document the distinction. `TestOTPCipher` must be rewritten.
3. **Drain blocking.** A malicious header can still make the receiver block while draining if the peer does not send the declared body. A read deadline only works for `net.Conn`; generic `io.ReadWriter` has no deadline. Bounded drain plus “caller closes on `ErrFrameTooLarge`” is the accepted shape.
4. **Custom cipher overhead.** `Overhead()` is fixed. A cipher whose overhead varies by frame needs a `FrameSize(ptLen)` method; that is an open extension, not Phase D.
5. **Handshake locking.** Holding `readMu` and `writeMu` during `Handshake` serializes concurrent data; document that callers should handshake before starting data. A `handshakeDone` guard could enforce this later.
6. **`SetSeed` compatibility.** Renaming or deprecating `SetSeed` is an API change; `NewConnWithPolicy` is the safe path.

## Non-goals

- TLS/mTLS, multi-hop routing, or forward secrecy/rekey.
- Version negotiation.
- Compression or variable-overhead cipher framing.
- Changing the `expand` determinism contract or the stdlib-only constraint.
