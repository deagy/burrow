---
created: 2026-11-16
updated: 2026-11-16
status: done — implemented and gate-verified
project: burrow
phase: I
parent: SPEC.md
location: 04-projects/burrow
verification: "gofmt -l . && go vet ./... && go test -race -count=1 ./... && make fuzz"
---

# burrow — Phase I: post-H residual hardening

## North star

Close the two medium residual edge cases and the low API/doc/test gaps found in the post-Phase-H full review, without changing the `expand` determinism contract, the stdlib-only constraint, or the `plain`/`otp`/`aesgcm` policy model.

Phase I authenticates the handshake status and acknowledgment bytes with HMAC, adds a client acknowledgment so a corrupted final status makes both ends fail, removes the malformed-name-length deadlock by encoding the policy name as a fixed 8-byte field, guards nil `Forward` inputs, copies caller seed/info slices in the `expand`/`otp` constructors, and makes cancellation during `Handshake` return `nil` from the CLI. Docs and tests are corrected.

## Grounding: post-H review findings (verified 2026-11-16)

The review at commit `94dea14` found no blocker or high defect. The confirmed medium items were:

1. **The final handshake status byte is unauthenticated.** `tunnel/conn.go:642-658` writes the client status as a plain byte and accepts the server's final byte; `tunnel/conn.go:695-708` writes the server's final byte. Corrupting the final byte can produce one-sided success: the server returns `nil` while the client returns `ErrHandshake`, or vice versa.
2. **A corrupted policy-name length prefix can leave the peer blocked indefinitely on a generic `io.ReadWriter`.** `readName` returns an error when the 8-byte length prefix exceeds the field (`tunnel/conn.go:884-897`); the server reads the client name before writing its own fields, and the client waits for those fields with no handshake deadline on a generic `io.ReadWriter`.

Low items:

3. `tunnel.Forward` panics on nil inputs while `ForwardChunked`/`chunkWriter` guard nil.
4. `expand`/`otp` stream constructors retain the caller's seed slice; mutating the seed after construction changes later output.
5. `tunnel/README.md` and `PROJECT-OVERVIEW.md` overclaim or omit closed-transport and Phase H handshake behavior.
6. Test gaps: no status/ack corruption tests, no malformed-name deadlock test, and fixed sleeps/weak assertions remain.
7. Cancellation during `Handshake` returns a raw closed-connection error and a non-nil CLI exit.

## Decisions

### D-I1 — Fixed-width policy-name field

Encode the policy name as exactly `nameField` (8) bytes, right-padded with zero bytes, instead of an 8-byte length prefix plus payload. `readName` reads exactly 8 bytes and trims trailing zero padding. This removes the malformed-length decode path, so a corrupted name byte becomes a name mismatch rather than a length error that returns before the server writes its fields.

### D-I2 — HMAC-authenticated status, final status, and acknowledgment

Add three authenticated messages after the name/nonce/mac exchange:

- Client sends `[client status][status MAC]`. The status MAC binds the status, `mac1`, `mac2`, and both fixed-width names.
- Server verifies the client status MAC, computes its own `serverOK`, and sends `[final status][final MAC]`. The final MAC binds the final status, the client status, the client status MAC, `mac1`, `mac2`, and both names.
- Client verifies the final status MAC, computes `finalOK`, and sends `[ack status][ack MAC]`. The ack MAC binds the ack status, the final MAC, the client status MAC, `mac1`, `mac2`, and both names.
- Server reads and verifies the ack and returns `nil` only when both its `finalOK` and the client ack are valid.

A corrupted client status, final status, or final MAC therefore makes both ends return `ErrHandshake`; a corrupted final status is no longer one-sided because the server waits for the client's authenticated ack. A corrupted ack can still make the server fail while the client returns `nil` (low residual, documented).

### D-I3 — Server failure frame on malformed handshake reads

If the server cannot read the client's name/nonce/mac1, it writes its own fixed-width name and a best-effort `mac2`, flushes, reads the client status/status MAC, writes a failure final status/status MAC, reads the client ack, and returns `ErrHandshake` (wrapped with the local read cause). This keeps the peer from blocking on a generic `io.ReadWriter` when a malformed handshake field is present.

The client also sends a failure status when it cannot read the server's fields, then a failure ack after the final frame, so both ends terminate rather than blocking.

### D-I4 — Nil `Forward` inputs are rejected

`tunnel.Forward(nil, src)` and `tunnel.Forward(dst, nil)` return an error instead of panicking. `ForwardChunked` and `chunkWriter` already reject nil inputs.

### D-I5 — Seed/info slices are copied

`expand.newKeystream` copies `seed` and `info`; `otp.NewStreamWithInfo` therefore owns its seed through the copied keystream. Callers can mutate their seed slice after construction without changing the stream.

### D-I6 — Cancellation during `Handshake` returns `nil`

In `cmd/burrow`, the cancellation goroutine already force-closes the transport before `Handshake`. If `Handshake` returns an error while `ctx.Err() != nil`, `serve`/`dial` return `nil` instead of a handshake error and the CLI exits 0.

### D-I7 — Tests and docs

Add tests for corrupted client status, corrupted final status, corrupted names without deadlock, nil `Forward`, seed aliasing, and cancellation during `Handshake`. Update `tunnel/README.md`, `PROJECT-OVERVIEW.md`, `SPEC.md`, and `SPEC-H.md` to describe the fixed-width name field and authenticated status/ack exchange.

## Acceptance criteria

| AC | Criterion | Baseline | Evidence |
|---|---|---|---|
| AC-I1 | The client status byte and its MAC are authenticated; a corrupted client status makes both ends return `ErrHandshake`. | Plain status byte. | `TestConnHandshakeCorruptedClientStatus`. |
| AC-I2 | The final status byte and its MAC are authenticated, and a client ack makes a corrupted final status fail on both ends. | One-sided success possible. | `TestConnHandshakeCorruptedFinalStatus`. |
| AC-I3 | A malformed/corrupted policy name no longer deadlocks a generic `io.ReadWriter`; both ends return promptly. | Server returns before writing fields. | `TestConnHandshakeCorruptedNameNoDeadlock` (with a timeout). |
| AC-I4 | `tunnel.Forward(nil, …)` returns an error, not a panic. | Nil-pointer dereference. | `TestForwardNilInputs`. |
| AC-I5 | `expand`/`otp` stream constructors copy seed/info; mutating the caller's seed after construction does not change later output. | Slice aliasing. | `TestKeystreamCopiesSeed`, `TestOTPStreamCopiesSeed`. |
| AC-I6 | Cancellation during `Handshake` returns `nil` from `serve`/`dial`, and the CLI exit is 0. | Raw closed-connection error. | `TestRunContextCancelHandshake`. |
| AC-I7 | Docs and stale test assertions match the Phase I protocol. | Drift. | `tunnel/README.md`, `PROJECT-OVERVIEW.md`, `SPEC.md`, `SPEC-H.md`, and updated tests. |
| AC-I8 | Final gate is green. | N/A | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green; `make fuzz` exits 0. |

## Tasks

| Task | Change | AC |
|---|---|---|
| T-I01 | `tunnel/conn.go`: fixed-width `writeName`/`readName`; status/final/ack MAC helpers; symmetric status exchange; server/client failure frames. | AC-I1, AC-I2, AC-I3 |
| T-I02 | `tunnel/conn.go`: nil-guard `Forward`. | AC-I4 |
| T-I03 | `expand.go`: copy `seed`/`info` in `newKeystream`. | AC-I5 |
| T-I04 | `cmd/burrow/main.go`: return `nil` when `ctx` is cancelled during `Handshake`. | AC-I6 |
| T-I05 | `tunnel/conn_test.go`: status/final/ack, malformed-name deadlock, nil `Forward` tests. | AC-I1–AC-I4 |
| T-I06 | `expand_test.go` / `otp/otp_test.go`: seed-copy tests. | AC-I5 |
| T-I07 | `cmd/burrow/main_test.go`: cancellation-during-handshake test. | AC-I6 |
| T-I08 | Docs and status updates. | AC-I7 |
| T-I09 | Run the final gate and record evidence. | AC-I8 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-I1 | T-I01, T-I05 | `TestConnHandshakeCorruptedClientStatus` | verified |
| AC-I2 | T-I01, T-I05 | `TestConnHandshakeCorruptedFinalStatus` | verified |
| AC-I3 | T-I01, T-I05 | `TestConnHandshakeCorruptedNameNoDeadlock` | verified |
| AC-I4 | T-I02, T-I05 | `TestForwardNilInputs` | verified |
| AC-I5 | T-I03, T-I06 | `TestKeystreamCopiesSeed`, `TestOTPStreamCopiesSeed` | verified |
| AC-I6 | T-I04, T-I07 | `TestRunContextCancelHandshake` | verified |
| AC-I7 | T-I08 | doc comparisons and named tests | verified |
| AC-I8 | T-I09 | `gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` PASS; `make fuzz` PASS | verified |

## Phase plan

| Phase | Scope | Covers | Exit gate |
|---|---|---|---|
| I0 | Fixed-width name field and handshake status/final/ack MACs | AC-I1, AC-I2, AC-I3 | targeted `go test -race` |
| I1 | Nil `Forward`; seed copying | AC-I4, AC-I5 | targeted `go test -race` |
| I2 | CLI cancellation during `Handshake` | AC-I6 | targeted `go test -race` |
| I3 | Tests and docs | AC-I7 | targeted tests + grep checks |
| I4 | Final gate | AC-I8 | `gofmt`, `vet`, `test -race`, `make fuzz` |

All phases I0–I4 are done; the gate commands passed on 2026-11-16.

## Risks and open questions

1. **Wire protocol change.** Fixed-width names plus authenticated status/ack are incompatible with pre-I peers. The project has no version negotiation; document the revision.
2. **Ack corruption.** A corrupted client ack can make the server fail while the client returns `nil`; the reported final-status one-sided case is closed, but the last-message corruption remains a low residual.
3. **Failure-frame alignment.** The server failure frame assumes fixed-width names and best-effort reads; on a short/truncated client handshake the stream is unusable afterward, which is expected after a failed handshake.
4. **Name padding.** Fixed-width names are right-padded with zero bytes and trailing zeros are trimmed on read; policy names must not contain trailing zero bytes.
5. **Cancellation.** Returning `nil` on cancellation during `Handshake` deliberately treats an interrupted handshake as a clean CLI shutdown; callers that need to distinguish cancellation from success must inspect `ctx`.

## Per-file notes

| File | Change |
|---|---|
| `tunnel/conn.go` | Fixed-width `writeName`/`readName`; status/final/ack MAC helpers; symmetric exchange; server/client failure frames; nil `Forward` guard. |
| `expand.go` | Copy `seed` and `info` in `newKeystream`. |
| `cmd/burrow/main.go` | Return `nil` when `ctx.Err() != nil` after a `Handshake` error. |
| `tunnel/conn_test.go` | Status/final/ack corruption tests; malformed-name no-deadlock test; nil `Forward` test. |
| `expand_test.go` | Seed-copy test. |
| `otp/otp_test.go` | Stream seed-copy test. |
| `cmd/burrow/main_test.go` | Cancellation-during-handshake test. |
| `tunnel/README.md` | Fixed-width name field; authenticated status/final/ack. |
| `PROJECT-OVERVIEW.md` | Handshake diagram and Phase I status. |
| `SPEC.md` | Phase I row and status. |
| `SPEC-H.md` | Note that Phase I supersedes the Phase H status-byte exchange. |
