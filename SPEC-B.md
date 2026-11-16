---
created: 2026-11-11
status: done — Phase B implemented; Phase D supersedes §7a wire details
project: burrow
phase: B
parent: SPEC.md
verification: "go test -race ./tunnel/ ; go vet ./... ; gofmt -l ."
depends_on: Phase A (b9f8cd9) — frame DoS fix, split read/write mutexes, otp.SafeTransform
---

# burrow — Phase B Spec

**Goal:** add an **AES-GCM AEAD policy**, make the per-frame **nonce** first-class, and add a tunnel-layer **EOF/close frame** so a half-close is visible to the peer (even over `net.Pipe`, which has no `CloseWrite`).

Grounded in the live tree at `b9f8cd9` and verified against the Go 1.27 stdlib used here.

## 0. Verified facts that fix the design (checked, not assumed)

| Fact | Evidence | Drives |
|---|---|---|
| **AES-GCM is forced, ChaCha is not available** | `go list crypto/chacha20poly1305` → `package crypto/chacha20poly1305 is not in std` (only vendor-internal). `go list crypto` shows `aes cipher fips140 …` — no chacha. | Keep stdlib-only (SPEC non-goal). AES-256-GCM. |
| **AEAD overhead is exactly 28 bytes** | `g.NonceSize()==12`, `g.Overhead()==16`, sum `= 28`. | Plaintext cap drops from 16 MiB to `16 MiB − 28`. |
| **`GCM.Open` *panics* on a short nonce** | `Open(nil, ct[:4], ct[4:], nil)` → `panic: crypto/cipher: incorrect nonce length`. | `Decrypt` must guard `len(ct) >= 28` **before** slicing, or a length-0..11 frame crashes the process. |
| **Handshake MAC key == a naive AES key** | `conn.go:153` derives `key = expand.Expand(seed, macSize)` with `macSize = sha256.Size = 32`, so it is byte-identical to `expand.Expand(seed, 32)`. | Domain-separate the AEAD key with `ExpandWithInfo(seed, []byte("tunnel:aesgcm:v1"), 32)`. |
| **Framing already tolerates variable `ct`** | `Write` prefixes `len(ct)` (`conn.go:120`); `readFrame` reads exactly that many bytes (`conn.go:90–100`). | `aesgcm` returning `nonce\|\|ctext\|\|tag` needs **no framing change**, only a doc fix. |
| **`newPair` hands one `Cipher` to both ends** (`conn_test.go:11–31`) | A single stateless `Cipher` instance backs both `Conn`s. | Random per-frame nonce is safe here; a *stateful* (counter) cipher would need the read/write mutexes. |

## 1. `aesgcm` AEAD policy

**Historical Phase B sketch.** Phase B kept the `Cipher` interface unchanged. Phase D now makes `Overhead() int` mandatory and authenticates the EOF frame; the code snippets below are the Phase B shape. `Encrypt(pt) ([]byte, error)` still needs no nonce parameter because `Write` frames `len(ct)` and `readFrame` reads `len(ct)` — the nonce rides *inside* `ct`, and `Decrypt` recovers it by slicing. Adding a param would force `conn.go` to own nonce policy.

New file `tunnel/aesgcm.go`:

```go
package tunnel

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/deagy/burrow"
)

const (
	aeadNonceSize = 12 // cipher.AEAD.NonceSize() for GCM
	aeadKeySize   = 32
	aeadInfo      = "tunnel:aesgcm:v1" // domain separation from the handshake MAC key
)

// aeadOverhead = nonce (12) + GCM tag (16). Verified = 28.
var aeadOverhead = aeadNonceSize + 16

// ErrAuthFailed is returned by Decrypt when the AEAD tag does not verify.
var ErrAuthFailed = errors.New("tunnel: aesgcm authentication failed")
// ErrFrameTooShort is returned when ct is too small to hold nonce+tag.
var ErrFrameTooShort = errors.New("tunnel: aesgcm ciphertext too short")
// ErrProtocol signals a malformed control frame (Phase B §3).
var ErrProtocol = errors.New("tunnel: protocol violation")

type aesGCMCipher struct{ aed cipher.AEAD }

// NewAESGCM builds an AES-256-GCM cipher from a non-empty seed.
func NewAESGCM(seed []byte) (Cipher, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("tunnel: aesgcm seed must not be empty")
	}
	key, err := expand.ExpandWithInfo(seed, []byte(aeadInfo), aeadKeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aed, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &aesGCMCipher{aed: aed}, nil
}

func (c *aesGCMCipher) Name() string { return "aesgcm" }

// Encrypt emits nonce || ctext || tag. Stateless: crypto/rand.Read is
// goroutine-safe and Write already holds writeMu, so no per-instance lock.
func (c *aesGCMCipher) Encrypt(pt []byte) ([]byte, error) {
	n := make([]byte, aeadNonceSize)
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, aeadNonceSize+len(pt)+c.aed.Overhead())
	buf = append(buf, n...)
	return c.aed.Seal(buf, n, pt, nil), nil
}

// Decrypt recovers the nonce (first 12 bytes) and tag (last 16). The guard
// prevents GCM.Open from panicking on a short frame.
func (c *aesGCMCipher) Decrypt(ct []byte) ([]byte, error) {
	if len(ct) < aeadOverhead {
		return nil, fmt.Errorf("%w: %d bytes", ErrFrameTooShort, len(ct))
	}
	pt, err := c.aed.Open(nil, ct[:aeadNonceSize], ct[aeadNonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
	}
	return pt, nil
}

// Overhead reports how many extra bytes Encrypt adds vs the plaintext. Used by
// Conn to expose the plaintext budget when maxFrame bounds ct.
func (c *aesGCMCipher) Overhead() int { return aeadOverhead }
```

**Register it** in `cipher.go` `NewPolicy`: add `p.Register("aesgcm", NewAESGCM)`.

**`Overhead()` interface (historical Phase B).** Phase B used an optional `Overheader` interface, but Phase D makes `Overhead() int` mandatory on `Cipher`. `Conn` caches it from `NewConn`, so `cmd/burrow --mtu` can compute a plaintext MTU from the ciphertext budget.

**Fix the docs** (`cipher.go`), which currently claim "length-preserving" — now false for aesgcm:
- `cipher.go:2–4`: "a length-preserving transform" → "a self-delimiting transform: `Encrypt` returns the full ciphertext (nonce + ctext + tag), so `len(ct)` is what framing writes."
- `cipher.go:13–15`: drop "keeps `len(pt) == len(ct)`".
- `conn.go:83–84` `readFrame` comment: note `ct` may exceed `pt`.

**Handshake binding:** the 32-byte handshake nonce (`conn.go:161`) serves key confirmation + freshness and is **not** the per-frame nonce — no need to bind it. `name` is currently discarded (`_ = name`, `conn.go:189`); binding it into `mac1` is a cheap hardening (Open question #4).

## 2. Per-frame nonce

**Random, 12 bytes, inside `ct`.** Random beats a counter because `Cipher` is stateless (a counter would need a mutex *inside* the cipher — unnecessary complexity given `Write` holds `writeMu`, and `newPair` shares one cipher across both directions). GCM nonce-reuse is catastrophic (leaks `P1⊕P2` and the tag subkey), and random nonces make it a birthday bound: ~2^32 frames/key before ~2^-32 collision probability — plenty at 16 MiB frames.

**`maxFrame` keeps bounding `ct`, not plaintext.** The receiver only ever sees `ct`, so re-basing on plaintext would require it to know the policy overhead before validating a length. Expose the delta via `Overhead()` (above) so Phase C's `--mtu` can derive the plaintext budget.

**Budget under aesgcm:** max plaintext per frame = `16 MiB − 28` = 16,777,188 bytes. `plain`/`otp` keep the full 16 MiB (they report 0 overhead).

## 3. EOF / close frame

**Why a frame, not just `Close()`'s physical close.** `Close` (`conn.go:134–144`) flushes then calls `closer.Close()`, so the peer's `io.ReadFull` gets `io.EOF` from the pipe/TCP close — which means **AC-6 as literally written is already satisfiable**. The thing a frame adds is **half-close**: after signaling end-of-stream, this side can keep *reading*. A physical close ends both directions; `net.Pipe` has no `CloseWrite` at all, so an EOF frame is the only way to half-close over a pipe.

**Layout — 1 opcode byte after the length, outside the ciphertext** (keeps `Cipher` pure; a policy never decrypts a control payload it didn't design for):

Historical Phase B layout:

```
DATA frame:  [8B big-endian length][0x00][len bytes of ct]
EOF  frame:  [00×8][0x01]                       // Phase B: length MUST be 0, 9 bytes total
```

Phase D supersedes the EOF layout: the EOF frame's length is `cipher.Overhead()` and it carries an authenticated empty-plaintext ciphertext. For `plain`/`otp` it remains the 9-byte `[00×8][0x01]`; for `aesgcm` it is 37 bytes total. `length` counts only the bytes after the opcode, so it still means `len(ct)` and the `ErrFrameTooLarge` drain stays correct.

**Rejected alternatives:** a bare `length==0` sentinel collides with empty DATA frames (`TestWriteEmpty` proves `Write(nil)` emits a real length-0 frame under plain/otp) and is policy-dependent; a length-bit escape muddies the DoS bound. The opcode is the simplest decodable state machine.

**`readFrame` change** (`conn.go:85–109`) — one `io.ReadFull` for the 9-byte header:

Historical Phase B `readFrame` sketch (Phase D replaces the EOF branch with `length == frameOverhead`, decrypts the empty-plaintext ciphertext, and drains malformed bodies):

```go
var hdr [9]byte
if _, err := io.ReadFull(c.rw, hdr[:]); err != nil {
	return 0, err
}
length := binary.BigEndian.Uint64(hdr[:8])
op := hdr[8]
if length > uint64(c.maxFrame) {
	io.Copy(io.Discard, io.LimitReader(c.rw, int64(length)))
	return 0, ErrFrameTooLarge
}
switch op {
case opEOF:
	if length != 0 {
		return 0, fmt.Errorf("%w: EOF frame length %d", ErrProtocol, length)
	}
	c.eofSeen = true
	return 0, io.EOF
case opData:
	ct := make([]byte, length)
	if _, err := io.ReadFull(c.rw, ct); err != nil {
		return 0, err
	}
	pt, err := c.cipher.Decrypt(ct)
	if err != nil {
		return 0, err
	}
	c.buf = pt
	return len(pt), nil
default:
	return 0, fmt.Errorf("%w: unknown opcode 0x%02x", ErrProtocol, op)
}
```

Add consts `const (opData byte = 0x00; opEOF byte = 0x01)`.

**`Read` change** (`conn.go:70–81`) — make EOF sticky (an `io.Reader` must keep returning EOF):

```go
if len(c.buf) == 0 {
	if c.eofSeen {
		return 0, io.EOF
	}
	if _, err := c.readFrame(); err != nil {
		return 0, err
	}
}
```

`eofSeen` lives on `Conn`, guarded by `readMu` (only `Read`/`readFrame` touch it). **Do not** make `Read` skip zero-length data frames and loop — `TestWriteEmpty` reads a 1-byte buffer right after `Write(nil)` and would block forever on the pipe.

**`Close` / new `CloseWrite`** (`conn.go:133–144`):

```go
func (c *Conn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closeSent {
		return nil // idempotent
	}
	c.closeSent = true
	return c.writeControl(opEOF) // flushes the 9-byte frame
}

func (c *Conn) Close() error {
	_ = c.CloseWrite() // best-effort: EOF write error ignored on purpose
	if c.closer == nil {
		return nil
	}
	if err := c.closer.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
		return err
	}
	return nil
}
```

**Ordering rule:** write the EOF frame *before* `closer.Close()`, never rely on a later `Flush` — a buffered frame lost to an immediate close reverts to physical-close EOF. `writeControl` flushes inside `CloseWrite`.

**Hazard:** `net.Pipe` is synchronous, so the 9-byte EOF write blocks until the peer reads; a full buffer + vanished reader hangs `Close`. Mitigation (bounded): if `c.closer` is a `net.Conn`, `SetWriteDeadline(time.Now().Add(200ms))` before the EOF write — harmless, we close immediately. Note it also scopes a concurrent `Write`.

## 4. Acceptance criteria

`SPEC.md` reserves AC-5 (aesgcm) and AC-6 (EOF frame); extend those rather than minting new IDs.

| ID | Criterion | Verify method |
|---|---|---|
| AC-5 | `aesgcm` registered and round-trips | `Make("aesgcm", seed)` ok; `TestConnRoundTrip` extended to `["plain","otp","aesgcm"]` passes under `-race` |
| AC-5.1 | `Names()` includes `aesgcm` | existing 2-name assertion → `["aesgcm","otp","plain"]` (sorted `a<o<p`) |
| AC-5.2 | Tampered frame rejected, not mis-decrypted | Flip one wire byte; `Read` returns `errors.Is(err, ErrAuthFailed)`; plaintext ≠ original |
| AC-5.3 | Short/garbage frames error, not panic | Hand-write frames of declared length 0,1,11,15,27 under aesgcm; each returns `ErrFrameTooShort`/`ErrAuthFailed` (proves the pre-slice guard) |
| AC-5.4 | Non-deterministic + 28 bytes longer | `Encrypt(pt)` twice ⇒ different `ct`; `len(ct)==len(pt)+28`; empty `pt` ⇒ 28 bytes; `Decrypt` recovers `pt` |
| AC-5.5 | AEAD key domain-separated from MAC key | `NewAESGCM` key ≠ `expand.Expand(seed,32)` |
| AC-6 | `Close()` delivers EOF *after* all data | `c1.Write(data); c1.Close()`; peer returns data then a further `Read` returns `io.EOF` |
| AC-6.1 | EOF frame ≠ empty DATA frame | `c1.Write(nil); c1.CloseWrite()`; peer reads `(0,nil)` (empty frame) then `io.EOF`, under plain and aesgcm |
| AC-6.2 | Half-close: EOF doesn't kill reverse direction | After `c1.CloseWrite()`, `c2` sees `io.EOF` **and** `c1.Read` still gets a frame `c2` writes (works over `net.Pipe`) |
| AC-6.3 | `Close` idempotent + best-effort | `c1.Close(); c1.Close()` ⇒ second returns `nil`; peer reader gone ⇒ `Close` still returns `nil`, never blocks on a full pipe |
| AC-B-DOC | "length-preserving" gone | `grep -rn "length-preserving" tunnel/` → nothing |
| AC-B-GATE | Existing gate holds | `gofmt -l .` empty, `go vet ./...` clean, `go test -race ./...` green |

## 5. Top risks

1. **Nonce reuse under one key** — catastrophic for GCM. Mitigated by random per-frame nonces (no state to desync), `Encrypt` needing no mutex, and the 2^32-frames/key budget. Residual: one key per seed until rekey (Open question #1).
2. **`maxFrame` bounds `ct`, not plaintext** — under aesgcm a 16 MiB plaintext is 16 MiB+28 and trips `ErrFrameTooLarge` on the *receiver* while the sender's `Write` reported success (`conn.go:130` returns `len(p),nil`). The drain path discards the whole oversized frame, so data is silently lost. **Phase B sketch; superseded by Phases E/F:** `Write` now enforces the cap sender-side before emitting bytes (`len(p)+frameOverhead > MaxFrame ⇒ ErrFrameTooLarge`), and `TestMaxFrameBoundary` checks the sender error instead of a permissive success. The Phase B concern that a local cap blocks `io.ReadFull` was resolved by changing the test to a sender-side assertion.
3. **GCM panic on short frames** (process-killing, new). Mitigated by AC-5.3's mandatory `len(ct) >= 28` guard before slicing.
4. **EOF vs empty-frame ambiguity.** Mitigated by the distinct opcode + strict `length != 0 ⇒ ErrProtocol`, pinned by AC-6.1.
5. **Concurrent `Close` during `Read`/`Write`.** `Close` takes `writeMu` only, so it never blocks a `readMu` reader — good — but it destroys a concurrent `Write` (pipe closed mid-frame) and, if the EOF write blocks on a full synchronous pipe, can hang. Mitigated by EOF-before-close ordering, `closeSent` idempotency, swallowing `io.ErrClosedPipe`, the optional write deadline, and sticky `eofSeen`.
6. **Handshake/frame version skew (new).** The opcode byte changes the wire format with nothing to negotiate, so an old peer↔new peer yields garbage frames rather than a clean error. Acceptable for a personal tool (nothing deployed) — record it as an explicit decision.

## 6. Open questions — settle before coding

1. **Rekey from the handshake nonce, or one key per seed?** For the key/MAC collision (AC-5.5) `ExpandWithInfo` alone suffices with no wiring change. A full rekey (bind handshake nonce into the AEAD key) needs an optional `Rekey(nonce []byte) error` and moving cipher construction after the nonce exchange — today `newConnFromNet` builds the cipher *before* `Handshake` (`conn.go:243–254`). Recommend: fix AC-5.5 now; rekey is a separate opt-in decision.
2. **Is `Close()` full-close, and is `CloseWrite()` in scope?** AC-6 is only a real test if half-close exists. Recommend adding both; keep `Close()`'s existing contract (EOF frame + physical close) so `cmd/burrow` and `TestForward` behavior is unchanged.
3. **Opcode in the clear or authenticated?** Phase B kept the opcode in the clear to keep `Cipher` pure. Phase D authenticates the 9-byte header as GCM AAD and authenticates the EOF frame; `plain`/`otp` remain cleartext because they have no key material to authenticate it.
4. **Version negotiation + verify the name?** Cheap byte in the handshake (`readName`/`writeName` pattern at `conn.go:272–299`); also decide whether to stop discarding the name (`_ = name`, `conn.go:189`) and bind `name` into `mac1`.
5. **`Overheder` now or later?** YAGNI: add only if `cmd/burrow --mtu` lands in Phase C (it does, item 8).
6. **`newPair` shares one `Cipher`?** Fine for random-nonce aesgcm; switch to one cipher per side to expose cross-direction bugs and make a future counter policy testable.
7. **`TestConnHandshake`** still FAILs by design. Phase B edits `conn_test.go` anyway — convert it to a real passing assertion now, or leave as the documented exception?

## 7. Implementation plan (hand to a fixer)

**New file:** `tunnel/aesgcm.go` (§1, §2).

**Edit `tunnel/cipher.go`:** register `aesgcm` in `NewPolicy`; fix "length-preserving" docs; add `Overheder` interface (or a doc comment if deferring).

**Edit `tunnel/conn.go`:** `opData`/`opEOF` consts + `aeadNonceSize`/etc. if co-located; `ErrAuthFailed`/`ErrFrameTooShort`/`ErrProtocol` sentinels; `readFrame` header+opcode switch; `Read` sticky `eofSeen`; `CloseWrite`; `Close` best-effort; optional `Overhead()` cache + write deadline.

**Edit `tunnel/conn_test.go`:** extend `newPair`/`TestPolicyMake`/`TestConnRoundTrip` for aesgcm; add `TestEOF*` (AC-6.x); add `TestAEAD*` (AC-5.x incl. short-frame panic guard); keep `TestWriteTooLarge` and `TestWriteEmpty` valid.

**Exit gate:** `gofmt -l .` empty · `go vet ./...` clean · `go test -race ./...` green. (`TestConnHandshake` is now a positive parametrized assertion over plain/otp/aesgcm; `TestConnHandshakeFail` asserts `ErrHandshake` on both ends.)

## 7a. Locked-down decisions (implemented)

- **Q1 Rekey:** deferred. Doc-only boundary in `aesgcm.go` above `NewAESGCM` (one key per seed → cross-session frame replay; ~2^32 frames/key reuse bound). Optional `TestAEADCrossSessionReplay` pins it.
- **Q2 Close contract:** kept `Close()` = EOF frame + physical close; added a `closed` flag (guarded by `closeMu`) so a second `Close()` over real TCP returns `nil` (previously missed because `net.Conn.Close()` yields a non-`ErrClosedPipe` error on double close). `TestCloseIdempotentTCP` verifies.
- **Q3 Opcode in clear:** implemented in Phase D. `Encrypt(pt, aad)` takes the 9-byte header as AAD under `aesgcm`, and the EOF frame is authenticated as an empty-plaintext frame; `plain`/`otp` still have a cleartext opcode with no key material.
- **Q4 Name verification:** done now. `macInput(name, nonce)` binds the policy name into `mac1` on both ends; server compares the advertised name to the installed cipher and returns `ErrHandshake` on honest mismatch. No version byte (the name field *is* the negotiation channel).
- **Q5 Overheader interface:** kept (Phase C `--mtu` needs it); typo `Overheder`→`Overheader` renamed across its 4 sites. No `Conn` accessor yet.
- **Q6 newPair cipher sharing:** split to one role-aware instance per side (`MakeFor`); this is required now that `otp` pads are direction-specific. `TestConnHandshakeFail` intentionally shares one cipher because it only exercises the handshake failure before any data traffic.
- **Q7 TestConnHandshake:** converted to a positive parametrized case; `TestConnHandshakeFail` tightened to assert `ErrHandshake` on both ends.
- **Extra:** `TestMaxFrameBoundary` pins maxFrame-bounds-ct (maxFrame−28 plaintext passes; `maxFrame−27` is rejected by the sender's `Write` in Phases E/F). `cmd/burrow` help + seed guard extended to aesgcm.

## 8. Non-goals

- Not authenticated opcode for `plain`/`otp` (no key material); `aesgcm` authenticates the 9-byte header and the EOF frame.
- Not handshake version negotiation (recorded open question #4).
- Not changing the `Cipher` interface shape (nonce stays inside `ct`).
