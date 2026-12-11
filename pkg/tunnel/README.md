# tunnel

A small point-to-point stream tunnel: a `Conn` is a **framed, pluggably-encrypted
`io.Reader`/`io.Writer` over any `io.ReadWriter`** (TCP, `net.Pipe`, a file, …).
Encryption is a `Cipher` policy, so the framing, handshake, and close semantics are
independent of the crypto.

Built on the [`expand`](../../README.md) keystream. Stdlib only; the module is
`github.com/deagy/burrow` and the package path is `github.com/deagy/burrow/pkg/tunnel`.

## Conn

`Conn` wraps an `io.ReadWriter` in a `bufio.ReadWriter` and speaks a length-prefixed
frame protocol. Its read side (`Read`) implements `io.Reader` and returns the plaintext
of the next frame; its write side (`Write`) implements `io.Writer` and emits one encrypted
frame per call.

- **Concurrency and the lock model.** There is exactly **one lock order for every
  acquirer: `handshakeMu → readMu → send slot`** (this supersedes the
  direction-first order recorded earlier as a deviation, whose inversion could
  permanently wedge a `Read` against a `Handshake`, and the `writeMu` mutex this
  slot replaced, whose unselectable `Lock` let one parked writer wedge every
  bounded sender behind it). `Handshake` takes all three in that
  order and holds both direction locks across the exchange, so no frame can interleave
  with the name/nonce/MAC fields. `Read`/`readFrame` guard on `readMu`; `Write`/`Close*`
  take the one-slot `sendSlot` semaphore — ownership a sender acquires with a
  wait that is selectable on its context and deadline and releases at the frame
  boundary; each does its brief `handshakeMu` admission handoff strictly
  *before* taking its direction lock, so no operation ever holds a direction lock while
  waiting for `handshakeMu`. A frame that passes admission can reach the wire only after
  a concurrent handshake releases the direction locks; a handshake may queue behind an
  in-flight frame but can no longer die waiting. The two data directions still run
  concurrently, and callers should complete `Handshake` before starting data traffic.
- **Framing DoS guard.** `MaxFrame = 16 << 20` (16 MiB) bounds the ciphertext, checked
  *before* the `make`/`io.ReadFull` in `readFrame`, so a peer can't force a huge allocation
  with a malicious 64-bit length field. Oversized frames are drained and reported as
  `ErrFrameTooLarge`. On a `net.Conn` the drain is bounded by `drainTimeout` (default 2 s);
  a timeout leaves the stream desynchronized, so the caller must close and retry. Lengths
  above `math.MaxInt64` are not fully drained. Generic `io.ReadWriter` values have no
  deadline, so those drains remain caller-bounded.
- **Sender-side cap.** `Write` computes `len(p) + frameOverhead` (the value cached at
  `NewConn`) and returns `ErrFrameTooLarge` before encrypting or emitting bytes, so a sender
  cannot silently emit a frame the receiver will reject. `Cipher.Overhead()` is assumed
  stable for the lifetime of a `Conn`.
- **Write after EOF.** After a successful `CloseWrite`, `Write` returns `ErrWriteAfterEOF`
  and emits no bytes; the peer's sticky `EOF` would otherwise discard the frame silently.
- **Closed transport.** `Read`/`Write`/`CloseWrite` on a `CloseTransport`-ed `Conn` return
  `ErrTransportClosed` (except `Read` after a seen EOF, which stays `io.EOF`).

## The `Cipher` interface and the three policies

```go
type Cipher interface {
	Name() string
	Encrypt(pt, aad []byte) ([]byte, error)
	Decrypt(ct, aad []byte) ([]byte, error)
	Overhead() int
}
```

`Cipher` is a **self-delimiting transform**: `Encrypt` returns the full ciphertext, which
already carries everything `Decrypt` needs — for `aesgcm`, the per-frame nonce and tag.
Framing therefore sizes reads on `len(ct)`, not `len(pt)`. `Overhead()` is mandatory:
it reports how many bytes `Encrypt` adds beyond the plaintext so framing can compute
`len(pt) + Overhead()`. The optional `aad` lets a policy authenticate header bytes that
framing keeps in the clear.

Three policies, all registered by `NewPolicy()`:

| Name | Constructor | Behaviour | Overhead |
|---|---|---|---|
| `plain` | `NewPlain(seed)` | identity — returns input unchanged; ignores seed and `aad` | 0 |
| `otp` | `NewOTPWithRole(seed, isClient)` | XOR with a continuous, role-aware `otp.Stream`; `seed` must be non-empty | 0 |
| `aesgcm` | `NewAESGCM(seed)` | AES-256-GCM, random 12-byte nonce + 16-byte tag; `seed` must be non-empty | 28 |

`plain`/`otp` add no bytes and ignore `aad`; `aesgcm` expands by 28 bytes and
authenticates a 17-byte AAD: the 9-byte frame header followed by the direction's 8-byte
big-endian sequence counter (`seqAAD`).

`otp` is stateful and **role-aware**: the client's `Encrypt` advances the `tunnel:otp:c2s`
pad and its `Decrypt` advances the `tunnel:otp:s2c` pad; the server uses the opposite
directions. One `otpCipher` instance backs exactly one `Conn` side; do not share it across
both ends of a pair. A single `otpCipher`'s `Encrypt` and `Decrypt` are therefore not
inverses of each other — the opposite role decrypts its output.

### `Policy`

```go
func NewPolicy() *Policy                       // registers plain, otp, aesgcm
func (p *Policy) Register(name string, c ctor) error
func (p *Policy) RegisterRole(name string, c roleCtor) error
func (p *Policy) Make(name string, seed []byte) (Cipher, error)
func (p *Policy) MakeFor(name string, seed []byte, isClient bool) (Cipher, error)
func (p *Policy) Names() []string              // sorted
type ctor func(seed []byte) (Cipher, error)
type roleCtor func(seed []byte, isClient bool) (Cipher, error)
```

`Register` and `RegisterRole` reject an empty name and names longer than the 8-byte
handshake field. `Make` returns an error for an unknown name or an empty seed (for
`otp`/`aesgcm`); `plain`'s seed is unused, so `Make("plain", nil)` succeeds. `Make` is the
client/default convenience path. `MakeFor` prefers a `RegisterRole` constructor for the
name, then falls back to `Register`; built-in `otp` is registered in both maps, so a
custom `Register("otp", ...)` is used by `Make` but a custom `RegisterRole("otp", ...)`
is used by `MakeFor`.

## Wire format

Every frame is `[8-byte big-endian length][1-byte opcode][length bytes of ct]`. The opcode
is the 9th header byte, in the clear and outside the ciphertext, so a `Cipher` policy never
has to know that control frames exist.

```
DATA      frame:  [len = len(ct)]                      [0x00 opData]    [ct of the plaintext]
EOF       frame:  [len = cipher.Overhead()]            [0x01 opEOF]     [ct of empty plaintext]
REKEY     frame:  [len = len(ct)]                      [0x02 opRekey]   [ct of a sealed rekey message]
REKEY-ASK frame:  [len = cipher.Overhead()]            [0x03 opRekeyAsk][ct of empty plaintext]
PING      frame:  [len = cipher.Overhead()]            [0x04 opPing]    [ct of empty plaintext]
PONG      frame:  [len = cipher.Overhead()]            [0x05 opPong]    [ct of empty plaintext]
```

`0x00` is the original data opcode and `0x01` arrived with the authenticated EOF frame;
`0x02`-`0x05` were added with session rekeying and ride the same codec — see
[Control plane: rekey and keepalive](#control-plane-rekey-and-keepalive).

- `length` counts only the bytes after the opcode, so it means `len(ct)` — correct for the
  expanding `aesgcm` policy too.
- For `plain`/`otp` the overhead is 0, so the EOF frame is `[00×8][0x01]` (9 bytes total).
  For `aesgcm` the overhead is 28, so the EOF frame is 37 bytes total.
- The opcode lives in the clear (the 9th header byte). For `aesgcm` the AAD is the 9-byte
  header followed by the direction's 8-byte big-endian sequence counter (17 bytes;
  `seqAAD`), so flipping the opcode (`opData`↔`opEOF`) changes the authenticated AAD and
  `Decrypt` fails with `ErrAuthFailed` instead of returning garbled plaintext.
- The EOF frame is an authenticated empty-plaintext frame, not an unauthenticated sentinel.
  A forged `[0, opEOF]` under `aesgcm` is rejected as `ErrProtocol`/`ErrAuthFailed`. The
  `0x02`-`0x05` control frames are sealed the same way (an empty plaintext for all but
  `0x02`), which keeps the OTP keystream symmetric and makes them unforgeable under
  `aesgcm`.
- The opcode is still cleartext for `plain`/`otp`; those policies have no key material to
  authenticate it.

### Opcode and sequence authentication (aesgcm)

`Write` builds the 9-byte header (`length = len(pt) + cipher.Overhead()`, `opData`) and
`sealFrame` passes the header followed by the direction's 8-byte big-endian sequence
counter as `aad` to `Encrypt` (`seqAAD`); `readFrame`/`openFrame` passes the freshly-read
header plus the current receive sequence to `Decrypt`. Because the length, opcode, and
sequence position are authenticated, an on-path attacker cannot silently rewrite the frame
type or splice a frame at another sequence position without `aesgcm`'s tag failing to
verify — a dropped, reordered, or same-direction-replayed frame opens at the wrong position
and fails, so an attacker who deletes the tail data frames and forwards the genuine EOF can
no longer present an authenticated stream end. `writeControlEOF` uses the same mechanism
for the EOF frame.

The sequence counters are the `Conn`'s own, one per direction, and never appear in the
frame itself. They advance on an exact invariant: the send side advances only after the
assembled frame has fully reached the wire (`writeRawFrame` commits only on a full-length
write; a failed write burns no sequence number, and a zero-progress write stays retryable
at the same position), the receive side only after a successful open. Each rekey rebuilds
the cipher instance, so both counters restart at zero together on both ends at the
exchange's frame boundary.

## Control plane: rekey and keepalive

Four control opcodes (`0x02`-`0x05`) ride the existing frame codec: no new framing, no new
record layout, no handshake change. They are consumed inside `Read`/`readFrame` and never
surface to the caller, so a `Read` returns user bytes, `io.EOF`, or an error — never a
control frame.

### Opcode table

| Op | Name | Sealed plaintext | Sent by | Effect on receipt |
|---|---|---|---|---|
| `0x00` | `opData` | user bytes | either side | becomes the next `Read` result |
| `0x01` | `opEOF` | empty; `length` MUST be `cipher.Overhead()` | either side, from `CloseWrite`/`Close` | sticky `io.EOF` for the reader |
| `0x02` | `opRekey` | one rekey message: subtype byte + fields (below) | initiator, then responder | drives the rekey state machine |
| `0x03` | `opRekeyAsk` | empty | server only | invokes the `SetOnRekeyAsk` callback |
| `0x04` | `opPing` | empty | either side (the CLI pings from the client control loop) | answered with `0x05`, plus a liveness refresh |
| `0x05` | `opPong` | empty | whichever side got a `0x04` | liveness refresh only |

Length and plaintext rules, enforced in `readFrameOnce` (`tunnel/conn.go`):

- `0x01`, `0x03`, `0x04`, `0x05` MUST declare `length == cipher.Overhead()` and open to a
  **zero-byte** plaintext. A wrong length is drained first, so a retried read starts on a
  frame boundary, and then reported as `ErrProtocol`. For `0x03`/`0x04`/`0x05` a wrong
  length or a non-empty plaintext additionally kills the session (sticky fatal plus
  transport close) — the fail-closed rule for the control plane. A wrong `0x01` length
  returns `ErrProtocol` without killing; the caller decides what to do.
- `0x02` has no fixed length (it carries a message), but its sealed payload must open under
  the key currently in force; if it does not, the session dies — the peer cannot recover
  either.
- Any other opcode is drained and reported as `ErrProtocol: unknown opcode 0xNN`.
- Receiving **any** opcode refreshes `LastActivity()`. The receipt is recorded before
  decryption, so a frame that then fails authentication still proves the peer was
  reachable.

### The sealed `0x02` payload

The first byte of the opened `0x02` plaintext is the rekey subtype; the rest is the
message. Layouts and sizes are pinned by `TestRekeyMessageSizes` (`tunnel/rekey.go`):

| Subtype | Name | Sealed plaintext (fields in order) | Size |
|---|---|---|---|
| `0` | `INIT` | `subtype` + `epoch uint32` + `kemPub[1568]` + `nonceI[32]` | 1605 |
| `1` | `REPLY` | `subtype` + `epoch uint32` + `kemCT[1568]` + `nonceR[32]` + `proofR[32]` | 1637 |
| `2` | `CONFIRM` | `subtype` + `newEpoch uint32` + `proofI[32]` | 37 |

The framed `length` is the size above plus the cipher's overhead, so `1633`/`1665`/`65`
under `aesgcm` and the bare sizes under `plain`/`otp`. `kemPub` is an ML-KEM-1024
encapsulation key and `kemCT` its ciphertext (both 1568 bytes). Epoch fields are
big-endian `uint32`. The proofs are 32-byte truncated HMAC-SHA384 values under a proof key
derived from the **new** seed via `expand.ExpandWithInfo(newSeed, "tunnel:rekey:proof", 32)`,
computed with the domain label `burrow:rekey:v1:proof` over `role || newEpoch || nonceI ||
nonceR || kemPub || kemCT` (`0x00` initiator, `0x01` responder) so each side proves
possession of the **new** key inside the payload that was sealed under the **old** one.

### Key epochs and the frame-boundary switch

The `Conn` keeps `sendCipher` and `recvCipher` apart, and **every key switch happens at a
frame boundary**, performed only by the goroutine that owns that direction:

- the initiator (`Rekey`) takes the send slot for the `INIT` write, releases it
  across the `REPLY` wait (the peer answers from its reader, whose `REPLY` write
  needs the send slot too), and re-acquires it for `CONFIRM`, switching `sendCipher`
  after `CONFIRM`;
- the responder writes `REPLY` and switches its `sendCipher` inside its reader goroutine,
  via a one-shot writer that takes the send slot;
- each side switches `recvCipher` in its reader, when it dispatches the peer's switch frame
  (initiator at `REPLY`, responder at `CONFIRM`).

Wire order per direction is therefore `[old-key frames][rekey frames][new-key frames]`
with no interleaving — a receiver never has to guess which key opened a frame.
`KeyEpoch()` reports the epoch: `0` until the first completed rekey, then `+1` per rekey.
`INIT` and `REPLY` carry the epoch in force; `CONFIRM` carries `epoch+1`. A stale or
mismatched epoch, an out-of-order message, a failed proof, a timeout, or transport death
records a sticky fatal error and closes the transport: there is no soft abort and no
half-rotated session.

Exactly one rekey exchange may be in flight per `Conn`, and it is **reserved before any key material exists**: the initiator's `Rekey` claims the exchange and its epoch in a single `rekeyMu` critical section *before* the (slow) ML-KEM key generation, so a peer that replies early can never open a REPLY against zero INIT material. The staged secrets — including the derived proof key — have exactly **one owner**: whoever marks the exchange done under `rekeyMu` owns zeroizing them, every other path leaves them alone, so a failed or replaced exchange cannot leave the proof key readable and cannot double-zeroize a live one.

Only the client initiates a rekey; a server that wants rotation sends `0x03` (`RekeyAsk`),
and the `SetOnRekeyAsk` callback runs on the reader goroutine and must not block (the CLI
turns it into a non-blocking "rekey now" signal). The new session seed is
`HKDF-SHA384(ikm = ML-KEM-1024 shared secret, salt = nonceI || nonceR, info =
"burrow:rekey:v1" || uint32BE(newEpoch) || binder, 32)`, where the 32-byte binder is set
once, before user traffic, with `SetRekeyBinder` (unset means 32 zero bytes on **both**
ends). `FramesSealedSinceKey` and `FramesOpenedSinceKey` are the **per-direction**
counters the nonce bound actually lives in: each resets at its own
direction's switch point and counts a frame only when its bytes actually reach the
wire — the EOF frame included in the seal window, since it consumes a nonce.
`FramesSinceKey()` is their sum; the CLI forces a rekey past `1 << 28` against that sum,
which is conservative in every direction's favor (a sum can only pass the limit after
every direction has), against the ~2^32 birthday bound of `aesgcm`'s random 96-bit
nonce.

### Ping, pong, and the post-EOF control pump

`Ping(ctx)` writes a `0x04`; the peer's reader answers `0x05` **without parking the
reader**. `answerPing` hands the write to a one-shot goroutine that takes the send slot only
when it is immediately available (a non-blocking acquire, the semaphore's answer to a
`TryLock`): a reader blocked on a transport write stops
draining the peer, and on a synchronous or buffer-full transport that parks the exchange
outright (the original rekey implementation hit exactly this deadlock between a crossing `REPLY` and pong). While the
initiator's own rekey window briefly freezes the send path the pong is **dropped** instead;
a dropped pong costs at most one keepalive round, and the CLI's dead-tunnel detection has
that slack built in. A pong has no callback — its effect is the liveness refresh that feeds
`LastActivity()`, the input to the CLI's `--dead-timeout` (client) and `--idle-timeout`
(server, off by default) clocks. The default keepalive interval is 30 s, and an unset
`--dead-timeout` derives three times it.

**After the peer's `0x01` EOF frame ends the DATA stream, the transport stays alive**. The `Read` that returns `io.EOF` starts a once-only background *control
pump* (`startControlPump` → `controlPump`, `tunnel/conn.go`) that holds `readMu` for its
whole life and keeps reading and dispatching control frames through the same code path
`Read` uses: pings are still answered, rekey frames still run the state machine, and every
received frame still refreshes `LastActivity()`. Only *data* reads end at EOF. The pump
exits when the transport closes (the peer's final close, or our own `Close`/
`CloseTransport`), when a second `0x01` arrives, when the peer sends `0x00` data that we
already declared finished (that frame is dropped: the sticky `io.EOF` is the contract), or
on any frame error; after that a caller's `Read` resumes under `readMu` and keeps returning
the sticky terminal status. Without the pump, a half-closed side stops answering pings and
invents a liveness timeout against a healthy peer.

## Handshake

`Handshake()` performs **mutual key confirmation** with a symmetric fixed-width name
exchange and authenticated status/ack messages. Two hello bytes are spoken, chosen by session
kind and never negotiated: an authenticated daemon session — one whose identity was confirmed
by the post-quantum v4 auth exchange — runs the **v4** handshake (`SetHandshakeV4`), whose
hello and server reply begin with the version byte `0x04`; a one-shot stdio session, which
authenticates no identity, keeps the **v3** handshake permanently, with both bytes `0x03`. The
server's reply carries a fresh 32-byte liveness nonce in either case. The pre-v3 (v2) exchange
is retired: no migration switch exists any more (`SetLegacyV2Handshake` was removed with the
LegacyV2 key), and a v2-shaped hello is refused like any wrong-version hello, described below.

1. Client writes `[version][name][nonce][mac1]` — the version byte first (`0x04` for an
   authenticated session, `0x03` for a one-shot stdio session), then the policy
    name as an 8-byte fixed-width field padded with zero bytes, a 32-byte random client
    `nonce`, and `mac1 = HMAC(key3, name || nonce)`, and flushes.
2. Server reads the first byte **before deriving any key** (it declares the session kind the
    hello belongs to, so nothing on the stream can be interpreted until the version is
    known), reads name/nonce/mac1, generates a fresh 32-byte `serverNonce`, and writes
    `[version][name][serverNonce][mac2V3]`, where
    `mac2V3 = HMAC(key3, mac1 || serverName || serverNonce)`, before it checks `mac1` —
    the no-parking rule that keeps the client off a reply it is owed — and flushes.
3. Client reads **all four** server fields before checking: it verifies the reply's
   version byte echoes its own, the server name matches its installed cipher, the server nonce
   is neither all-zero nor equal to its own nonce, and `mac2V3`; then writes
   `[status][statusMAC]` (`0x00` success, `0x01` failure) and flushes.
4. The authenticated **status/final/ack chain is shared by both versions** and keeps its
   v2 constructors: the server verifies `mac1`, the advertised name, and the status MAC,
   then writes `[final status][finalMAC]`; the client verifies the final status and MAC,
   then writes `[ack status][ackMAC]`; the server verifies the ack, and both ends return
   `nil` only when every verification on their side succeeded. `statusMAC` binds the
   status, `mac1`, `mac2`, and both names; `finalMAC` binds the final status, client
   status, `statusMAC`, `mac1`, `mac2`, and both names; `ackMAC` binds the ack,
   `finalMAC`, `statusMAC`, `mac1`, `mac2`, and names. The server nonce enters the chain
   transitively through `mac2V3` itself, so every later field commits to it.
5. On confirmation success **both ends** swap the data cipher to keys bound to this
   exchange's two nonces (`bindDataKeysV3`) while the handshake still holds both direction
   locks, before any frame has been sealed or opened — the swap is invisible on the wire.

The binding makes every session's key pair unique even when the seed never changes: the
session's direction keys and pads expand from
`root = HKDF-Extract(salt = clientNonce || serverNonce, IKM = seed)` (client nonce first —
the order is protocol) under the existing per-direction labels (`tunnel:aesgcm:c2s`,
`tunnel:aesgcm:s2c`, `tunnel:otp:c2s`, `tunnel:otp:s2c`), so a frame recorded from another
session on a static seed fails authentication outright instead of splicing in, and static
otp's pads no longer repeat across sessions (owner ruling 2026-12-06). `plain` skips the
binding (it derives no keys from the seed); a caller-supplied cipher the policy registry
does not know keeps its epoch-0 cipher; a caller-supplied cipher that ADVERTISES a name the
registry knows is refused with a clear error rather than silently substituted with the
built-in; a rebuildable key-bearing policy whose `Conn` was never given a seed fails the
handshake instead of skipping the binding.

Both ends return `ErrHandshake` when either side's verification fails. The client
refuses a reply whose version byte does not echo its own, whose name does not match, whose server
nonce is all-zero (the field a non-implementing or replaying peer leaves unset) or
self-echoed, or whose `mac2V3` fails — a reply copied off the wire fails the gate instead
of looking alive. A corrupted client name/nonce, client status, final status, or final MAC
makes both ends fail instead of letting one side accept while the other rejects. A
corrupted client ack can make the server fail while the client returns `nil`; this is the
remaining low residual. The fixed-width name removes the length-prefix decode path, so a
corrupted name byte is a name mismatch rather than a malformed-length deadlock. On a
malformed/truncated client field read, the server writes its reply (the versioned shape over an
absent `mac1`) and a failure final/status, reads the client status/ack, and returns
`ErrHandshake`; the client also sends a failure status/ack on its own read failure.

Writing the server's reply before the server checks the client keeps the client from
blocking, and reading all server fields before the client checks leaves the stream aligned.
There is **no negotiation**: the very first byte declares the version — the client opens
with the byte its session kind speaks (`0x04` for an authenticated daemon session, `0x03`
for a one-shot stdio session), the server's reply repeats it, and a pre-v3 (v2) hello
instead begins with the first byte of the fixed-width name field (no policy name starts
with `0x03` or `0x04`). A server refuses any hello whose byte is not the one its session
kind speaks: an authenticated-session server meeting a pre-v4 hello drains the whole
remaining hello, writes the frozen cleartext reason `burrow: need tunnel protocol v4`,
then closes the transport with a FIN (the reason survives to be read); every other
mismatch — including a one-shot stdio server meeting a newer hello, whose cleartext would
have to claim v4 dishonestly — keeps the failure dance (versioned reply out, status/final/ack
through) so the refused peer terminates on its own `ErrHandshake` instead of parking. The
local error names the observed byte and the required version: `handshake version 0xNN is
not vN: upgrade the peer to vN`. The LegacyV2 migration switch no longer exists: a v2-shaped
hello meets the same refusal as any wrong-version hello, and the `[Daemon] LegacyV2` conf
key is retired (its presence refuses at load — see `USAGE.md`, "The retired LegacyV2 key").

`Handshake` has a configurable timeout (`SetHandshakeTimeout`, default 10 s) applied as read
and write deadlines when the underlying connection is a `net.Conn`; the deadlines are cleared
on exit. `CloseTransport` can force-close the transport to unblock a stuck handshake.

The handshake key is domain-separated from the data keys and shared by both hello versions:
`expand.ExpandWithInfo(seed, []byte("burrow:handshake:v3"), 32)` for v3 and v4 alike — the two
flows differ only in the version byte, never in the key domain — so the confirmation MAC key
differs from both OTP direction pads and the AES key. `plain` ignores the seed entirely and always uses
a fixed 32-byte zero MAC key, whether the seed is empty or non-empty; `otp` and `aesgcm`
require a non-empty seed. Two `plain` peers with different seeds therefore still handshake
successfully.

The 32-byte handshake nonces provide freshness and key confirmation; they are **not** the
per-frame nonce. `name` is bound into `mac1` (via `macInput`) so an attacker can't downgrade
the policy by rewriting the advertised name. Under both the v3 and v4 handshakes the server
issues its own fresh liveness nonce, so `Handshake()` success proves the peer was live at
handshake time from both sides, and the nonce-bound data keys make that proof operative for
the whole session. The pre-v3 exchange, in which only the client contributed a fresh nonce and
a recorded initiator stream could complete the handshake until the record keys expired, no
longer exists on this plane; a fixed-seed one-shot stdio session gets the same
server-nonce-and-bound-keys shape as an authenticated session, and the authenticated daemon
plane additionally supplies identity from the post-quantum auth exchange before this
handshake ever runs.

## Close / CloseWrite / EOF

- **`CloseWrite()`** — writes an `EOF` frame (length `frameOverhead`, opcode `0x01`) as one
  buffer directly to the raw connection, signaling end-of-stream to the peer **without**
  closing the transport, so this side keeps reading. It flushes pending buffered data first
  so `EOF` follows every data frame. Idempotent: a successful write sets `closeSent` and
  returns nil; a repeat returns nil; a write after it returns `ErrWriteAfterEOF`.
- **`Close()`** — best-effort `CloseWrite()`, then `CloseTransport()`. Idempotent: a second
  `Close()` returns `nil` even over real TCP (where `net.Conn.Close()` yields a
  non-`ErrClosedPipe` error on a double close).
- **`CloseTransport()`** — marks the `Conn` closed and closes the underlying connection when
  it implements `io.Closer`, **without** writing an EOF frame and **without** taking
  `handshakeMu`, so it can unblock a stuck `Handshake`. A generic `io.ReadWriter` that is not
  an `io.Closer` is only marked closed; subsequent `Read`/`Write`/`CloseWrite` return
  `ErrTransportClosed`. The physical close is guarded by `closeMu`. Callers that want a clean
  tunnel EOF should use `Close()`.
- **Failed EOF write.** `writeControlEOF` writes the whole header+body frame directly to the
  raw `io.ReadWriter`, not the shared `bufio.Writer`, so a timed-out EOF write does not leave
  the buffered writer with a sticky error. A zero-byte failure (no bytes emitted) leaves
  `closeSent` false and is retryable. A partial write sets `closeSent` and stores the
  short-write error; retries return that error instead of duplicating the header, and the
  stream is desynchronized, so the caller must `CloseTransport` and reconnect. If the
  pre-EOF `rw.Flush()` fails, `closeSent`/`closeErr` are set and retries return the stored
  error without emitting the EOF frame; the caller must also reconnect.
- **Strict end-of-stream classification.** `io.EOF` from `Read` means
  exactly one thing: the peer sent an authenticated `0x01` EOF frame. If the transport ends
  without one, `Read` returns `ErrTruncated` — a clean transport end at a frame boundary, or
  a torn mid-frame read, both of which mean the DATA stream stopped early and the tail is
  unverifiable. In the mid-frame case the error is `errors.Join(ErrTruncated,
  io.ErrUnexpectedEOF)` so `io.ReadFull` callers keep their partial-read classification.
  Both statuses are sticky: `eofSeen` keeps `io.EOF` coming, `streamEnd` keeps the
  truncation error coming. `cmd/burrow` maps a truncation to a `state=truncated` close line
  and a non-zero exit, so a cut-over transfer cannot exit 0.
- **Sticky EOF.** `Read` sets `eofSeen` when it sees an `EOF` frame; a subsequent `Read`
  returns `io.EOF` again, honoring the `io.Reader` contract. That same `Read` also hands
  frame reading to the post-EOF [control pump](#ping-pong-and-the-post-eof-control-pump), so
  keepalive and rekey keep working on the half-closed stream. Because the pump holds `readMu`
  for its whole life, `eofSeen` (and the sticky truncation `streamEnd`) are published
  atomically and checked *before* `readMu` is acquired, so a repeated `Read` returns the
  sticky verdict instead of blocking behind the pump: a second `Read`
  after EOF used to park forever while the contract promised `io.EOF`).
- **Direct raw writes.** `writeControlEOF` flushes the shared `bufio.Writer` first, then
  writes directly to `raw`. If `raw` is itself an independent buffered writer, that buffer
  must be flushed separately; the `Conn` does not manage it.
- **Half-close over `net.Pipe`.** `net.Pipe` has no `CloseWrite`, so the tunnel-layer `EOF`
  frame is the only way to half-close. `CloseWrite` blocks until the peer reads the EOF frame;
  on a synchronous pipe with a vanished reader this can hang — a `net.Pipe` transport has no
  deadline support, so nothing bounds it there. Over a `net.Conn` a standalone `CloseWrite`
  honors the configured per-frame write deadline (`SetWriteTimeout`) with the same semantics
  as a data write — with no deadline configured the wait and the write are unbounded — and
  the socket deadline is cleared on every exit path. The internal 200 ms `closeWriteTimeout`
  bounds only `Close`'s graceful half (socket deadline, send-slot wait, and EOF write); a
  standalone `CloseWrite` never uses it.

`EOF` is deliberately distinct from an empty `DATA` frame: `Write(nil)` emits a real
length-0 `opData` frame (read back as `(0, nil)`), while `CloseWrite` emits the `opEOF` frame
(read back as `io.EOF`).

## Port pool

An optional **TCP port-pool transport** hops the endpoint at session establishment, so an
attacker sniffing one port sees only the sessions that happened to select that port. The
pool is public configuration: it is **obscurity against a single-port sniffer, not
cryptographic secrecy**. An attacker sniffing every pool member still sees the session; a
scanner can discover the bound listeners. The frame/handshake wire protocol is
unchanged — only which `net.Conn` backs the session changes.

```go
func ParsePortPool(host, raw string) ([]string, error)          // validates host, ports 1..65535, uniqueness, ≤64 members
func ListenPoolContext(ctx context.Context, network string, addresses []string,
    policyName string, seed []byte) (*Conn, error)              // binds all members, accepts first, closes unused
func DialPoolContext(ctx context.Context, network string, addresses []string,
    policyName string, seed []byte) (*Conn, error)              // random member, bounded fallback
func ListenPool(addresses []string, policyName string, seed []byte) (*Conn, error)
func DialPool(addresses []string, policyName string, seed []byte) (*Conn, error)
func (c *Conn) LocalAddr() net.Addr                             // nil for generic ReadWriters
func (c *Conn) RemoteAddr() net.Addr                            // nil for generic ReadWriters
```

- **Server.** `ListenPoolContext` binds every pool member, waits for the first connection on
  any of them, then closes the unused listeners. A pool invocation serves one session; for a
  repeated-session loop see [Serve loops](#serve-loops). If any bind fails, the
  already-bound listeners are closed. Cancellation closes all listeners.
- **Client.** `DialPoolContext` selects a member uniformly with `crypto/rand`, then tries
  each member at most once in shuffled order (per-attempt 2 s). The caller's context bounds
  the whole attempt; the CLI exposes that as `--dial-timeout` (default 10 s). Return the
  first success; if all fail, return the last error. No infinite retry.
- **Scope.** TCP only — `--net unix` rejects a pool because Unix transports use paths, not
  ports. Ports must be unique, in `1..65535`, and a pool is capped at 64 members. A pool of
  one member behaves like the single-port path.
- **No mid-session hopping.** A live `Conn` stays on one transport; hopping between frames
  would require reconnection, a fresh handshake, buffering, and resume semantics.
- **CLI.** `--ports P1,P2,...` and `--host H` (default `127.0.0.1`) select the pool; `--addr`
  is mutually exclusive with `--ports`. The CLI prints the pool and the selected member or
  accepted listener to stderr, never the seed.

```bash
burrow serve --ports 4000,4001,4002 --policy aesgcm --seed-file /path/seed
burrow dial  --ports 4000,4001,4002 --policy aesgcm --seed-file /path/seed
```

## Serve loops

The one-shot factories (`Listen`, `ListenContext`, `ListenPoolContext`) return a single
`Conn` after one accepted connection. The serve loops stay bound and accept
continuously:

```go
func ServeContext(ctx context.Context, network, addr, policyName string, seed []byte,
    handler func(*Conn) error) error
func ServePoolContext(ctx context.Context, network string, addresses []string, policyName string,
    seed []byte, handler func(*Conn) error) error
```

- **One handler goroutine per connection.** Each accepted connection becomes a `*Conn`,
  and `handler` runs in its own goroutine, so one slow or failing client does not hold
  up the others.
- **A handler error ends that session only.** The error is logged, the connection is
  closed, and the loop keeps serving.
- **`ServePoolContext` keeps every pool listener open.** All pool members stay bound
  across sessions and the loop accepts from any of them; a pool in daemon mode is
  capped at 16 members to bound file descriptors.
- **Cancellation stops accepting.** Cancelling `ctx` closes the listeners and returns.

```go
err := tunnel.ServeContext(ctx, "tcp", "127.0.0.1:9000", "aesgcm", seed,
    func(c *tunnel.Conn) error {
        if err := c.Handshake(); err != nil {
            return err
        }
        _, err := io.Copy(c, c) // echo until the peer closes the stream
        return err
    })
```

`ServePoolContext` takes the same handler; pass the pool members instead of a single
address. History: `burrow serve --daemon` ran on these seeded loops behind a
`--handshake v1` flag until that unauthenticated daemon mode was removed, so the CLI
daemon now runs on the raw helpers below; the loops stay part of the package API for
callers that bring their own shared seed.

## Raw serve and dial helpers

Raw-connection helpers sit beside the seeded factories, so a daemon can run the
v4 auth exchange on a `net.Conn` before building a `Conn`. The helpers are in
`tunnel/raw.go`, `Conn.Overhead()` is in `tunnel/conn.go`, and the CLI wiring is complete.

```go
func ServeRawContext(ctx context.Context, network, addr string, handler func(net.Conn) error,
    onListening ...func(addr string)) error
func ServeRawPoolContext(ctx context.Context, network string, addresses []string, handler func(net.Conn) error,
    onListening ...func(addr string)) error
func DialRawContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error)
func DialRawPoolContext(ctx context.Context, network string, addresses []string, timeout time.Duration) (net.Conn, error)
```

- **`ServeRawContext`** binds the listener, accepts in a loop until `ctx` is cancelled,
  runs `handler` in a goroutine per connection, logs handler errors, and keeps serving.
  The handler owns the raw connection; the loop closes it when the handler returns.
- **`ServeRawPoolContext`** keeps every pool listener open and accepts from any member;
  the pool is capped at 16 members.
- **`onListening` hooks.** The variadic `onListening ...func(addr string)` parameters fire
  after the listener (or pool) has actually bound, so callers can announce a successful
  serve without lying about a failed bind.
- **`DialRawContext`** uses a `net.Dialer` bounded by `timeout` and returns the raw
  connection.
- **`DialRawPoolContext`** selects a member with `crypto/rand` and tries each member at
  most once with bounded fallback, like `DialPoolContext`; the pool is capped at 64 members.
- **Cancellation** closes listeners and returns `nil`, matching `ServeContext`.

`Conn.Overhead()` exposes the cipher's overhead after construction, so the CLI can validate
`--mtu` once the session cipher is built:

```go
func (c *Conn) Overhead() int
```

## MaxFrame, `Overhead`, and construction signatures

- **`MaxFrame = 16 << 20`** bounds `ct`. Under `aesgcm` the max plaintext per frame is
  `16 MiB − 28 = 16,777,188` bytes; `plain`/`otp` keep the full 16 MiB.
- **`Overhead()`** is mandatory on `Cipher`; `plain`/`otp` return 0 and `aesgcm` returns 28.
  `Conn` caches the value at `NewConn`, so a caller that bounds frames by `MaxFrame` can derive
  the per-frame plaintext budget.

### Public signatures

```go
// Construction
func NewConn(rw io.ReadWriter, cipher Cipher, isClient bool) (*Conn, error)
func NewConnWithPolicy(rw io.ReadWriter, policy *Policy, name string, seed []byte, isClient bool) (*Conn, error)
func (c *Conn) SetSeed(seed []byte)
func (c *Conn) SetHandshakeTimeout(d time.Duration) // 0 disables
func (c *Conn) SetDrainTimeout(d time.Duration)     // 0 disables
func (c *Conn) SetReadTimeout(d time.Duration)      // per-frame header/body; 0 disables
func (c *Conn) SetWriteTimeout(d time.Duration)     // per-frame data write; 0 disables

// io.Reader / io.Writer
func (c *Conn) Read(p []byte) (int, error)
func (c *Conn) Write(p []byte) (int, error)
func (c *Conn) Close() error
func (c *Conn) CloseWrite() error
func (c *Conn) CloseTransport() error
func (c *Conn) Handshake() error
func (c *Conn) LocalAddr() net.Addr
func (c *Conn) RemoteAddr() net.Addr
func (c *Conn) Overhead() int // cipher overhead cached at construction

// Factories
func Listen(addr, policyName string, seed []byte) (*Conn, error)      // server side, isClient=false
func ListenUnix(addr, policyName string, seed []byte) (*Conn, error)  // server side, isClient=false
func Dial(addr, policyName string, seed []byte) (*Conn, error)        // client side, isClient=true
func DialUnix(addr, policyName string, seed []byte) (*Conn, error)    // client side, isClient=true
func ListenContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error)
func DialContext(ctx context.Context, network, addr, policyName string, seed []byte) (*Conn, error)
func ListenPoolContext(ctx context.Context, network string, addresses []string, policyName string, seed []byte) (*Conn, error)
func DialPoolContext(ctx context.Context, network string, addresses []string, policyName string, seed []byte) (*Conn, error)
func ListenPool(addresses []string, policyName string, seed []byte) (*Conn, error)
func DialPool(addresses []string, policyName string, seed []byte) (*Conn, error)
func Forward(dst io.Writer, src io.Reader) (int64, error)             // io.Copy; run twice for full-duplex
func ForwardChunked(dst io.Writer, src io.Reader, mtu int) (int64, error) // frames plaintext in <= mtu chunks; rejects mtu < 0 or > MaxFrame

// Serve loops
func ServeContext(ctx context.Context, network, addr, policyName string, seed []byte, handler func(*Conn) error) error
func ServePoolContext(ctx context.Context, network string, addresses []string, policyName string, seed []byte, handler func(*Conn) error) error

// Raw helpers
func ServeRawContext(ctx context.Context, network, addr string, handler func(net.Conn) error,
    onListening ...func(addr string)) error
func ServeRawPoolContext(ctx context.Context, network string, addresses []string, handler func(net.Conn) error,
    onListening ...func(addr string)) error
func DialRawContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error)
func DialRawPoolContext(ctx context.Context, network string, addresses []string, timeout time.Duration) (net.Conn, error)

// Errors
var ErrFrameTooLarge  = errors.New("tunnel: frame too large")
var ErrHandshake      = errors.New("tunnel: handshake key confirmation failed")
var ErrProtocol       = errors.New("tunnel: protocol violation")
var ErrCipherFraming  = errors.New("tunnel: cipher framing mismatch")
var ErrAuthFailed     = errors.New("tunnel: aesgcm authentication failed")
var ErrFrameTooShort  = errors.New("tunnel: aesgcm ciphertext too short")
var ErrWriteAfterEOF  = errors.New("tunnel: write after EOF")
var ErrTransportClosed = errors.New("tunnel: transport closed")
var ErrTruncated = errors.New("tunnel: stream truncated: transport ended without EOF frame")
var ErrCloseGraceTimeout = errors.New("tunnel: graceful close timed out; transport physically closed")
var ErrKeyExhausted = errors.New("tunnel: key seal budget exhausted")
var ErrRekeyBeforeHandshake = errors.New("tunnel: rekey requires a completed handshake")
var ErrRekeyInProgress = errors.New("tunnel: rekey already in progress")
var ErrServePolicyRefused = errors.New("tunnel: serve policy refused")
```

`ErrKeyExhausted` is fail-closed: each key window carries a hard seal budget of
`defaultSealCap = 2^31` frames per direction, charged before every seal attempt — every
`Encrypt` on the send path, data frame, control frame, EOF frame, failed or zero-progress
write alike, consumes one unit — and once it is spent sealing stops and the session dies
naming the exhaustion instead of running past the ~2^32 random-nonce bound the `aesgcm`
policy documents. The two rekey errors are **soft pre-send rejects** —
`ErrRekeyBeforeHandshake` (no completed handshake yet: there is no session key to rotate)
and `ErrRekeyInProgress` (another exchange holds the one rekey slot; the slot owner's
exchange continues untouched) — the session is untouched and the caller simply lost the
race; their message text is a pinned contract the CLI's rekey loop keys on, so a reword is
a deliberate, tested change, never an accident that flips a soft reject into a session
death. `ErrServePolicyRefused` marks a serve configuration the library refuses at
configuration time, before any listener binds and before a handshake byte is written —
e.g. fixed-seed `otp` on a shared serve listener — not a runtime failure.

### Rekey and keepalive signatures

```go
func (c *Conn) Rekey(ctx context.Context) error  // full INIT -> REPLY -> CONFIRM; client only
func (c *Conn) RekeyAsk() error                  // 0x03: server asks the client to rekey
func (c *Conn) Ping(ctx context.Context) error   // 0x04: keepalive probe
func (c *Conn) SetRekeyBinder(b []byte) error    // 32 bytes, valid once, before user traffic
func (c *Conn) SetOnRekeyAsk(fn func())          // reader-goroutine callback; must not block
func (c *Conn) KeyEpoch() uint32                 // 0 until the first completed rekey
func (c *Conn) LastKeyChange() time.Time         // zero time before the first rekey
func (c *Conn) FramesSinceKey() uint64           // frames sealed AND opened under current keys
func (c *Conn) LastActivity() time.Time          // last frame received, any opcode
```

`Listen`/`Dial` (and `ListenUnix`/`DialUnix`) accept one connection, build the policy cipher
from the seed, wrap it in a `Conn`, set the handshake seed, and return — **without** running
the handshake (call `c.Handshake()` yourself). `NewConnWithPolicy` is the safe constructor
when you want the cipher and handshake seed to come from one seed; `NewConn` is the low-level
constructor and requires the caller to build the cipher from the same seed. `ServeContext`
and `ServePoolContext` are the multi-connection counterparts: they accept in a loop and run
your handler per connection.

## Usage example

```go
package main

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/deagy/burrow/pkg/tunnel"
)

func TestExample(t *testing.T) {
	seed := []byte("shared-secret")

	// Two ends over an in-memory pipe.
	l, r := net.Pipe()

	policy := tunnel.NewPolicy()
	c1, err := tunnel.NewConnWithPolicy(l, policy, "aesgcm", seed, true)  // client
	if err != nil {
		t.Fatalf("client conn: %v", err)
	}
	c2, err := tunnel.NewConnWithPolicy(r, policy, "aesgcm", seed, false) // server
	if err != nil {
		t.Fatalf("server conn: %v", err)
	}

	// Mutual key confirmation.
	done := make(chan error, 1)
	go func() { done <- c1.Handshake() }()
	if err := c2.Handshake(); err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("client handshake: %v", err)
	}

	// Send a frame and read it back.
	pt := []byte("hello, tunnel")
	go func() { _, _ = c1.Write(pt) }()
	got := make([]byte, len(pt))
	if _, err := io.ReadFull(c2, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("round trip: got %q want %q", got, pt)
	}
}
```

The `cmd/burrow` CLI (`go run ./cmd/burrow`) wraps this: `serve`/`dial` with matching
`--policy` and a seed (or `--seed-file` / `SEED_ENV`) handshake, forward stdin in
`ForwardChunked` frames, and copy the peer's stream to stdout. `--mtu` is validated against
`MaxFrame − cipher.Overhead()`, and forwarder/`CloseWrite` errors are returned rather than
silently discarded.
