---
created: 2026-11-18
updated: 2026-11-18
status: drafted — implementation pending approval
project: burrow
phase: R
parent: SPEC.md
depends: SPEC-N.md, SPEC-O.md, SPEC-P.md, SPEC-M.md, SPEC-Q.md
---

# burrow — Phase R: server identity (roadmap M5)

## North star

A client that connects to a daemon knows *which machine* terminated its session.
Today the v2 exchange proves the client to the server (Ed25519 challenge-response)
and proves the server only as "whoever holds this ephemeral ML-KEM private key and
derived this session's seed". An active attacker who generates their own ML-KEM
keypair can decapsulate, learn the seed, and terminate the client's session
themselves — the client's signature is never checked by the real server, and the
client cannot tell. Phase R closes that gap with the project's own pattern: a
long-lived **Ed25519 server identity key**, a **server signature over the full v2
transcript** delivered inside the auth exchange, and a **pinned server public key**
on the client — with the SHA-384 fingerprint as the out-of-band check, exactly as
`identity-keygen` and `seed-source --fingerprint` already work.

After Phase R:

- every v2 session carries the server's identity proof before the tunnel handshake;
- conf-path clients refuse to trust a session whose server key is not the pinned one
  (`auth: server identity mismatch`), before any session state exists;
- flag-path clients without a pin still connect, but each session logs
  `server identity=unpinned fingerprint=<hex>` so an operator can notice;
- `burrow server-keygen` mints the server key pair; fingerprint printed, seed never is.

## Scope and settled decisions

| Topic | Decision |
|---|---|
| Identity algorithm | Long-lived Ed25519 signing key (same stdlib pattern and file format as client identity seeds: raw 32-byte seed, `0600`; public key raw 32 bytes, `0644`) |
| Proof placement | Inside the v2 auth exchange: after the server verifies the client's signature, it sends `serverPK (32 B) || serverSig (64 B)` = 96 bytes on the raw stream, before the derived-seed tunnel handshake |
| What is signed | `serverTranscript = "burrow:auth:v2:server" || mode || challenge || clientID || kemPublicKey || kemCiphertext` — the same field order as the client's `transcript()` with a distinct domain tag, so neither signature can stand in for the other |
| When it is sent | Only after client verification passes. Unknown IDs and bad client signatures still fail `ErrIdentity` and close; the client reads EOF where the proof would be |
| Order of verification | Client verifies the proof **before** the tunnel handshake and before any session state; failure closes the connection |
| Compat | v2 amended in place, no compat shim (Phase Q precedent): new client + old server fails closed at proof verification, loudly, never silently. v1 is untouched byte-for-byte |
| Server-side requirement | The v2 daemon always needs a server identity key: `serve --handshake v2` without `--server-key-file` fails at startup before bind/accept; a `[Daemon]` conf without `ServerKeyFile` fails conf load |
| Client-side requirement | Mandatory pin on the conf path: `[Server].ServerKey` (public key file) is required and missing = conf-load error. Flag path unchanged: `--server-key` is optional; without it the client verifies self-consistency only and logs the fingerprint |
| Pinning semantics | The presented key must equal the pinned key AND the signature must verify against it. No TOFU, no known-hosts file, no fingerprint fallback: a different key with a valid signature is still a mismatch |
| Seed derivation | Unchanged. The proof authenticates the transcript; it does not feed `deriveSeed`, and the Phase P rekey binder keeps mixing the ephemeral `ServerKeyFingerprint` (not the identity fingerprint) |
| Fingerprint | SHA-384 of the raw 32-byte server public key, hex — same convention as `identity-keygen` |
| Rotation | Out of band: generate a new key, redeploy pin, restart. No rotation protocol, no overlapping keys this phase |
| Modes | Applies to both v2 planes (stdio and packet); the mode byte is in the transcript, so a proof is bound to the plane it was issued for |

### Alternatives considered

- **TOFU + known-servers file.** ssh-like, but adds stateful client-side storage the
  design has avoided; silent on the very first connect, which is exactly when a
  MITM is cheapest. Rejected for a mandatory pin (user decision 2026-11-18).
- **`--handshake v3`.** Keeps v2 byte-identical but adds a third handshake mode to
  every flag, test, and doc for a tool nothing has deployed. Rejected (user
  decision 2026-11-18) in favor of amending v2 in place.
- **Post-auth sealed record (netinfo-style) as the proof carrier.** A sealed frame
  arrives *after* the client already trusted the channel; a terminating MITM
  invents it freely. The proof must be bound to the pre-key transcript, so it
  lives in the auth exchange. Rejected.
- **Fingerprint pin instead of a public key file.** The `seed-source --fingerprint`
  precedent, but a fingerprint cannot be checked against a *presented* key without
  the key anyway; the pin file is strictly more direct, and the fingerprint stays
  the human/out-of-band form. Rejected as the primary pin, kept as the log form.
- **Identity key feeding `deriveSeed`/binder.** Couples identity to key derivation
  and re-binds the Phase P binder literals for marginal gain; the signature already
  binds identity to this exact transcript and challenge. Rejected for simplicity.

## Non-goals for Phase R

- No certificate chains, CA, ACME, or OCSP; pinning is raw public key.
- No server key rotation protocol or dual-key overlap; rotation = redeploy + restart.
- No client-side TOFU state and no known-hosts file.
- No change to v1 (handshake, sessions, logs) — byte-identical.
- No change to the packet plane, the Phase Q netinfo record, or Phase P rekey/keepalive.
- No pinning of clients by fingerprint (key ring stays public-key based), and no
  hex-fingerprint pin option for `dial`/conf (pin is a public key file).
- No transparency log or nonce-stamped proof — freshness comes from the challenge
  already inside the signed transcript.

## Protocol amendment: the server identity proof (v2 auth exchange)

Wire order after the amendment (`auth.AuthenticateClient`-era numbering):

```
1. C → S  version 0x02, idLen, clientID, mode
2. S → C  kemPublicKey (1568), challenge (32)
3. C → S  kemCiphertext (1568), clientSignature (64)     [over transcript(), unchanged]
4. S → C  serverPublicKey (32), serverSignature (64)     [NEW — after client verification]
5. …      derived-seed tunnel handshake, then sealed planes (unchanged)
```

- `serverSignature = ed25519.Sign(serverPriv, serverTranscript)` where
  `serverTranscript` reuses the `transcript()` field order with domain tag
  `"burrow:auth:v2:server"` (new literal next to `authInfo` in `auth/auth.go`).
- The server sends step 4 only after `ed25519.Verify` of step 3 succeeded; on
  failure the connection closes as today, and the client's `io.ReadFull` of step 4
  sees EOF.
- Client verification, in order: read 96 bytes; if the clean EOF, error
  `auth: server closed before identity proof` (rejected session or pre-R server);
  if truncated, `auth: server identity proof truncated (got <n> of 96 bytes)`;
  if pinned, presented key must equal the pinned key, else
  `auth: server identity mismatch: pinned <fp>, presented <fp>` (fingerprints in
  the message, never raw keys); signature must verify over `serverTranscript`,
  else `auth: server identity signature invalid`. Any failure: no `Session`, no
  tunnel handshake, connection closed by the caller as usual.
- All errors wrap a new sentinel `ErrServerIdentity` (distinct from `ErrIdentity`,
  which stays the client-side rejection sentinel).
- Freshness: the proof is bound to the challenge (fresh per session from the
  server) and to the ciphertext (client-fresh), so a recorded proof cannot be
  replayed into another session.

### What the proof prevents (and what it does not)

- **Termination MITM (the point):** an attacker with their own ML-KEM keypair can
  still decapsulate and finish the tunnel handshake, but they cannot produce a
  proof under the pinned identity key, so the pinned client fails before any
  session exists.
- **Relay MITM:** unchanged — substituting `kemPublicKey` still breaks the client
  signature binding at the real server (SPEC-N non-goal note stays accurate for
  that attack class).
- **Unpinned clients:** self-consistency only. The log line is the detection
  affordance; the guarantee is for pinned clients and the conf path by rule.
- **Compromised server signing key:** impersonation of that server to pinned
  clients; forward secrecy is untouched (identity key never encrypts or derives).

## Library API

`auth` package (stdlib-only rule unchanged):

- `ServerConfig` gains `ServerPrivateKeySeed []byte` (32 B, required —
  `ErrConfig` if nil/short on the v2 path).
- `ClientConfig` gains `ServerPublicKey []byte` (32 B Ed25519 public key; nil =
  unpinned mode).
- `Session` gains `ServerIdentityFingerprint string` (SHA-384 hex of the presented
  public key) and `ServerIdentityVerified bool` (`true` when the presented key
  equals a configured pin and the signature verified; `false` in unpinned mode).
  `Session` continues to carry no server key material beyond the fingerprint.
- `ServerEstablish` writes the proof after client verification; `ClientEstablish`
  reads and verifies it per the rules above. Both remain fail-closed and
  zeroize as today; the server's private key lives with the caller, not `Session`.
- New exported helper `func IdentityFingerprint(publicKey []byte) string`
  (SHA-384 hex), reused by the CLI and rekey binder tests; `identity-keygen`'s
  inline fingerprint may migrate to it.

## CLI contract

### `burrow server-keygen` (new)

```
burrow server-keygen --out /etc/burrow/server.key [--public-key-file /etc/burrow/server.pub]
```

Mirrors `identity-keygen`: writes the 32-byte seed `0600`, the raw public key
`0644` (default: alongside the seed as `<out>.pub`), refuses to overwrite without
`--force`, and logs `server-key fingerprint=<sha384-hex>` to stderr (never the
seed). Loader reuses the existing identity-seed file reading (size 32, mode-check
as today) and adds a public-key loader (size 32, no mode rule).

### Flags

- `serve --server-key-file PATH` — server identity seed for v2; required when
  `--handshake v2`, rejected on v1 (`serve: --server-key-file requires --handshake v2`
  shape). Validation at flag-parse time, before bind/accept, like `--client-keyfile`.
- `dial --server-key PATH` — pinned server public key; optional on the flag path.
  Set ⇒ verify against pin; unset ⇒ self-consistency + unpinned log. v1 dial
  rejects the flag.
- Daemon startup logs `daemon server-key fingerprint=<hex>` once after load
  (identity, not secret).
- Client session log line (both `dial` and `up`):
  pinned:   `server identity=verified fingerprint=<hex>`
  unpinned: `server identity=unpinned fingerprint=<hex>`
  No raw keys or seeds in any log line.

### Conf keys (extending the SPEC-Q tables)

- `[Server].ServerKey = /etc/burrow/server.pub` — client pin; **required** on the
  conf path (missing ⇒ `conf: <file>:<line>: missing required key ServerKey` from
  the `[Server]` section context; file readability checked at load time like
  `IdentityFile`).
- `[Daemon].ServerKeyFile = /etc/burrow/server.key` — daemon identity seed;
  **required**.
- Both flow into `upClient`/`upServer` and the same establish call sites; `up
  --dry-run` (client shape) verifies the pin file loads and dials without it being
  consulted until proof verification (dry-run reports the same verification result
  it would use live, since it completes the handshake).

## Acceptance criteria

| AC | Criterion | Gap closed | Tests |
|---|---|---|---|
| AC-R1 | `ServerEstablish` requires a server key and writes exactly the 96-byte proof (`serverPK||serverSig`, golden bytes pinned incl. domain tag) after client verification; verification failures close with no proof bytes written | Unauthenticated server | `TestServerIdentityProof` (golden), `TestServerIdentityNoProofOnReject` |
| AC-R2 | `ClientEstablish` verifies the proof before returning a `Session`: bad signature, truncated proof, and EOF-before-proof fail closed with the exact messages, all wrapping `ErrServerIdentity` | Silent MITM termination | `TestServerIdentityVerify` (table), `TestServerIdentityRejectPaths` |
| AC-R3 | Pinned mode compares keys before signatures: a different key with a valid signature fails `server identity mismatch: pinned <fp>, presented <fp>`; equality plus valid signature sets `ServerIdentityVerified` and the fingerprint | Wrong-server-with-good-sig | `TestServerIdentityMismatch` |
| AC-R4 | Unpinned mode verifies self-consistency, sets `ServerIdentityVerified=false`, and produces byte-identical wire traffic to pinned mode | Flag-path compat | `TestServerIdentityUnpinned` (wire diff vs AC-R2 run) |
| AC-R5 | `server-keygen` writes 0600 seed / 0644 pubkey / fingerprint-only log; loaders round-trip; `IdentityFingerprint` matches `identity-keygen`'s existing fingerprint values | Key tooling | `TestServerKeygen`, `TestServerKeyLoad` |
| AC-R6 | `serve --handshake v2` without `--server-key-file` fails before bind; with v1 it is rejected; v1 sessions are byte-unchanged; stdio-mode v2 carries the proof (mode byte bound) | Fail-fast config | `TestServeV2RequiresServerKey`, `TestServerIdentityStdioMode`, existing v1 byte-transparency suites |
| AC-R7 | Conf path: `[Server].ServerKey` and `[Daemon].ServerKeyFile` are required keys (parser table updated); `upClient`/`upServer` pass them to the same establish sites; `up --dry-run` client still completes handshake + reports verification | VPN users get the guarantee | `TestConfServerIdentityKeys`, updated `TestUpDryRunClient`, `TestUpServerLoopback`, `TestUpClientAppliesCommands` |
| AC-R8 | Wire discipline: v2 auth exchange grows by exactly 96 bytes and nothing else changes (record, packet frames, lifecycle binders byte-identical); session and daemon log lines match the pinned forms and leak no key material | Log/wire drift | wire-order spy assertions, `TestServerIdentityLogLines`, `assertNoSeedLeak` reuse |
| AC-R9 | Docs: USAGE identity sections updated (server-keygen, pinning, unpinned caveat, rotation = redeploy+restart, conf examples gain both keys); SPEC-N's client-only-identity non-goal carries a dated supersession note; README + PROJECT-OVERVIEW one-liners | Drift | review |
| AC-R10 | Gate: `gofmt -l .` empty, `go vet ./...` clean, `go test -race -count=1 ./...` green, `make fuzz` exits 0 | — | orchestrator gate |

## Tasks

| Task | Description | AC |
|---|---|---|
| T-R01 | `auth`: domain-tagged `serverTranscript`, `ServerConfig.ServerPrivateKeySeed`, `ClientConfig.ServerPublicKey`, proof write/read + verification rules, `ErrServerIdentity`, `Session` fields, `IdentityFingerprint`; auth-suite tables incl. golden proof bytes | AC-R1–R4 |
| T-R02 | `cmd/burrow/server_keygen.go` + loaders + `IdentityFingerprint` reuse; unit tests | AC-R5 |
| T-R03 | CLI: `--server-key-file`/`--server-key` flags + validation + startup/session log lines; conf keys + parser table; `up.go` and `dialAuth`/accept-path plumbing; update every affected v2 suite (auth wire spies, netinfo loopback, lifecycle binder, up_test) | AC-R6–R8 |
| T-R04 | Docs pass (USAGE, SPEC-N supersession note, README, PROJECT-OVERVIEW, SPEC.md row) + full gate incl. `make fuzz` | AC-R9, AC-R10 |

## Traceability

Status is `verified` when the implementation exists and a PASS row is recorded.

| AC | Tasks | Evidence row | Status |
|---|---|---|---|
| AC-R1 | T-R01 | pending | pending |
| AC-R2 | T-R01 | pending | pending |
| AC-R3 | T-R01 | pending | pending |
| AC-R4 | T-R01 | pending | pending |
| AC-R5 | T-R02 | pending | pending |
| AC-R6 | T-R03 | pending | pending |
| AC-R7 | T-R03 | pending | pending |
| AC-R8 | T-R03 | pending | pending |
| AC-R9 | T-R04 | pending | pending |
| AC-R10 | T-R04 | pending | pending |

## Phase plan

| Lane | Contents | AC | Validation |
|---|---|---|---|
| R0 | T-R01 (`auth` core; everything downstream depends on its exported surface) | AC-R1–R4 | targeted `go test -race ./auth` |
| R1 | T-R02 (keygen + loaders; independent of R0's internals) | AC-R5 | targeted `go test -race ./cmd/burrow` (keygen tests only) |
| R2 | T-R03 (CLI, conf, up plumbing; touches every v2 suite) | AC-R6–R8 | `go test -race ./cmd/burrow` + full suite |
| R3 | T-R04 (docs + final gate) | AC-R9, AC-R10 | full gate incl. `make fuzz` |

R1 runs parallel to R0; R2 starts after both land.

## Test plan

- `auth/auth_test.go` extensions: golden 96-byte proof (fixed server seed, fixed
  transcript inputs → exact bytes); client-verification-failure produces zero proof
  bytes (spy stream); proof tamper matrix (flip signature byte, swap key byte,
  truncations at 1/31/32/95 bytes, EOF at 0); mismatch message format with both
  fingerprints; unpinned-vs-pinned wire equality; domain tag pin: server signature
  must NOT verify under the client tag and vice versa (cross-signature replay test);
  v1 suites untouched.
- New port range helper `phaseRAddr()` (20400–20499), same pattern as `phaseQAddr`.
- `cmd/burrow` e2e: loopback daemon with a server key + pinned client connects and
  logs `identity=verified`; attacker test — a stub server that completes the
  exchange with its own KEM pair and its own (different) identity key: pinned
  client fails closed with mismatch, unpinned client connects and logs
  `identity=unpinned fingerprint=<attacker>`; `serve` without the key fails before
  listening (assert connection refused); conf round-trip for both new keys incl.
  missing-required errors.
- Existing suites updated mechanically for the new mandatory daemon key: auth wire
  spies, `netinfo_test.go` loopback daemon, `lifecycle_test.go` binder sites,
  `up_test.go` flows. Phase P rekey binder literals unchanged — assert that.
- Logs: every new line format-pinned in a test; `assertNoSeedLeak` extended to the
  server seed as well ("no seed leak" covers both identity seeds).

## Risks and open questions

1. **Blast radius on tests.** The mandatory daemon key touches every v2 test that
   builds a `ServerConfig`; mitigation is a shared test helper minting an
   ephemeral server key per suite rather than per-test fixtures.
2. **`up --dry-run` now needs the pin to exist** (handshake completes for real).
   Accepted: dry-run is a preflight *for the real connect*, and a missing pin is
   exactly what preflight should catch.
3. **Two fingerprints in the logs** (ephemeral `ServerKeyFingerprint` from Phase N
   logs and the new identity fingerprint) could confuse operators; the new line is
   worded `server identity=…` to keep them distinct. Revisit wording at docs
   review if it still reads ambiguously.
4. Open (deferred): binding the identity fingerprint into the rekey binder; per
   `## Scope` we keep the Phase P literals stable this phase.

## Per-file notes

- `auth/auth.go`: `serverAuthInfo = "burrow:auth:v2:server"`; `serverTranscript(...)`
  beside `transcript(...)`; proof read/write steps; `ErrServerIdentity`; config
  and `Session` fields; `IdentityFingerprint`.
- `auth/keyring.go`: untouched (client side).
- `cmd/burrow/server_keygen.go`: new, mirrors `identity_keygen.go` structure
  (flags, 0600/0644 writes, `--force`, fingerprint-only log).
- `cmd/burrow/main.go`: two flags + validation (follow `--client-keyfile`/
  `--identity-file` validation sites), daemon fingerprint log after key load,
  session log line in both dial paths, plumbing into `ServerConfig`/
  `ClientConfig` at the establish call sites.
- `cmd/burrow/conf.go`: two required keys added to `serverKeys`/`daemonKeys`
  tables; path check like `IdentityFile`; loaders carry them on the conf structs.
- `cmd/burrow/up.go`: pass pin/keyfile into the flows; dry-run unchanged apart
  from flowing the pin through the real handshake it already runs.
- No changes to `tun`, `packet`, `tunnel`, `daemon`, `seedlayer`, `expand`, `otp`,
  `etsi`, or `netinfo/netconf` code.

## Verification gate

`gofmt -l .` empty; `go vet ./...` clean; `go test -race -count=1 ./...` green
(including v1 byte-transparency suites unchanged); `make fuzz` exits 0; every AC
row in the traceability table carries a PASS evidence line before this spec flips
to `done`.
