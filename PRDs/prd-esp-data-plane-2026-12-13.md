---
type: prd
project: burrow
feature: "Phase AK: kernel-ESP data plane"
status: ruled — owner rulings recorded 2026-12-13; adversarial-review amendment applied 2026-12-13; no code written
author: Daniel Eagy
created: 2026-12-13
last_updated: 2026-12-13
version: "0.2"
approvers: []
tags: ["#prd", "#burrow", "#esp", "#xfrm", "#kernel", "#ike"]
---

# PRD: kernel-ESP data plane (Phase AK)

> **Parent:** the post-quantum program charter (`prd-post-quantum-program-2026-12-09.md`). AK follows AJ.
> Companion spec: `../../burrow-specs/SPEC-AK.md`.
>
> **Byte authority:** `./pq-wire-contract-2026-12-09.md` (frozen). This PRD cites it by section and never
> restates its figures. Where the two disagree, the contract wins. ESP overhead figures are cited to the
> kernel recon (`/tmp/opencode/ak-recon-kernel.md` F7.1), not invented here.
>
> **AC namespaces:** this PRD owns the `AC-AK-n` (hyphenated) namespace. `SPEC-AK.md` owns the `AC-AKn`
> (unhyphenated) track-AC namespace. The two namespaces are deliberately distinct and must not collide;
> §7 carries the mapping table.

## Overview

| Field | Value |
|---|---|
| Problem | Burrow's data plane is a userspace AES-GCM record layer over TCP (`pkg/tunnel/aesgcm.go`, `pkg/packet/frame.go`). The wire contract freezes the control-plane surfaces (§7) and pins data-key derivation (§5). A kernel-ESP swap does not change those surfaces' shape — §5 stays, §6 stays (it totals the auth exchange only, contract:274-287), netinfo/frame/rekey opcodes stay — but it adds a new sealed control-channel keying record and kernel-owned ESP bytes that §7's amendment table has no lane for. The amendment must land first (contract:309) |
| Solution | The v4 handshake (PQ ML-KEM/ML-DSA, optional QKD-mixed session seed) becomes a bespoke IKE: after handshake success, both ends derive ESP SA keys from the per-session seed and install kernel IPsec ESP SAs via netlink XFRM. The kernel carries TUN traffic in RFC 4303/4106 AES-GCM ESP instead of burrow's userspace AES-GCM record layer. Burrow rekey becomes SA reprogramming |
| Users affected | Operators who want a standards-shaped, auditable data plane (`ip xfrm`/tcpdump visibility, kernel crypto). Operators without XFRM-capable kernels are unaffected — AK refuses by name when the capability probe fails |
| Component owner | `pkg/auth` (SA key derivation), new `internal/xfrm` or `pkg/xfrm` (netlink orchestration), `pkg/tunnel` (rekey triggers, control channel), `internal/runner` (daemon handoff, startup reconciliation), `internal/iface` (MTU), `internal/runner/status_server.go` (status fields) |
| New dependencies | `github.com/vishvananda/netlink` (v1.3.1, actively maintained; exposes `XfrmState`, `XfrmPolicy`, `XfrmStateAlgo` with `Aead`, `XfrmStateEncap`, `ESN`, `Replay`, `Selector`, add/del/update/list). Raw netlink is viable but reimplements attribute packing. The library's struct definitions are pinned into the install track's first commit |
| Estimated effort | **Large.** Seven landings ruled (D-AK16): amendment + SA-material types, derivation + KATs, XFRM install + teardown + ownership, rekey happy path, failure matrix, observability + liveness, docs sweep; MTU + anti-replay + crash reconciliation moved to a follow-on phase. Gates inherited per landing |
| Rollback | Reversible: ESP mode is additive and conf-gated. A daemon that never enables the mode behaves byte-identically to today. Rollback = delete burrow-owned objects by selector (DELSA/DELPOLICY by mark/reqid), disable mode, restart. Startup reconciliation enumerates by our mark/reqid range and deletes only ours — never a netns-global flush, which would wipe co-resident strongSwan/CNI and sibling instances |
| Status | Ruled. Every design choice in §6 carries the owner's ruling of 2026-12-13. No code written |

## 1. Problem statement

### 1.1 The data plane is userspace and the wire contract freezes the control plane

Today every payload packet is framed by `packet.Stream` (2-byte BE length prefix, `pkg/packet/frame.go:24`)
and sealed as one DATA frame on `tunnel.Conn` (9-byte header, `opData=0x00`, `pkg/tunnel/conn.go:74`).
AES-GCM engages on all payload traffic: per-direction keys derived from the session seed salted by tunnel
handshake nonces (`pkg/tunnel/datakey_v3.go:65-69`, labels `tunnel:aesgcm:c2s`/`tunnel:aesgcm:s2c` at
`pkg/tunnel/aesgcm.go:26-28`). The wire contract freezes frame format, netinfo record, and rekey opcodes
for the whole program (§7) and pins data-key derivation (§5). A kernel-ESP swap does **not** change those
surfaces' shape: the control plane stays TCP-sealed, the frozen 28B netinfo record stays byte-identical
(`DecodeNetinfo` hard-rejects version≠0x02, `internal/runner/netinfo.go:132-134`), and §5/§6 stay as
written (§6 totals the auth exchange only, contract:274-287). What the swap adds is a new **sealed
control-channel keying record** (SPI + key material travel there, not netinfo) and kernel-owned ESP bytes
that §7's byte authority does not govern. The §7 amendment table has no lane for it — per contract:309,
"Anything wire-affecting outside the row stops and escalates rather than editing anyway."

### 1.2 The compliance motivation, stated honestly including its holes

The primary motivation for kernel-ESP is **compliance and auditability**: a standards-shaped data plane
(RFC 4303 ESP, RFC 4106 AES-GCM) that an auditor can observe with standard tooling — `ip xfrm state/policy`
reveals algo, SPI, lifetimes, replay window, per-SA counters; tcpdump sees ESP packets (outer IP, protocol
50 or UDP 4500, SPI, sequence number in the clear); `/proc/net/xfrm_stat` exposes error counters
(`CONFIG_XFRM_STATISTICS=y`). The auditability pitch is reworded honestly: `ip xfrm state` shows installed
config and counters but **leaks live keys** to root/CAP_NET_ADMIN readers — read via burrow status or a
redacted view instead. Kernel crypto is a different audit surface than burrow's Go AEAD.

**The holes, stated in this PRD itself, not footnoted:**

1. **No kernel FIPS AES-GCM ESP validation claim exists in-tree.** The kernel crypto API restricts
   operations to FIPS-approved algorithms when `fips=1` is set at boot, and AES-GCM is approved for the
   IPsec ESP stack (NIST SP 140-3 IG C.H Scenario 1 b, per kernel recon F2.3). But no FIPS 140 module
   validation covers kernel crypto modules in this repository's posture text. `SECURITY.md:178-180` already
   says "Compliance is a **posture claim, not a certification**"; kernel ESP is outside the `make fips`
   gate entirely (kernel modules are not Go, not pinned by GOFIPS140). "Kernel crypto = FIPS" is reworded
   to vendor-module-scoped and marked unverified. The honest default is posture-claim wording plus
   kernel ESP stated as uncertified, with observed-evidence fields (GETSA read-back algo/keylen/ICV,
   kernel release, `fips_enabled` or absent, lockdown) per PQR-13.

2. **Key material moves into kernel SA state, readable by root/CAP_NET_ADMIN.** `ip xfrm state` as root
   returns key material in AEAD dumps (`copy_to_user_aead`, kernel recon F8.1/F8.2). Only kernel lockdown
   (`LOCKDOWN_XFRM_SECRET`) redacts secrets. Exposure extends to `/proc/kcore`/vmcore, and there is no
   proven kernel-side zeroization. This is a real exposure that burrow's userspace zeroization
   discipline does not cover: kernel-installed keys are readable by any process with CAP_NET_ADMIN.

3. **SAs do not survive reboot.** Kernel state is lost on reboot; traffic blackholes (or flows clear under
   default-allow) until the daemon re-installs (kernel recon F6.1). No automatic "daemon died → flush"
   mechanism exists. Asymmetric reboot — one end reboots while the peer holds stale SAs — drops at the
   peer's IN policy until re-install; named, not silent.

4. **The data plane becomes lossy.** ESP/UDP gives datagram semantics: drops are lost, reordering beyond
   the replay window is rejected, no retransmission (kernel recon F5.5). TCP semantics require ESP-in-TCP
   (RFC 8229, `CONFIG_INET_ESPINTCP`) — **unverified on the dev host** (config not set there; the CI image
   is unprobed). The control channel (auth/rekey/liveness) stays on TCP and keeps reliability; the data
   plane does not.

5. **This host has FIPS mode off.** `/proc/sys/crypto/fips_enabled` does not exist here → FIPS mode off
   (kernel recon header; confirmed by the dev-host probe). Kernel ESP behavior under `fips=1` and under
   kernel lockdown is unproven without those configurations.

6. **Replay-window regression.** With ESN off, the legacy bitmap caps the replay window at 32 packets;
   reordering beyond 32 is rejected. That is a capability regression against a plane with no in-session
   replay check, and it is an accepted trade-off listed here.

7. **NAT/CGNAT, kernel-version variance, and deployment shapes are unproven.** ESP-in-UDP keepalive
   practice (~10–30s against ~5-minute NAT timeouts) is practice, not a standard-fixed number; kernel
   XFRM behavior varies by kernel version and hardware offload; userns deployment adds complexity.

8. **The observer view.** Padded datagram sizes and cleartext ESP sequence numbers expose volume, loss,
   and timing to an on-path observer. SPIs are in the clear: random 32-bit SPIs are proposed (the
   versioned-SPI scheme is dropped — it would expose rekey timing); ownership is carried by reqid/mark
   instead.

### 1.3 The frozen surfaces and their fate under the ESP swap

| Contract clause | Fate under an ESP swap |
|---|---|
| §7 frame format / netinfo record / rekey opcodes | **Unchanged in shape.** Control plane stays TCP-sealed; `opData=0x00` unchanged; the frozen 28B netinfo record stays byte-identical (`internal/runner/netinfo.go:132-134`). SPI + key material travel in a new sealed control-channel keying record, not netinfo |
| §5 data-key derivation ("Unchanged from v3") | **Unamended.** Control-plane keys unchanged; AK adds a parallel third derivation (ESP SA keys from the per-session seed, D-AK17) |
| §6 byte totals | **Unchanged.** §6 totals the auth exchange only (contract:274-287). ESP per-packet overhead is a NEW surface §6 does not govern — pinned in the AK amendment row instead |
| §1 no-negotiation rule | **Preserved.** ESP capability is signaled by the sealed keying record's presence/absence (D-AK15), zero new wire bytes in the flights. An ESP-incapable peer is refused by name, never silently re-run in userspace (that would be a downgrade) |
| §8 population (daemon sessions only) | Extends D-AG3: stdio one-shot path stays v3/userspace; ESP applies to daemon sessions only. Mixed-version interaction: new-client+old-daemon AND old-client+new-daemon both named-refuse, zero reconnect charge |
| §7 amendment procedure | AK is wire-affecting and outside every existing phase row → per contract:309 it "stops and escalates": the owner amends the contract with one row per frozen surface stating its fate + the keying record's shape, before any code lands. Kernel-owned ESP bytes stay OUT of the contract's byte authority |

## 2. Goals and success metrics

### Goals

1. **Bespoke IKE.** The v4 auth flights (contract §3) are unchanged. After handshake success, both ends
   derive ESP SA keys from the per-session seed and install XFRM state + policy per peer via netlink.
2. **Kernel carries TUN traffic.** The packet plane hands off to kernel ESP. Burrow's TCP control channel
   stays for auth/rekey/liveness — the split is explicit: kernel ESP carries TUN traffic only.
3. **Rekey becomes SA reprogramming.** Lossless sequence with peer-sync gating, grace window, local
   hard-expiry timers as primary, softexpiry reconcile, and new failure classes named in the reconnect
   vocabulary (`esp-path-dead`, `sa-expired`).
4. **Observability re-sourced additively under new names.** Kernel counters flow into burrow status as
   new `xfrm_*`/`esp_*` fields; existing `sent/recv/dropped` keep their userspace source, so
   `StatusVersion` stays 2 (field order pinned, additive precedent settled).
5. **Honest documentation.** Compliance claims rewritten to describe ESP; the unproven-without-hardware
   list extended; every claim cites file:line or contract section.

### Success metrics

- A daemon session establishes, installs XFRM state + policy, and the kernel carries TUN traffic in
  RFC 4106 AES-GCM ESP — observable via `ip xfrm state` (algo, SPI, lifetimes, replay window) and
  tcpdump (ESP packets, protocol 50 or UDP 4500). Every kernel AC names its witness host + kernel.
- Lossless rekey witnessed: new SPI installed, peer acked, policy switched, grace window honored, old
  SA deleted after both-ends-switched ack — no packet drop during the transition.
- Startup reconciliation witnessed: after a simulated crash/reboot, the daemon enumerates by its
  mark/reqid range, deletes only its own objects, and re-installs; a pre-seeded foreign SA survives.
- No-cleartext egress: tcpdump across startup/crash/reinstall shows zero cleartext inner packets after
  the first SA install (the ruled mechanism, D-AK12).
- ESP-path liveness: dropping UDP/4500 ends the session with a named class within the dead-timeout —
  not a silent up-state.
- Per-SA counters (bytes/packets/replay-fails) visible in `burrow status` under new `xfrm_*`/`esp_*`
  names.
- Non-ESP sessions are byte-identical to pre-AK behavior (wire-freeze clean without AK fields).

### Non-Goals

- **No userspace ESP framing.** Rejected alternative: framing ESP in userspace would keep the crypto in
  Go and defeat the kernel-offload/auditability goal. Considered and rejected (§4.9).
- **No nesting burrow inside existing IPsec.** Rejected alternative: running burrow's tunnel inside an
  existing IPsec SA would double-encrypt and complicate the keying plane. Considered and rejected (§4.9).
- **No stdio ESP.** Per D-AG3 precedent (contract §8), stdio one-shot peers stay v3/userspace. ESP applies
  to daemon sessions only — pending D-AK3 ruling.
- **No netns-global flush.** `FLUSHPOLICY`/`FLUSHSA` filter only by type/proto and would wipe co-resident
  strongSwan/CNI and sibling burrow instances; deletion is by selector (mark/reqid) only (D-AK11).
- **No kernel FIPS certification claim.** Kernel crypto is outside the GOFIPS140 gate. The honest default
  is posture-claim wording + kernel ESP stated as uncertified (D-AK4).
- **No hardware claims.** Kernel XFRM/ESP behavior on real hardware (offload engines, kernel-version
  variance) is unproven without hardware — stated as unproven at closeout, never silently claimed (D-AK5).
- **No reliability above ESP.** Adding userspace reliability above ESP would defeat the kernel-offload
  goal. The data plane is lossy; the TCP control channel keeps reliability.
- **No change to merged AG–AJ behavior.** Non-ESP sessions stay byte-identical.

## 3. User stories

1. **As an auditor**, I want `ip xfrm state` to show the installed algo, SPI, lifetimes, and replay
   window — so I can verify the data plane is standards-shaped without reading burrow's source. I read
   config and counters through burrow status or a redacted view, because raw `ip xfrm state` leaks live
   keys to root.
2. **As an operator**, I want a lossless rekey: the session does not drop packets during a key rotation,
   and `burrow status` shows the rekey count and per-SA counters under new names.
3. **As an operator whose kernel lacks XFRM**, I want the session refused by name with the reason visible
   in status — not a session that silently downgrades to the userspace record layer.
4. **As an operator after a daemon crash or reboot**, I want stale burrow-owned SAs reconciled at startup
   (deleted by selector, re-installed) — not traffic that blackholes or flows in the clear.
5. **As an operator running multiple instances or co-resident IPsec** (strongSwan, CNI), I want burrow to
   touch only its own objects: a pre-seeded foreign SA survives burrow start/stop, and two concurrent
   instances do not disturb each other.

## 4. Proposed solution

### 4.1 Keying: ESP SA key derivation from the per-session seed

Inputs (D-AK17 proposal): per-session epoch seed (fresh ML-KEM-derived, **not** static) ‖ direction ‖
epoch ‖ SPI. Labels proposed `burrow:esp:v1:key:c2s` / `burrow:esp:v1:key:s2c` (names owner-confirm),
following the existing `tunnel:aesgcm:c2s`/`tunnel:aesgcm:s2c` pattern at `pkg/tunnel/aesgcm.go:26-28`.

Suite **pinned**: AES-256-GCM, ICV = 128-bit (`gcm16`; the kernel default 64 must be overridden —
mutation witness). ESN **off** for AK v1 (owner option: on ⇒ +4B header, 64-bit replay; wrap analysis
owed before ruling). Replay window 4096 with ESN-off legacy window ≤32 — accepted trade-off, listed in
§1.2 hole 6.

Per RFC 4106 the key material is 36 octets total for AES-256-GCM. The **slice order is SETTLED** by the
dev-host probe's kernel-source read (`crypto_rfc4106_setkey`): the XFRM AEAD blob parses the AES key
FIRST and the 4-octet salt LAST — `blob[0:32]` = AES-256 key, `blob[32:36]` = salt (the implicit-IV
half). The full GCM IV on the wire is nonce(4) || explicit IV(8); the salt never travels. The KDF output
order is therefore `key(32) || salt(4)`, and iproute2's input order matches the kernel parse (probe round
2: quoted algo name + 36-byte hex + icv 128 accepted both directions). The two-peer ESP round-trip is
demoted to a **regression witness** — a swapped slice must fail ICV — not a discovery experiment. Salt
uniqueness per SA remains mandatory (RFC 4106 §2/§8.1): a repeated salt across SAs is catastrophic nonce
reuse.

L-contract-9 is cited as the **constraint**, not a permission: seed-only derivation is prohibited; ESP
keys must be salted (`REVIEW-PQ-2026-12-09-R2-CONTRACT.md:336-337`).

SPIs are **random 32-bit** (the versioned-SPI scheme is dropped — it would expose rekey timing to an
observer; ownership is carried by reqid/mark instead. States have no priority mechanism, so the
lossless pattern is: install new SA with new SPI → peer acks → switch OUT policy template → grace window
→ delete old SA after both-ends-switched ack.

**One-way vs transport analysis.** ESP SAs are inherently directional: each end installs an inbound SA
and an outbound SA, so a session has 4 SAs total (2 per end × 2 directions), keyed separately. Tunnel mode
is the deployment shape (kernel recon F1.1: `mode tunnel`), which adds an outer IP header. Transport mode
would protect host-to-host without encapsulation, but burrow's TUN VPN needs tunnel mode to carry inner
IP traffic.

**Cross-session splice defense, re-argued.** The draft's claim was wrong: ESP replay state is per-SA, so
the anti-replay window does not replace nonce-binding. Today's defense is the **nonce-salted key**: data
keys derive from tunnel-handshake nonces salted over a fresh per-session seed
(`pkg/tunnel/datakey_v3.go:65-69`; `SECURITY.md:136-143`, `TestAEADCrossSessionReplay`). The ESP
equivalent is re-argued from the same property: a fresh per-session seed yields fresh per-SA keys, and
each SA carries fresh replay state, so a frame recorded from one session fails authentication in the
next. The old "unique salt per SA replaces nonce-binding" claim is dropped. The
`TestAEADCrossSessionReplay` property has no ESP test equivalent yet and must be re-built.

### 4.2 Rekey becomes SA reprogramming

The ML-KEM round trip sealed under old keys, HMAC-SHA384 proofs, chained-epoch commit (0x02), and the
`enforce_after` rekey gate all assume burrow-owned key rotation. Kernel SA lifetime/expiry is a new
failure class the reconnect vocabulary (`internal/runner/reconnect.go:104`) does not name — the named
classes `esp-path-dead` and `sa-expired` are added (D-AK14).

Lossless rekey sequence (D-AK9 proposal):
1. Install new SA with new random SPI (`XFRM_MSG_NEWSA`).
2. Peer sync: rekey proof under old keys proves possession of new keys; the peer acks its new-SPI install.
   **Outbound switches only after the peer acks**; a timeout means no switch, DELSA the new SPI, keep the
   old, and record the named `rekey-failed` class.
3. Switch OUT policy template to new SPI (`XFRM_MSG_UPDPOLICY`).
4. Grace window: old SA still alive, inbound accepts both SPIs.
5. Delete old SA (`XFRM_MSG_DELSA`) only after the both-ends-switched ack, with a local timer backstop.

Local hard-expiry timers are **primary**; `XFRM_MSG_EXPIRE` multicast is a hint, and a GETSA reconcile
covers missed multicast messages (softexpiry reconcile-timer AC). Lifetimes are set so hard expiry >
rekey + grace + margin, and `ValidateSALifetimes` refuses a conf violating that invariant. Acquire
storms: `XFRM_MSG_ACQUIRE` is rate-limited and the failure class named. SPI rollover is flip-flopped,
and `EEXIST` is never treated as success. DELSA erases per-SA kernel stats, so the daemon keeps
cumulative per-session counters plus `/proc/net/xfrm_stat` deltas.

NAT-T keepalive owner: userspace sends empty UDP/4500 payloads (or a raw attribute) — the netlink library
has no keepalive attribute. Keepalive reception is never used for liveness detection (kernel recon
F5.1).

### 4.3 ESP-in-UDP NAT traversal, the control-channel split, and ESP-path liveness

ESP-in-UDP (RFC 3948, port 4500) is mandatory behind NAT: raw protocol 50 is not NAT-safe (kernel recon
F5.2). A 4-byte all-zero Non-ESP Marker distinguishes IKE from ESP payloads. NAT-keepalive = empty UDP
payload; reception of keepalives MUST NOT be used for liveness detection (kernel recon F5.1). Common
practice (strongSwan): send keepalives every ~10–30s to beat typical ~5-minute NAT/CGNAT UDP timeouts
(kernel recon F5.3 — practice, not a standard-fixed number).

**The control-channel split is explicit:** kernel ESP carries TUN traffic only. Burrow's TCP control
channel stays for auth/rekey/liveness (ping/pong, rekey opcodes, EOF). The two planes are separate: TCP
for control, ESP/UDP for data. This split is stated in the docs and asserted in tests.

**ESP-path liveness (D-AK14):** TCP control-channel liveness says **nothing** about the ESP path — TCP
ping/pong is blind to UDP/4500. An in-band data-plane probe is added (inner-address echo or a per-SA
byte-progress watchdog against TUN counters). New named session end classes: `esp-path-dead` and
`sa-expired`. AC: dropping UDP/4500 (tc) ends the session with a named class within the dead-timeout,
not a silent up-state.

### 4.4 MTU budget rewrite

Today's client maxMTU = `tunnel.MaxFrame − c.Overhead() − 2` (`internal/iface/upclient.go:910-913`) is
aesgcm-specific (28-byte overhead: nonce 12 + tag 16, `pkg/tunnel/aesgcm.go:31-33`). The ESP formula
(D-AK18 proposal): **outer path MTU − (8B ESP header + 16B ICV + pad/ECSA worst-case + outer IP header +
(UDP 8B + 8B marker/4500 when encap) + ESN 4B if on)**. One tuple is pinned per deployment shape. The
budget is static and recomputed on outer-link-MTU change events. Oversize-DF drops are observable via a
named counter. Worst-case overhead figures are cited to kernel recon F7.1 (~52B for IPv4 tunnel +
ESP-in-UDP + GCM-128 plus padding), not invented here.

The daemon must keep the inner TUN MTU truthful: if an encapsulated packet exceeds MTU and DF is set, it
is dropped with `XfrmOutStateModeError` (kernel recon F7.2). Today's no-fragmentation rule
(`pkg/packet/frame.go:36` `ErrTooLarge`) vs kernel PMTU/fragmentation behavior changes the drop semantics
and the device-MTU floors (`conf.ValidateDeviceMTU`).

### 4.5 Anti-replay window sizing and ESN

The kernel enforces anti-replay via a sliding window. Legacy bitmap is a single `__u32` → max legacy
replay window = 32 packets. ESN (64-bit seq) bitmap max = 4096 (kernel recon F5.4). iproute2 default
`replay_window = 0` disables anti-replay — the daemon MUST set an explicit window; do not rely on a
default (kernel recon F5.4/F10.1). RFC 4308 §3.2.2 recommends window ≥ 32 for lossy links. Proposal
(D-AK17): ESN off for AK v1, legacy window ≤32 accepted as the trade-off (§1.2 hole 6); ESN on is an
owner option pending wrap analysis. The replay witness is **behavioral** (a replayed packet is actually
dropped), not a config assertion.

### 4.6 Observability re-sourcing under new names

Status `Sent/Recv/Dropped` come from packet `Stream.Stats` (`pkg/packet/frame.go:86`) and tunnel
per-direction frame counters (`pkg/tunnel/conn.go:~290`). Kernel ESP stats are a different source, and
the status schema's field order is a pinned contract (`internal/runner/status_server.go:146-148`; the
version rule at `:39-47`: a new version is required only when a field changes meaning or is removed).

Kernel counters flow into burrow status under **new names** (`xfrm_*`, `esp_*`): per-SA bytes/packets/
replay-fails (via GETSA / XFRMA_STATS), per-state error counters (`/proc/net/xfrm_stat`,
`CONFIG_XFRM_STATISTICS=y`). Existing fields keep their userspace source, so `StatusVersion` stays 2. If
any existing field's source moves, the version goes to 3 — stated, not assumed. A re-key storm shows up
as rising `XfrmOutNoStates`/`XfrmInStateSeqError` and per-SA `failed` counters (kernel recon F6.3).
Plane-death detection (`pkg/packet/server.go:48-56` `OnPlaneDeath`) has no kernel equivalent; the
kernel-axis lane observes XFRM state instead, and the in-band ESP-path probe covers the data plane.

### 4.7 Key material in-kernel: what flush/zeroization does and does not prove

Burrow's zeroization discipline covers salt/seed/root/keys in tunnel and auth (`pkg/tunnel/aesgcm.go:158,207`;
`pkg/tunnel/conn.go:499`; `pkg/tunnel/datakey_v3.go:67,137,145`; `pkg/auth/auth.go:537,718`). Kernel SA
state would hold key material outside this discipline. What flush/zeroization does prove: burrow's
userspace buffers are erased. What it does not prove: kernel SA state is erased, or that kernel-installed
keys are unreadable. `ip xfrm state` as root returns key material in AEAD dumps; only kernel lockdown
(`LOCKDOWN_XFRM_SECRET`) redacts secrets (kernel recon F8.1/F8.2). Exposure extends to `/proc/kcore` and
vmcore, and no kernel-side zeroization is proven. The honest claim is "key material is
kernel-resident and readable only by CAP_NET_ADMIN processes, optionally redacted under kernel lockdown"
(kernel recon F8.4); audit reads go through burrow status or a redacted view. "Privilege posture
unchanged" is narrowed to **capabilities**: XFRM netlink requires CAP_NET_ADMIN in the owning netns, and
the daemon already needs root for TUN (`/dev/net/tun`).

### 4.8 Wire-contract alignment

The contract amendment lands first in the AK lane, before any code. Per §1.3: §5 stays unamended (AK adds
a parallel third derivation); §6 stays unchanged (it totals the auth exchange only, contract:274-287 —
ESP per-packet overhead is pinned in the AK row instead); §7 frozen surfaces keep their shape (frame
format, netinfo record, rekey opcodes, `opData=0x00` all unchanged). The amendment is one row per
§7-frozen surface stating its fate, plus the new sealed keying record's shape; kernel-owned ESP bytes
stay outside the contract's byte authority. Zero new wire bytes ride the auth flights: ESP capability is
signaled by the sealed keying record's presence/absence (D-AK15), and mixed-version interactions
(new-client+old-daemon, old-client+new-daemon) both named-refuse with zero reconnect charge (§8). §1
no-negotiation rule is preserved. §8 population extends D-AG3 (daemon-only).

### 4.9 Alternatives considered

| Alternative | Why not |
|---|---|
| Userspace ESP framing | Keeps crypto in Go, defeats the kernel-offload/auditability goal. The whole point is that the kernel carries TUN traffic in standards-shaped ESP, observable via `ip xfrm`/tcpdump |
| Nesting burrow inside existing IPsec | Double-encrypts and complicates the keying plane. Burrow's v4 handshake is the keying plane; nesting would require a second IKE and two SA sets |
| ESP-in-TCP (RFC 8229) for reliability | `CONFIG_INET_ESPINTCP` is unverified on the dev host (config not set there). Requiring a kernel with ESPINTCP narrows deployment; userspace reliability above ESP defeats the offload goal |
| Silent fallback to userspace record layer when XFRM unavailable | A silent downgrade is exactly the failure §1's no-negotiation rule exists to end. Any fallback must be named, not silent (D-AK2) |
| Netns-global flush at startup/rollback (`FLUSHPOLICY`/`FLUSHSA`) | Those messages filter only by type/proto and would wipe co-resident strongSwan/CNI and sibling burrow instances; the contrib unit is a template, so multi-instance is the shipped shape. Deletion by selector (mark/reqid) only (D-AK11) |
| Versioned SPI scheme (`0x0000xxxx`/`0x0001xxxx`) | Exposes rekey timing to an on-path observer; random 32-bit SPIs with ownership by reqid/mark instead |
| Kernel FIPS certification claim | No FIPS 140 module validation covers kernel crypto modules in-tree. The honest default is posture-claim wording + kernel ESP stated as uncertified (D-AK4) |

## 5. Technical considerations

### Architecture impact

- `pkg/auth`: ESP SA key derivation from the per-session seed (domain-separated labels, salted per
  L-contract-9 as constraint).
- New `internal/xfrm` or `pkg/xfrm`: netlink orchestration via `github.com/vishvananda/netlink` — NEWSA,
  NEWPOLICY, UPDSA, UPDPOLICY, DELSA, DELPOLICY by selector, multicast subscription for EXPIRE/ACQUIRE.
  No netns-global flush.
- `pkg/tunnel`: rekey triggers ride the SA reprogramming clock; control channel stays on TCP; the sealed
  keying record rides the control channel.
- `internal/runner`: daemon handoff (packet plane → kernel ESP), startup reconciliation by mark/reqid,
  session-end teardown, plane-death re-sourcing.
- `internal/iface`: MTU budget rewrite (ESP formula replaces aesgcm.Overhead + 2).
- `internal/runner/status_server.go`: additive status fields under new `xfrm_*`/`esp_*` names.

### Dependencies

- Predecessors: AG-prepare, AG-activate, AH, AI, AJ all merged. AK follows AJ.
- The contract amendment lands first in the lane, before any code.
- `github.com/vishvananda/netlink` v1.3.1 (actively maintained; exposes XFRM state/policy/encap/ESN/
  replay/selector). Struct definitions pinned into the install track's first commit.
- D-AK13 (attach mode) must be ruled before the install track begins — it determines install shape.

### Technical risks

| Risk | Mitigation |
|---|---|
| Kernel XFRM behavior on real hardware is unproven | Stated as unproven at closeout (§2 Non-Goals); kernel-axis test lane observes XFRM state without relying on burrow's counters; every kernel AC names its witness host + kernel |
| Cleartext egress under default-allow | Ruled mechanism (D-AK12): xfrm interface, or outbound policy installed atomically with the first SA with a defined startup window named in docs; tcpdump AC across startup/crash/reinstall shows zero cleartext inner packets after first SA |
| Startup flush wipes co-resident IKE/CNI and sibling instances | Delete-by-selector only (D-AK11); startup reconciliation enumerates by our mark/reqid range; foreign SA survives witnessed |
| Wire-field addition breaks wire-freeze | AK fields land with a `JUSTIFIED` entry in the same landing; non-ESP sessions stay byte-identical and are frozen-tested; the real data-plane freeze is `pkg/tunnel/testdata/goldens` + the header-layout golden pins (`TestGoldenFullFrameLocksLayout`, `pkg/tunnel/ab_lane_test.go:460`) — the pkg/auth goldens are wire goldens, not data-plane goldens |
| Key material readable by root/CAP_NET_ADMIN | Acknowledged in audit posture; audit reads via burrow status/redacted; optionally enable kernel lockdown (`LOCKDOWN_XFRM_SECRET`) to redact |
| Stale SAs after crash/reboot | Startup reconciliation by selector + re-install; witnessed; asymmetric reboot named, not silent |
| Data plane is lossy | TCP control channel keeps reliability; ESP/UDP datagram semantics accepted for data |
| TCP liveness blind to the ESP path | In-band data-plane probe; named end classes `esp-path-dead`/`sa-expired`; tc-drop AC |
| Rekey storm / acquire storm | Daemon subscribes to EXPIRE/ACQUIRE multicast, rate-limits installs, names the failure class; local timers primary + GETSA reconcile |
| Mixed-version peers | Both directions named-refuse, zero reconnect charge (§8); test-matrix'd |

## 6. Decisions

Every decision below is **RULED — owner ruling of 2026-12-13**: all rows ratified as proposed, with the branch points ruled explicitly in their rows (D-AK12/D-AK13 xfrm interface; D-AK15 sealed-channel keying record; D-AK16 split into AK + follow-on phase; D-AK17 ESN off, replay window 32, KDF labels confirmed). D-AK8 is
superseded by D-AK17 and D-AK18 (folded in; the row is removed, no contradictory leftover).

| ID | Question | Recommendation | Status | Rationale |
|---|---|---|---|---|
| D-AK1 | Who rules the §7 amendment for a kernel-ESP data plane, and is it shown with byte deltas? | Owner rules; amendment lands as one row per §7-frozen surface stating its fate (most: unchanged) + the new sealed keying record's shape, before any code; ESP per-packet overhead pinned in the AK row; kernel-owned bytes stay outside byte authority | RULED — owner ruling 2026-12-13 | §7 freezes frame format/netinfo/rekey opcodes for the whole program; anything wire-affecting outside a phase row "stops and escalates rather than editing anyway" (contract:309) |
| D-AK2 | Does contract §1's "no negotiation, refuse by name" rule extend to ESP? | Yes — capability probed by a scratch NEWSA/GETSA/DELSA round-trip under CAP_NET_ADMIN (not `/proc/config.gz`); refusal text ≤32 ASCII golden-pinned, propose `burrow: ESP unavailable`, owner confirms; refusals counted in NEW `esp_refusals`/`esp_install_failures` fields, NOT the pre-auth refusals counter; no fallback to the userspace record layer unless the owner explicitly rules one, and any such fallback must be named, not silent | RULED — owner ruling 2026-12-13 | §1 no-negotiation rule; `USAGE.md:246` "a v4 client never downgrades"; config-based refusal triggers false-refuse in containers — probe instead; refusal counters must not inflate the pre-auth counter |
| D-AK3 | Does D-AG3 extend — ESP for daemon sessions only, stdio stays v3 userspace? | Yes, ESP for daemon sessions only; stdio stays userspace | RULED — owner ruling 2026-12-13 | D-AG3 precedent (contract §8: v4 flights apply to daemon sessions only; stdio one-shot keeps v3); moving stdio to ESP would relocate its data-key derivation and invalidate stdio goldens for no authentication gain |
| D-AK4 | Does the owner assert a kernel-module validation claim, or keep posture-claim wording and state kernel ESP as uncertified? | Keep posture-claim wording; kernel ESP stated as uncertified; evidence = scratch SA install + GETSA read-back + `fips_enabled` or absent; compliance_profile becomes OBSERVED-evidence fields (GETSA algo/keylen/ICV, kernel release, fips_enabled or absent, lockdown) per PQR-13; "kernel crypto = FIPS" reworded vendor-module-scoped, marked unverified | RULED — owner ruling 2026-12-13 | Kernel crypto is outside the GOFIPS140 gate (`SECURITY.md:178-180` "posture claim, not a certification"); no FIPS 140 validation exists in-tree for kernel AES-GCM ESP; `make fips` no longer witnesses the daemon data path |
| D-AK5 | Add kernel XFRM behavior to the AJ-style unproven-without-hardware list? | Yes — add: kernel XFRM/ESP behavior on real hardware (offload engines), kernel-version variance, ESP-in-kernel vs ESP-in-userspace differences, NAT/CGNAT behavior, `fips=1` kernel behavior, lockdown behavior; stated as unproven at closeout, never silently claimed | RULED — owner ruling 2026-12-13 | SPEC-AJ precedent (`SPEC-AJ.md:112-114`, unproven list carried verbatim); hardware/environment-dependent claims are exactly the class that must be stated as unproven |
| D-AK6 | AK (or a split) inherits standing gates; does the owner require a kernel-axis test lane? | Standing gates inherited per landing, plus a kernel-axis XFRM-observation test lane analogous to the rooted wave (`BURROW_REQUIRE_ROOT=1` style: fail instead of skip when XFRM unavailable); every kernel AC names its witness host + kernel; the CI runner gets a modprobe/preflight probe step | RULED — owner ruling 2026-12-13 | Standing gates from SPEC.md ~173–175; a kernel-axis lane makes the ESP plane observable without relying on burrow's own counters; the CI image is a different kernel from the dev host — facts must be host-named, not assumed |
| D-AK7 | Who approves the rewritten threat-model text? | Owner approves; SECURITY.md/README.md/USAGE.md AEAD claims rewritten to describe ESP, with the AJ doc-sweep rule (every claim cites file:line or contract section, quoted strings byte-match emitters, stale claims fixed); term-grep list expanded (AES-256-GCM/every byte/fail closed/tampered/EOF/zeroiz/negotiat/splice/fips/drop) over SECURITY.md:54-57,91-96,123-125,151-157; USAGE.md:116,389,1003,1033,1314,1402; README.md:37,42-43,117-123 (each verified to still land); disposition of the 7 compliance-profile goldens gets a docs-sweep item | RULED — owner ruling 2026-12-13 | `REVIEW-DOCS-2026-12-09.md` precedent; AC-AJ6's 30 claim-to-evidence rows; the original rewrite list was incomplete |
| D-AK9 | Lossless rekey sequence, softexpiry handling vs acquire storms, crash/reboot reconciliation | Lossless rekey = install new SA (new random SPI) → peer sync (outbound switches only after peer acks; timeout ⇒ no switch, DELSA new SPI, keep old, named `rekey-failed`) → switch OUT policy tmpl → grace window → delete old SA only after both-ends-switched ack + local timer backstop; local hard-expiry timers PRIMARY with EXPIRE multicast as hint + GETSA reconcile; lifetimes set so hard > rekey+grace+margin, `ValidateSALifetimes` refuses violating conf; acquire storms rate-limited and named; SPI rollover flip-flopped, `EEXIST` never treated as success; DELSA stats-loss mitigated by daemon-side cumulative per-session counters + `/proc/net/xfrm_stat` deltas; crash/reboot: startup reconciliation by mark/reqid (delete only ours) + re-install | RULED — owner ruling 2026-12-13 | Kernel recon F3.1–F3.4, F6.1–F6.3; states have no priority; hard expiry = silent delete + drops; EXPIRE multicast is lossy; no abort path existed for failed peer sync; grace-window race on both ends |
| D-AK10 | ESP-in-UDP NAT traversal, control-channel split, observability re-sourcing, key material in-kernel, cross-session splice defense | ESP-in-UDP port 4500 mandatory behind NAT; burrow's TCP control channel stays for auth/rekey/liveness — kernel ESP carries TUN traffic only (explicit split); observability re-sourced under new `xfrm_*`/`esp_*` names into status (existing fields keep userspace source ⇒ `StatusVersion` stays 2; version 3 if any existing field's source moves — stated); key material lives in kernel SA state outside the zeroization discipline, readable by CAP_NET_ADMIN/root, exposure extends to /proc/kcore/vmcore with no proven kernel-side zeroization; cross-session splice defense re-argued from the fresh per-session seed + per-SA key + fresh per-SA replay state (the old "unique salt" claim is dropped — replay state is per-SA) | RULED — owner ruling 2026-12-13 | Kernel recon F5.1–F5.5, F8.1–F8.4, F10.2; `SECURITY.md:136-143` cross-session splice; `pkg/tunnel/datakey_v3.go:65-69` nonce-salted key is today's defense |
| D-AK11 | Are XFRM objects burrow-owned, and is deletion by selector? | Yes — every SA/policy gets a unique reqid (+ mark) from a per-instance range; ALL deletion by selector (DELSA/DELPOLICY by mark/reqid), never netns `FLUSHPOLICY`/`FLUSHSA` at startup or rollback; startup reconciliation = enumerate by our mark/reqid range, delete only ours. AC: pre-seeded foreign SA survives burrow start/stop; two concurrent instances don't disturb each other; kill -9 daemon + N reconnects ⇒ zero burrow-owned objects left | RULED — owner ruling 2026-12-13 | Startup flush + rollback are netns-GLOBAL and would wipe co-resident strongSwan/CNI and sibling instances; the contrib unit is a template so multi-instance is the shipped shape; foreign FLUSH silently kills burrow too |
| D-AK12 | What mechanism guarantees no-cleartext egress? | RULED: option (a) — the xfrm interface (D-AK13 ruled xfrmi), so no cleartext egress holds by construction; option (c) named startup window and option (b) machine-wide `ip xfrm policy setdefault block` are not used. AC: tcpdump across startup/crash/reinstall shows zero cleartext inner packets after first SA | RULED — owner ruling 2026-12-13 | Under default-allow policy mode, unmatched inner packets leave IN CLEAR; startup delete-policies-first opens a window; the draft's no-cleartext promise contradicted that |
| D-AK13 | Data-plane attach mode: policy-mode on TUN-adjacent selectors vs xfrm interface (IF_ID)? | RULED: xfrm interface (IF_ID). Inner traffic rides an xfrm interface bound to the outer device; install shape, per-peer counters, and spoof/source attribution follow the IF_ID binding; policy-mode on TUN-adjacent selectors is not used. xfrmi binds inner packets to the carrying interface (restores per-peer counters via `ip -s link`, addresses spoof/source-binding attribution); policy-mode keeps the current device model but inbound cannot bind inner src to peer (spoof defense moves to per-peer IN/FWD policy selectors on assigned /32\|/128). The data-path diagram carries an UNVERIFIED-until-install-witness note either way: XFRM hooks BEFORE routing on egress and after decap on ingress — stated honestly, no recon finding behind it yet | RULED — owner ruling 2026-12-13 | Neither path has a burrow witness yet; the attach mode decides the install shape, counters, and spoof attribution |
| D-AK14 | How is the ESP path kept alive, given TCP liveness is blind to it? | Add an in-band data-plane probe (inner-address echo or per-SA byte-progress watchdog vs TUN counters); new named session end classes `esp-path-dead` and `sa-expired` in the reconnect vocabulary. AC: tc-drop UDP/4500 ⇒ named end within dead-timeout, not silent up-state | RULED — owner ruling 2026-12-13 | TCP ping/pong says nothing about UDP/4500; dead-ESP-path detection was assumed, not designed |
| D-AK15 | How is ESP capability signaled on the wire? | RULED — (b) fail-closed inference rule: client conf `esp=true` requires an ESP key-confirm record inside the sealed control channel; absence = named refusal, zero new wire bytes. Option (a), a §1 suite_flags demand/echo bit, is not adopted — it would be a REAL wire amendment (bit 5 is reserved-MUST-ZERO, contract:46-53 — old firmaments reject it, so old-daemon+new-client interaction must be stated). Both ends test-matrix'd: new-client+old-daemon AND old-client+new-daemon both named-refuse | RULED — owner ruling 2026-12-13 | "No wire bytes change" + "no negotiation" + "mixed-version named" cannot all hold without a signal; the sealed-channel keying record keeps §3 flight bytes frozen |
| D-AK16 | Track decomposition and landing order? | RULED — split: AK ships amendment + SA-material types → derivation + KATs → XFRM install + teardown + ownership → rekey happy path → failure matrix → observability + liveness → docs sweep; MTU + anti-replay + crash reconciliation move to a follow-on phase (proposed letter AL, roster confirms at open). Gates inherited per landing | RULED — owner ruling 2026-12-13 | A single phase under-decomposed this work (AJ landed in 7; the CI surface is 22 steps ×2 jobs); the MTU/anti-replay/crash work is a multi-week systems project on its own |
| D-AK17 | Key schedule: inputs, labels, suite params, replay window, slice order? | Inputs = per-session epoch seed (fresh ML-KEM-derived, NOT static) ‖ direction ‖ epoch ‖ SPI; labels RULED `burrow:esp:v1:key:c2s` / `s2c`; suite PINNED: AES-256-GCM, ICV=128-bit (`gcm16`; kernel default 64 must be overridden — mutation witness); RULED: ESN OFF for v1 with legacy replay window 32; ESN on (+4B header, 64-bit replay, wrap analysis owed) is a ruled fast-follow only if real deployments show reorder drops; the window-32 reorder-tolerance regression is listed in §1.2; rfc4106 key‖salt slice order = **SETTLED** per kernel source (`crypto_rfc4106_setkey` parses AES key first, 4-octet salt last: `blob[0:32]`=key, `blob[32:36]`=salt; GCM IV = nonce(4)‖explicit IV(8) on wire, salt never travels) — KDF output order `key(32)‖salt(4)`; two-peer round-trip demoted to regression witness (swapped slice must fail ICV); splice-defense re-argued from fresh per-session seed + per-SA key/fresh replay state (drop the old "unique salt" claim); L-contract-9 cited as the CONSTRAINT (seed-only derivation prohibited; ESP keys must be salted — `REVIEW-PQ-2026-12-09-R2-CONTRACT.md:336-337`), not a permission | RULED — owner ruling 2026-12-13 | An AC that freezes goldens while labels are pending owner is unfalsifiable; suite params were unbound (key size inconsistent 128-vs-256; CNSA claim needs 256; ICV/ESN/encap open); the slice order was self-contradictory in recon (F2.1 vs F2.2) and is now settled from kernel source by the dev-host probe |
| D-AK18 | MTU formula? | Outer path MTU − (8B ESP header + 16B ICV + pad/ECSA worst-case + outer IP + (UDP 8B + 8B marker/4500 when encap) + ESN 4B if on); pin one tuple per deployment shape; static budget + recompute on outer-link-MTU change events; oversize-DF drop counter observable | RULED — owner ruling 2026-12-13 | The draft budget excluded ESN/encap/marker bytes and contradicted itself on who owns PMTU; the kernel computes effective tunnel MTU and drops oversize-DF packets (`XfrmOutStateModeError`, kernel recon F7.2) |

## 7. Acceptance criteria

Namespace note: `AC-AK-n` (this PRD). `SPEC-AK.md` owns `AC-AKn` (no hyphen). Mapping table below; the
namespaces are deliberately distinct and no ID appears in both.

| AC | Criterion | Verification |
|---|---|---|
| AC-AK-1 | The contract amendment lands before any code: one row per §7-frozen surface stating its fate + the sealed keying record's shape; §5 unamended (parallel third derivation); §6 unchanged (auth-exchange totals, contract:274-287); ESP overhead pinned in the AK row | Amendment diff against the contract tip; fate rows cite contract sections, never restate figures |
| AC-AK-2 | A daemon session establishes, installs XFRM state + policy, and the kernel carries TUN traffic in RFC 4106 AES-GCM ESP — observable via `ip xfrm state` (algo, SPI, lifetimes, replay window) and tcpdump; every kernel AC names its witness host + kernel | Kernel-axis test lane: `ip xfrm state` output asserted; tcpdump capture asserted; mutation: wrong algo → red |
| AC-AK-3 | A build that cannot do ESP refuses by name — capability probed by a scratch NEWSA/GETSA/DELSA round-trip under CAP_NET_ADMIN; refusal text ≤32 ASCII golden-pinned (`burrow: ESP unavailable` proposed); counted in new `esp_refusals`/`esp_install_failures` fields, not the pre-auth counter; no silent downgrade | Refusal-by-name test; refusal-text golden; mutation: silent fallback → red |
| AC-AK-4 | Lossless rekey witnessed: new SPI installed, peer acked, policy switched, grace window honored, old SA deleted after both-ends-switched ack — no packet drop during the transition; failed peer sync ⇒ named `rekey-failed`, no switch | Rekey sequence test with packet-count assertion across the transition; mutation: skip grace window → red; mutation: skip peer-sync gating → red |
| AC-AK-5 | Startup reconciliation witnessed: after a simulated crash/reboot, the daemon enumerates by its mark/reqid range, deletes only its own objects, and re-installs; a pre-seeded foreign SA survives; asymmetric reboot (one end reboots, peer holds stale SAs) is named, not silent | Startup-reconciliation test; foreign-SA-survives assertion; asymmetric-reboot scenario |
| AC-AK-6 | Per-SA counters (bytes/packets/replay-fails) visible in `burrow status` under new `xfrm_*`/`esp_*` names; existing `sent/recv/dropped` keep userspace source ⇒ `StatusVersion` stays 2; field order pinned | Status-socket test; additive-field assertion; mutation: version bump without meaning change → red |
| AC-AK-7 | The control-channel split is explicit and asserted: kernel ESP carries TUN traffic only; burrow's TCP control channel stays for auth/rekey/liveness. Mixed-version interaction: new-client+old-daemon AND old-client+new-daemon both named-refuse, zero reconnect charge (§8) | Split assertion test; mixed-version test matrix both directions; mutation: control traffic on ESP → red |
| AC-AK-8 | MTU budget rewritten per the D-AK18 formula; one tuple pinned per deployment shape; recomputed on outer-link-MTU change events; oversize-DF drop counter observable; device-MTU floors honored | MTU budget test; mutation: aesgcm overhead still used → red |
| AC-AK-9 | Explicit replay window set (never rely on iproute2 default 0); the witness is behavioral — a replayed packet is actually dropped, not a config assertion | Replay behavior test; mutation: default 0 → red |
| AC-AK-10 | Non-ESP sessions are byte-identical to pre-AK behavior; wire-freeze clean without AK fields; the real data-plane freeze is `pkg/tunnel/testdata/goldens` + the header-layout golden pins (`TestGoldenFullFrameLocksLayout`, `pkg/tunnel/ab_lane_test.go:460`) — pkg/auth goldens are wire goldens, not data-plane goldens | Wire-freeze clean run; byte-golden comparison against the pre-AK tip |
| AC-AK-11 | Docs truth: SECURITY.md/README.md/USAGE.md describe ESP accurately, cite the contract rather than restating figures, state the unproven-without-hardware list, never claim kernel FIPS certification; expanded term-grep list applied; disposition of the 7 compliance-profile goldens recorded | Doc-truth sweep plus the citation gate; observed-evidence fields documented |
| AC-AK-12 | Program gate green at the AK landing, commands copied verbatim from ci.yml at the gate commit, including `make fips`, `make fuzz` (re-counted at gate commit), the rooted wave, and the kernel-axis lane with a CI modprobe/preflight probe step | `SPEC-AK.md` gate AC |
| AC-AK-13 | Burrow-owned XFRM objects: every SA/policy carries a unique reqid (+ mark) from the per-instance range; all deletion by selector; pre-seeded foreign SA survives burrow start/stop; two concurrent instances don't disturb each other; kill -9 daemon + N reconnects ⇒ zero burrow-owned objects left | Ownership test; foreign-SA-survives assertion; kill -9 + reconnect teardown assertion |
| AC-AK-14 | Spoof/isolation: client A sending traffic attributed to client B is kernel-dropped and counted in a named counter; per-peer IN/FWD selectors on assigned /32\|/128 bind inner source | Spoof test: A-sends-as-B ⇒ kernel-dropped + named counter |
| AC-AK-15 | Softexpiry reconcile-timer: a missed EXPIRE multicast is reconciled by the local timer + GETSA; no silent hard-expiry blackhole | Missed-multicast injection test; reconcile-timer assertion |
| AC-AK-16 | Unauthenticated UDP/4500 ingress: packets that fail authentication are dropped without parsing; a fuzz target covers the ingress path | Ingress drop test; fuzz target green |

### AC mapping table (PRD → SPEC)

| PRD (hyphenated) | SPEC (unhyphenated) |
|---|---|
| AC-AK-1 | AC-AK1 |
| AC-AK-2 | AC-AK2 |
| AC-AK-3 | AC-AK2 |
| AC-AK-4 | AC-AK3 |
| AC-AK-5 | AC-AK2, AC-AK4 |
| AC-AK-6 | AC-AK4 |
| AC-AK-7 | AC-AK4 |
| AC-AK-8 | AC-AK4 |
| AC-AK-9 | AC-AK4 |
| AC-AK-10 | AC-AK1 |
| AC-AK-11 | AC-AK5 |
| AC-AK-12 | AC-AK6 |
| AC-AK-13 | AC-AK2 |
| AC-AK-14 | AC-AK2 |
| AC-AK-15 | AC-AK3 |
| AC-AK-16 | AC-AK2 |

## 8. Dependencies and ordering

1. **Predecessors must be merged.** Charter §3: "No phase starts while its predecessor is unmerged."
   Order: AG-prepare → AG-activate → AH → AI → AJ → **AK**. As of this writing, AJ is merged (2026-12-13);
   AK follows.
2. **The contract amendment lands first in the lane.** §4.8: the amendment (fate rows + keying-record
   shape) is recorded in the contract's changelog in the same lane, before any code.
3. **D-AK13 (attach mode) must be ruled before the install track begins** — it determines install shape.
4. **AJ's merged behavior is a dependency, not a blocker.** AK reuses the v4 auth flights and the session
   seed derivation; if AJ landed differently than its PRD says, AK follows the merged code, not the PRD.

## 9. References

* `./pq-wire-contract-2026-12-09.md` — the frozen wire and derivation contract; §1 (suite registry,
  no-negotiation rule; bit 5 reserved-MUST-ZERO at :46-53), §3 (flights), §5 (derivation shape, data keys
  "Unchanged from v3"), §6 (byte totals — auth exchange only, :274-287), §7 (frozen surfaces, amendment
  procedure; escalation sentence at :309), §8 (population D-AG3, refusal signalling). Cited by section;
  never restated.
* `/tmp/opencode/ak-recon-burrow.md` — coupling map with file:line + Top-10 friction points.
* `/tmp/opencode/ak-recon-kernel.md` — cited kernel facts (netlink XFRM, RFC 4106 + kernel FIPS reality,
  SA lifecycle/lossless rekey, demux, ESP-in-UDP, crash stale-SA, MTU, auditability, capabilities) +
  folklore/DEBUNKED + Top-10 hard constraints. Kernel-source line citations come from the recon-fetched
  kernel tree; lines not re-verified in burrow CI context.
* `/tmp/opencode/ak-recon-compliance.md` — wire-contract §§ implicated, SECURITY/README/USAGE claims
  needing rewrite (quoted with file:line), FIPS posture facts, and the seven governance decisions.
* `/tmp/opencode/ak-xfrm-probe.md` — dev-host ground probe (2026-12-13, rounds 1–3): modules load,
  `rfc4106(gcm(aes))` present in `/proc/crypto`, `fips_enabled` absent, policy add OK both directions;
  round 2: quoted algo name + 36-byte hex + icv 128 accepted, `encap espinudp` accepted (round-1 failures
  were iproute2 CLI quoting/width, not kernel capability); round 3: rfc4106 slice order settled from kernel
  source (`crypto_rfc4106_setkey`: AES key first, 4-octet salt last). Dev-host-observed only; the CI
  image is unprobed.
* `../../burrow-specs/SPEC-AJ.md` — spec format precedent (problem, settled-by-research, decision table,
  tracks with requirements + AC rows, gate); FIPS-scope-gap sentence at :202-205 cited as precedent
  prose, not rule.
* `./prd-qkd-session-path-2026-12-09.md` — PRD format precedent.
* `../../burrow-specs/REVIEW-PQ-2026-12-09-R2-CONTRACT.md:336-337` — L-contract-9 constraint: seed-only
  derivation prohibited.
* `pkg/tunnel/aesgcm.go:26-28,31-33` — per-direction labels, aesgcm overhead (28B).
* `pkg/tunnel/datakey_v3.go:65-69` — nonce-salted data-key root (today's splice defense).
* `pkg/packet/frame.go:24,36` — frame prefix width, no-fragmentation rule.
* `internal/iface/upclient.go:910-913` — client maxMTU derivation (aesgcm-specific).
* `internal/runner/status_server.go:39-47,88-101,146-148` — version rule, status session fields, pinned
  field order.
* `internal/runner/netinfo.go:132-134` — netinfo version hard-reject (frozen 28B record stays
  byte-identical).
* `pkg/tunnel/conn.go:74,122-127` — opcodes, seal budget.
* `SECURITY.md:34-47,54-57,91-96,123-125,136-143,151-157,178-180` — data-plane claims, fail-closed,
  traffic-analysis, cross-session splice, CNSA posture, posture-claim wording.
* `USAGE.md:116,246,250,389,1003,1033,1314,1347,1384,1402` — aesgcm table row, no-negotiation claim,
  fail-closed, gap coverage, zero-downtime edge, one-key-one-session, zeroization claims.
* `README.md:3-8,37,42-43,117-123,252-254` — data-plane pitch, routing, rekey/keepalive flags, end
  classes.
* `Makefile:104-105` — traceability skip when no adjacent burrow-specs vault; `Makefile:198` — `WIRE_PKGS`
  (wire-freeze scope).

## Changelog

| Date | Version | Change |
|---|---|---|
| 2026-12-13 | 0.1 | Phase AK drafted from owner-rulled direction: v4 handshake becomes bespoke IKE; kernel carries TUN traffic in RFC 4303/4106 AES-GCM ESP via netlink XFRM; rekey becomes SA reprogramming. Compliance motivation stated honestly including its holes (no kernel FIPS AES-GCM ESP validation in-tree, key material readable by root/CAP_NET_ADMIN, SAs do not survive reboot, data plane becomes lossy). Ten decisions D-AK1–D-AK10 recorded PROPOSED awaiting owner ruling; no ruling invented. Twelve product ACs (AC-AK-1–AC-AK-12). No code written |
| 2026-12-13 | 0.2 | adversarial-review amendment (2026-12-13): four adversarial reviews reconciled. Corrections stated plainly: §5/§6 unamended (§6 totals auth exchange only, contract:274-287); §7 frozen surfaces unchanged in shape — amendment is fate rows + a sealed keying record, zero new wire bytes in flights (D-AK15); splice defense re-argued from the fresh per-session seed (replay state is per-SA; "unique salt" claim dropped); startup flush replaced by delete-by-selector reconciliation (netns-global flush wipes co-resident IKE/CNI and sibling instances, D-AK11); versioned SPIs replaced by random 32-bit SPIs with ownership by reqid/mark; golden attribution corrected (data-plane freeze is pkg/tunnel/testdata/goldens + the header-layout golden pins at ab_lane_test.go:460; pkg/auth goldens are wire goldens). New decisions D-AK11–D-AK18 added PROPOSED (ownership, no-cleartext mechanism, attach mode, ESP-path liveness, capability signal, track decomposition, key schedule, MTU formula); D-AK8 superseded by D-AK17/D-AK18. Honesty holes extended (replay-window 32 regression, NAT/CGNAT + kernel-version variance + fips=1 + lockdown, asymmetric reboot, observer view). New ACs AC-AK-13–AC-AK-16 (ownership/teardown, spoof/isolation, softexpiry reconcile, UDP/4500 ingress); AC-AK-1–AC-AK-12 amended; AC mapping table to SPEC AC-AKn added. Citations fixed (contract:309, Makefile:104-105, status_server.go:39-47, netinfo.go:132-134, R2-CONTRACT.md:336-337); expanded doc term-grep list verified to land. Round-3 probe settled the rfc4106 slice order (AES key first, salt last; KDF output `key(32)‖salt(4)`; two-peer round-trip demoted to regression witness). Status stays draft; no code written |
| 2026-12-13 | 0.3 | Owner rulings recorded: all eighteen decision rows RULED 2026-12-13 — ratified as proposed except the branch points, ruled explicitly: D-AK13 xfrm interface (IF_ID) attach; D-AK12 no-cleartext by construction via xfrmi; D-AK15 sealed-channel keying record (zero new flight bytes); D-AK16 split into AK + follow-on phase for MTU/anti-replay/crash reconciliation; D-AK17 ESN off with replay window 32 and KDF labels `burrow:esp:v1:key:c2s`/`s2c` confirmed. Status: ruled; no code written |
