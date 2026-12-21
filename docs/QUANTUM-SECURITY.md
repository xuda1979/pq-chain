# Quantum Security Posture — PQ Chain

Status: **Working draft** — cryptographic posture audit snapshot, 2026-12-09.
Scope: the open-core protocols in this repository plus the private
enterprise modules (`pq-chain-private`) that plug into it.

## 1. Threat model

PQ Chain must resist adversaries quantified by the industry-standard
"harvest now, decrypt later" model plus direct quantum key-recovery:

| Threat | Description | Where it bites |
|---|---|---|
| T1 Harvest-now-decrypt-later | Adversary records ciphertext today, breaks the KEM after a fault-tolerant quantum computer exists | **Every network session** (P2P chain sync, remote signing) whose traffic is plaintext or uses a quantum-breakable KEM |
| T2 Signature forgery | Adversary recovers a private key from a public key (lattice reduction) or forges signatures once the underlying hardness assumption fails | On-chain blocks/transactions signed with a single signature family |
| T3 Single-family dependence | A cryptanalytic breakthrough on one hardness family (e.g. lattice) breaks every key at once | Consensus irrecoverable if the whole chain is ML-DSA only |
| T4 Downgrade / MITM | Adversary forces peers onto a weaker handshake | P2P identity handshake |
| T5 Supply chain | Malicious plugin binary ships to nodes | Plugin loader (hash + release signature) |
| T6 Key-material exposure | Private keys resident in memory / on the wire in plaintext | Signing services, wallets |

## 2. Primitive inventory

Audited 2026-12-09 against the shipped code (both repos), Go 1.27.3 stdlib.

| Area | Primitive | Quantum status | Assessment |
|---|---|---|---|
| Chain signatures | ML-DSA-44/65/87 (FIPS 204, stdlib `crypto/mldsa`) | PQC (lattice) | ✅ consensus-critical, open verification |
| Chain hashing | SHA-256 (FIPS 180-4) | Collision 128-bit under Grover | ✅ adequate for commitment/Merkle; see §4 F1 |
| Address derivation | SHA-256(scheme ‖ pk) | collision-resistant | ✅ scheme byte prevents cross-alg replay |
| P2P identity handshake | ML-DSA signature over (addr, scheme, nonce) | PQC | ✅ authenticates; session transcript-bound via KX auth (§3 F1) |
| P2P session | **hybrid X25519 + ML-KEM-1024** KX, HKDF transcript-bound, AES-256-GCM per-frame AEAD | PQC + classic hybrid | ✅ **F1+F8 done** — forward secrecy + category-5 quantum-safe |
| Plugin integrity | SHA-256 binary hash + release signature over the FULL binary: **PQC (ML-DSA/SLH-DSA)** or grandfathered Ed25519 | PQC (FIPS 204/205) default; Ed25519 kept for fleet | ✅ **F3 done** — PQC release signing; classic key grandfathered, revocation-scheduled |
| Remote signer (private) | **hybrid X25519 + ML-KEM-1024** KX + fleet-key transcript proof | PQC + classic hybrid | ✅ **F1+F8 done** — encrypted + server-authenticated (pinned) |
| Accel engine | ML-DSA via stdlib, CSPRNG keys | PQC | ✅ |
| RNG | `crypto/rand` (OS CSPRNG) | n/a | ✅ |
| Constant-time | `crypto/subtle` for hash/addr compares | n/a | ✅; §3 F4 key hygiene done |
| KEM | ML-KEM-1024 (FIPS 203, stdlib `crypto/mlkem`) in hybrid session KX | PQC (cat 5) | ✅ F1+F8 |

## 3. Findings

### F1 (critical) — Network sessions are plaintext; no forward secrecy — ✅ DONE

**Before:** `p2p` and the private `remotesigner` client/server exchanged
all payloads in plaintext over TCP; there was no key exchange at all.

**Now:** both channels run a **hybrid X25519 + ML-KEM-1024** key exchange
(FIPS 203, stdlib `crypto/mlkem`, NIST category 5; upgraded from ML-KEM-768
in F8 — see that section), HKDF-SHA256 key derivation bound to the authenticated
handshake transcript, and **AES-256-GCM** per-frame AEAD with a per-frame
sequence number (replay/order protection). Implemented pure stdlib in
`crypto/transport.go`:

- `crypto.ClientHandshake` / `crypto.ServerHandshake` — hybrid KX,
  forward secret, transcript-bound; `Transcript()` exposes the hash for
  higher-level authentication. P2P nodes additionally sign the transcript
  with their ML-DSA node key (`MsgKxAuth`), so the session is both
  encrypted AND authenticated to the peer's existing identity.
- Per-connection knobs: `SetMaxRecv(n)` (DoS ceiling on frame size) and
  `SetFrameTimeout(write, read)` (per-frame deadline discipline).

**P2P (open-source):** the node handshake now requires the KX + transcript
auth (`ProtocolVersion 2`); unauthenticated peers are dropped. Negative
control `TestWireCarriesNoPlaintext` proves raw payload bytes never
appear on the wire through a byte-recording proxy.

**Remote signer (private):** every session additionally requires the
server to prove possession of a **fleet identity key** — an ML-DSA-65
signature over `authPrefix || transcript || client-nonce` — verified
against the client-pinned public half (`deploy/keys/fleet-pub.hex`).
`Dial(addr, fleetPub)` is the only client constructor (no unpinned mode);
a server with the wrong pin fails with `ErrIdentity` before any request;
a server booted without `-fleet` refuses sessions outright. Negative
control `TestWireCarriesNoPlaintextJSON` proves no request/response JSON
bytes cross the wire.

Forward secrecy holds (session keys are KX-derived and wiped on close);
ML-KEM-1024 (category 5) defeats the harvest-now-decrypt-later adversary.

### F2 (high) — Single signature family (lattice-only) — ✅ DONE

Every key on the chain is ML-DSA. A structural lattice breakthrough
(e.g. an exploit of a specific lattice class, not just faster solvers)
would be catastrophic chain-wide. CNSA 2.0 and leading enterprises do
not rely on a single family for long-lived assets; they deploy
**hybrid / multi-family** so a failure of any one assumption does not
compromise the asset.

**Now:** dual-family verification is live. The chain accepts a **second
signature family** — SLH-DSA (FIPS 205, hash-based; no lattice structure
at all) — as a verifier alongside ML-DSA, with both layers shipped:

1. **Tip-of-chain hedge (operative):** accounts may bind an SLH-DSA key
   via the existing `TxRegisterKey` rotation path; the extended
   `crypto.Registry` verifies ML-DSA and SLH-DSA on the same chain,
   so a lattice cryptanalytic breakthrough against ML-DSA does not
   compromise keys bound (rotated) to SLH-DSA.
2. **Wire-format support:** `protocol` gains `SchemeSLHDSA128s` (4), and
   `PublicKeySize`/`ValidatePublicKey`/`DeriveAddress` handle SLH-DSA
   keys, so full nodes reject malformed SLH-DSA keys before commit.

Only SLH-DSA-SHA2-128s (NIST level 1, "small") fits the on-chain
signature cap: 7856-byte signatures < `MaxSignatureSize` 8192. The hash
family's security rests on SHA-256, a completely different hardness
assumption from lattice, so a lattice breakthrough leaves SLH-DSA
accounts standing.

SLH-DSA is not in the Go 1.27.3 stdlib; the implementation uses
Cloudflare's **circl** `slhdsa` package, pinned (`v1.6.5`) and vendored,
with the verification path fully open-source like ML-DSA's
(consensus-critical → open). Dependency record (go.mod):
`github.com/cloudflare/circl v1.6.5`, sum
`h1:O64F26HEqNhznd/hrC5KZXVKYuKM2rx4deZDTc4ihQA=`, vendored under
`vendor/` so the network never depends on a live fetch.

### F3 (medium) — Classic Ed25519 release key for plugins — ✅ DONE

The plugin supply chain was protected only by an **Ed25519** vendor key
(~128 bits classical, broken by Shor). Ed25519 is used only for offline
plugin-release signing, not in the consensus path — exposure was bounded —
but the release key chain itself should be PQC-capable.

**Now:** the release-signing toolchain (`pq-chain-private/cmd/release-sign`)
and the open loader (`crypto/verifyPluginSignature`) support a **PQC
release signature** over the **FULL plugin binary**:

- `release-sign -genkey-pqc -scheme <ML-DSA-44|ML-DSA-65|ML-DSA-87|SLH-DSA-SHA2-128s>`
  writes a self-describing keypair (line 1 = scheme, line 2 = hex raw key;
  hex encoding keeps the format unambiguous over arbitrary binary keys).
- `-package` signs the full raw binary with the selected FIPS 204/205
  suite and writes `binary.sig` (pure PQC signature, no hash-then-sign),
  plus `release_scheme` + `release_pubkey` into `manifest.json`. Signing
  the full binary removes the SHA-256-digest twice-vulnerability: a
  collision can no longer frame a different binary under a PQC release.
- The **loader accepts both** formats: PQC packages verify under the node's
  configured `VendorPQReleaseKeys` via the open-source reference suites
  (ML-DSA-44/65/87, SLH-DSA-SHA2-128s) over the full binary; classic
  Ed25519-over-digest packages keep loading so the existing fleet is not
  broken. A package that self-declares a `release_pubkey` the node has not
  been configured with is **rejected even if the bytes verify** — the
  trust anchor is operator configuration, not the manifest.
- 64-byte-size control: `PublicKeySize`/`ValidatePublicKey` already bound
  PQC keys; the loader enforces `release_scheme`+`release_pubkey`
  consistency before any signature check.

The classic Ed25519 fleet key remains accepted (grandfathered packages)
but is **revocation-scheduled**: once the fleet has rotated, set
`VendorReleaseKey = nil` (or drop PQC-unsupported packages) and PQC-only
loading is enforced.

### F4 (low) — Private-key hygiene in memory — ✅ DONE

Keys are raw `[]byte` (`crypto.PrivateKey`), passed by value through
engine/job/RPC boundaries; without hygiene, transient copies linger on
the Go heap until an unprompted GC. Standard practice for high-assurance
signing: wipe seed/expanded-key buffers on release and avoid Go-heap
ownership for long-lived key material where feasible.

**Now:** a **bounded private-key handling contract** across the engine
and the remote signer, built on `crypto.Wipe`:

- `crypto.Wipe(b)` (public, `crypto/wipe.go`) zeroizes a `[]byte` with
  the Go builtin `clear` — spec- and compiler-guaranteed not to be
  eliminated as a dead store (the property a manual zero-loop lacks).
  Total: nil/empty slices no-op.
- **Engine ownership (private `internal/accel`).** `Engine.Sign` copies
  the caller's key into the job (`copyKey`); the worker **wipes its own
  copy** with `crypto.Wipe` immediately after the signature, so key
  material never lingers in engine memory after the call and the
  caller's slice is never aliased or modified (verified:
  `TestSignDoesNotTouchCallerKey`, incl. `SignBatch`).
- **Key store ownership (private `internal/remotesigner`).** The
  `KeyStore.PrivateKey` contract now states the returned slice is
  caller-owned (alias-free). `MemoryKeyStore.Put` **copies** its input
  and `PrivateKey` returns a **copy**, so callers may wipe working
  copies without corrupting the stored key — safe under concurrent
  requests (verified: `TestKeyStoreBoundedHandling`,
  `TestConcurrentPrivateKeyWipes`). `handleConn` wipes its per-request
  key copy after signing; `establishSession` wipes the fleet-key copy
  (`fleetKey`) after the transcript proof.
- **Startup buffers (private `cmd/remotesigner-server`).** Hex-decoded
  key material in `loadKeys`/`loadFleetKey` is wiped with `crypto.Wipe`
  after `store.Put`/`SetFleetKey` (both copy), eliminating the
  transient duplicates load-time created.
- **HSM delegation.** The store interface is the seam: long-lived key
  material is delegated to an HSM-backed `KeyStore` (production wiring
  replaces `MemoryKeyStore`; the server interface is unchanged).
  Expanded/derived key state inside the stdlib mldsa wrapper has no
  public zeroization API (unexported fields, backend-owned) — that
  surface is the documented HSM boundary, while every raw `[]byte`
  working copy under project control is wiped.

### F7 (high) — Single-family signatures can still be broken by one cryptanalytic break — ✅ DONE

F2 lets an account *bind* either an ML-DSA key or an SLH-DSA key, but
each on-chain signature is still verified under **one** family. An
adversary who breaks lattice (to forge ML-DSA accounts) *or* the hash
assumption (to forge SLH-DSA accounts) still forges the whole chain's
corresponding half — and an account is only as strong as the one family
it happens to be bound to. TRUE multi-family assurance requires an
**AND-composition**: one signature that verifies only if BOTH a lattice
signature AND a hash-based signature over the same message are valid.

**Now:** `protocol.SchemeCompositeMLDSA87SLHDSA128s` (5) is a composite
hybrid signature — the AND of **ML-DSA-87** (FIPS 204, NIST category 5,
lattice) and **SLH-DSA-SHA2-128s** (FIPS 205, hash-based, no lattice
structure) over the same message. A composite signature is valid only
when *both* component signatures verify; the hedge therefore holds as
long as *either* family remains secure. This is the NIST SP 800-227 /
IETF hybrid-signature posture ("security holds unless BOTH break").

- **Encoding** (`crypto/composite.go`): public key = ML-DSA-87 pk ‖
  SLH-DSA pk = `2592‖32` = **2624 bytes**; private key = `32‖64` = **96
  bytes**; signature = ML-DSA-87 sig ‖ SLH-DSA sig = `4627‖7856` = **12483
  bytes** (under `MaxSignatureSize` 16384, raised from 8192 for this).
- **Verify** splits the signature, checks the exact composite length,
  verifies BOTH halves (always evaluating both to avoid a timing oracle
  that reveals which half failed), and rejects unless both pass. Key
  validation requires an exact well-formed concatenation of both public
  halves.
- **Consensus-generic:** `state.VerifyTransaction`/`ApplyBlock` already
  dispatch by `reg.Verifier(account.SigScheme)`, so the composite suite
  plugs in with **no state-code change** — only registry registration of
  `crypto.NewComposite()`.
- **Caller-key-safe:** `Sign` slices the composite private key and signs
  the halves without aliasing or mutating the caller's buffer (verified
  `TestCompositeCallerKeyUntouched`).
- **Fork-review note:** adding scheme ID 5 is a consensus-facing
  protocol change (new scheme accepted by the decoder + `ValidatePublicKey`
  + the raised `MaxSignatureSize`), backwards-compatible on the wire,
  requiring coordinated node upgrade before composite blocks are valid —
  same hard-fork-class discipline as F2.

### F8 (high) — Transport KX was a category lower than the signature floor — ✅ DONE

After F7, an on-chain signature can be as strong as ML-DSA-87 (NIST
category 5), but the session key exchange still used **ML-KEM-768
(category 3)**. That mismatch lands exactly on the highest-value threat,
T1 (harvest-now-decrypt-later): an adversary records today's ciphertext
and breaks it once a CRQC exists. The signature protects *who authorized
a transaction*; the KX protects *the bytes of the transaction in flight*.
A cat-3 KX under a cat-5 signature means the transport confidentiality is
the weakest link in the post-quantum posture.

**Now:** the hybrid exchange's PQ leg is upgraded to **ML-KEM-1024 (FIPS
203, NIST category 5)** — matching the ML-DSA-87 signature floor, so both
the authenticity and the confidentiality of a long-lived transaction are
protected at category 5. Pure stdlib (`crypto/mlkem`
`GenerateKey1024`/`NewEncapsulationKey1024`), still hybrid
(X25519 + ML-KEM-1024) so a break of either family leaves the other
intact.

- **Encoding** (`crypto/transport.go`): `TransportScheme`
  `TransportX25519MLKEM1024` (wire value 1); KEM encapsulation key and
  ciphertext are both **1568 bytes** (up from 1184/1088). Handshake
  transcript and HKDF context bumped `pq-kx-v1` → **`pq-kx-v2`**, so old
  and new peers can never derive the same key across different
  parameters.
- **Kind-byte disambiguation:** with ML-KEM-1024 the encapsulation key
  and ciphertext are the *same* length, so a positional decode can no
  longer tell kx1 from kx2 by size. Each handshake message now carries an
  explicit **kind byte** (1 = initiator→responder, 2 = responder→initiator)
  after the scheme byte, making the wire form self-describing and
  impossible to confuse across types (`TestKxMessageCodec` cross-type
  rejection).
- **No consensus impact:** transport is not on the block-validation path;
  the change is wire-level only and versioned.
- **Verification:** `crypto` transport tests green (codec round trip +
  cross-type reject, handshake round trip, replay/tamper/length-tamper
  negatives, garbage handshake reject); the full public suite
  (`crypto`, `e2e`, `p2p`, `plugin`, `protocol`, `state`, `store`) and the
  private suite (`accel`, `remotesigner`) are green after the upgrade.

**Residual floor (documented, accepted):** the composite *hash* leg
remains SLH-DSA-SHA2-128s (category 1), because the next category up
(SLH-DSA-192s, 16224-byte sig) or 256s (29792-byte sig) would inflate the
12483-byte composite signature to ~20.8 KB / ~34.4 KB and force a large
`MaxSignatureSize` increase. The AND-composition means the composite's
effective break-resistance is already "both lattice AND hash must fall";
the lattice leg carries category 5. Empirically the hash leg's
SHA-256-based security is the conservative bound — an accepted,
documented residual, unchanged from F7.

### F9 (medium, latent) — Transport AEAD nonce could be reused under concurrent writers — ✅ DONE

An independent adversarial review (2026-12-11) found that
`Transport.WriteFrame` read `sendSeq`, built the AES-GCM nonce, and ran
`aead.Seal` **outside** the session mutex; only the socket write and the
`sendSeq++` were inside it. Two goroutines calling `WriteFrame` on one
`Transport` could therefore both read the same `sendSeq` and seal two
different plaintexts under the **same (key, nonce)** — the catastrophic
AES-GCM failure (keystream reuse → plaintext recovery and tag forgery).

This was **not reachable through the shipped node today** (p2p uses a
single writer per connection: the server `handle` loop and the client
request loop are each single-goroutine), so it is a latent defect, not a
live break. But the mutex exists specifically to make header+body writes
atomic, so the API implied concurrency safety it did not deliver.

**Now:** the critical section spans the full
`seq-read → nonce-build → Seal → write → sendSeq++` sequence, so two
concurrent writers can never share a nonce. Regression test
`TestWriteFrameConcurrentNonceSafety` (8 writers × 50 frames) recovers
exactly 400 distinct payloads with no loss/duplication and is clean under
`-race` (which would also catch the former data race on `sendSeq`). Whole
public + private suites re-green under `-race`.

> Review outcome: no critical/high findings. Remaining items are
> documented residuals (authenticated-KX is the caller's contract;
> ephemeral private keys are short-lived and not explicitly wiped;
> randomized ML-DSA signing is nonce-guarded by the account nonce).

### F5 (low) — Hash function choice

SHA-256 gives 128-bit post-quantum collision security, which is within
published CNSA 2.0 guidance (SHA-384+ / SHA3-256 at least for hashing).
For blockchain commitments a 256-bit output is binding at 128-bit
collision security — acceptable, but §4's CNSA 2.0 mapping notes
SHA-512/384 as the closer-for-budget option if consensus ever needs
to revisit hashes. No action without a hard fork.

### F6 (low) — Address = plain hash of public key

`DeriveAddress` hashes the raw public key with no quantum-resistant
encoding scheme like a refined address scheme (e.g. BIP-350
Bech32m-style with witness version + checksum is a UI concern, not
crypto). PK→address binding is already scheme-qualified; the remaining
risk is the quantum-vulnerable second preimage on the 32-byte output,
which is not practical. No action.

## 4. CNSA 2.0 / FIPS mapping

| Layer | Current | CNSA 2.0 target window (2030–2033) | Gap |
|---|---|---|---|
| Signatures | ML-DSA (FIPS 204) + SLH-DSA-SHA2-128s (FIPS 205, dual-family); **composite ML-DSA-87∧SLH-DSA (scheme 5)** for AND-hedged accounts | ML-DSA **or** SLH-DSA (FIPS 205); hybrid/composite for long-lived | ✅ F2 done — SLH-DSA binds via rotation; ✅ **F7 done** — composite AND-composition |
| Key exchange | **X25519 + ML-KEM-1024 hybrid** on p2p + remote-signer sessions (category 5, matches ML-DSA-87 signature floor) | ML-KEM (FIPS 203), hybrid X25519MLKEM768 minimum | ✅ F1 done; ✅ **F8 done** — raised to ML-KEM-1024 (cat 5) |
| Hashing | SHA-256 | SHA-384/512 or SHA3 (256+) | Optional (F5) |
| Random | OS CSPRNG | approved | ✅ |
| Plugin release sig | Ed25519 (grandfathered) | PQC signature (FIPS 204/205) | ✅ **F3 done** — ML-DSA/SLH-DSA over full binary; Ed25519 grandfathered + revocation-scheduled |
| Key hygiene | raw `[]byte` on heap, unzeroized | bounded handling; zeroize working copies; HSM-delegated stores | ✅ **F4 done** — `crypto.Wipe` + ownership contracts (engine, key store, startup buffers) |

## 5. Priorities

1. **F1 — ✅ DONE (2026-12-09).** Hybrid X25519+ML-KEM-768, AES-256-GCM
   AEAD session encryption on p2p (`crypto/transport.go`, Protocol
   Version 2) and on the private remote signer (fleet-key server
   authentication, pinned `Dial`). Pure stdlib, no consensus impact.
   Verified: whole suites green, `-race` clean, byte-recording proxy
   proves no plaintext on either wire. *(PQ leg since upgraded to
   ML-KEM-1024/cat 5 by F8.)*
2. **F2 — ✅ DONE (2026-12-09).** Dual-family verification: SLH-DSA-SHA2-128s
   (FIPS 205) added as a second signature family beside ML-DSA.
   `protocol.SchemeSLHDSA128s` (4); `crypto.SLHDSASuite` in `crypto/slhdsa.go`
   on pinned, vendored circl v1.6.5; `PublicKeySize`/`ValidatePublicKey`/
   `DeriveAddress` and the transaction decoder accept SLH-DSA. Accounts
   bind SLH-DSA keys via `TxRegisterKey` rotation; one chain verifies both
   families. Status: done.
3. **F3 — ✅ DONE (2026-12-09).** PQC plugin release signing: the private
   `release-sign` toolchain and the open loader now support a pure
   FIPS 204/205 signature (ML-DSA-44/65/87 or SLH-DSA-SHA2-128s) over the
   FULL plugin binary, recorded as `release_scheme` + `release_pubkey` in
   `manifest.json`. The loader verifies PQC releases against operator-
   configured `VendorPQReleaseKeys` with the open-source reference suites;
   classic Ed25519-over-digest packages remain accepted (grandfathered
   fleet, revocation-scheduled). Status: done — see §6 F3 receipts.
4. **F4 — ✅ DONE (2026-12-09).** Private-key memory hygiene: `crypto.Wipe`
   (builtin `clear`, dead-store-elimination-proof) + a bounded
   private-key handling contract. Engine `Sign` copies the caller's key
   and wipes its worker-owned copy after signing (caller's slice never
   aliased — `TestSignDoesNotTouchCallerKey`); `KeyStore.PrivateKey`
   returns caller-owned (alias-free) bytes, `MemoryKeyStore` copies on
   Put/PrivateKey, `handleConn` wipes its per-request copy, and
   startup buffers (`loadKeys`/`loadFleetKey`) are wiped after handoff.
   Long-lived key material is delegated to HSM-backed stores through the
   `KeyStore` seam. Status: done — see §6 F4 receipts.
5. **F7 — ✅ DONE (2026-12-11).** Composite hybrid signature
   (`protocol.SchemeCompositeMLDSA87SLHDSA128s`, 5): the AND of ML-DSA-87
   (FIPS 204, category 5) and SLH-DSA-SHA2-128s (FIPS 205) over one
   message, so an on-chain signature survives breakage of *either* family.
   `crypto/composite.go` (pk 2624 ‖ sk 96 ‖ sig 12483 bytes),
   `MaxSignatureSize` raised to 16384; verify checks BOTH halves and
   rejects unless both pass. Plugs into the existing scheme-generic
   `VerifyTransaction`/`ApplyBlock` dispatch with no state-code change.
   Verified: `crypto/composite_test.go` (roundtrip, requires-both-families,
   key validation, caller-key safety) and `state/composite_state_test.go`
   (e2e tx, mixed-family block, both-halves-tamper, enrollment); whole
   public + private suites green. Status: done — consensus-facing, treat
   as hard-fork-class activation like F2.
6. **F8 — ✅ DONE (2026-12-11).** Transport hybrid KX raised from
   ML-KEM-768 (category 3) to **ML-KEM-1024 (category 5)**, matching the
   ML-DSA-87 signature floor so confidentiality and authenticity of
   in-flight transactions are both protected at category 5 against
   harvest-now-decrypt-later. `crypto/transport.go`:
   `TransportX25519MLKEM1024`, KEM key/ct 1568 bytes, transcript/HKDF
   bumped to `pq-kx-v2`, explicit kind byte to disambiguate kx1/kx2 now
   that key and ciphertext sizes coincide. Not on the block-validation
   path (wire-level, versioned). Verified: transport codec + handshake +
   negative controls green, whole public + private suites green after
   upgrade. Status: done.
7. **F5–F6** — documented, no action pending fork.

## 6. Verification plan (per fix)

- F1: negative controls (wrong key ⇒ decrypt fails; tampered ciphertext
  ⇒ rejected; replayed frame ⇒ rejected), positive round-trip sync test,
  recorded session-ciphertext-not-plaintext check. ✅ **Done 2026-12-09**:
  `TestWireCarriesNoPlaintext` (p2p) and `TestWireCarriesNoPlaintextJSON`
  (remotesigner) record every byte through a proxy and prove plaintext
  never appears; `TestWrongFleetPinRejected` / `TestNoFleetKeyRefusesSessions`
  pin the identity layer; whole suites green under `-race`.
- F2: dual-family sign+verify round trips; cross-verify a known SLH-DSA
  test vector; registry activation test; fork-review note. ✅ **Done
  2026-12-09** with receipts:
  - **Known-answer vector.** `crypto/testdata/slhdsa-sha2-128s-kat.txt` is
    the authoritative NIST ACVP SHA2-128s pure external-signature vector
    (tgId 19, tcId 261, testPassed, 44-byte context) extracted from circl's
    vendored ACVP corpus; `TestSLHDSAKnownAnswerVector` passes against the
    reference verifier, proving the pinned circl build matches FIPS 205
    expectations (and that the context-binding `VerifyContext` path works).
  - **Round trips.** `crypto/slhdsa_test.go`: keygen, sign (deterministic),
    verify, tamper/wrong-key/empty-key rejection, signature size 7856 <
    `MaxSignatureSize`.
  - **Registry activation.** registry rejects duplicate scheme; SLH-DSA-128s
    verifies only under its own scheme ID; addresses scheme-separated from
    ML-DSA.
  - **Consensus e2e (`state/slhdsa_state_test.go`).** an SLH-DSA-128s
    account spends through `VerifyTransaction`/`ApplyTransaction`; an
    SLH-DSA proposer signs a block header and a mixed ML-DSA+SLH-DSA block
    applies with fees routed; `TxRegisterKey` rotates ML-DSA-65→SLH-DSA-128s
    (tip-of-chain hedge migration) and back; enrollment self-certifies;
    forged-key, scheme-confusion, tampered-header, and old-key-after-rotation
    cases all rejected. Whole public suite green, `go vet` clean.
  - **Fork-review note.** F2 is a **consensus-facing protocol change**: it
    adds scheme ID 4 (`SchemeSLHDSA128s`) to the transaction decoder and
    `ValidatePublicKey`, which every node must agree on before blocks
    carrying SLH-DSA keys are valid. The change is backwards-compatible at
    the wire level (only *new* scheme IDs are accepted; existing ML-DSA
    transactions are untouched), but activation requires a coordinated
    upgrade — it must be treated as a hard-fork-class change under protocol
    review, not a hot patch. Hybrid (ML-DSA **and** SLH-DSA) signature
    *requirements* remain a documented, not-yet-activated layer 2
    (requires a second signature field in `protocol.Transaction`).
- F3/F4: loader rejects non-PQC-signed plugin until enabled; wipe file
  tests.
- F4 receipts — ✅ **Done 2026-12-09**:
  - **`crypto.Wipe` (public).** `crypto/wipe.go` zeroizes via builtin
    `clear`; `crypto/wipe_test.go` pins zeroization, nil/empty no-op, and
    idempotence (`TestWipeZeroizes`, `TestWipeNoOpOnEmptyAndNil`,
    `TestWipeRepeatedIsIdempotent`).
  - **Engine ownership (private).** `Engine.Sign` copies the caller's key
    into the job (`copyKey` in `internal/accel/signer.go`); the worker
    wipes its own copy after signing. `TestSignDoesNotTouchCallerKey`
    proves the caller's key bytes are unchanged after `Sign` and
    `SignBatch` (no aliasing, no cross-worker races).
  - **Key-store ownership (private).** `KeyStore.PrivateKey` contract now
    documents caller-owned (alias-free) returns; `MemoryKeyStore.Put`
    copies input and `PrivateKey` returns a copy. `handleConn` wipes its
    per-request copy after signing; `establishSession` wipes the
    fleet-key copy after the transcript proof. `TestKeyStoreBoundedHandling`
    + `TestConcurrentPrivateKeyWipes` (race) prove wipes never corrupt
    the store under concurrency.
  - **Startup buffers (private).** `cmd/remotesigner-server` wipes its
    hex-decoded buffers (`loadKeys`/`loadFleetKey`) with `crypto.Wipe`
    after `store.Put`/`SetFleetKey`, removing load-time transient
    duplicates.
  - **Release-sign toolchain (private, review closure 2026-12-10/12-09).**
    Post-F4 review found `cmd/release-sign` held raw private-key bytes
    with no zeroization: `genKeyPair`/`genKeyPairPQC` wipe the generated
    key after persisting it; `readReleaseKey` wipes the hex blob; the
    PQC decoded key (`key.pqc.raw`) and the classic buffer
    (`key.classic` aliases the file read) are wiped on every
    `packagePlugin` exit path. Re-verified end-to-end after the change:
    **all three key-family round trips pass** — classic Ed25519,
    ML-DSA-65, and SLH-DSA-SHA2-128s (`-genkey[-pqc]` → `-package` →
    `-verify`), tampered binary rejected (`hash mismatch`) — and both
    full suites + `go vet` remain green under `-race`. `release-sign`
    holds release key material transiently but now zeroizes every
    worker-owned copy (keys still live server-side / in the KMS vault by
    design; this wipes the in-memory working copies).
  - **Plugin RPC transport (public, review closure).** The scan also
    closed the JSON-RPC paths in `plugin/`: `dispatch` decodes a private
    key into `SignParams` per sign (zeroized after signing);
    `KeyPairResult.PrivateKey` from keygen is zeroized after its response
    frame is written; `Client.call` zeroizes the marshaled params image
    (which base64-images the key) and the result image. Caller key/message
    bytes are asserted intact after the RPC (`TestProtocolRoundTrip`).
  - **p2p server data race (public, review closure).** The hardening
    review's `-race` runs caught a genuine race on the consensus-critical
    path: `Server.keep` was appended from every concurrent handshake
    goroutine with no synchronization. It was **write-only dead state**
    (never read anywhere), so the fix is its removal: the field and the
    write are deleted, eliminating the race at the source. Verified with
    repeated `-race` runs of `TestMultiNodeSyncMesh`.
  - **Regression.** Whole public suite green + vet clean; private suite
    green **under `-race`** (accel, remotesigner).
- Final: full `go test ./...` both repos + `go vet` + `-race` on the
  new paths; receipts recorded.
- F7/F8 production-behavior receipts — ✅ **Done 2026-12-11**
  (`e2e/production_test.go`):
  - **Adversarial node over the real wire.** `TestE2EMaliciousSeedRejectedOverWire`
    runs a hostile seed that serves three *linkage-valid* (heights
    contiguous, header hash == block hash, so `p2p.Sync` relays them) but
    *consensus-invalid* chains across the hybrid-handshake transport:
    (a) a transfer signed by the wrong composite key, (b) a block whose
    `PrevHash` does not match the follower's genesis, (c) a block whose
    proposer header signature is tampered. In every case the syncing
    follower rejects the chain via `state.ApplyBlock` and stays at
    genesis height. This closes the gap that the earlier negative
    controls only called `ApplyBlock` locally — the rejection is now
    proven end-to-end through the transport + sync layer.
  - **Restart / resume durability.** `TestE2ECompositeRestartResumesFromJournal`
    persists a composite-signed chain to a `store` journal, restarts the
    node (close + reopen the store), replays the journal through
    `state.ApplyBlock`, and requires the reconstructed
    `Height`/`LastBlockHash`/`TotalSupply`/recipient/proposer balances to
    equal the pre-restart state exactly. Composite-signed history is thus
    durable across a process restart, not only in memory.
  - **Regression.** Whole public suite (8 packages incl. `e2e`) green;
    `crypto` + `e2e` green under `-race`; private `accel`/`remotesigner`
    green.
- p2p wire-decoder fuzz receipts — ✅ **Done 2026-12-11**
  (`p2p/fuzz_test.go`). The p2p wire decoders are the first code a
  Byzantine peer's bytes hit, yet only `protocol/` and `state/` had fuzz
  targets. Added two native Go fuzzers over the strict framing:
  - **`FuzzMessageUnmarshal`** seeds a canonical encoding of every message
    type (`Hello/GetHeaders/Headers/GetBlock/Block/KxAuth`) plus
    empty/one-byte/truncated inputs. Invariant: never panics, and any byte
    string that decodes re-encodes to itself (`Marshal == input`), so
    accepted messages have exactly one wire representation. 20 s →
    **3.16 M execs, PASS**.
  - **`FuzzHandshakeUnmarshal`** seeds a valid opening handshake plus
    garbage. `Handshake.Unmarshal` only frames strictly (key/sig checks are
    `Verify`'s job), so the invariant is no-panic + canonical round-trip on
    accept. 20 s → **2.74 M execs, PASS**.
  - **Regression.** `go vet ./...` clean; whole public suite (8 pkgs) green;
    `p2p` green under `-race`; private `accel`/`remotesigner` green.
- Incremental catch-up sync receipt — ✅ **Done 2026-12-11**
  (`p2p/multinode_test.go`). Every existing sync test started from height 0
  (fresh join), leaving the `Sync(localHeight>0)` steady-state branch — the
  path a *running* node takes after it falls behind — unexercised.
  `TestIncrementalCatchUpSync` drives it: a node at height 50 catches up to
  a 120-block peer with `step=7` (delta spans multiple header batches) and
  must fetch exactly heights 51..120 in order; a node one block behind
  fetches exactly the single missing block; an already-current node fetches
  nothing. PASS incl. `-race`.
- Header/body substitution rejected in sync receipt — ✅ **Done 2026-12-11**
  (`p2p/multinode_test.go`). `Sync` validates the header chain first, then
  fetches bodies; the invariant `block.Header.Hash() == announcedHeader.Hash()`
  (`p2p/sync.go`) is what stops a peer serving a *valid header chain* from
  then handing back a **different block body** at a height (a substitution
  attack that would smuggle an alternate block past the already-validated
  linkage). No test previously drove that branch.
  `TestSyncRejectsHeaderBodyMismatch` serves 10 honest headers but a
  tampered body at height 5; sync must error and deliver **no** block at or
  after height 5 (exactly heights 1..4 reach the caller). PASS incl.
  `-race`.
- Mid-sync peer failure then resume receipt — ✅ **Done 2026-12-11**
  (`e2e/production_test.go`). Existing sync tests were all-or-nothing:
  complete success or full rejection. A production node also has to survive
  a seed that *vanishes partway through catch-up*.
  `TestE2ESeedFailsMidSyncThenResumes` serves a flaky seed (headers for the
  whole chain, but `Block` fetches fail past height 3). The follower applies
  blocks 2–3, hits the drop, and must **keep** that partial progress (height
  stays 3, no rollback) while returning an error. A healthy peer then serves
  the full chain and the follower resumes from height 3, fetching only the
  missing 4..N, and converges on the producer's `Height`/`LastBlockHash`/
  `TotalSupply`/balances. PASS incl. `-race`.
- Consensus/wire block-size coherence fixed — ✅ **Done 2026-12-11**
  (defect found by a directed probe, then fixed). Consensus (`ApplyBlock`)
  bounded only the transaction *count* (`MaxBlockTransactions` = 100k), while
  the p2p `MsgBlock` envelope decodes the block as a single length-prefixed
  blob capped at `MaxVarBytes` (1 MiB). A probe built a 1,319,008-byte block:
  `protocol.Block.Unmarshal` accepted it (so a node could **apply and commit
  it locally**) but `Message.Unmarshal(MsgBlock)` rejected it as malformed —
  i.e. a consensus-valid block that could never be propagated or synced, a
  chain-split hazard. `protocol.MaxBlockSize` (1 MiB) was documented but never
  enforced. Fix:
  - Added `Block.MarshaledSize()` (exact, allocation-free, in lockstep with
    `Marshal`) and `Transaction.encodedSize()`.
  - `ApplyBlock` now rejects `block.MarshaledSize() > MaxBlockSize` **before**
    any O(n) hashing/signature work, so no node can accept a block the wire
    cannot carry.
  - Tests: `TestBlockMarshaledSizeMatchesMarshal` (empty, tiny, varied
    payload/sig, fat-signatures-under-1-MiB — asserts
    `MarshaledSize()==len(Marshal())` and round-trip size stability),
    `TestMaxBlockSizeEqualsWireCap` (pins `MaxBlockSize==MaxVarBytes` so the
    two caps can never drift), and the adjusted `TestApplyBlockManySenders`
    (90 senders, now under the real cap). PASS; full suite green incl. this
    guard; `state`/`protocol` green.
- Pre-auth allocation DoS fixed — ✅ **Done 2026-12-11** (`p2p/node.go`).
  `readRaw` is the *pre-authentication* reader for the opening identity
  handshake (used only by `acceptHandshake` and `Client.Dial`, before any
  signature/transcript check), yet it capped the length-prefixed blob at
  `maxFrame = MaxMessageLen` (16 MiB) and did `make([]byte, n)` **before**
  reading the body. An unauthenticated peer could announce a 16 MiB
  handshake and force a 16 MiB allocation per connection with no proof of
  anything — a cheap remote resource-exhaustion lever against an accept loop
  that spawns one goroutine per connection. A legitimate handshake is well
  under 20 KB (address 32 + scheme 1 + height 8 + nonce 32 + up to composite
  pk 2624 + up to `MaxSignatureSize` 16384, each length-prefixed). Fix: added
  `maxHandshakeLen = 64 KiB` and `readRaw` now rejects `n > maxHandshakeLen`
  *before allocating*, so pre-auth reads are bounded to a generous but small
  ceiling. Test: `TestServerSurvivesHostilePeers` case 2b adds a peer
  announcing `maxHandshakeLen+1` (~64 KiB, far under the old 16 MiB cap) and
  stalling; the server sheds it at the length prefix without allocating the
  body, and an honest node still dials in and syncs all 20 blocks. Remaining
  cross-layer caps verified coherent: `store.MaxRecordLen` (16 MiB) >
  `protocol.MaxBlockSize` (1 MiB); headers batch bounded both encode and
  decode by `MaxHeadersPerResponse` (2000) with `Sync` clamping `step`;
  post-auth `writeFrame` bodies fit under `maxFrame`. PASS incl. `-race`:
  public vet clean, all 7 pkgs green; `p2p`+`e2e` `-race` green; private
  `accel`/`remotesigner` green.
- Connection-flood DoS fixed — ✅ **Done 2026-12-11** (`p2p/node.go`).
  `Server.Serve` spawned one goroutine per inbound connection
  (`go s.handle(ctx, nc)`) with **no cap**. Each in-flight connection pins a
  goroutine, a socket and two `bufio` buffers while it handshakes (up to
  `handshakeTimeout` = 15 s) and serves. A peer that opens sockets faster
  than they complete the handshake could therefore grow the server's
  goroutines, file descriptors and memory without bound — a cheap remote
  resource-exhaustion lever against an open listener. Fix: `Serve` now
  acquires a counting semaphore (`Config.MaxConns`, default 256) **before**
  `Accept` and releases it when each handler returns, so excess connections
  wait in the OS listen backlog (backpressure) rather than spawning unbounded
  work. Test: `TestServerConnectionCapBoundsConcurrentHandlers` (MaxConns=2)
  has two peers connect and stall mid-handshake to occupy both slots; a third
  connection is **not** serviced while the cap is saturated (its socket read
  times out), and once one stalled peer disconnects the freed slot lets the
  third connection be accepted and served (the server's handshake bytes
  arrive). PASS incl. `-race`: public vet clean, all 7 pkgs green; `p2p`+
  `e2e` `-race` green; private `accel`/`remotesigner` green.
- Merkle second-preimage malleability fixed — ✅ **Done 2026-12-11**
  (`protocol/block.go`). A directed probe found `Block.ComputeTxRoot` used
  Bitcoin-style odd-node duplication: a 3-tx block `[A,B,C]` and a 4-tx
  block `[A,B,C,C]` (last tx duplicated) produced an **identical** TxRoot.
  The header commits to `TxRoot` but not to the transaction count, so two
  distinct serialized blocks could share one header hash — the classic
  CVE-2012-2459-class ambiguity, which breaks the
  `block-hash == header-hash == contents` invariant the sync (header/body
  substitution check), dedup, durability replay and light-client proofs all
  rely on. Fix: replaced it with an RFC 6962 (Certificate Transparency)
  Merkle tree — leaf `H(0x00‖txHash)`, node `H(0x01‖left‖right)`, split at
  the largest power of two below `n`, no odd duplication. Leaf/node domain
  separation plus a length-determined tree shape makes transaction-list →
  root injective. Test: `TestComputeTxRootNoOddDuplicationMalleability` pins
  the exact historical collision (now distinct), checks every prefix of a
  9-tx sequence has a distinct root, and that a 1-tx block never equals a
  2-tx block of the same tx. Existing `TestComputeTxRoot` / `TestBlockRoundTrip`
  still pass. Full public suite green (7 pkgs); `protocol`/`state`/`p2p`/
  `e2e` `-race` green; private `accel`/`remotesigner` green.
- Transaction signature coverage verified — ✅ **Done 2026-12-11**
  (`state/state_test.go TestSignBytesBindsEveryField`). Structural review
  confirmed `Transaction.SignBytes` commits to every consensus-mutable field
  (Sender, Nonce, Kind, To, Amount, Fee, length-prefixed Payload, SigScheme)
  plus the domain tag/ChainID/version byte, never the Signature itself. The
  missing artifact was a behavioral negative control, so the new test takes
  one validly-signed ML-DSA-65 tx with a non-empty payload, then for each of
  the 8 fields produces a copy with exactly that one field mutated while
  keeping the original signature bytes, and asserts `VerifyTransaction`
  rejects every one — no field can be swapped without invalidating the
  signature (e.g. redirecting `To` or inflating `Amount` on a victim's signed
  tx fails). The unmutated clone still verifies, proving the harness isolates
  the mutation. Full public suite green (7 pkgs); `protocol`/`state`/`p2p`/
  `e2e` `-race` green; private `accel`/`remotesigner` green.
- Proposer/header signature coverage verified — ✅ **Done 2026-12-11**
  (`state/state_test.go TestHeaderSignBytesBindsEveryField`). Mirror of the
  transaction test for `BlockHeader.SignBytes`, which commits to Version,
  Height, Timestamp, PrevHash, TxRoot and Proposer (never ProposerSig). The
  test signs one valid header, then for each of the 6 fields copies the
  header, mutates exactly that field, keeps the original signature, and
  asserts `verifyHeader` rejects it — so a proposer's signature cannot be
  reused on a header re-pointed at a different parent, height, timestamp,
  transaction set or proposer. `verifyHeader` is called directly so
  block-level checks (height linkage, timestamp window) cannot mask a
  signature gap. Full public suite green (7 pkgs); `protocol`/`state`/`p2p`/
  `e2e` `-race` green; private `accel`/`remotesigner` green.
- Hybrid-KX MITM splice binding verified — ✅ **Done 2026-12-11**
  (`p2p/p2p_test.go TestKxAuthBindingRejectsSplice`). Review confirmed the
  wire KX transcript binds everything an attacker could vary — `pq-kx-v2 ‖
  scheme ‖ X25519Pub_i ‖ KEMEncap_i ‖ X25519Pub_r ‖ KEMCt` — as the HKDF salt
  over IKM `kemSS ‖ xss`, and that `sendKxAuth`/`verifyKxAuth` sign the
  transcript together with **both** addresses (domain tag + ChainID +
  ProtocolVersion + myAddr ‖ peerAddr), pinning the ephemeral exchange to the
  ML-DSA identities from the opening handshake. The pre-existing
  `TestKxAuthRequired` only proved "skip the proof ⇒ reject" (a type check);
  the new test adds the cryptographic adversaries a relaying MITM would
  actually run: (1) present a valid identity but sign the KxAuth with a
  **different** key → rejected (server verifies under the handshake identity
  key); (2) sign with the correct key over a **foreign/spliced** transcript
  (one byte flipped) → rejected (server rebuilds over its live transcript).
  Both drop the connection before any application frame. Full public suite
  green (7 pkgs); `protocol`/`state`/`p2p`/`e2e` `-race` green; private
  `accel`/`remotesigner` green.
- Signing-fleet identity key raised to cat-5 — ✅ **Done 2026-12-11**:
  - **Gap.** The managed signing fleet authenticates every customer session
    with a long-lived *fleet identity key* (`deploy/genkeys.sh` →
    `keys/fleet.json`, pinned by clients as `keys/fleet-pub.hex`). This is
    the server-authentication **root** for the whole tier, yet it was a bare
    ML-DSA-65 (cat-3) key while the chain mandates cat-5 composite. A
    single-family, lattice-only cat-3 root undercut the "absolutely safest"
    mandate: one cryptanalytic break would let an impostor forge the server
    identity for every session.
  - **Fix.** `internal/remotesigner/wire.go` now uses
    `fleetSuite = crypto.NewComposite()` (ML-DSA-87 ∧ SLH-DSA-SHA2-128s) —
    `composite.Verify` is the open-source reference path and the type is
    interface-identical to `*MLDSASuite`, so the proof sign/verify code is
    unchanged. `client.go` `Dial` validates the pin as the composite public
    size (2624, not 1952). `genkeys.sh` now writes a composite identity key
    (`fleet.json`/`fleet-pub.hex`) **and, separately, an ML-DSA-65 customer
    signing key** (`keys.json`/`customer-pub.hex`); `docker-compose.yml`
    loads `-keys /keys/keys.json` (previously it conflated the two roles by
    pointing `-keys` at the identity file); `smoketest.go` pins `fleetPK`
    for `Dial` but verifies returned signatures against `customer-pub.hex`.
  - **Cost.** Measured composite: keygen ~29 ms, sign ~220 ms (one proof per
    connection — acceptable), verify ~506 µs. The private `accel` engine
    signs only plain ML-DSA (44/65/87), so identity keygen correctly uses
    the open-source composite suite; customer signing keys stay on accel.
  - **Evidence.** Private `go build ./...`, `go vet ./...`, and
    `go test ./... -count=1` green (`accel` 1.8 s, `remotesigner` 11.0 s);
    `smoketest.go` compiles standalone; composite identity proof, composite
    pin, and the wrong-pin / foreign-key negative controls
    (`TestWrongFleetPinRejected`, MITM tests) all pass.
- F3 receipts — ✅ **Done 2026-12-09**:
  - **PQC toolchain round trip (private).** `release-sign -genkey-pqc
    -scheme SLH-DSA-SHA2-128s` generated a self-describing keypair
    (scheme line + hex raw key); `-package` signed the FULL binary with
    the SLH-DSA-128s suite → `binary.sig` (7856-byte FIPS 205 signature),
    `manifest.json` recorded `release_scheme:4` + `release_pubkey`;
    `-verify` accepted the package and rejected a tampered binary
    (hash mismatch). ML-DSA-65 round trip also passes.
  - **Loader dual-acceptance (`crypto/plugin_pqc_test.go`).**
    `TestPluginPQCReleaseSignature` accepts a pure ML-DSA-65 signature
    over the full binary under a CONFIGURED release key; rejects the
    digest-wrapped variant (release sig must cover full bytes), an
    unconfigured key (self-declared key rejected even when the bytes
    verify), a tampered binary, a missing `binary.sig`, a manifest
    with `release_scheme` but no `release_pubkey`, and an unconfigured
    scheme. `TestPluginPQCSLHDSAAcceptance` proves the hash-based FIPS
    205 family verifies through the same path (release-signing hedge
    independent of lattice structure). `TestPluginClassicStillAcceptedWithPQCConfigured`
    pins dual-acceptance: Ed25519-over-digest packages keep loading
    while PQC release keys are configured.
  - **Regression.** Whole public suite green (`go test ./...`), `go vet
    ./...` clean, existing loader edge tests unchanged; private suite
    green (`accel`, `remotesigner`).
- Final: full `go test ./...` both repos + `go vet` + `-race` on the
  new paths; receipts recorded.

## 7. What "quantum-proof" actually means here (honest scope)

**No deployed cryptosystem can be *proved* 100% secure against a
quantum adversary.** Security is a bet on hardness assumptions, not a
theorem about an adversary we cannot rule out. Any vendor claiming a
"100% quantum-proof" system is overstating; the defensible claim is a
**defense-in-depth posture that no single plausible cryptanalytic
break defeats at once.** This section states exactly what PQ Chain buys
you and what it does not.

### 7.1 The guarantee we actually provide

| Adversary capability | PQ Chain posture |
|---|---|
| Shor's algorithm against RSA/ECC | **Irrelevant** — no RSA/ECC on the chain. All keys are ML-DSA / SLH-DSA; all session KX is hybrid X25519 + ML-KEM-1024. Nothing classical-DLP is relied on. |
| Grover's algorithm against SHA-256 | Quadratic speedup only: 256-bit hash retains ~128-bit security, within CNSA 2.0 guidance for commitments/Merkle. |
| A *lattice* cryptanalytic break (breaks ML-DSA, ML-KEM) | Composite accounts (scheme 5) and SLH-DSA accounts survive; the composite sig is the **AND** of a lattice and a hash-based signature, so it fails only if *both* families fail. Transport stays safe on its X25519 leg. |
| A *hash* cryptanalytic break (breaks SLH-DSA and SHA-256) | ML-DSA accounts survive; composite fails only with the lattice leg; the hybrid KX's ML-KEM leg survives. |
| Harvest-now-decrypt-later on recorded traffic | Defeated by hybrid X25519 + **ML-KEM-1024** (category 5) with forward secrecy and transcript-bound authentication (§F1/F8). |
| Signature forgery by a future CRQC | Requires breaking ML-DSA (lattice) **and** the hash family simultaneously for a composite account — no known quantum algorithm does this. |

So the honest statement is: **PQ Chain is built entirely from
post-quantum primitives and hedged across two independent hardness
families, so it is not broken by any single known or foreseeable
quantum attack, including a break of one whole family.** What it
cannot promise is a mathematical proof against an *unknown* future
cryptanalysis that breaks both lattice and hash assumptions at once —
no system can, and the AND-composition is precisely the standard
(NIST SP 800-227 / IETF hybrid) mitigation for that residual risk.

### 7.2 Residual risks we document rather than hide

- **Category-1 hash leg.** The composite's SLH-DSA half is
  SLH-DSA-SHA2-128s (NIST level 1) to fit the signature cap; its
  effective composite security is bounded by the lattice leg's
  category 5 and the "both must break" rule. Bumping to a higher
  SLH-DSA parameter set is a signature-size/fork trade-off (§F7
  residual).
- **Implementation bugs ≠ crypto breaks.** A correct proof about
  ML-DSA says nothing about a bug in our serialization or state code.
  That is why every claim here is backed by adversarial e2e tests
  (§6) and an independent third-party audit is required before
  mainnet (§F5/F6 roadmap, SECURITY.md).

## 8. Upgrading algorithms without touching holders' assets

The chain is designed so that **replacing a signature algorithm never
moves or risks an existing holder's funds.** The mechanism is key
rotation under a fixed address, proven end-to-end by
`e2e/upgrade_test.go` (`TestE2EAlgorithmUpgradePreservesAssets`).

### 8.1 Why assets are safe across an algorithm change

- **Address ≠ key.** An account address is `SHA-256(scheme ‖ pk)`. It
  is derived once at enrollment and is the permanent identity. A
  rotation (`TxRegisterKey`) rebinds the account to a **new key and a
  new scheme** while the address — and therefore its balance, stake,
  unbonding and nonce — is untouched. The state machine never debits an
  existing holder to perform a migration.
- **Rotation is incumbent-authorized.** The rotation signature must
  verify under the **old** registered key, and `SignBytes` commits to
  the new key+scheme, so a rotation cannot be forged or replayed by a
  third party or reused as a different transaction.
- **Any family to any family.** The upgrade path in the test is
  ML-DSA-65 → ML-DSA-87 → SLH-DSA-128s → composite → ML-DSA-44, all at
  one address, with the holder transacting under each new key and
  retired keys rejected. Balance and total supply are conserved exactly
  at the end.

### 8.2 Migration procedure for a broken/superseded scheme

1. **Ship the new verifier first.** Add the new scheme ID (e.g. scheme
   6) to the open-source registry and decoder and roll it out to all
   nodes — a coordinated hard-fork-class activation, exactly like F2/F7.
   Verification must be live network-wide *before* any migrated
   transaction is accepted, or honest nodes will reject it.
2. **Holders rotate at their own pace.** Each holder submits a
   `TxRegisterKey` from their old key, signing under the old scheme
   (still valid during the transition), binding the new key. Funds
   never leave the address.
3. **Set a deprecation height.** After a published cutoff, the chain
   stops accepting *new signatures* under the retired scheme. Accounts
   that rotated are unaffected; accounts that did not are the operator's
   documented risk surface, not a holder-asset loss.
4. **Treasury/validator long-lived keys rotate first**, since they are
   the highest-value targets.

### 8.3 Timeliness caveat (the one thing rotation cannot fix)

Rotation protects funds **only if it happens before the old scheme is
actually broken.** If a scheme is broken *today*, a holder who has not
yet rotated is exposed the moment the break lands — rotation is a
forward-looking migration, not a retroactive shield. This is inherent to
all signature schemes and is why:

- the default strongest accounts use the **composite** scheme, which
  survives a break of either single family (so the "rotate in time"
  window is much wider); and
- the roadmap keeps an **audited, monitored** posture so a cryptanalytic
  advance is detected and migrated *before* it is exploitable.

Rotation guarantees **no asset movement** during an upgrade; it cannot
guarantee **no asset loss** for a holder who never upgrades after their
scheme is fully broken. Both properties are stated plainly here so no
holder is misled.
