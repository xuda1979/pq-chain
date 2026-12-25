# PQ Chain — Public (Open Source)

[![Go](https://img.shields.io/badge/Go-1.27-blue.svg)](https://go.dev/dl/)
[![CI](https://github.com/xuda1979/pq-chain/actions/workflows/ci.yml/badge.svg)](https://github.com/xuda1979/pq-chain/actions)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![FIPS](https://img.shields.io/badge/FIPS-204-green.svg)](https://csrc.nist.gov/pubs/fips/204/final)

PQ Chain is a development blockchain with open verification for ML-DSA
([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and SLH-DSA
([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). A separate network
profile requires both signatures on every block and transaction. The
protocol has no independent mainnet audit or certification.

Everything a node needs to **validate the chain** is in this repository,
in the open — Apache-2.0, `go get`-able, no closed-source dependencies
in the consensus path.

> **Design rule:** Verify is open, Sign may be accelerated.

## What lives here (and what deliberately does not)

| Component | Here? | Why |
|---|---|---|
| Block / transaction / header formats | ✅ | Consensus requires identical serialization everywhere |
| Canonical hashing, Merkle tx root | ✅ | Every node must compute the same hashes |
| ML-DSA-44/65/87 **verification** | ✅ | Red line: verification must never be closed-source |
| ML-DSA **reference signing** | ✅ | The network must work with zero proprietary code |
| Plugin ABI (wire protocol, loader, signature checks) | ✅ | So vendor plugins are interoperable and auditable |
| Accelerated signing / GPU prover / HSM backends | ❌ | Commercial modules live in the private repo |

## Design rule

**Verify is open, Sign may be accelerated.**

Validators use the registered public suite for every transaction and
proposer signature. An optional plugin can generate signatures. It has
access to any private key passed to it, so use only trusted software.

## Layout

```
protocol/   canonical types: block, transaction, hashing, serialization
crypto/     PQ suites (ML-DSA-44/65/87, SLH-DSA-SHA2-128s, composite
            ML-DSA-87 ∧ SLH-DSA-128s), hybrid X25519+ML-KEM-1024 session
            transport, plugin loader, key wipe
plugin/     node⇄plugin wire protocol (client and server side)
p2p/        hybrid-handshake transport, header-first chain sync
state/      account state machine, staking, tx/block application, fees
store/      append-only block journal (crash-safe, flock writer exclusion)
```

## Status & roadmap

| Area | Status |
|---|---|
| Canonical protocol (serialization, hashing, Merkle) | ✅ tested |
| ML-DSA verification (44/65/87) | ✅ tested, consensus-critical |
| SLH-DSA (FIPS 205) verification + signing | ✅ tested |
| Composite hybrid signatures (ML-DSA-87 ∧ SLH-DSA-128s) | ✅ tested |
| Reference signer (network works with zero closed source) | ✅ tested |
| State machine, staking, key rotation, nonce replay protection | ✅ tested |
| P2P: hybrid X25519+ML-KEM-1024 handshake, authenticated KX, sync | ✅ tested (multi-node e2e over TCP) |
| Persistence: crash-safe journal, flock writer exclusion, replay | ✅ tested |
| Adversarial / hostile-peer behavior, fuzzing | ✅ tested (`-race`, fuzz decoders) |
| Plugin ABI + signed-plugin loader | ✅ tested (subprocess round-trip) |
| Public testnet | 🚧 next |
| Third-party security audit | Required before mainnet |

This repository defines, validates, transports and persists the chain:
P2P sync, crash-safe storage and adversarial multi-node behavior are
covered by integration tests. What remains before mainnet is a public testnet
and an independent third-party audit (see Security policy).

## Quick start

Use a supported, patched Go toolchain (tested with 1.27.5). The vendored
tree supports offline builds. The interoperability checks are separate.

```sh
go vet ./...
go build ./...
go test -timeout 45m -count=1 ./...
go test -timeout 80m -race -count=1 ./...
go test -tags openssl -run TestOpenSSLInteroperability ./crypto  # OpenSSL 3.5+
./scripts/check-acvp.sh  # downloads pinned NIST sample vectors
```

## Requiring two signatures

For a **new, coordinated development network**, use scheme 5 for all keys.
Each signature contains both ML-DSA-87 and SLH-DSA-SHA2-128s over the same
message. Genesis stake is deducted from the funded amount.

```go
// validatorPK is a fresh composite public key, authenticated out of band.
genesis, registry, err := state.NewCompositeGenesis([]state.CompositeAllocation{
    {PublicKey: validatorPK, Amount: 10 * state.MinStake, Stake: state.MinStake},
})
if err != nil {
    return err
}
next, err := state.ApplyBlock(genesis, registry, block)
```

Use the returned sealed registry for validation, peer identities and journal
replay. Recreate it with `crypto.NewCompositeRegistry()` on restart. Keep
the registry separate from any permissive service configuration. It also
restricts the destination scheme of key rotations. The lower-level
`State.ApplyTransaction` performs accounting only and cannot authenticate
transactions. Always validate blocks with `state.ApplyBlock`.

The original `NewGenesis` and `NewRegistry` APIs still permit mixed
networks. **Do not switch one validator on an existing network.** A policy
change requires an agreed activation and migration of existing keys.
Confirm recipient addresses derive from composite keys before funding
them. Use independent keys per network. The wire ID is still
`pq-chain-devnet-0`, and an address alone does not reveal its scheme.

## Peer handshake

Clients send their v2 identity greeting first, as the bundled client
already does. The server validates that greeting before creating its own
signature. Third-party clients that wait for a server greeting must
send first. Peer authorization is a separate policy. Only use application
frames after both transcript proofs succeed.

## Optional accelerated signing

Pin a dedicated release public key through a separate authenticated channel.
The release scheme identifies the publisher. The second argument selects
the transaction algorithm that the plugin must report.

```go
pins := []crypto.ReleaseKey{{Scheme: protocol.SchemeMLDSA87, PublicKey: releasePK}}
signer, closePlugin, err := crypto.LoadPQAcceleratedSigner(dir, protocol.SchemeMLDSA65, pins)
if err != nil {
    return err
}
defer closePlugin()
```

`crypto.VerifyPluginPackage(dir, pins)` checks without executing. The PQ
loader verifies the same bytes it stages for execution. To require both
families, supply only a scheme 5 release pin. The package contains a
regular executable (up to 128 MiB), `manifest.json` (up to 64 KiB) and
`binary.sig` (up to 16 KiB). The signature authenticates the executable.
Manifest name, vendor and version remain advisory. Enforce rollback rules
separately. Never derive a trust pin from the package itself.

The legacy global loader can accept Ed25519 if explicitly configured.
New plugins use inherited stdin/stdout pipes when negotiated, with logs on
stderr. ABI 1 peers can still select a private Unix socket. Reconnect after
session errors or usage limits. See [security scope](docs/QUANTUM-SECURITY.md).

## Open-source policy

The normative statement of the open-core split — what is open, what may
be proprietary, and the compliance rules the proprietary side follows —
is [docs/OPEN-SOURCE-POLICY.md](docs/OPEN-SOURCE-POLICY.md) (bilingual,
the whitepaper "open-source policy" chapter).

## Security policy

- Verification logic must remain open-source — it is consensus-critical.
  Changes to `crypto/MLDSASuite.Verify`, `protocol.*` hashing or
  serialization are hard-fork hazards and need a BIP-style review.
- Report vulnerabilities privately via GitHub private vulnerability
  reporting (see SECURITY.md).
- Third-party cryptographic audit of this repository is a release
  requirement for mainnet.

## License

Apache-2.0 (see LICENSE). This license is chosen deliberately: it permits
dynamic linking with proprietary plugins (the commercial distribution
model) while keeping the protocol fully open. Do NOT relicense to GPL.

## Trademark / branding

The project name and logo are trademarks of the project owner; the
Apache-2.0 grant covers code, not branding.
