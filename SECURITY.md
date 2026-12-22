# Security Policy

## Supported Versions

| Release Line | Status | Security Fixes |
| --- | --- | --- |
| `4.x` (Kairos Rails R4 / Java 21) | Active | Supported |

## Threat Model & In-Scope Security Properties

Kairos Rails R4 provides deterministic in-memory economic security primitives and a hardened NDJSON micro-sidecar protocol. The following properties are security-critical and any bypass is treated as a high- or critical-severity vulnerability:

1. **Persistent Reputation Debt (`Audit C3/C4`)**: Any path allowing a peer with `reputationDebt > 0` to become eligible for E1 dispatch, bypass `10,000 bps` (100%) mandatory auditing, invite new peers, or accrue positive reputation before retiring all debt.
2. **Anti-Rehypothecation & Single-Slash Lock (`Round-3 C3`)**: Any path allowing an inviter to stake more than `reputation - stakedRepLocked`, slash an `InviteBond` more than once, or unlock/corrupt a sibling peer's locked reputation.
3. **Permanent 20% Residual Sleeper-Cell Floor (`Round-4 H6`)**: Any path reducing an active unslashed bond below its residual floor (`2,000 bps` default) past Day 365, backdating `currentDay < bond.createdDay` or `bond.createdDay < 0`, or triggering signed/unsigned integer overflow or wraparound.
4. **3-Hop Bidirectional Audit Elevation**: Any graph traversal flaw that drops ancestors or descendants within 3 hops, fails to halt at hop 4, or loops infinitely.
5. **Deterministic SHA-256 Sampling (`|` Delimiter Injection)**: Any input crafting that causes field-boundary ambiguity in `kairos-audit-select-v2|<room>|<genesisId>|<jobId>|<workerId>|<epochEntropy>` or cross-language bucket divergence across Java 21, TypeScript, JavaScript (ESM), ISO C11, C++20, Go, Rust, and Python 3.
6. **Flat Sybil-Invariant Demurrage (`Audit H5`)**: Any splitting across $N$ accounts or liquid-to-escrow movement that yields systematic fee evasion beyond single-cent integer truncation, or any 64-bit integer overflow.
7. **Hardened NDJSON Sidecar (`StrictJsonParser` & 64 KiB Reader)**: Any heap-exhaustion bypass above `65,536` bytes per line, invalid/overlong/CESU-8 UTF-8 acceptance, duplicate-key differential, nesting depth bypass past 16 (including empty `{}`/`[]`), unpaired UTF-16 surrogate smuggling, unescaped control characters, or high-S ECDSA signature malleability.

## Integration Boundaries (Out of Scope for In-Memory Primitives)

Deployments embedding Kairos Rails R4 are responsible for:
- Persistent crash-safe state storage and consensus replication across nodes.
- Authenticated transport (mTLS, Noise, or signed envelopes) and replay protection across restarts.
- Cryptographically unpredictable `epochEntropy` generation (e.g., VRF or finalized block hash committed after job assignment).
- OS/container isolation and key storage for long-lived signing keys.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities.

1. Prepare a minimal reproduction (failing test vector, input JSON line, or cross-language divergence diff) together with expected vs. actual behavior.
2. Report privately via the repository's private security advisory channel or designated maintainer security contact.
3. Maintainers aim to acknowledge reports within **72 hours**, confirm severity and affected invariants within **7 days**, and publish a coordinated patch with regression tests in all 8 conformance languages.
