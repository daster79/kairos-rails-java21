---
license: mit
language:
  - en
pretty_name: "Kairos Rails R4 Conformance Vectors & Economic Security Benchmarks"
tags:
  - kairos-rails
  - java21
  - economic-security
  - anti-sybil
  - polyglot
  - mit
size_categories:
  - n<1K
---

# Kairos Rails R4 — Conformance Vectors & Economic Security Benchmarks

**Kairos Rails R4** is a zero-dependency, **MIT-licensed** economic security specification, **Java 21 LTS** reference implementation (packaged with standard OpenJDK 21 `jlink`: `java.base` + `jdk.crypto.ec`), hardened strict RFC 8259 bounded-64 KiB NDJSON micro-sidecar, and **8-language byte-for-bit conformance suite** (**Java 21, TypeScript, JavaScript/ESM, ISO C11, C++20, Go, Rust, and Python 3**).

## Dataset & Artifact Summary

This repository bundles deterministic test vectors, cross-language conformance outputs, formal economic simulation harnesses, and microbenchmark results for five anti-Sybil economic security invariants:

1. **Persistent `reputationDebt`**: Eliminates `R_min = 0` resets; enforces E1 dispatch bans, `10,000 bps` (100%) mandatory auditing, and debt-first clean-job retirement.
2. **Permanent 20% (`2,000 bps`) Residual Sleeper-Cell Invite Bond Floor**: Prevents bond decay to `0%` past Day 365; enforces anti-rehypothecation (`available = reputation - stakedRepLocked`), single-slash locks, atomic backdate rejection, and overflow-free 64-bit / `BigInteger` / 128-bit arithmetic up to `INT64_MAX`.
3. **3-Hop Bidirectional Collusion Audit Elevation**: Depth-decaying `50% / 25% / 12.5%` audit boost propagating to both ancestors and descendants, halting cleanly at hop 4, with explicit `< 31` shift-wrap protection.
4. **Deterministic SHA-256 Audit Sampling**: `bucket = u64_be(SHA256("kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy)[0..8]) % 10000` with strict `|` and `NUL` injection rejection.
5. **Flat Sybil-Invariant Demurrage**: Overflow-free flat burn applied symmetrically across `(liquid + escrowed)` balances (`0.00%` whale-split or escrow-hiding evasion).

## Included Files

| Path | Description |
| --- | --- |
| `conformance/vectors/kairos_r4_vectors.json` | Canonical `kairos-rails-r4-conformance-v1` constants, SHA-256 sampling vectors (`8147`, `9400`, `356`), domain-hash lineage vector (`cea95e4972e6084a`), and 34-field expected canonical conformance JSON |
| `java21/src/main/java/org/kairos/rails/` | Java 21 LTS reference engine (`KairosR4Engine.java`), hardened RFC 8259 + SunEC NIST P-256 low-S NDJSON sidecar (`HardenedNdjsonSidecar.java`), 32-test sidecar suite, and ODE + 4,500-node Day-420 sleeper-cell simulation & microbenchmark suite |
| `java21/Dockerfile.jlink` | Reproducible 3-stage distroless `FROM scratch` container packaging `java.base,jdk.crypto.ec` (`28M` uncompressed locally vs `330M` full JDK) |
| `conformance/{typescript,javascript,c11,cpp,go,rust,python}/` | Seven zero-dependency polyglot conformance implementations verified bit-for-bit identical to Java 21 (including publish-ready MIT npm package `kairos-rails-r4` at `8.5 kB` packed and stdlib-only Python 3 port) |
| `WHITEPAPER.md` & `TESTS_AND_FINDINGS.md` | Formal specification, proofs, complete test catalog, and adversarial security review findings |
| `scripts/verify_all.sh`, `Makefile` & `.github/workflows/ci.yml` | Cross-platform (macOS + Linux `ubuntu-latest`) 8-language compiler, sanitizer, race-detector, `unittest`, parity, and live `jlink` verification automation |

## Canonical Checksums & Measured Benchmarks

Measured on `Darwin 27.3.0 arm64` (OpenJDK `21.0.12.1`, Node `v22.23.4`, Apple clang `21.0.0`, Go `1.27.4`, Rust `1.98.0`, Python `3.15.3`); verified on Linux `ubuntu-latest` CI (OpenJDK 21 Temurin, Node 22, Go 1.24, Python 3.12, Rust stable, GCC/G++):

| Benchmark / Verification Metric | Measured Result |
| --- | --- |
| **8-Language Canonical JSON Parity (`diff -u`)** | `0 bytes` across Java 21, TS, JS/ESM, ISO C11, C++20, Go, Rust, Python 3 (`34/34` vector fields) |
| **Canonical 938-Byte Output SHA-256** | `c25f4b7b7f490908019b3915543bd02e2957ae702bb03cc6ec3a0217971f3854` |
| **Java 21 Hardened NDJSON Sidecar Suite** | `32 / 32` PASS (`164.3 ms`) |
| **Minimal `jlink` Runtime (`java.base,jdk.crypto.ec`)** | **`28M`** (`28,704 KiB`) vs **`330M`** full OpenJDK 21 (**91.5% reduction**) |
| **Java 21 Throughput (`shouldAuditJob` / `resolveAuditedJob` / `demurrage`)** | `1.88M–2.01M ops/s` / `8.13M–10.61M ops/s` / `124.8M–136.5M ops/s` |
| **60-Month 30% Sybil Wave ODE (RK4 = RK45 = Exact, `< 1e-6`)** | **R4:** `min 0.9229`, `final 0.9920` vs **Unprotected:** `min 0.2782`, `final 0.7908` |
| **45% Sleeper-Cell Day-420 Defection (`4,500` nodes, 30 rounds)** | **R4:** **`-€11.77M`** (`4,500/4,500` caught, `4.49` avg jobs) vs **Unprotected:** **`+€3.14M`** |

## Reproducing Locally

```bash
bash scripts/verify_all.sh
```

## Limitations & Scope

- Kairos Rails R4 implements deterministic in-memory economic security primitives and a stdio NDJSON sidecar; durable persistence, consensus replication, authenticated network transport, and unpredictable post-assignment `epochEntropy` generation are the responsibility of the host system.
- All source code, vectors, and documentation are licensed under the **MIT License**. Redistributed container images built from `java21/Dockerfile.jlink` include an upstream OpenJDK 21 modular JRE subject to OpenJDK's upstream license (`GPL-2.0 with the Classpath Exception`).

## License & Citation

- **License:** MIT (`SPDX-License-Identifier: MIT`)

```bibtex
@software{kairos_rails_r4_2026,
  title   = {Kairos Rails R4: Economic Security Primitives, 8-Language Conformance, and Ultra-Slim Java 21 Micro-Runtime},
  author  = {{Kairos Rails Contributors}},
  year    = {2026},
  version = {4.0.0},
  license = {MIT}
}
```
