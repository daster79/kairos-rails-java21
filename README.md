# Kairos Java 21 Security Engine (`kairos-rails-java21`) — Zero-Dependency Java 21 Library, Hardened Sidecar & 8-Language Conformance Suite

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Java 21 LTS](https://img.shields.io/badge/Java-21%20LTS%20%2B%20jlink-orange.svg)](./java21/Dockerfile.jlink)
[![npm: kairos-rails-r4](https://img.shields.io/badge/npm-kairos--rails--r4-CB3837.svg)](https://www.npmjs.com/package/kairos-rails-r4)
[![8-Language Parity](https://img.shields.io/badge/Conformance-8%2F8%20Byte--Identical-brightgreen.svg)](./scripts/verify_all.sh)
[![Linux CI](https://img.shields.io/badge/CI-ubuntu--latest%20%2B%20macOS-blue.svg)](./.github/workflows/ci.yml)
[![Zero Dependencies](https://img.shields.io/badge/Runtime%20Dependencies-0-informational.svg)](./conformance/javascript/package.json)

> **Package & Release Links:**
> - **Java 21 Library JAR (`kairos-rails-java21-4.0.0.jar`, `0` deps, Maven/Gradle/JitPack):** https://github.com/daster79/kairos-rails-java21/releases/tag/v4.0.0 (`io.github.daster79:kairos-rails-java21:4.0.0` / JitPack `com.github.daster79:kairos-rails-java21:v4.0.0`)
> - **npm (Node.js / TypeScript ESM + `.d.ts`):** https://www.npmjs.com/package/kairos-rails-r4 (`npm install kairos-rails-r4`)
> - **GitHub Releases & SHA-256 Checksums (`SHA256SUMS.txt`):** https://github.com/daster79/kairos-rails-java21/releases/tag/v4.0.0

**Kairos Rails R4** is an open-source, zero-dependency **MIT-licensed** economic security specification, **Java 21 LTS** reference implementation, hardened **RFC 8259** bounded **NDJSON** micro-sidecar, and **8-language bit-for-bit conformance suite** (**Java 21, TypeScript, JavaScript/ESM, ISO C11, C++20, Go, Rust, and Python 3**).

> **Architecture Note:** Kairos Rails R4 builds strictly on **standard OpenJDK 21 LTS** (`javac --release 21`) and packages its sidecar using the standard JDK **`jlink`** tool (`java.base` + `jdk.crypto.ec`). It does **not** fork, patch, or modify the Java language, compiler, or JVM.

---

## Why Kairos Rails R4 Was Built

Decentralized compute networks, federated task schedulers, and peer-to-peer verification markets repeatedly fail against rational adversaries under four structural vulnerabilities:

1. **Zero-Floor Reputation Resets (`R_min = 0`)**: Clamping slashed reputation at zero lets a malicious worker cheat repeatedly once depleted, paying no marginal penalty.
2. **Sleeper-Cell Defection Past Bond Expiry**: Invitation bonds that decay to `0%` after a fixed maturation window allow an adversary to warm up thousands of Sybil accounts, wait out the taper, and defect simultaneously at zero sponsor cost.
3. **Reputation Rehypothecation & Single-Tree Collusion**: Allowing an inviter to stake the same reputation across multiple invitees—or auditing only the caught leaf without elevating scrutiny on its parent, siblings, and descendants—lets colluding subtrees extract profit faster than audits catch them.
4. **Progressive Demurrage Evasion & Protocol Differentials**: Progressive balance taxes are trivially defeated by splitting holdings across Sybil accounts or parking funds in escrow; meanwhile, permissive JSON parsers and malleable ECDSA verifiers create cross-runtime consensus splits and heap-exhaustion DoS vectors.

Kairos Rails R4 replaces these vulnerable primitives with a compact, deterministic, overflow-free economic security engine and a hardened stdio IPC sidecar verified bit-for-bit across eight programming languages on macOS and Linux.

---

## Core Mechanisms & Mathematical Invariants

All parameters below reflect the canonical defaults in `conformance/vectors/kairos_r4_vectors.json` (`BPS_DENOMINATOR = 10,000`, `1 bps = 0.01%`).

### 1. Persistent `reputationDebt` (No `R_min = 0` Reset)

When a worker or auditor diverges on an audited job with slash penalty $S = 120$ (`divergenceRepSlash`) and current reputation $R \ge 0$:

$$
\text{repBurned} = \min(R, S), \qquad
\text{debtAdded} = \max(0, S - R)
$$

$$
R' = R - \text{repBurned}, \qquad
D' = \text{sat\_add}(D, \text{debtAdded})
$$

- **E1 Dispatch Ban**: `e1DispatchEligible` is strictly `(D == 0)`. Any peer carrying `reputationDebt > 0` is barred from E1 work dispatch and cannot invite new peers.
- **100% Mandatory Auditing**: A peer's effective audit rate is:

$$
\text{rate}(p) =
\begin{cases}
10{,}000\text{ bps} & \text{if } D > 0 \lor (\text{graduated} \land R = 0) \\
\min\big(10{,}000,\; \text{base}(p) + \text{auditBoostBps}\big) & \text{otherwise}
\end{cases}
$$

  where $\text{base}(p) = \max(\text{baseRateBps}, \text{minFloorBps}) = 800\text{ bps}$ (8%) for graduated peers and $\text{probationRateBps} = 3{,}500\text{ bps}$ (35%) for probationary peers.
- **Debt-First Retirement**: Every clean audited job grants $G = 10$ (`cleanRepGain`), applied to `reputationDebt` **before** any positive `reputation` accrues, while decaying `auditBoostBps` by `250 bps` per clean audit.

### 2. Permanent 20% Residual Sleeper-Cell Bond Floor & Anti-Rehypothecation

To invite a new peer with bond stake $B > 0$, an inviter must hold `reputationDebt == 0` and sufficient unencumbered reputation:

$$
\text{available} = R_{\text{inviter}} - \text{stakedRepLocked}_{\text{inviter}} \ge B
$$

Upon invitation, $\text{stakedRepLocked}_{\text{inviter}} \leftarrow \text{stakedRepLocked}_{\text{inviter}} + B$. For an unslashed bond created on day $d_0$ with full-bond period $t_{\text{full}} = 90$, taper end $t_{\text{end}} = 365$, and residual floor $\phi = 2{,}000\text{ bps}$ (20%), the slashable stake on day $d \ge d_0$ (with $\Delta = d - d_0$ and $F = \lfloor B \cdot \phi / 10{,}000 \rfloor$) is:

$$
B_{\text{eff}}(d) =
\begin{cases}
0 & \text{if slashed or } B \le 0 \\
F & \text{if inactive} \\
B & \text{if } \Delta \le t_{\text{full}} \\
F & \text{if } t_{\text{end}} \le 0 \lor t_{\text{end}} \le t_{\text{full}} \lor \Delta \ge t_{\text{end}} \\
F + \left\lfloor \dfrac{(B - F)\,(t_{\text{end}} - \Delta)}{t_{\text{end}} - t_{\text{full}}} \right\rfloor & \text{if } t_{\text{full}} < \Delta < t_{\text{end}}
\end{cases}
$$

- **Permanent Sleeper-Cell Floor**: Even at Day 420 or Day 3,650, $B_{\text{eff}}(d) = F = \lfloor 0.20\,B \rfloor > 0$.
- **Single-Slash Lock**: Slashing consumes the bond once (`slashed = true`, `active = false`), burns $B_{\text{eff}}(d)$ from the inviter (spilling into inviter `reputationDebt` if needed), and unlocks only that bond's original `stakedReputation` so sibling locks remain isolated.
- **Atomic Backdate Rejection & Overflow Safety**: Requests with $d < 0$, $d_0 < 0$, or $d < d_0$ are rejected before any state mutation; all taper multiplications use exact `BigInteger` / 128-bit intermediate arithmetic up to `INT64_MAX`.

### 3. 3-Hop Bidirectional Collusion Audit Elevation

When a worker is slashed (`slashAuditBoostBps = 2,500`), breadth-first traversal propagates halving audit boosts up to `MAX_TREE_FLAG_DEPTH = 3` hops in **both** directions (ancestors and descendants):

$$
\Delta\text{boost}(h) =
\begin{cases}
\lfloor \text{initialBoostBps} / 2^{h} \rfloor & \text{if } 1 \le h \le \min(H_{\max}, 30) \\
0 & \text{otherwise}
\end{cases}
$$

For default `2,500 bps`: hop 1 receives **`+1,250 bps`** (50%), hop 2 receives **`+625 bps`** (25%), hop 3 receives **`+312 bps`** (12.5%), and hop 4 receives **`0 bps`**. Guarding $h < 31$ eliminates 32-bit shift-count wraparound (`>> 32`) across all 8 language implementations (Java 21, TypeScript, JavaScript, ISO C11, C++20, Go, Rust, and Python 3).

### 4. Deterministic SHA-256 Audit Sampling (`|` Injection Defense)

Every job audit decision is deterministically verifiable by any peer without interactive randomness:

$$
\text{preimage} = \texttt{"kairos-audit-select-v2|"} \Vert \text{room} \Vert \texttt{"|"} \Vert \text{genesisId} \Vert \texttt{"|"} \Vert \text{jobId} \Vert \texttt{"|"} \Vert \text{workerId} \Vert \texttt{"|"} \Vert \text{epochEntropy}
$$

$$
\text{bucket} = \operatorname{u64\_be}\!\big(\operatorname{SHA256}(\text{preimage})[0..8]\big) \bmod 10{,}000, \qquad
\text{shouldAudit} \iff \text{bucket} < \text{rate}(\text{worker})
$$

All fields strictly reject `|` and `NUL` (`0x00`) bytes prior to ASCII whitespace trimming, preventing field-boundary smuggling. Replay protection is enforced via a bounded FIFO window of `65,536` trimmed job IDs (`MAX_JOB_ID_LEN = 128` UTF-8 bytes) and peer capacity is bounded at `MAX_PEERS = 65,536`.

### 5. Flat Sybil-Invariant Demurrage Over `(liquid + escrowed)`

Flat demurrage at rate $r \in [0, 10{,}000]\text{ bps}$ (default `50 bps` = 0.50%) is applied symmetrically to both liquid and escrowed balances using overflow-free quotient/remainder decomposition:

$$
\operatorname{mulDivBps}(x, r) = \left\lfloor \frac{x}{10{,}000} \right\rfloor r + \left\lfloor \frac{(x \bmod 10{,}000)\,r}{10{,}000} \right\rfloor
$$

$$
\text{burn}_{\text{liq}} = \operatorname{mulDivBps}(L, r), \qquad
\text{burn}_{\text{esc}} = \operatorname{mulDivBps}(E, r), \qquad
\text{burn}_{\text{total}} = \text{sat\_add}(\text{burn}_{\text{liq}}, \text{burn}_{\text{esc}})
$$

Splitting a `1,000,000`-cent balance (`600,000` liquid + `400,000` escrowed) across 10 accounts (`60,000` + `40,000` each) or hiding 100% in escrow (`0` + `1,000,000`) burns the exact same **`5,000` cents** (`0.00%` evasion).

### 6. Hardened RFC 8259 Bounded NDJSON Sidecar & Minimal `jlink` Runtime

`HardenedNdjsonSidecar` exposes the R4 engine, NIST P-256 canonical low-S signing/verification (`jdk.crypto.ec`), and BFT quorum validation over newline-delimited JSON on `stdin`/`stdout` with:

- **Byte-level `65,536`-byte line cap** enforced *before* heap string materialization (handles exact LF/CRLF and EOF boundaries and drains oversized lines cleanly so subsequent lines recover).
- **Strict UTF-8 decoding** (`CodingErrorAction.REPORT`—rejects invalid bytes, overlong encodings, and CESU-8 surrogates).
- **Zero-dependency strict RFC 8259 JSON parser** rejecting duplicate keys at all levels, nesting depth `> 16` (including empty `{}` and `[]`), unpaired UTF-16 surrogates, non-ASCII hex digits, unescaped control characters `< 0x20`, trailing tokens, and malformed/oversized numbers (`> 1,024` chars; `BigInteger` capped at `64` decimal digits).
- **Canonical IEEE P1363 NIST P-256 low-S ECDSA** (`SHA256withECDSAinP1363Format`), strictly rejecting malleable high-S signatures ($s > \lfloor n/2 \rfloor$).
- **Ultra-slim `jlink` modular runtime**: `java.base,jdk.crypto.ec` (`28M` uncompressed locally vs `330M` full OpenJDK 21 JDK — **91.5% smaller**), with a reproducible 3-stage `FROM scratch` non-root (`UID 1000`) container in [`java21/Dockerfile.jlink`](./java21/Dockerfile.jlink).

---

## Real-World Use Cases

- **Decentralized Compute & AI Inference Networks**: Deterministic spot-checking of offloaded inference, fine-tuning, or batch jobs with non-resettable worker liability and sponsor accountability.
- **Peer-to-Peer Verification & Indexing Meshes**: Detecting coordinated Sybil subtrees via 3-hop bidirectional audit elevation without central identity authorities.
- **Polyglot Microservice Controllers**: Running identical economic settlement rules in Java 21 backend services, TypeScript/JavaScript web gateways, Python 3 ML/agent orchestrators, Go schedulers, Rust validators, and C11/C++20 edge workers with zero cross-language drift.
- **Resource-Constrained Containers & Sidecars**: Embedding the `28M` `jlink` NDJSON sidecar alongside any host runtime (Python, Node, Go, Rust) via stdio pipes with strict 64 KiB memory framing.

---

## Quickstart Across All 8 Languages

### One-Command Full 8-Language Verification (macOS & Linux)

```bash
bash scripts/verify_all.sh
# or via the root Makefile:
make verify
```

Runs compiler `-Werror` / `-D warnings` / ASan+UBSan / Go `-race` / Python `unittest` checks across all 8 languages, verifies a `0`-byte `diff -u` on the 938-byte canonical conformance JSON, validates `34/34` vector fields against `conformance/vectors/kairos_r4_vectors.json`, runs `npm pack --dry-run`, and builds + smoke-tests a live `jlink` (`java.base,jdk.crypto.ec`) micro-runtime. Also runs automatically on Linux (`ubuntu-latest`) via [`.github/workflows/ci.yml`](./.github/workflows/ci.yml). Additional Makefile shortcuts: `make java`, `make python`, `make test`, `make clean`.

### 1. Standalone Java 21 Security Engine Library (JAR, Maven & Hardened Sidecar)

Build the zero-dependency production JAR, sources JAR, and Javadoc JAR (also attached with `SHA256SUMS.txt` on the [`v4.0.0` GitHub Release](https://github.com/daster79/kairos-rails-java21/releases/tag/v4.0.0)):

```bash
# Build dist/kairos-rails-java21-4.0.0.jar (+ -sources.jar, -javadoc.jar) & run live JAR smoke tests
make jar

# Or run the standalone hardened NDJSON + P-256 Low-S sidecar directly from the JAR:
printf '{"op":"health"}\n{"op":"audit_bucket","job_id":"job-deterministic-001","worker_id":"peer-alpha-01","epoch_entropy":"epoch-2026-block-26581"}\n' \
  | java -XX:+UseSerialGC -Xms16m -Xmx64m -jar dist/kairos-rails-java21-4.0.0.jar
```

Drop-in Maven coordinate (zero external dependencies; standard `java.base` + `jdk.crypto.ec` only, via GitHub Packages `io.github.daster79:kairos-rails-java21:4.0.0` or JitPack `com.github.daster79:kairos-rails-java21:v4.0.0`):

```java
import org.kairos.rails.HardenedNdjsonSidecar.P256LowS;
import org.kairos.rails.KairosR4Engine.AdaptiveAuditEngine;
import org.kairos.rails.KairosR4Engine.AuditResolution;

AdaptiveAuditEngine eng = AdaptiveAuditEngine.createDefaultMesh();
eng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20L, 15L);
AuditResolution res = eng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420L);
// debtAdded=100, bondSlashed=3, newAuditRateBps=10000, e1EligibleAfter=false

P256LowS.Identity id = P256LowS.generateIdentity();
String sig = P256LowS.signLowS("kairos-tx-v1", payloadBytes, id.privateKey());
boolean ok = P256LowS.verifyLowS("kairos-tx-v1", payloadBytes, id.publicKeyBase64Url(), sig);
```

Compile and run the full Java 21 test, ODE, simulation, and sidecar suites from source:

```bash
javac --release 21 -Xlint:all -Werror -d out \
  java21/src/main/java/org/kairos/rails/*.java

# Run conformance suite + ODE verification + 4,500-node Day-420 simulation + microbenchmarks
java -cp out org.kairos.rails.KairosR4TestSuite --bench

# Run all 32 hardened NDJSON sidecar tests
java -cp out org.kairos.rails.HardenedNdjsonSidecarTest
```

Build the minimal distroless `jlink` container image:

```bash
docker build -f java21/Dockerfile.jlink -t kairos-rails-r4-java21:4.0.0 .
printf '{"op":"health"}\n' | docker run --rm -i kairos-rails-r4-java21:4.0.0
```

### 2. TypeScript (Node 22+ Native Type Stripping)

```bash
node --test conformance/typescript/kairos-r4.test.mjs
node conformance/typescript/emit_conformance.mjs
```

### 3. JavaScript ESM / npm Package (`kairos-rails-r4`, Node 20+)

```bash
node --test conformance/javascript/kairos-r4.test.mjs
node conformance/javascript/emit_conformance.mjs
(cd conformance/javascript && npm pack --dry-run)
```

```js
import { createDefaultR4AuditEngine, applyFlatSybilInvariantDemurrage } from "./conformance/javascript/index.mjs";

const engine = createDefaultR4AuditEngine();
engine.invitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15);
const res = engine.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420);
// { verdict: "WORKER_SLASHED", repBurned: 20, debtAdded: 100, bondSlashed: 3, propagatedPeers: 2, newAuditRateBps: 10000, e1EligibleAfter: false }
```

### 4. ISO C11 (ASan + UBSan)

```bash
cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  conformance/c11/kairos_r4.c -o /tmp/kairos_r4_c11 && /tmp/kairos_r4_c11
```

### 5. C++20 (ASan + UBSan)

```bash
c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  conformance/cpp/kairos_r4.cpp -o /tmp/kairos_r4_cpp && /tmp/kairos_r4_cpp
```

### 6. Go (`go vet` + `-race`)

```bash
(cd conformance/go && go vet ./... && go test -race -count=1 ./... && go run .)
```

### 7. Rust (Zero External Crates)

```bash
rustc --test -D warnings conformance/rust/kairos_r4.rs -o /tmp/kairos_r4_rs_test && /tmp/kairos_r4_rs_test
rustc -O -D warnings conformance/rust/kairos_r4.rs -o /tmp/kairos_r4_rs && /tmp/kairos_r4_rs
```

### 8. Python 3 (Zero External Dependencies)

```bash
python3 -m unittest discover -s conformance/python -v
python3 conformance/python/emit_conformance.py
# or:
make python
```

```python
from conformance.python.kairos_r4 import create_default_r4_audit_engine

engine = create_default_r4_audit_engine()
engine.invite_peer("peer-gamma-03", "sleeper-cell-05", 20, 15)
res = engine.resolve_audited_job("job-cheat-1", "sleeper-cell-05", True, 420)
# AuditResolution(verdict=AuditVerdict.WORKER_SLASHED, rep_burned=20, debt_added=100, bond_slashed=3, propagated_peers=2, new_audit_rate_bps=10000, e1_eligible_after=False)
```

---

## Measured Verification & Benchmark Results

All numbers below were measured directly on `Darwin 27.3.0 arm64` (OpenJDK `21.0.12.1`, Node `v22.23.4`, npm `10.9.9`, Apple clang `21.0.0`, Go `1.27.4`, Rust `1.98.0`, Python `3.15.3`); Linux (`ubuntu-latest`) CI runs the identical `scripts/verify_all.sh` gate on OpenJDK 21 Temurin, Node 22, Go 1.24, Python 3.12, Rust stable, and GCC/G++:

| Verification Target | Compiler / Sanitizer Flags | Result | Wall Time | Parity (`diff -u`) |
| --- | --- | --- | ---: | --- |
| **Java 21 Engine + ODE + EV** | `javac --release 21 -Xlint:all -Werror` | `8/8` conformance + ODE + EV PASS | `250.4 ms` | Baseline (`938 B`) |
| **Java 21 Hardened Sidecar** | `javac --release 21 -Xlint:all -Werror` | `32/32` PASS | `164.3 ms` | Golden `bucket=8147` |
| **TypeScript (Node 22+)** | Native TS (`node --test`) | `8/8` tests + `8/8` emitter PASS | `158.8 ms` / `125.1 ms` | `0 bytes` |
| **JavaScript ESM (`kairos-rails-r4`)** | `node --test` + `npm pack --dry-run` | `4/4` tests + `8/8` emitter PASS (`8.5 kB` tgz) | `100.0 ms` / `75.4 ms` | `0 bytes` |
| **ISO C11** | `-std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` | `8/8` PASS, 0 ASan/UBSan issues | `190.6 ms` | `0 bytes` |
| **C++20** | `-std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined` | `8/8` PASS, 0 ASan/UBSan issues | `231.3 ms` | `0 bytes` |
| **Go** | `go vet ./...` + `go test -race -count=1 ./...` | `4/4` race-free tests + `8/8` PASS | `202.2 ms` (bin) | `0 bytes` |
| **Rust** | `rustc --test -D warnings` + `rustc -O -D warnings` | `1/1` test + `8/8` PASS | `173.0 ms` (bin) | `0 bytes` |
| **Python 3** | `python3 -m unittest discover` + `emit_conformance.py` | `10/10` tests + `8/8` emitter PASS | `338.0 ms` / `161.2 ms` | `0 bytes` |

### Quantitative Runtime & Economic Measurements

| Metric | Measured Value |
| --- | --- |
| Canonical 938-byte JSON SHA-256 (all 8 languages) | `c25f4b7b7f490908019b3915543bd02e2957ae702bb03cc6ec3a0217971f3854` |
| Conformance Vector Fields Verified | `34 / 34` (`conformance/vectors/kairos_r4_vectors.json`) |
| Golden SHA-256 Buckets (`epoch-2026-block-26581` / `epoch-42` / `block-2`) | `8147` (`false`) / `9400` (`false`) / `356` (`true`) |
| Minimal `jlink` Runtime (`java.base,jdk.crypto.ec`, `zip-9`) | **`28M`** (`28,704 KiB`) vs **`330M`** full OpenJDK 21 (**91.5% reduction**) |
| Compiled Java 21 Bytecode (`*.class`, all 4 classes) | `216 KiB` |
| Live `jlink` Cold Sidecar Startup (`health` + P-256 keygen + `audit_bucket`) | `545.2 ms` (`-XX:+UseSerialGC -Xms16m -Xmx64m`) |
| Java 21 Throughput (`shouldAuditJob` / `resolveAuditedJob` / `demurrage`) | `1.88M–2.01M ops/s` (`0.50–0.53 µs/op`) / `8.13M–10.61M ops/s` / `124.8M–136.5M ops/s` |
| 60-Month 30% Sybil Wave Trust ODE (RK4 = RK45 = Exact, `< 1e-6`) | **R4:** `min 0.9229`, `final 0.9920` vs **Unprotected:** `min 0.2782`, `final 0.7908` |
| 45% Sleeper-Cell Day-420 Defection (4,500 nodes, 30 rounds, live engine) | **R4:** **`-€11.77M`** (`4,500/4,500` caught, `4.49` avg jobs) vs **Unprotected:** **`+€3.14M`** |

---

## Repository Layout & Documentation

- [`WHITEPAPER.md`](./WHITEPAPER.md) — Formal threat model, mathematical proofs & invariants, ODE & discrete-event economic resistance analysis, `jlink` micro-runtime architecture, and honest limitations.
- [`TESTS_AND_FINDINGS.md`](./TESTS_AND_FINDINGS.md) — Complete 8-language test catalog, exact measured outputs/timings/hashes, and adversarial review security findings & fixes.
- [`HUGGINGFACE_CARD.md`](./HUGGINGFACE_CARD.md) — Ready-to-upload Hugging Face dataset & benchmark card (`license: mit`).
- [`SECURITY.md`](./SECURITY.md) — Security invariants, integration boundaries, and vulnerability reporting.
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — Contribution standards and 8-language parity rules.
- [`CITATION.cff`](./CITATION.cff) — Machine-readable citation metadata.
- [`Makefile`](./Makefile), [`.github/workflows/ci.yml`](./.github/workflows/ci.yml), [`scripts/verify_all.sh`](./scripts/verify_all.sh) & [`scripts/publish-checklist.sh`](./scripts/publish-checklist.sh) — Cross-platform (macOS + Linux) verification, CI workflow, and local dry-run release pre-flight scripts.

---

## License

All source code, conformance suites, vectors, and documentation in this repository are licensed under the **MIT License** (`SPDX-License-Identifier: MIT`). See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).
