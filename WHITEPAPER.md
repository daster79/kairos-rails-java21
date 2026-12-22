# Kairos Rails R4: Formal Economic Security Specification, 8-Language Conformance, and Modular Java 21 Micro-Runtime

**Version:** `4.0.0` (`kairos-rails-r4-conformance-v1`)  
**License:** MIT (`SPDX-License-Identifier: MIT`)  
**Date:** December 2026  

---

## Abstract

Open distributed compute and verification networks must deter rational, adaptive adversaries without relying on centralized identity registries or heavy consensus-coupled runtime stacks. Prior designs commonly suffer from four exploitable economic flaws: (1) clamping reputation at a zero floor ($R_{\min} = 0$), which eliminates marginal penalties for repeat offenders; (2) allowing staked invitation bonds to decay to `0%`, which enables long-horizon sleeper-cell defection; (3) permitting reputation rehypothecation and localized leaf-only auditing across colluding invite subtrees; and (4) imposing progressive demurrage taxes that whales evade by splitting balances across Sybil accounts or parking funds in escrow.

This paper specifies **Kairos Rails R4**, a zero-dependency economic security engine built on **standard OpenJDK 21 LTS** (without modifying the Java language or JVM) and packaged as a minimal **`jlink`** modular runtime (`java.base` + `jdk.crypto.ec`, `28M` uncompressed locally vs `330M` for a full JDK). Kairos Rails R4 combines five deterministic economic invariants—persistent `reputationDebt`, a permanent `20%` (`2,000 bps`) residual sleeper-cell invite bond floor with anti-rehypothecation locking, 3-hop bidirectional depth-decaying collusion audit elevation (`50% / 25% / 12.5%`), delimiter-hardened deterministic SHA-256 audit sampling, and overflow-free flat Sybil-invariant demurrage over `(liquid + escrowed)`—paired with a hardened strict RFC 8259 bounded-64 KiB NDJSON IPC sidecar with canonical NIST P-256 low-S ECDSA signatures.

We validate the specification through: (i) an **8-language byte-for-bit conformance suite** across Java 21, TypeScript, JavaScript (ESM), ISO C11, C++20, Go, Rust, and Python 3 (verified on macOS and Linux CI `ubuntu-latest`) producing an identical `938`-byte canonical JSON digest (`c25f4b7b7f490908019b3915543bd02e2957ae702bb03cc6ec3a0217971f3854`); (ii) a 60-month 30% Sybil-wave trust ODE cross-checked across RK4, adaptive Dormand-Prince RK45, and exact closed-form integration (`< 1e-6` agreement); and (iii) a discrete-event simulation of 4,500 coordinated sleeper-cell workers defecting on Day 420 directly on live `AdaptiveAuditEngine` instances, flipping attacker net expected value from **`+€3.14M`** (unprotected) to **`-€11.77M`** (`4,500 / 4,500` caught and E1-barred).

---

## 1. Threat Model & Adversarial Assumptions

### 1.1 Adversary Model

We consider a computationally bounded, economically rational Byzantine adversary controlling up to a substantial minority of compute workers (evaluated at 30% Sybil wave intensity in macro-dynamics and 45% sleeper-cell cartel share in discrete-event defection) with the following capabilities:

- **Repeat-Fault Exploitation**: An adversary may intentionally exhaust a worker's reputation to zero and continue submitting fabricated results if E1 dispatch remains open or audit rates stay low.
- **Long-Horizon Sleeper-Cell Warmup**: An adversary may sponsor hierarchical invite subtrees (`sponsor -> lieutenant -> leaf workers`), perform honest work to pass probation (`>= 10` verified jobs), remain dormant past the Day 365 taper window, and defect simultaneously across all leaves on Day 420.
- **Reputation Rehypothecation**: A colluding inviter may attempt to pledge the same reputation balance across $k$ concurrent invite bonds to cap downside exposure while multiplying Sybil capacity.
- **Collusion Rings & Auditor Bribery**: Malicious workers and auditors may cluster inside shared invitation subtrees or return fraudulent audit verdicts (`AUDITOR_SLASHED`).
- **Demurrage Evasion**: Wealthy actors may split balances across $N$ Sybil accounts or lock funds inside escrow contracts to avoid progressive or liquid-only balance taxes.
- **Input & Protocol Manipulation**: Attackers interacting over IPC or network envelopes may attempt `|` delimiter injection into hash preimages, timestamp backdating (`currentDay < bond.createdDay`), replay of resolved job IDs, integer overflow near `INT64_MAX`, heap-exhaustion NDJSON lines (`> 64 KiB`), malformed/overlong/CESU-8 UTF-8, duplicate JSON keys, deeply nested empty containers, unpaired UTF-16 surrogates, or ECDSA high-S signature malleability.

### 1.2 Explicit Integration Boundaries (Out of Scope)

Kairos Rails R4 provides **deterministic in-memory economic state transitions and a hardened stdio IPC sidecar**. Production systems embedding Kairos Rails R4 remain responsible for:

1. **Durable Storage & Consensus**: Persisting peer, bond, and resolved-job state across crashes and replicating deterministic transitions across consensus validators.
2. **Unpredictable Post-Assignment `epochEntropy`**: Supplying fresh `epochEntropy` (for example, a VRF output or finalized block hash committed *after* job assignment) so workers cannot grind `jobId` or selectively abandon jobs before execution.
3. **Authenticated Transport & Key Custody**: Securing inter-node transport (mTLS/Noise), protecting long-lived signing keys, and enforcing cross-restart replay protection beyond the in-memory `65,536`-entry FIFO window.

---

## 2. Formal Mechanism Design & Invariants

Let $\mathcal{B} = 10{,}000$ denote `BPS_DENOMINATOR` (`1 bps = 0.01%`). All arithmetic is defined over exact integers so every conforming runtime produces bit-identical state transitions.

### 2.1 Peer State & Persistent `reputationDebt`

Each registered peer $p$ maintains tuple:

$$
\sigma(p) = \big(R_p,\; D_p,\; L_p,\; g_p,\; v_p,\; c_p,\; s_p,\; \beta_p\big) \in \mathbb{Z}_{\ge 0}^3 \times \{0,1\} \times \mathbb{Z}_{\ge 0}^3 \times [0, \mathcal{B}]
$$

representing `reputation` ($R_p$), `reputationDebt` ($D_p$), `stakedRepLocked` ($L_p$), `graduated` ($g_p$), `verifiedJobs` ($v_p$), `consecutiveCleanAudits` ($c_p$), `slashCount` ($s_p$), and `auditBoostBps` ($\beta_p$).

**Invariant 1 (Audit Rate & E1 Dispatch Gate).** For every peer $p$:

$$
\text{E1Eligible}(p) \iff D_p = 0
$$

$$
\rho(p) =
\begin{cases}
10{,}000 & \text{if } D_p > 0 \lor (g_p = 1 \land R_p = 0) \\
\min\big(10{,}000,\; \text{base}(p) + \beta_p\big) & \text{otherwise}
\end{cases}
$$

where $\text{base}(p) = \max(\text{baseRateBps}, \text{minFloorBps}) = 800$ if $g_p = 1$, and $\text{probationRateBps} = 3{,}500$ if $g_p = 0$.

**Invariant 2 (Non-Resettable Slash Accounting).** On a divergent audit verdict (`WORKER_SLASHED` or `AUDITOR_SLASHED`) with slash magnitude $S = 120$:

$$
\text{repBurned} = \min(R_p, S), \qquad \text{debtAdded} = \max(0, S - R_p)
$$

$$
R_p' = R_p - \text{repBurned}, \qquad D_p' = \text{sat\_add}(D_p, \text{debtAdded}), \qquad \beta_p' = \min(10{,}000,\; \beta_p + 2{,}500)
$$

*Consequence:* Total economic liability imposed per fault is strictly $\text{repBurned} + \text{debtAdded} = S$ regardless of whether $R_p = 500$ or $R_p = 0$. Furthermore, a graduated peer whose reputation drops to exactly $R_p' = 0$ (e.g., $R_p = 120 \to 0$) immediately jumps to $\rho(p) = 10{,}000\text{ bps}$ (100% auditing), guaranteeing that a single subsequent fault is caught with probability $1$, pushes $D_p' = 120$, and permanently bars E1 dispatch until retired.

**Invariant 3 (Debt-First Retirement).** On a clean audited job (`CLEAN`) with gain $G = 10$:

$$
\text{pay} = \min(G, D_p), \qquad D_p' = D_p - \text{pay}, \qquad R_p' = \text{sat\_add}(R_p, G - \text{pay})
$$

$$
\beta_p' = \max(0, \beta_p - 250), \qquad g_p' = g_p \lor (v_p + 1 \ge 10 \land D_p' = 0)
$$

Thus $R_p$ cannot increase while $D_p > 0$. A probationary invitee starting with $R = 20$ that cheats incurs `repBurned = 20`, `debtAdded = 100`, requiring 10 consecutive clean audited jobs to reach $(D = 0, R = 0)$ (still audited at `10,000 bps` because `graduated && R == 0`), and an 11th clean job to reach $R = 10$ and restore the `800 bps` graduated audit rate.

---

### 2.2 Staked Probation Tree, Anti-Rehypothecation & Permanent 20% Sleeper-Cell Floor

**Invariant 4 (No Rehypothecation & Chronological Monotonicity).** An inviter $u$ may bond stake $B > 0$ for invitee $w$ on day $d_0 \ge 0$ if and only if $u \ne w$, $w$ does not exist, $d_0 \ge \text{joinedDay}(u)$, $D_u = 0$, and:

$$
R_u - L_u \ge B
$$

Upon admission, the bond $(u, w, B, d_0, \text{active}=\text{true}, \text{slashed}=\text{false})$ is recorded atomically before committing $L_u' = L_u + B$. Because $L_u$ accumulates the sum of all unslashed outgoing bond stakes, $u$ can never pledge the same reputation unit twice.

**Invariant 5 (Permanent Residual Sleeper-Cell Floor).** Given bond $(u, w, B, d_0, \text{active}, \text{slashed})$, evaluation day $d$, full-bond horizon $t_{\text{full}} = 90$, taper horizon $t_{\text{end}} = 365$, and residual floor $\phi = 2{,}000\text{ bps}$:

1. **Backdate & Domain Guard**: Reject if $d_0 < 0$, $d < 0$, or $d < d_0$. In `resolveAuditedJob`, both $d \ge d_0$ (for bonded invitees) and $d \ge \text{joinedDay}(p)$ (for all peers including founders) execute **before** mutating `resolvedJobs`, `slashCount`, `reputation`, or `bonds` (atomic pre-check).
2. **Single-Slash Idempotence**: If $\text{slashed} = \text{true}$ or $B \le 0$, $B_{\text{eff}} = 0$.
3. **Floor Computation**: $F = \operatorname{mulDivBps}(B, \text{clamp}(\phi, 0, 10{,}000))$.
4. **Piecewise Taper (Exact Evaluation Order)**: Letting $\Delta = d - d_0$ and $f = \max(0, t_{\text{full}})$, the reference implementations evaluate in strict top-to-bottom order ($\Delta \le f$ before taper-end boundary checks):

$$
B_{\text{eff}}(d) =
\begin{cases}
F & \text{if } \neg\text{active} \\
B & \text{if } \text{active} \land \Delta \le f \\
F & \text{if } \text{active} \land \Delta > f \land (t_{\text{end}} \le 0 \lor t_{\text{end}} \le f \lor \Delta \ge t_{\text{end}}) \\
\max\!\left(F,\; F + \left\lfloor \dfrac{(B - F)\,(t_{\text{end}} - \Delta)}{t_{\text{end}} - f} \right\rfloor \right) & \text{otherwise}
\end{cases}
$$

*Overflow-Freedom Proof.* Since $0 \le F \le B \le 2^{63} - 1$ and $0 < t_{\text{end}} - \Delta < t_{\text{end}} - f$, the quotient $\lfloor (B - F)(t_{\text{end}} - \Delta)/(t_{\text{end}} - f) \rfloor \le B - F$, so $F + \text{quotient} \le B \le 2^{63} - 1$. Computing the intermediate product $(B - F)(t_{\text{end}} - \Delta)$ in arbitrary precision (`BigInteger` in Java/TS/JS and native arbitrary-precision `int` in Python 3) or exact unsigned 128-bit arithmetic (`bits.Mul64`/`Div64` in Go, `u128` in Rust, `unsigned __int128` in C++20, and a portable 64×64→128 shift-subtract divider in ISO C11) eliminates all 64-bit overflow up to `INT64_MAX = 9,223,372,036,854,775,807` (where $F = 1{,}844{,}674{,}407{,}370{,}955{,}161$).

**Invariant 6 (Single-Slash Bond Consumption & Sibling Lock Isolation).** On the first divergent fault of $w$, if its bond is unslashed:
- Compute $B_{\text{eff}}(d)$, set $\text{slashed} = \text{true}, \text{active} = \text{false}$.
- Unlock **only** $w$'s original stake from $u$: $L_u' = \max(0, L_u - B)$ (preserving all sibling locks on $u$).
- Deduct $B_{\text{eff}}(d)$ from $R_u$ (spilling any shortfall into $D_u$).
- Subsequent faults by $w$ observe $\text{slashed} = \text{true}$ and yield `bondSlashed = 0`, preventing infinite 20% re-slashing against $u$.

---

### 2.3 3-Hop Bidirectional Collusion Audit Elevation

Let $G = (V, E)$ be the undirected graph induced by the invitation tree (edges connect each peer to its inviter and all direct children). On a `WORKER_SLASHED` event at node $w$ with initial boost $\beta_0 = 2{,}500\text{ bps}$, breadth-first search visits every node $v \ne w$ at graph distance $h = \text{dist}_G(w, v) \le H_{\max} = 3$ and adds:

$$
\Delta\beta(v) =
\begin{cases}
\beta_0 \gg h & \text{if } \beta_0 > 0 \land 1 \le h \le 30 \\
0 & \text{otherwise}
\end{cases}
$$

clamped to $\beta_v' = \min(10{,}000, \beta_v + \Delta\beta(v))$.

- **Hop 1** (parent & direct children): $+1{,}250\text{ bps}$ (50%).
- **Hop 2** (grandparent, siblings, grandchildren): $+625\text{ bps}$ (25%).
- **Hop 3** (great-grandparent, cousins, great-grandchildren): $+312\text{ bps}$ (12.5%).
- **Hop $\ge 4$**: $0\text{ bps}$ (containment boundary prevents network-wide false-positive storms).
- **Shift-Wrap Safety**: Explicitly returning $0$ whenever $h \ge 31$ prevents 32-bit shift-count masking (`x >> 32 == x`) in JavaScript, TypeScript, and Java, as well as C/C++ undefined behavior if a caller configures $H_{\max} > 31$.

---

### 2.4 Domain-Separated Deterministic SHA-256 Audit Sampling

Given clean identifiers $(\text{room}, \text{genesisId}, \text{jobId}, \text{workerId})$ (rejecting `|` and `\0` prior to ASCII whitespace trimming, non-empty, UTF-8 byte length $\le 128$, never stripping `\0` or C0 control characters `0x01..0x08` / `0x0E..0x1F`) and `epochEntropy` (containing neither `|` nor `\0`):

$$
m = \texttt{"kairos-audit-select-v2|"} \Vert \text{room} \Vert \texttt{"|"} \Vert \text{genesisId} \Vert \texttt{"|"} \Vert \text{jobId} \Vert \texttt{"|"} \Vert \text{workerId} \Vert \texttt{"|"} \Vert \text{epochEntropy}
$$

$$
H = \operatorname{SHA256}(\text{UTF8}(m)), \qquad u = \sum_{i=0}^{7} H[i]\cdot 2^{8(7-i)} \in [0, 2^{64}-1], \qquad \text{bucket} = u \bmod 10{,}000
$$

*Injectivity:* Because every component is strictly prohibited from containing `|`, the map $(\text{room}, \text{genesisId}, \text{jobId}, \text{workerId}, \text{epochEntropy}) \mapsto m$ is injective—no field-boundary collision is possible.

*Uniformity:* Under the random-oracle model for SHA-256, $u$ is uniform on $[0, 2^{64}-1]$. Since $2^{64} = 1{,}844{,}674{,}407{,}370{,}955 \times 10{,}000 + 1{,}616$, the total variation distance from uniform over $[0, 9{,}999]$ is $< 5.4 \times 10^{-16}$, which is negligible for economic sampling.

*Lineage Root Hashing:* Founder lineage roots use NUL-delimited domain separation:

$$
\operatorname{sha256DomainHex}(\text{domain}, \text{payload}) = \operatorname{hex}\!\big(\operatorname{SHA256}(\text{UTF8}(\text{domain}) \Vert \texttt{0x00} \Vert \text{payload})\big)
$$

with `domain` non-empty and NUL-free, ensuring strict separation across domains.

---

### 2.5 Flat Sybil-Invariant Demurrage Over `(liquid + escrowed)`

For non-negative integer balances $(L, E)$ and flat rate $r \in [0, 10{,}000]\text{ bps}$:

$$
b_L = \left\lfloor \frac{L \cdot r}{10{,}000} \right\rfloor, \qquad
b_E = \left\lfloor \frac{E \cdot r}{10{,}000} \right\rfloor, \qquad
b_{\text{tot}} = \text{sat\_add}(b_L, b_E)
$$

**Theorem (Sybil & Escrow Neutrality).** Let an adversary split total balance $W = L + E$ into $k$ accounts $(L_i, E_i)$ with $\sum_{i=1}^k (L_i + E_i) = W$. Under flat demurrage at rate $r$, total burn satisfies:

$$
\frac{W \cdot r}{10{,}000} - 2k < \sum_{i=1}^k \left( \left\lfloor \frac{L_i r}{10{,}000} \right\rfloor + \left\lfloor \frac{E_i r}{10{,}000} \right\rfloor \right) \le \frac{W \cdot r}{10{,}000}
$$

When each account holds multiples of `200` cents at `50 bps` (`10,000 / gcd(50, 10,000) = 200`), rounding error is identically `0`. Splitting `1,000,000` cents into 10 accounts (`60,000` liquid + `40,000` escrowed each) or shifting 100% into escrow (`0` liquid + `1,000,000` escrowed) burns identically **`5,000` cents** (`0.00%` evasion). Using quotient/remainder decomposition $\lfloor x / 10{,}000 \rfloor r + \lfloor (x \bmod 10{,}000) r / 10{,}000 \rfloor$ avoids intermediate overflow for all $0 \le x \le 2^{63} - 1$ (`INT64_MAX` at `50 bps` burns exactly `46,116,860,184,273,879`).

---

## 3. Hardened NDJSON Sidecar & Cryptographic Protocol

`HardenedNdjsonSidecar` bridges the Java 21 engine to polyglot callers over `stdin`/`stdout` NDJSON without external dependencies:

1. **Bounded Line Framing (`MAX_LINE_BYTES = 65,536`) & Peer Capacity (`MAX_PEERS = 65,536`)**: Reads byte-by-byte from a `BufferedInputStream`, buffering at most `65,536` payload bytes on heap, emitting strict `\n` (LF) NDJSON lines, and rejecting non-RFC-8259 whitespace lines (`\u000B`, `\u000C`, `\u3000`). Exact `65,536`-byte lines terminated by `\n` or `\r\n` succeed; `65,537`-byte lines (with LF, CRLF, or EOF without newline) and `65,536` bytes + bare `\r` at EOF are rejected with `{"ok":false,"error":"request line exceeds 64 KiB IPC bound"}` while draining the remainder of the line through `\n` so subsequent requests recover cleanly. In-memory peer registration is bounded at `MAX_PEERS = 65,536` to prevent heap OOM DoS under `-Xmx64m`.
2. **Strict UTF-8 Decoding**: Uses `CharsetDecoder` with `CodingErrorAction.REPORT`, rejecting invalid bytes (`0xFF`), overlong sequences (`0xC0 0xAF`), and CESU-8 surrogate encodings (`0xED 0xA0 0x80`) instead of silently substituting `U+FFFD`.
3. **Strict RFC 8259 Recursive-Descent JSON Parser**:
   - Rejects duplicate object keys at every nesting level (including Unicode-escaped aliases such as `"op"` vs `"\u006fp"` and keys whose previous value was `null`), closing JSON parsing differential attacks.
   - Enforces `MAX_JSON_DEPTH = 16` upon entering `readObject`, `readArray`, and `readValue`, rejecting empty containers (`{}` / `[]`) at depth 17.
   - Validates exact 4-ASCII-hex Unicode escapes (rejecting fullwidth/Arabic-Indic digits), decodes valid UTF-16 surrogate pairs, rejects all unpaired high/low surrogates (escaped and literal), and forbids unescaped control characters `< 0x20`.
   - Enforces strict RFC 8259 numeric grammar (rejects leading zeros `01`, `+1`, `.5`, `1.`, `1e`, `123abc`, `NaN`, `Infinity`), rejects explicit JSON `null` in optional numeric fields, bounds number tokens to `1,024` chars, and caps `BigInteger` demurrage inputs to `64` decimal digits.
4. **Canonical Low-S NIST P-256 ECDSA (`jdk.crypto.ec`)**: Signs with `SHA256withECDSAinP1363Format` over `utf8(domain) || 0x00 || payload` (supporting empty `""` payloads), normalizing $s \leftarrow n - s$ whenever $s > \lfloor n/2 \rfloor$. Verification strictly enforces canonical 87-character unpadded base64url encoding of the 65-byte uncompressed SEC1 public key, $0 < r < n$, and $0 < s \le \lfloor n/2 \rfloor$, rejecting padded/non-canonical keys and malleable high-S twins $(r, n - s)$.
5. **BFT Quorum Guard (`validate_bft`)**: Enforces $f \ge 1$ for $n \ge 4$, Byzantine safety $n > 3f$, quorum intersection $2q > n + f$, and liveness $q \le n - f$ within bounded integer domain $[0..1024]$.

---

## 4. Quantitative Economic Resistance Analysis

All numerical results below are directly reproducible via `java -cp out org.kairos.rails.KairosR4TestSuite --bench`.

### 4.1 60-Month 30% Sybil-Wave Trust Equilibrium ODE

To evaluate macro-level network trust dynamics $T(t) \in [0.05, 1.0]$ over $t \in [0, 60]$ months starting from $T(0) = 0.985$ under an 18-month sustained 30% Sybil attack wave ($a(t) = 0.30$ for $t \in [18, 36)$, $0$ otherwise), we model trust restoration against adversarial erosion:

$$
\frac{dT}{dt} = \alpha\,(T_{\text{eq}} - T) - \gamma\,a(t)\,T
$$

- **Kairos R4 parameters**: $\alpha = 0.32$, $T_{\text{eq}} = 0.992$, $\gamma = 0.08$ (reflecting rapid detection via persistent debt + 3-hop elevation).
- **Unprotected baseline**: $\alpha = 0.06$, $T_{\text{eq}} = 0.950$, $\gamma = 0.52$ (slow recovery and severe Sybil erosion).

Because $a(t)$ is piecewise constant on $[0, 18)$, $[18, 36)$, and $[36, 60]$, the test suite cross-checks three independent solvers—fixed-step RK4 ($\Delta t = 0.25$), adaptive Dormand-Prince RK45 ($\text{tol} = 10^{-10}$), and the exact analytical closed-form solution—all agreeing to **`< 1e-6`**:

| Regime | Wave Fixed Point $T^*$ | Measured Minimum Trust $T_{\min}$ | Measured Month-60 Trust $T(60)$ | RK4 vs RK45 vs Exact Max Error |
| --- | ---: | ---: | ---: | --- |
| **Kairos Rails R4** | `0.9228` | **`0.9229`** | **`0.9920`** | `< 1e-6` |
| **Unprotected Baseline** | `0.2639` | **`0.2782`** | **`0.7908`** | `< 1e-6` |

### 4.2 45% Sleeper-Cell Day-420 Coordinated Defection (Live Engine Discrete-Event Simulation)

To verify micro-level economic deterrence directly on live `AdaptiveAuditEngine` state machines without simplifying approximations, `KairosR4TestSuite.runSleeperCellDay420Simulation()` instantiates:

- **450 3-level cartel subtrees** (`sponsor -> lieutenant -> 10 sleeper leaves`) = **`4,500` sleeper workers** (45% of a 10,000-node network).
- Each lieutenant completes 120 clean verified jobs (`1,220` unencumbered rep) to post `100`-rep invite bonds for 10 sleepers (respecting `stakedRepLocked`).
- Each sleeper completes 10 clean verified jobs (graduating at `120` rep, `800 bps` audit rate), remains dormant until **Day 420** (55 days past the Day 365 taper end), and then defects simultaneously across **30 attack rounds** (escrow vesting window `10` jobs, job payout `€25`, rep value `€10/rep`, 420-day warmup/key holding cost `€15/node`).

| Strategy | Sleeper Nodes Caught & E1-Barred | Avg Jobs Attempted Before E1-Bar | Attacker Net Expected Value (EV) |
| --- | ---: | ---: | ---: |
| **Unprotected Baseline** (fixed 5% audit, 0% bond past Day 365, `R_min=0`, instant payout) | `0` permanently barred | `30.00` rounds | **`+€3.14M`** (profitable) |
| **Kairos Rails R4** (live `AdaptiveAuditEngine`) | **`4,500 / 4,500` (`100%`)** | **`4.49` jobs** | **`-€11.77M`** (catastrophic loss) |

Why the cartel collapses in `4.49` average jobs: the first caught sleeper in any 10-leaf subtree immediately slashes its lieutenant's permanent 20% bond floor (`20` rep), adds `+1,250 bps` to the lieutenant (hop 1), and adds `+625 bps` to all 9 remaining sibling sleepers (hop 2). As 2–3 siblings catch audits, the remaining siblings' audit rate cascades toward `10,000 bps`, wiping all `120` earned rep on the first catch (triggering `10,000 bps` audit at `reputation == 0`), incurring `120` persistent `reputationDebt` and E1 exclusion on the next attempt, and clawing back unvested fake jobs before the 10-job escrow window clears.

> **Rational First-Catch Optimal-Stopping Bound (`-€6.37M` vs `-€11.77M`):** In the persistent-attacker simulation above, each caught sleeper submits one additional job at `10,000 bps` audit rate and incurs a second `120`-rep debt slash before E1 exclusion (`-€11.77M` total). Even a **rational optimal-stopping adversary** that immediately abandons every sleeper upon its first catch (avoiding the second `4,500 × 120 × €10 = €5.40M` debt penalty) still suffers **`-€6.37M`** net EV (`4,500 × ((120 + 20) × €10 + €15) = €6.3675M` in wiped earned reputation, permanent 20% sponsor bond slash, and holding cost, offset by negligible vested fake jobs), confirming strictly negative EV under both persistent and optimal-stopping strategies.

---

## 5. Ultra-Slim Java 21 `jlink` Micro-Runtime Architecture

Kairos Rails R4 leverages standard Java 21 platform modularity (JPMS) rather than custom JVM builds:

- **Module Surface**: Only `java.base` (core collections, `BigInteger`, SHA-256 `MessageDigest`, UTF-8 `CharsetDecoder`) and `jdk.crypto.ec` (SunEC NIST P-256 ECDSA). Zero third-party JARs.
- **Measured Footprint (`Darwin 27.3.0 arm64`, OpenJDK `21.0.12.1`)**:
  - Full OpenJDK 21 JDK: **`330M`**
  - Custom `jlink --add-modules java.base,jdk.crypto.ec --strip-debug --no-man-pages --no-header-files --compress=zip-9`: **`28M`** (`28,704 KiB`, **91.5% reduction**)
  - Compiled Kairos Rails R4 classes (all 4 files): **`216 KiB`**
- **Container Packaging (`java21/Dockerfile.jlink`)**: 3-stage build (`eclipse-temurin:21-jdk-alpine` builder running both self-test suites and stripping test classes -> `alpine:3.21` rootfs with verified CA bundle -> `FROM scratch` final image with zero shell, zero package manager, non-root `UID 1000`, `-XX:+UseSerialGC -Xms16m -Xmx64m`).
- **Measured Throughput (`KairosR4TestSuite --bench`)**:
  - `shouldAuditJob` (SHA-256 + `u64_be % 10000` + rate lookup): **`1.88M–2.01M ops/s`** (`0.50–0.53 µs/op`)
  - `resolveAuditedJob` (clean settlement + FIFO replay window): **`8.13M–10.61M ops/s`**
  - `SybilInvariantDemurrage.apply` (overflow-free 64-bit): **`124.8M–136.5M ops/s`**
  - Live `jlink` cold-start (`health` + P-256 keygen + golden `audit_bucket = 8147`): **`545.2 ms`**

---

## 6. 8-Language Bit-for-Bit Conformance

Every economic invariant in Section 2 is implemented from scratch with zero external runtime dependencies in **Java 21, TypeScript, JavaScript (ESM), ISO C11, C++20, Go, Rust, and Python 3**. Running `bash scripts/verify_all.sh` (or `make verify`, executed automatically on Linux `ubuntu-latest` in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) verifies:

- `0` compiler warnings (`-Xlint:all -Werror`, `-Wall -Wextra -Werror`, `-D warnings`, `go vet`)
- `0` sanitizer errors (C11 & C++20 under ASan + UBSan; Go under `-race -count=1`)
- `10 / 10` Python 3 `unittest` conformance & Round-6 regression checks (zero external packages)
- `0`-byte `diff -u` across all 8 implementations on the `938`-byte canonical conformance JSON (`SHA-256 = c25f4b7b7f490908019b3915543bd02e2957ae702bb03cc6ec3a0217971f3854`)
- `34 / 34` vector field matches against `conformance/vectors/kairos_r4_vectors.json`

---

## 7. Honest Scope, Trade-Offs & Limitations

1. **In-Memory Engine**: `AdaptiveAuditEngine` does not bundle WAL persistence, snapshotting, or BFT consensus replication; embedders must persist state transitions atomically in their host ledger or state machine.
2. **Entropy Unpredictability**: Deterministic SHA-256 audit sampling is only non-gameable if `epochEntropy` is committed *after* the worker accepts and commits to `jobId`. Predictable entropy lets workers selectively execute only audited jobs honestly.
3. **Bounded FIFO Replay Window (`65,536` Jobs)**: Bounding memory to 65,536 resolved job IDs prevents unbounded heap growth, but jobs evicted after 65,536 newer settlements are no longer rejected by the in-memory set alone; long-lived deployments should pair this with epoch-scoped or database-backed uniqueness keys.
4. **C11 Conformance Graph Bound**: `conformance/c11/kairos_r4.c` fixes `KAIROS_MAX_PEERS = 64` for zero-allocation simplicity in the conformance binary; production C embeddings scaling to thousands of peers should replace the fixed peer array with a dynamically sized hash table while keeping the exact FIFO, SHA-256, and 128-bit arithmetic routines.
5. **Model vs. Reality in Macro ODE**: The 60-month trust ODE is an analytical illustration of recovery-vs-erosion dynamics parameterized to contrast R4 with an unprotected baseline; empirical network resilience is grounded in the live-engine discrete-event simulation (`-€11.77M` vs `+€3.14M`) and depends on real-world escrow vesting windows and rep-to-payout ratios.
6. **Modular `jlink` vs. Native Binary Footprint**: `jlink` shrinks OpenJDK 21 from `330M` to `28M`, which is compact for JVM deployments with full JIT throughput and SunEC NIST P-256 (FIPS 186-5 curve), though larger than static Go/Rust/C binaries. Binary container images bundling an OpenJDK `jlink` runtime remain subject to OpenJDK's upstream license (`GPL-2.0 with the Classpath Exception`), whereas all Kairos Rails R4 source code and vectors are strictly **MIT**.

---

## 8. Citation

See [`CITATION.cff`](./CITATION.cff) for machine-readable metadata.

```bibtex
@software{kairos_rails_r4_2026,
  title   = {Kairos Rails R4: Economic Security Primitives, 8-Language Conformance, and Ultra-Slim Java 21 Micro-Runtime},
  author  = {{Kairos Rails Contributors}},
  year    = {2026},
  version = {4.0.0},
  license = {MIT}
}
```
