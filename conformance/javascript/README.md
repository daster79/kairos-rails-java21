# `kairos-rails-r4`

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Zero-dependency ESM JavaScript & TypeScript (`.d.ts` bundled) implementation of the **Kairos Rails R4 Economic Security Engine**, bit-for-bit verified against Java 21, TypeScript, ISO C11, C++20, Go, Rust, and Python 3.

## Install

```bash
npm install kairos-rails-r4
```

## Features

- **Persistent `reputationDebt`**: No `R_min = 0` reset; slashed peers are strictly barred from E1 dispatch and audited at `10,000 bps` (100%) until all debt is retired by clean verified work.
- **Permanent 20% Residual Sleeper-Cell Bond Floor**: Staked invite bonds never decay to 0% past Day 365; includes anti-rehypothecation (`available = rep - stakedRepLocked`) and single-slash bond lock.
- **3-Hop Bidirectional Collusion Audit Elevation**: Depth-decaying `50% / 25% / 12.5%` audit boost propagating to both ancestors and descendants in the invitation tree.
- **Deterministic SHA-256 Audit Sampling**: `u64_be(SHA256("kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy)[0..8]) % 10000` with `|` and NUL injection defense.
- **Flat Sybil-Invariant Demurrage**: Exact `BigInt` math applied symmetrically across `(liquid + escrowed)` balances (`0.00%` whale-split or escrow-hiding evasion).

## Quickstart (TypeScript / ESM)

```ts
import {
  createDefaultR4AuditEngine,
  applyFlatSybilInvariantDemurrage,
  type AdaptiveAuditEngine,
  type AuditResolution,
  type DemurrageResult,
} from "kairos-rails-r4";

const engine: AdaptiveAuditEngine = createDefaultR4AuditEngine();
engine.invitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15);

const res: AuditResolution = engine.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420);
console.log(res);
// { verdict: "WORKER_SLASHED", repBurned: 20, debtAdded: 100, bondSlashed: 3, propagatedPeers: 2, newAuditRateBps: 10000, e1EligibleAfter: false }

const dem: DemurrageResult = applyFlatSybilInvariantDemurrage(600_000, 400_000, 50);
console.log(dem);
// { newLiquid: 597000, newEscrowed: 398000, burnedLiquid: 3000, burnedEscrowed: 2000, burned: 5000 }
```

## License

MIT (`SPDX-License-Identifier: MIT`).
