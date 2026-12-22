# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Contributors
"""Kairos Rails R4 — Zero-Dependency Python 3 Economic Security Reference Engine.

Bit-for-bit compatible with:
  - Java 21:    java21/src/main/java/org/kairos/rails/KairosR4Engine.java
  - TypeScript: conformance/typescript/kairos-r4.ts
  - JavaScript: conformance/javascript/index.mjs
  - ISO C11:    conformance/c11/kairos_r4.c
  - C++20:      conformance/cpp/kairos_r4.cpp
  - Go:         conformance/go/kairos_r4.go
  - Rust:       conformance/rust/kairos_r4.rs
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
from enum import Enum
import hashlib
from typing import Dict, List, Optional, Tuple, Union

#: 100.00% expressed in basis points.
BPS_DENOMINATOR: int = 10_000

#: Permanent 20% (2,000 bps) residual invite bond floor past Day 365 to deter sleeper cells.
DEFAULT_RESIDUAL_BOND_BPS: int = 2_000

#: Bidirectional collusion audit elevation hop limit (ancestors and descendants).
MAX_TREE_FLAG_DEPTH: int = 3

#: Bounded FIFO capacity for resolved job replay protection.
MAX_RESOLVED_JOBS: int = 65_536

#: Maximum number of registered peers in a single in-memory engine instance.
MAX_PEERS: int = 65_536

#: Maximum trimmed identifier length in UTF-8 bytes.
MAX_JOB_ID_LEN: int = 128

#: Signed 64-bit integer ceiling matching Java long / C int64_t / Go int64 / Rust i64.
INT64_MAX: int = (1 << 63) - 1

#: Signed 64-bit integer floor.
INT64_MIN: int = -(1 << 63)

#: Explicit ASCII whitespace matching Java trimAsciiWhitespace and C/C++ C-locale isspace.
_ASCII_WHITESPACE: str = " \t\n\r\f\v"


class AuditVerdict(str, Enum):
    """Outcome verdict of an audited job settlement."""

    CLEAN = "CLEAN"
    WORKER_SLASHED = "WORKER_SLASHED"
    AUDITOR_SLASHED = "AUDITOR_SLASHED"


def _require_int(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"kairos r4: {label} must be an int (got {type(value).__name__})")
    return value


def _require_i64(value: int, label: str) -> int:
    _require_int(value, label)
    if value < INT64_MIN or value > INT64_MAX:
        raise ValueError(f"kairos r4: {label} out of signed 64-bit range (got {value})")
    return value


def _require_non_neg_i64(value: int, label: str) -> int:
    _require_i64(value, label)
    if value < 0:
        raise ValueError(f"kairos r4: {label} must be non-negative (got {value})")
    return value


def _require_positive_i64(value: int, label: str) -> int:
    _require_i64(value, label)
    if value <= 0:
        raise ValueError(f"kairos r4: {label} must be positive (got {value})")
    return value


def _require_positive_bps(value: int, label: str) -> int:
    _require_int(value, label)
    if value <= 0 or value > BPS_DENOMINATOR:
        raise ValueError(f"kairos r4: {label} must be in [1..{BPS_DENOMINATOR}] (got {value})")
    return value


def trim_ascii_whitespace(value: str) -> str:
    """Trims strictly ASCII whitespace (SP, HT, LF, CR, FF, VT), preserving NUL/C0/Unicode."""
    if not isinstance(value, str):
        raise TypeError("kairos r4: value must be a str")
    return value.strip(_ASCII_WHITESPACE)


def require_clean_id(value: str, label: str, max_len: int = MAX_JOB_ID_LEN) -> str:
    """Validates and normalizes an identifier.

    Rejects `|` delimiter and NUL (`\\x00`) bytes BEFORE ASCII whitespace trimming,
    and enforces the UTF-8 byte-length cap (`128` bytes by default).
    """
    if not isinstance(value, str):
        raise TypeError(f"kairos r4: {label} must be a str")
    if "|" in value or "\x00" in value:
        raise ValueError(f"kairos r4: {label} must not contain '|' delimiter or NUL")
    trimmed = trim_ascii_whitespace(value)
    if not trimmed:
        raise ValueError(f"kairos r4: empty {label}")
    if len(trimmed.encode("utf-8")) > max_len:
        raise ValueError(f"kairos r4: {label} exceeds {max_len} UTF-8 bytes")
    return trimmed


def reject_pipe_and_nul(value: str, label: str) -> None:
    """Rejects `|` delimiter and NUL bytes in a string field (allows empty string)."""
    if not isinstance(value, str):
        raise TypeError(f"kairos r4: {label} must be a str")
    if "|" in value or "\x00" in value:
        raise ValueError(f"kairos r4: {label} must not contain '|' delimiter or NUL")


def sat_add_i64(a: int, b: int) -> int:
    """Saturating addition capped at `INT64_MAX = 2**63 - 1`."""
    _require_int(a, "a")
    _require_int(b, "b")
    if b > 0 and a > INT64_MAX - b:
        return INT64_MAX
    res = a + b
    if res > INT64_MAX:
        return INT64_MAX
    return res


def mul_div_bps(x: int, bps: int) -> int:
    """Computes `floor(x * bps / 10_000)` for non-negative `x` without overflow."""
    _require_int(x, "x")
    _require_int(bps, "bps")
    if x <= 0 or bps <= 0:
        return 0
    if bps >= BPS_DENOMINATOR:
        return x
    return (x // BPS_DENOMINATOR) * bps + ((x % BPS_DENOMINATOR) * bps) // BPS_DENOMINATOR


def sha256_domain_hex(domain: str, payload: Union[str, bytes, bytearray, memoryview]) -> str:
    """Domain-separated SHA-256 lowercase hex digest: `SHA-256(utf8(domain) || 0x00 || payload)`."""
    if not isinstance(domain, str) or not domain or "\x00" in domain:
        raise ValueError("kairos r4: domain must be non-empty and must not contain NUL bytes")
    if isinstance(payload, str):
        payload_bytes = payload.encode("utf-8")
    elif isinstance(payload, (bytes, bytearray, memoryview)):
        payload_bytes = bytes(payload)
    else:
        raise TypeError("kairos r4: payload must be str or bytes-like")
    h = hashlib.sha256()
    h.update(domain.encode("utf-8"))
    h.update(b"\x00")
    h.update(payload_bytes)
    return h.hexdigest()


def compute_audit_bucket(
    room: str,
    genesis_id: str,
    job_id: str,
    worker_id: str,
    epoch_entropy: str,
) -> int:
    """Computes the deterministic SHA-256 audit sampling bucket in `[0, 9999]`.

    `u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesis_id + "|" + job_id + "|" + worker_id + "|" + epoch_entropy)[0..8]) % 10000`
    """
    r = require_clean_id(room, "room")
    g = require_clean_id(genesis_id, "genesis_id")
    jid = require_clean_id(job_id, "job_id")
    wid = require_clean_id(worker_id, "worker_id")
    reject_pipe_and_nul(epoch_entropy, "epoch_entropy")

    msg = f"kairos-audit-select-v2|{r}|{g}|{jid}|{wid}|{epoch_entropy}".encode("utf-8")
    digest = hashlib.sha256(msg).digest()
    sample_u64 = int.from_bytes(digest[:8], byteorder="big", signed=False)
    return sample_u64 % BPS_DENOMINATOR


@dataclass(frozen=True)
class EngineConfig:
    """Immutable configuration for `AdaptiveAuditEngine`."""

    room: str = "kairos-r4-mainnet"
    genesis_id: str = "kairos-genesis-2026-v1"
    base_rate_bps: int = 800
    min_floor_bps: int = 500
    probation_rate_bps: int = 3_500
    clean_rep_gain: int = 10
    divergence_rep_slash: int = 120
    slash_audit_boost_bps: int = 2_500
    clean_boost_decay_bps: int = 250
    residual_bond_bps: int = DEFAULT_RESIDUAL_BOND_BPS
    full_bond_days: int = 90
    taper_end_days: int = 365
    demurrage_bps: int = 50
    graduation_verified_jobs: int = 10
    max_tree_flag_depth: int = MAX_TREE_FLAG_DEPTH

    def __post_init__(self) -> None:
        object.__setattr__(self, "room", require_clean_id(self.room, "room"))
        object.__setattr__(self, "genesis_id", require_clean_id(self.genesis_id, "genesis_id"))
        _require_positive_bps(self.base_rate_bps, "base_rate_bps")
        _require_positive_bps(self.min_floor_bps, "min_floor_bps")
        _require_positive_bps(self.probation_rate_bps, "probation_rate_bps")
        _require_positive_i64(self.clean_rep_gain, "clean_rep_gain")
        _require_positive_i64(self.divergence_rep_slash, "divergence_rep_slash")
        _require_positive_bps(self.slash_audit_boost_bps, "slash_audit_boost_bps")
        _require_positive_bps(self.clean_boost_decay_bps, "clean_boost_decay_bps")
        _require_positive_bps(self.residual_bond_bps, "residual_bond_bps")
        _require_positive_i64(self.full_bond_days, "full_bond_days")
        _require_positive_i64(self.taper_end_days, "taper_end_days")
        if self.taper_end_days < self.full_bond_days:
            raise ValueError("kairos r4: taper_end_days must be >= full_bond_days")
        _require_positive_bps(self.demurrage_bps, "demurrage_bps")
        _require_positive_i64(self.graduation_verified_jobs, "graduation_verified_jobs")
        _require_int(self.max_tree_flag_depth, "max_tree_flag_depth")
        if self.max_tree_flag_depth <= 0:
            raise ValueError("kairos r4: max_tree_flag_depth must be positive")

    @classmethod
    def defaults(cls) -> "EngineConfig":
        return cls()

    @classmethod
    def for_room(cls, room: str, genesis_id: str) -> "EngineConfig":
        return cls(room=room, genesis_id=genesis_id)


@dataclass(frozen=True)
class PeerAuditSnapshot:
    """Immutable snapshot of a peer's economic & audit security state."""

    peer_id: str
    invited_by: str
    lineage_root: str
    joined_day: int
    reputation: int
    reputation_debt: int
    staked_rep_locked: int
    graduated: bool
    consecutive_clean_audits: int
    verified_jobs: int
    slash_count: int
    audit_boost_bps: int
    current_audit_rate_bps: int
    e1_dispatch_eligible: bool


@dataclass(frozen=True)
class InviteBondSnapshot:
    """Immutable snapshot of an invite bond."""

    inviter: str
    invitee: str
    staked_reputation: int
    created_day: int
    active: bool
    slashed: bool


@dataclass(frozen=True)
class AuditResolution:
    """Result of resolving a single audited compute job."""

    job_id: str
    worker_id: str
    verdict: AuditVerdict
    rep_burned: int
    debt_added: int
    bond_slashed: int
    propagated_peers: int
    new_audit_rate_bps: int
    e1_eligible_after: bool


@dataclass(frozen=True)
class DemurrageResult:
    """Result of applying flat Sybil-invariant demurrage over `(liquid + escrowed)`."""

    new_liquid: int
    new_escrowed: int
    burned_liquid: int
    burned_escrowed: int
    burned: int


@dataclass(frozen=True)
class TreeElevationTarget:
    """One peer affected by bidirectional tree audit elevation."""

    peer_id: str
    depth: int
    boost_bps: int


@dataclass(frozen=True)
class R4AuditSummary:
    """Deterministic summary snapshot of an `AdaptiveAuditEngine`."""

    room: str
    active_peers: int
    graduated_peers: int
    barred_debt_peers: int
    total_slashes: int
    residual_bond_floor_bps: int
    sybil_demurrage_bps: int
    peers: Tuple[PeerAuditSnapshot, ...]


@dataclass(frozen=True)
class BondSlashOutcome:
    """Result of consuming an invite bond once during slashing."""

    inviter: str
    effective_slashed: int
    original_stake: int


def apply_flat_sybil_invariant_demurrage(
    liquid_cents: int,
    escrowed_cents: int,
    demurrage_bps: int,
) -> DemurrageResult:
    """Flat Sybil-invariant demurrage over `(liquid + escrowed)` with `i64` saturating total burn."""
    _require_i64(liquid_cents, "liquid_cents")
    _require_i64(escrowed_cents, "escrowed_cents")
    _require_int(demurrage_bps, "demurrage_bps")
    liq = max(0, liquid_cents)
    esc = max(0, escrowed_cents)
    bps = max(0, min(BPS_DENOMINATOR, demurrage_bps))
    if bps == 0:
        return DemurrageResult(liq, esc, 0, 0, 0)
    burn_liq = mul_div_bps(liq, bps)
    burn_esc = mul_div_bps(esc, bps)
    total_burn = sat_add_i64(burn_liq, burn_esc)
    return DemurrageResult(
        new_liquid=liq - burn_liq,
        new_escrowed=esc - burn_esc,
        burned_liquid=burn_liq,
        burned_escrowed=burn_esc,
        burned=total_burn,
    )


def apply_flat_sybil_invariant_demurrage_bigint(
    liquid: int,
    escrowed: int,
    demurrage_bps: int,
) -> DemurrageResult:
    """Arbitrary-precision flat Sybil-invariant demurrage over `(liquid + escrowed)`."""
    _require_int(liquid, "liquid")
    _require_int(escrowed, "escrowed")
    _require_int(demurrage_bps, "demurrage_bps")
    liq = max(0, liquid)
    esc = max(0, escrowed)
    bps = max(0, min(BPS_DENOMINATOR, demurrage_bps))
    if bps == 0:
        return DemurrageResult(liq, esc, 0, 0, 0)
    burn_liq = (liq * bps) // BPS_DENOMINATOR
    burn_esc = (esc * bps) // BPS_DENOMINATOR
    return DemurrageResult(
        new_liquid=liq - burn_liq,
        new_escrowed=esc - burn_esc,
        burned_liquid=burn_liq,
        burned_escrowed=burn_esc,
        burned=burn_liq + burn_esc,
    )


class SybilInvariantDemurrage:
    """Namespace wrapper mirroring `KairosR4Engine.SybilInvariantDemurrage`."""

    @staticmethod
    def apply(liquid_cents: int, escrowed_cents: int, demurrage_bps: int) -> DemurrageResult:
        return apply_flat_sybil_invariant_demurrage(liquid_cents, escrowed_cents, demurrage_bps)

    @staticmethod
    def apply_bigint(liquid: int, escrowed: int, demurrage_bps: int) -> DemurrageResult:
        return apply_flat_sybil_invariant_demurrage_bigint(liquid, escrowed, demurrage_bps)


def effective_stake_with_residual_floor(
    bond: InviteBondSnapshot,
    current_day: int,
    full_bond_days: int = 90,
    taper_end_days: int = 365,
    residual_bond_bps: int = DEFAULT_RESIDUAL_BOND_BPS,
) -> int:
    """Computes remaining slashable invite bond stake with permanent residual floor past taper end.

    Hardened against negative `created_day`, negative `current_day`, backdated
    `current_day < bond.created_day`, negative taper bounds (Round-4 H6), and 64-bit overflow.
    """
    if bond is None:
        raise TypeError("kairos r4: bond must not be None")
    _require_int(bond.staked_reputation, "bond.staked_reputation")
    _require_int(bond.created_day, "bond.created_day")
    _require_int(current_day, "current_day")
    _require_int(full_bond_days, "full_bond_days")
    _require_int(taper_end_days, "taper_end_days")
    _require_int(residual_bond_bps, "residual_bond_bps")

    if bond.created_day < 0:
        raise ValueError("kairos r4: bond.created_day must be non-negative")
    if current_day < 0:
        raise ValueError("kairos r4: current_day must be non-negative")
    if current_day < bond.created_day:
        raise ValueError(
            f"kairos r4: current_day ({current_day}) cannot precede bond.created_day ({bond.created_day})"
        )
    if bond.slashed or bond.staked_reputation <= 0:
        return 0
    bps = max(0, min(BPS_DENOMINATOR, residual_bond_bps))
    stake = bond.staked_reputation
    floor_val = mul_div_bps(stake, bps)
    if not bond.active:
        return floor_val
    elapsed = current_day - bond.created_day
    full_days = max(0, full_bond_days)
    if elapsed <= full_days:
        return stake
    if taper_end_days <= 0 or taper_end_days <= full_days or elapsed >= taper_end_days:
        return floor_val
    span = taper_end_days - full_days
    rem = taper_end_days - elapsed
    tapered = floor_val + ((stake - floor_val) * rem) // span
    return max(floor_val, tapered)


@dataclass
class _MutableBond:
    inviter: str
    invitee: str
    staked_reputation: int
    created_day: int
    active: bool = True
    slashed: bool = False

    def snapshot(self) -> InviteBondSnapshot:
        return InviteBondSnapshot(
            inviter=self.inviter,
            invitee=self.invitee,
            staked_reputation=self.staked_reputation,
            created_day=self.created_day,
            active=self.active,
            slashed=self.slashed,
        )


class StakedProbationTree:
    """Tracks staked invitation bonds (permanent 20% sleeper-cell floor, single-slash lock,
    backdate prevention) and 3-hop bidirectional audit elevation.
    """

    def __init__(
        self,
        full_bond_days: int = 90,
        taper_end_days: int = 365,
        residual_bond_bps: int = DEFAULT_RESIDUAL_BOND_BPS,
        max_flag_depth: int = MAX_TREE_FLAG_DEPTH,
    ) -> None:
        _require_positive_i64(full_bond_days, "full_bond_days")
        _require_positive_i64(taper_end_days, "taper_end_days")
        if taper_end_days < full_bond_days:
            raise ValueError("kairos r4: taper_end_days must be >= full_bond_days")
        _require_positive_bps(residual_bond_bps, "residual_bond_bps")
        _require_int(max_flag_depth, "max_flag_depth")
        if max_flag_depth <= 0:
            raise ValueError("kairos r4: max_flag_depth must be positive")

        self._full_bond_days: int = full_bond_days
        self._taper_end_days: int = taper_end_days
        self._residual_bond_bps: int = residual_bond_bps
        self._max_flag_depth: int = max_flag_depth
        self._parents: Dict[str, str] = {}
        self._children: Dict[str, List[str]] = {}
        self._bonds: Dict[str, _MutableBond] = {}

    @property
    def full_bond_days(self) -> int:
        return self._full_bond_days

    @property
    def taper_end_days(self) -> int:
        return self._taper_end_days

    @property
    def residual_bond_bps(self) -> int:
        return self._residual_bond_bps

    @property
    def max_flag_depth(self) -> int:
        return self._max_flag_depth

    def record_invite(
        self,
        inviter_id: str,
        invitee_id: str,
        day: int,
        staked_reputation: int,
    ) -> InviteBondSnapshot:
        inviter = require_clean_id(inviter_id, "inviter_id")
        invitee = require_clean_id(invitee_id, "invitee_id")
        if inviter == invitee:
            raise ValueError("kairos r4: peer cannot invite itself")
        _require_non_neg_i64(day, "day")
        _require_positive_i64(staked_reputation, "staked_reputation")
        if invitee in self._bonds:
            raise ValueError(f"kairos r4: invite bond already exists for {invitee}")
        if len(self._bonds) >= MAX_PEERS:
            raise RuntimeError(f"kairos r4: maximum bond capacity ({MAX_PEERS}) reached")

        self._parents[invitee] = inviter
        self._children.setdefault(inviter, []).append(invitee)
        bond = _MutableBond(
            inviter=inviter,
            invitee=invitee,
            staked_reputation=staked_reputation,
            created_day=day,
        )
        self._bonds[invitee] = bond
        return bond.snapshot()

    def get_bond(self, invitee_id: str) -> Optional[InviteBondSnapshot]:
        if not isinstance(invitee_id, str) or "|" in invitee_id or "\x00" in invitee_id:
            return None
        b = self._bonds.get(trim_ascii_whitespace(invitee_id))
        return None if b is None else b.snapshot()

    def get_inviter(self, peer_id: str) -> Optional[str]:
        if not isinstance(peer_id, str) or "|" in peer_id or "\x00" in peer_id:
            return None
        return self._parents.get(trim_ascii_whitespace(peer_id))

    def get_children(self, peer_id: str) -> Tuple[str, ...]:
        if not isinstance(peer_id, str) or "|" in peer_id or "\x00" in peer_id:
            return ()
        kids = self._children.get(trim_ascii_whitespace(peer_id))
        return () if kids is None else tuple(kids)

    def effective_bond_stake(self, invitee_id: str, current_day: int) -> int:
        clean_id = require_clean_id(invitee_id, "invitee_id")
        _require_non_neg_i64(current_day, "current_day")
        b = self._bonds.get(clean_id)
        if b is None:
            return 0
        return effective_stake_with_residual_floor(
            b.snapshot(),
            current_day,
            self._full_bond_days,
            self._taper_end_days,
            self._residual_bond_bps,
        )

    def slash_bond(self, invitee_id: str, current_day: int) -> Optional[BondSlashOutcome]:
        """One-time bond slash (Round-3 C3): consumes unslashed bond once and locks it."""
        _require_non_neg_i64(current_day, "current_day")
        if not isinstance(invitee_id, str) or "|" in invitee_id or "\x00" in invitee_id:
            return None
        b = self._bonds.get(trim_ascii_whitespace(invitee_id))
        if b is None or b.slashed:
            return None
        eff = effective_stake_with_residual_floor(
            b.snapshot(),
            current_day,
            self._full_bond_days,
            self._taper_end_days,
            self._residual_bond_bps,
        )
        b.slashed = True
        b.active = False
        return BondSlashOutcome(
            inviter=b.inviter,
            effective_slashed=eff,
            original_stake=b.staked_reputation,
        )

    def compute_bidirectional_elevation(
        self,
        origin_id: str,
        initial_boost_bps: int,
    ) -> Tuple[TreeElevationTarget, ...]:
        """Bidirectional BFS up to `max_flag_depth` hops with halving decay & `>= 31` shift guard."""
        origin = require_clean_id(origin_id, "origin_id")
        _require_int(initial_boost_bps, "initial_boost_bps")

        targets: List[TreeElevationTarget] = []
        visited = {origin}
        queue: deque[Tuple[str, int]] = deque([(origin, 0)])

        while queue:
            cur_id, cur_depth = queue.popleft()
            if cur_depth >= self._max_flag_depth:
                continue
            next_depth = cur_depth + 1
            boost_bps = 0 if (initial_boost_bps <= 0 or next_depth >= 31) else (initial_boost_bps >> next_depth)
            if boost_bps <= 0:
                continue

            neighbors: List[str] = []
            parent = self._parents.get(cur_id)
            if parent is not None:
                neighbors.append(parent)
            kids = self._children.get(cur_id)
            if kids:
                neighbors.extend(kids)

            for nb in neighbors:
                if nb in visited:
                    continue
                visited.add(nb)
                targets.append(TreeElevationTarget(peer_id=nb, depth=next_depth, boost_bps=boost_bps))
                queue.append((nb, next_depth))

        return tuple(targets)


@dataclass
class _MutablePeer:
    peer_id: str
    invited_by: str
    lineage_root: str
    joined_day: int
    reputation: int
    graduated: bool
    reputation_debt: int = 0
    staked_rep_locked: int = 0
    consecutive_clean_audits: int = 0
    verified_jobs: int = 0
    slash_count: int = 0
    audit_boost_bps: int = 0
    current_audit_rate_bps: int = 0
    e1_dispatch_eligible: bool = True

    def snapshot(self) -> PeerAuditSnapshot:
        return PeerAuditSnapshot(
            peer_id=self.peer_id,
            invited_by=self.invited_by,
            lineage_root=self.lineage_root,
            joined_day=self.joined_day,
            reputation=self.reputation,
            reputation_debt=self.reputation_debt,
            staked_rep_locked=self.staked_rep_locked,
            graduated=self.graduated,
            consecutive_clean_audits=self.consecutive_clean_audits,
            verified_jobs=self.verified_jobs,
            slash_count=self.slash_count,
            audit_boost_bps=self.audit_boost_bps,
            current_audit_rate_bps=self.current_audit_rate_bps,
            e1_dispatch_eligible=self.e1_dispatch_eligible,
        )


class AdaptiveAuditEngine:
    """Unified Kairos Rails R4 adaptive audit, probation, reputation-debt, and demurrage engine."""

    def __init__(self, config: Optional[EngineConfig] = None, **overrides: object) -> None:
        if config is not None and overrides:
            raise TypeError("kairos r4: pass either config or keyword overrides, not both")
        if config is None:
            config = EngineConfig(**overrides) if overrides else EngineConfig.defaults()  # type: ignore[arg-type]
        elif not isinstance(config, EngineConfig):
            raise TypeError("kairos r4: config must be an EngineConfig")

        self._config: EngineConfig = config
        self._probation_tree: StakedProbationTree = StakedProbationTree(
            full_bond_days=config.full_bond_days,
            taper_end_days=config.taper_end_days,
            residual_bond_bps=config.residual_bond_bps,
            max_flag_depth=config.max_tree_flag_depth,
        )
        self._peers: Dict[str, _MutablePeer] = {}
        self._resolved_jobs: OrderedDict[str, AuditVerdict] = OrderedDict()

    @classmethod
    def create_default_mesh(cls) -> "AdaptiveAuditEngine":
        """Creates the canonical 4-node Kairos R4 conformance mesh."""
        engine = cls()
        engine.register_founder("peer-alpha-01", 0, 500)
        engine.register_founder("peer-beta-02", 0, 500)
        engine.invite_peer("peer-alpha-01", "peer-gamma-03", 10, 100)
        engine.invite_peer("peer-beta-02", "peer-delta-04", 30, 80)
        return engine

    @property
    def config(self) -> EngineConfig:
        return self._config

    @property
    def peer_count(self) -> int:
        return len(self._peers)

    @property
    def resolved_job_count(self) -> int:
        return len(self._resolved_jobs)

    def register_founder(self, peer_id: str, day: int, initial_rep: int) -> PeerAuditSnapshot:
        clean_id = require_clean_id(peer_id, "peer_id")
        _require_non_neg_i64(day, "day")
        _require_non_neg_i64(initial_rep, "initial_rep")
        if clean_id in self._peers:
            raise ValueError(f'kairos r4: duplicate peer "{clean_id}"')
        if len(self._peers) >= MAX_PEERS:
            raise RuntimeError(f"kairos r4: maximum peer capacity ({MAX_PEERS}) reached")

        lineage_root = sha256_domain_hex("kairos-founder-lineage-v2", f"{self._config.room}|{clean_id}")
        p = _MutablePeer(
            peer_id=clean_id,
            invited_by="",
            lineage_root=lineage_root,
            joined_day=day,
            reputation=initial_rep,
            graduated=True,
        )
        self._refresh_derived(p)
        self._peers[clean_id] = p
        return p.snapshot()

    def invite_peer(
        self,
        inviter_id: str,
        invitee_id: str,
        day: int,
        stake_rep: int,
    ) -> PeerAuditSnapshot:
        inv_key = require_clean_id(inviter_id, "inviter_id")
        clean_id = require_clean_id(invitee_id, "invitee_id")
        _require_non_neg_i64(day, "day")
        _require_positive_i64(stake_rep, "stake_rep")
        if inv_key == clean_id:
            raise ValueError("kairos r4: peer cannot invite itself")

        inviter = self._peers.get(inv_key)
        if inviter is None:
            raise ValueError(f'kairos r4: unknown inviter "{inv_key}"')
        if day < inviter.joined_day:
            raise ValueError(
                f"kairos r4: day ({day}) cannot precede inviter.joined_day ({inviter.joined_day})"
            )
        if clean_id in self._peers:
            raise ValueError(f'kairos r4: duplicate peer "{clean_id}"')
        if len(self._peers) >= MAX_PEERS:
            raise RuntimeError(f"kairos r4: maximum peer capacity ({MAX_PEERS}) reached")

        # Audit C3: Strictly enforce unencumbered unlocked reputation (blocks rehypothecation)
        available = inviter.reputation - inviter.staked_rep_locked
        if inviter.reputation_debt > 0 or stake_rep > available:
            raise RuntimeError(
                "kairos r4: inviter lacks available unencumbered reputation to stake invite bond"
                f" (available={available}, requested={stake_rep})"
            )

        next_locked = inviter.staked_rep_locked + stake_rep
        if next_locked > INT64_MAX:
            raise OverflowError("kairos r4: inviter staked_rep_locked exceeds INT64_MAX")

        self._probation_tree.record_invite(inviter.peer_id, clean_id, day, stake_rep)
        inviter.staked_rep_locked = next_locked

        invitee = _MutablePeer(
            peer_id=clean_id,
            invited_by=inviter.peer_id,
            lineage_root=inviter.lineage_root,
            joined_day=day,
            reputation=20,
            graduated=False,
        )
        self._refresh_derived(invitee)
        self._peers[clean_id] = invitee
        return invitee.snapshot()

    def get_peer(self, peer_id: str) -> Optional[PeerAuditSnapshot]:
        if not isinstance(peer_id, str) or "|" in peer_id or "\x00" in peer_id:
            return None
        p = self._peers.get(trim_ascii_whitespace(peer_id))
        return None if p is None else p.snapshot()

    def get_bond(self, invitee_id: str) -> Optional[InviteBondSnapshot]:
        return self._probation_tree.get_bond(invitee_id)

    def effective_bond_stake(self, invitee_id: str, current_day: int) -> int:
        return self._probation_tree.effective_bond_stake(invitee_id, current_day)

    def compute_audit_rate_bps(self, peer_id: str) -> int:
        clean_id = require_clean_id(peer_id, "peer_id")
        p = self._peers.get(clean_id)
        if p is None:
            raise ValueError(f'kairos r4: unknown peer "{clean_id}"')
        return self._compute_audit_rate(p)

    def is_e1_dispatch_eligible(self, peer_id: str) -> bool:
        clean_id = require_clean_id(peer_id, "peer_id")
        p = self._peers.get(clean_id)
        if p is None:
            raise ValueError(f'kairos r4: unknown peer "{clean_id}"')
        return p.reputation_debt == 0

    def compute_audit_bucket(self, job_id: str, worker_id: str, epoch_entropy: str) -> int:
        return compute_audit_bucket(
            self._config.room,
            self._config.genesis_id,
            job_id,
            worker_id,
            epoch_entropy,
        )

    def should_audit_job(self, job_id: str, worker_id: str, epoch_entropy: str) -> bool:
        clean_job_id = require_clean_id(job_id, "job_id")
        clean_worker_id = require_clean_id(worker_id, "worker_id")
        reject_pipe_and_nul(epoch_entropy, "epoch_entropy")
        rate = self.compute_audit_rate_bps(clean_worker_id)
        bucket = self.compute_audit_bucket(clean_job_id, clean_worker_id, epoch_entropy)
        return bucket < rate

    def resolve_audited_job(
        self,
        job_id: str,
        worker_id: str,
        diverged: bool,
        current_day: int,
    ) -> AuditResolution:
        clean_job_id = require_clean_id(job_id, "job_id")
        clean_worker_id = require_clean_id(worker_id, "worker_id")
        if not isinstance(diverged, bool):
            raise TypeError("kairos r4: diverged must be a bool")
        _require_non_neg_i64(current_day, "current_day")

        if clean_job_id in self._resolved_jobs:
            raise RuntimeError(f'kairos r4: job "{clean_job_id}" already resolved')
        p = self._peers.get(clean_worker_id)
        if p is None:
            raise ValueError(f'kairos r4: unknown worker "{clean_worker_id}"')

        # Atomic pre-check before mutating any state: reject backdated day < bond.created_day or peer.joined_day
        existing_bond = self._probation_tree.get_bond(clean_worker_id)
        if existing_bond is not None and current_day < existing_bond.created_day:
            raise ValueError(
                f"kairos r4: current_day ({current_day}) cannot precede bond.created_day ({existing_bond.created_day})"
            )
        if current_day < p.joined_day:
            raise ValueError(
                f"kairos r4: current_day ({current_day}) cannot precede peer.joined_day ({p.joined_day})"
            )

        if not diverged:
            self._record_resolved_job(clean_job_id, AuditVerdict.CLEAN)
            p.verified_jobs = sat_add_i64(p.verified_jobs, 1)
            p.consecutive_clean_audits = sat_add_i64(p.consecutive_clean_audits, 1)
            gain = self._config.clean_rep_gain
            if p.reputation_debt > 0:
                if gain >= p.reputation_debt:
                    gain -= p.reputation_debt
                    p.reputation_debt = 0
                else:
                    p.reputation_debt -= gain
                    gain = 0
            p.reputation = sat_add_i64(p.reputation, gain)
            if p.audit_boost_bps > 0:
                p.audit_boost_bps = max(0, p.audit_boost_bps - self._config.clean_boost_decay_bps)
            if not p.graduated and p.verified_jobs >= self._config.graduation_verified_jobs and p.reputation_debt == 0:
                p.graduated = True
            self._refresh_derived(p)
            return AuditResolution(
                job_id=clean_job_id,
                worker_id=clean_worker_id,
                verdict=AuditVerdict.CLEAN,
                rep_burned=0,
                debt_added=0,
                bond_slashed=0,
                propagated_peers=0,
                new_audit_rate_bps=p.current_audit_rate_bps,
                e1_eligible_after=p.e1_dispatch_eligible,
            )

        self._record_resolved_job(clean_job_id, AuditVerdict.WORKER_SLASHED)
        p.slash_count = sat_add_i64(p.slash_count, 1)
        p.consecutive_clean_audits = 0

        slash_penalty = self._config.divergence_rep_slash
        if p.reputation >= slash_penalty:
            rep_burned = slash_penalty
            debt_added = 0
            p.reputation -= slash_penalty
        else:
            rep_burned = p.reputation
            debt_added = slash_penalty - p.reputation
            p.reputation = 0
            p.reputation_debt = sat_add_i64(p.reputation_debt, debt_added)
        p.audit_boost_bps = min(BPS_DENOMINATOR, p.audit_boost_bps + self._config.slash_audit_boost_bps)
        self._refresh_derived(p)

        # Round-3 C3: One-time bond slash & locked-stake unlock
        bond_slashed = 0
        outcome = self._probation_tree.slash_bond(clean_worker_id, current_day)
        if outcome is not None:
            inv = self._peers.get(outcome.inviter)
            if inv is not None:
                inv.staked_rep_locked = max(0, inv.staked_rep_locked - outcome.original_stake)
                if outcome.effective_slashed > 0:
                    bond_slashed = outcome.effective_slashed
                    if inv.reputation >= bond_slashed:
                        inv.reputation -= bond_slashed
                    else:
                        inv.reputation_debt = sat_add_i64(inv.reputation_debt, bond_slashed - inv.reputation)
                        inv.reputation = 0
                self._refresh_derived(inv)

        targets = self._probation_tree.compute_bidirectional_elevation(
            clean_worker_id, self._config.slash_audit_boost_bps
        )
        propagated = 0
        for target in targets:
            np = self._peers.get(target.peer_id)
            if np is None:
                continue
            np.audit_boost_bps = min(BPS_DENOMINATOR, np.audit_boost_bps + target.boost_bps)
            self._refresh_derived(np)
            propagated += 1

        return AuditResolution(
            job_id=clean_job_id,
            worker_id=clean_worker_id,
            verdict=AuditVerdict.WORKER_SLASHED,
            rep_burned=rep_burned,
            debt_added=debt_added,
            bond_slashed=bond_slashed,
            propagated_peers=propagated,
            new_audit_rate_bps=p.current_audit_rate_bps,
            e1_eligible_after=p.e1_dispatch_eligible,
        )

    def resolve_auditor_slash(self, job_id: str, auditor_id: str) -> AuditResolution:
        clean_job_id = require_clean_id(job_id, "job_id")
        clean_auditor_id = require_clean_id(auditor_id, "auditor_id")
        if clean_job_id in self._resolved_jobs:
            raise RuntimeError(f'kairos r4: job "{clean_job_id}" already resolved')
        p = self._peers.get(clean_auditor_id)
        if p is None:
            raise ValueError(f'kairos r4: unknown auditor "{clean_auditor_id}"')

        self._record_resolved_job(clean_job_id, AuditVerdict.AUDITOR_SLASHED)
        p.slash_count = sat_add_i64(p.slash_count, 1)
        p.consecutive_clean_audits = 0

        slash_penalty = self._config.divergence_rep_slash
        if p.reputation >= slash_penalty:
            rep_burned = slash_penalty
            debt_added = 0
            p.reputation -= slash_penalty
        else:
            rep_burned = p.reputation
            debt_added = slash_penalty - p.reputation
            p.reputation = 0
            p.reputation_debt = sat_add_i64(p.reputation_debt, debt_added)
        p.audit_boost_bps = min(BPS_DENOMINATOR, p.audit_boost_bps + self._config.slash_audit_boost_bps)
        self._refresh_derived(p)

        return AuditResolution(
            job_id=clean_job_id,
            worker_id=clean_auditor_id,
            verdict=AuditVerdict.AUDITOR_SLASHED,
            rep_burned=rep_burned,
            debt_added=debt_added,
            bond_slashed=0,
            propagated_peers=0,
            new_audit_rate_bps=p.current_audit_rate_bps,
            e1_eligible_after=p.e1_dispatch_eligible,
        )

    def apply_demurrage(self, liquid_cents: int, escrowed_cents: int) -> DemurrageResult:
        return apply_flat_sybil_invariant_demurrage(liquid_cents, escrowed_cents, self._config.demurrage_bps)

    def summary(self) -> R4AuditSummary:
        graduated = 0
        barred = 0
        total_slashes = 0
        snapshots: List[PeerAuditSnapshot] = []
        for p in self._peers.values():
            if p.graduated:
                graduated += 1
            if p.reputation_debt > 0:
                barred += 1
            total_slashes += p.slash_count
            snapshots.append(p.snapshot())
        return R4AuditSummary(
            room=self._config.room,
            active_peers=len(self._peers),
            graduated_peers=graduated,
            barred_debt_peers=barred,
            total_slashes=total_slashes,
            residual_bond_floor_bps=self._probation_tree.residual_bond_bps,
            sybil_demurrage_bps=self._config.demurrage_bps,
            peers=tuple(snapshots),
        )

    def _record_resolved_job(self, job_id: str, verdict: AuditVerdict) -> None:
        if len(self._resolved_jobs) >= MAX_RESOLVED_JOBS:
            self._resolved_jobs.popitem(last=False)
        self._resolved_jobs[job_id] = verdict

    def _compute_audit_rate(self, p: _MutablePeer) -> int:
        if p.reputation_debt > 0 or (p.graduated and p.reputation == 0):
            return BPS_DENOMINATOR
        base = max(self._config.base_rate_bps, self._config.min_floor_bps) if p.graduated else self._config.probation_rate_bps
        return min(BPS_DENOMINATOR, base + p.audit_boost_bps)

    def _refresh_derived(self, p: _MutablePeer) -> None:
        p.current_audit_rate_bps = self._compute_audit_rate(p)
        p.e1_dispatch_eligible = p.reputation_debt == 0


def create_default_r4_audit_engine() -> AdaptiveAuditEngine:
    """Initializes the canonical 4-node Kairos R4 conformance mesh."""
    return AdaptiveAuditEngine.create_default_mesh()
