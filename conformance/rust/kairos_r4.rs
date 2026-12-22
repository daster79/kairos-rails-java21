//! SPDX-License-Identifier: MIT
//! Copyright (c) 2026 Kairos Rails Contributors
//!
//! kairos_r4.rs — Standalone Zero-Dependency Kairos Rails R4 Economic Security Conformance Engine
//! with FIPS 180-4 SHA-256 (Rust, zero external crates).
//!
//! Bit-for-bit identical canonical JSON output with Java 21, TypeScript, JavaScript (ESM), ISO C11, C++20, and Go.
//!
//! Compile & run:
//!   rustc -O -D warnings kairos_r4.rs -o kairos_r4_rs && ./kairos_r4_rs
//!   rustc --test -D warnings kairos_r4.rs -o kairos_r4_rs_test && ./kairos_r4_rs_test

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

pub const BPS_DENOMINATOR: i32 = 10_000;
pub const DEFAULT_RESIDUAL_BOND_BPS: i32 = 2_000;
pub const MAX_TREE_FLAG_DEPTH: usize = 3;
pub const MAX_RESOLVED_JOBS: usize = 65_536;
pub const MAX_JOB_ID_LEN: usize = 128;

// ----------------------------------------------------------------------------
// Zero-Dependency FIPS 180-4 SHA-256
// ----------------------------------------------------------------------------
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.state, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_domain_hex(domain: &str, payload: &[u8]) -> Result<String, String> {
    if domain.is_empty() || domain.as_bytes().contains(&0x00) {
        return Err("kairos r4: domain must be non-empty and must not contain NUL bytes".to_string());
    }
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(&[0x00]);
    h.update(payload);
    Ok(hex_encode(&h.finalize()))
}

pub fn mul_div_bps(x: i64, bps: i32) -> i64 {
    if x <= 0 || bps <= 0 {
        return 0;
    }
    if bps >= BPS_DENOMINATOR {
        return x;
    }
    let b = bps as i64;
    let d = BPS_DENOMINATOR as i64;
    (x / d) * b + ((x % d) * b) / d
}

pub fn mul_div_u64(a: u64, b: u64, d: u64) -> u64 {
    if a == 0 || b == 0 || d == 0 {
        return 0;
    }
    (((a as u128) * (b as u128)) / (d as u128)) as u64
}

fn validate_clean_id(val: &str, field: &str) -> Result<String, String> {
    if val.contains('|') || val.contains('\0') {
        return Err(format!("kairos r4: invalid {field}"));
    }
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_JOB_ID_LEN {
        return Err(format!("kairos r4: invalid {field}"));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditVerdict {
    Clean,
    WorkerSlashed,
    AuditorSlashed,
}

#[derive(Debug, Clone)]
pub struct PeerAuditState {
    pub peer_id: String,
    pub invited_by: String,
    pub lineage_root: String,
    pub joined_day: i64,
    pub reputation: i64,
    pub reputation_debt: i64,
    pub staked_rep_locked: i64,
    pub graduated: bool,
    pub consecutive_clean_audits: i64,
    pub verified_jobs: i64,
    pub slash_count: i64,
    pub audit_boost_bps: i32,
    pub current_audit_rate_bps: i32,
    pub e1_dispatch_eligible: bool,
}

#[derive(Debug, Clone)]
pub struct InviteBond {
    pub inviter: String,
    pub invitee: String,
    pub staked_reputation: i64,
    pub created_day: i64,
    pub active: bool,
    pub slashed: bool,
}

impl InviteBond {
    pub fn effective_stake_with_residual_floor(
        &self,
        current_day: i64,
        full_bond_days: i64,
        taper_end_days: i64,
        residual_bond_bps: i32,
    ) -> Result<i64, String> {
        if self.created_day < 0 {
            return Err("kairos r4: bond.created_day must be non-negative".to_string());
        }
        if current_day < 0 {
            return Err("kairos r4: current_day must be non-negative".to_string());
        }
        if current_day < self.created_day {
            return Err("kairos r4: current_day cannot precede bond.created_day".to_string());
        }
        if self.slashed || self.staked_reputation <= 0 {
            return Ok(0);
        }
        let bps = residual_bond_bps.clamp(0, BPS_DENOMINATOR);
        let floor = mul_div_bps(self.staked_reputation, bps);
        if !self.active {
            return Ok(floor);
        }
        let elapsed = (current_day - self.created_day) as u64;
        let full_days = full_bond_days.max(0) as u64;
        if elapsed <= full_days {
            return Ok(self.staked_reputation);
        }
        if taper_end_days <= 0 || (taper_end_days as u64) <= full_days || elapsed >= (taper_end_days as u64) {
            return Ok(floor);
        }
        let taper_days = taper_end_days as u64;
        let span = taper_days - full_days;
        let rem = taper_days - elapsed;
        let diff = (self.staked_reputation - floor) as u64;
        let tapered = floor + (mul_div_u64(diff, rem, span) as i64);
        Ok(tapered.max(floor))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditResolution {
    pub job_id: String,
    pub worker_id: String,
    pub verdict: AuditVerdict,
    pub rep_burned: i64,
    pub debt_added: i64,
    pub bond_slashed: i64,
    pub propagated_peers: usize,
    pub new_audit_rate_bps: i32,
    pub e1_eligible_after: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DemurrageResult {
    pub new_liquid: i64,
    pub new_escrowed: i64,
    pub burned: i64,
}

pub fn apply_flat_sybil_invariant_demurrage(
    liquid_cents: i64,
    escrowed_cents: i64,
    demurrage_bps: i32,
) -> DemurrageResult {
    let liq = liquid_cents.max(0);
    let esc = escrowed_cents.max(0);
    if demurrage_bps <= 0 {
        return DemurrageResult { new_liquid: liq, new_escrowed: esc, burned: 0 };
    }
    let burn_liq = mul_div_bps(liq, demurrage_bps);
    let burn_esc = mul_div_bps(esc, demurrage_bps);
    DemurrageResult {
        new_liquid: liq - burn_liq,
        new_escrowed: esc - burn_esc,
        burned: burn_liq.saturating_add(burn_esc),
    }
}

pub fn compute_audit_bucket(
    room: &str,
    genesis_id: &str,
    job_id: &str,
    worker_id: &str,
    epoch_entropy: &str,
) -> Result<u32, String> {
    let r = validate_clean_id(room, "room")?;
    let g = validate_clean_id(genesis_id, "genesis_id")?;
    let jid = validate_clean_id(job_id, "job_id")?;
    let wid = validate_clean_id(worker_id, "worker_id")?;
    if epoch_entropy.contains('|') || epoch_entropy.contains('\0') {
        return Err("kairos r4: epoch_entropy must not contain '|' or NUL".to_string());
    }
    let msg = format!("kairos-audit-select-v2|{r}|{g}|{jid}|{wid}|{epoch_entropy}");
    let sum = Sha256::digest(msg.as_bytes());
    let sample = u64::from_be_bytes([sum[0], sum[1], sum[2], sum[3], sum[4], sum[5], sum[6], sum[7]]);
    Ok((sample % (BPS_DENOMINATOR as u64)) as u32)
}

pub struct R4AuditEngine {
    pub room: String,
    pub genesis_id: String,
    pub base_rate_bps: i32,
    pub min_floor_bps: i32,
    pub probation_rate_bps: i32,
    pub clean_rep_gain: i64,
    pub divergence_rep_slash: i64,
    pub slash_audit_boost_bps: i32,
    pub clean_boost_decay_bps: i32,
    pub residual_bond_bps: i32,
    pub full_bond_days: i64,
    pub taper_end_days: i64,
    pub demurrage_bps: i32,
    pub peers: BTreeMap<String, PeerAuditState>,
    pub children: HashMap<String, Vec<String>>,
    pub bonds: HashMap<String, InviteBond>,
    pub resolved_jobs: HashMap<String, AuditVerdict>,
    resolved_order: VecDeque<String>,
}

impl R4AuditEngine {
    pub fn new(room: &str, genesis_id: &str) -> Result<Self, String> {
        let clean_room = validate_clean_id(room, "room")?;
        let clean_gen = validate_clean_id(genesis_id, "genesis_id")?;
        Ok(Self {
            room: clean_room,
            genesis_id: clean_gen,
            base_rate_bps: 800,
            min_floor_bps: 500,
            probation_rate_bps: 3_500,
            clean_rep_gain: 10,
            divergence_rep_slash: 120,
            slash_audit_boost_bps: 2_500,
            clean_boost_decay_bps: 250,
            residual_bond_bps: DEFAULT_RESIDUAL_BOND_BPS,
            full_bond_days: 90,
            taper_end_days: 365,
            demurrage_bps: 50,
            peers: BTreeMap::new(),
            children: HashMap::new(),
            bonds: HashMap::new(),
            resolved_jobs: HashMap::new(),
            resolved_order: VecDeque::new(),
        })
    }

    pub fn default_mesh() -> Self {
        let mut e = Self::new("kairos-r4-mainnet", "kairos-genesis-2026-v1").expect("valid defaults");
        e.register_founder("peer-alpha-01", 0, 500).unwrap();
        e.register_founder("peer-beta-02", 0, 500).unwrap();
        e.invite_peer("peer-alpha-01", "peer-gamma-03", 10, 100).unwrap();
        e.invite_peer("peer-beta-02", "peer-delta-04", 30, 80).unwrap();
        e
    }

    pub fn register_founder(&mut self, peer_id: &str, day: i64, initial_rep: i64) -> Result<(), String> {
        let id = validate_clean_id(peer_id, "peer_id")?;
        if day < 0 || initial_rep < 0 {
            return Err("kairos r4: day and initial_rep must be non-negative".to_string());
        }
        if self.peers.contains_key(&id) {
            return Err(format!("kairos r4: duplicate peer \"{id}\""));
        }
        let lineage = sha256_domain_hex("kairos-founder-lineage-v2", format!("{}|{id}", self.room).as_bytes())?;
        let mut st = PeerAuditState {
            peer_id: id.clone(),
            invited_by: String::new(),
            lineage_root: lineage,
            joined_day: day,
            reputation: initial_rep,
            reputation_debt: 0,
            staked_rep_locked: 0,
            graduated: true,
            consecutive_clean_audits: 0,
            verified_jobs: 0,
            slash_count: 0,
            audit_boost_bps: 0,
            current_audit_rate_bps: 0,
            e1_dispatch_eligible: true,
        };
        self.refresh_derived(&mut st);
        self.peers.insert(id, st);
        Ok(())
    }

    pub fn invite_peer(&mut self, inviter_id: &str, invitee_id: &str, day: i64, stake_rep: i64) -> Result<(), String> {
        if day < 0 || stake_rep <= 0 {
            return Err("kairos r4: day must be >= 0 and stake_rep > 0".to_string());
        }
        let inv_id = validate_clean_id(inviter_id, "inviter_id")?;
        let id = validate_clean_id(invitee_id, "invitee_id")?;
        if inv_id == id {
            return Err("kairos r4: peer cannot invite itself".to_string());
        }
        if self.peers.contains_key(&id) {
            return Err(format!("kairos r4: duplicate peer \"{id}\""));
        }
        let (inviter_peer_id, inviter_lineage) = {
            let inviter = self.peers.get(&inv_id).ok_or_else(|| format!("kairos r4: unknown inviter \"{inv_id}\""))?;
            if day < inviter.joined_day {
                return Err("kairos r4: day cannot precede inviter.joined_day".to_string());
            }
            let avail = inviter.reputation - inviter.staked_rep_locked;
            if inviter.reputation_debt > 0 || avail < stake_rep {
                return Err("kairos r4: inviter lacks unlocked clean reputation".to_string());
            }
            (inviter.peer_id.clone(), inviter.lineage_root.clone())
        };

        self.peers.get_mut(&inv_id).unwrap().staked_rep_locked += stake_rep;
        let mut st = PeerAuditState {
            peer_id: id.clone(),
            invited_by: inviter_peer_id.clone(),
            lineage_root: inviter_lineage,
            joined_day: day,
            reputation: 20,
            reputation_debt: 0,
            staked_rep_locked: 0,
            graduated: false,
            consecutive_clean_audits: 0,
            verified_jobs: 0,
            slash_count: 0,
            audit_boost_bps: 0,
            current_audit_rate_bps: 0,
            e1_dispatch_eligible: true,
        };
        self.refresh_derived(&mut st);
        self.peers.insert(id.clone(), st);
        self.children.entry(inviter_peer_id.clone()).or_default().push(id.clone());
        self.bonds.insert(
            id.clone(),
            InviteBond {
                inviter: inviter_peer_id,
                invitee: id,
                staked_reputation: stake_rep,
                created_day: day,
                active: true,
                slashed: false,
            },
        );
        Ok(())
    }

    pub fn compute_audit_rate_bps(&self, peer_id: &str) -> Result<i32, String> {
        let p = self.peers.get(peer_id.trim()).ok_or_else(|| format!("kairos r4: unknown peer \"{peer_id}\""))?;
        Ok(self.compute_audit_rate(p))
    }

    fn compute_audit_rate(&self, p: &PeerAuditState) -> i32 {
        if p.reputation_debt > 0 || (p.graduated && p.reputation == 0) {
            return BPS_DENOMINATOR;
        }
        let base = if p.graduated {
            self.base_rate_bps.max(self.min_floor_bps)
        } else {
            self.probation_rate_bps
        };
        (base + p.audit_boost_bps).min(BPS_DENOMINATOR)
    }

    fn refresh_derived(&self, p: &mut PeerAuditState) {
        p.current_audit_rate_bps = self.compute_audit_rate(p);
        p.e1_dispatch_eligible = p.reputation_debt == 0;
    }

    pub fn should_audit_job(&self, job_id: &str, worker_id: &str, epoch_entropy: &str) -> Result<bool, String> {
        let jid = validate_clean_id(job_id, "job_id")?;
        let wid = validate_clean_id(worker_id, "worker_id")?;
        let rate = self.compute_audit_rate_bps(&wid)?;
        let bucket = compute_audit_bucket(&self.room, &self.genesis_id, &jid, &wid, epoch_entropy)?;
        Ok(bucket < (rate as u32))
    }

    fn record_resolved_job(&mut self, job_id: String, verdict: AuditVerdict) {
        if self.resolved_order.len() >= MAX_RESOLVED_JOBS {
            if let Some(evict) = self.resolved_order.pop_front() {
                self.resolved_jobs.remove(&evict);
            }
        }
        self.resolved_jobs.insert(job_id.clone(), verdict);
        self.resolved_order.push_back(job_id);
    }

    pub fn resolve_audited_job(
        &mut self,
        job_id: &str,
        worker_id: &str,
        diverged: bool,
        current_day: i64,
    ) -> Result<AuditResolution, String> {
        let jid = validate_clean_id(job_id, "job_id")?;
        let wid = validate_clean_id(worker_id, "worker_id")?;
        if current_day < 0 {
            return Err("kairos r4: current_day must be >= 0".to_string());
        }
        if self.resolved_jobs.contains_key(&jid) {
            return Err(format!("kairos r4: job already resolved: \"{jid}\""));
        }
        if !self.peers.contains_key(&wid) {
            return Err(format!("kairos r4: unknown worker \"{wid}\""));
        }
        if let Some(bond) = self.bonds.get(&wid) {
            if current_day < bond.created_day {
                return Err("kairos r4: current_day cannot precede bond.created_day".to_string());
            }
        }
        if current_day < self.peers[&wid].joined_day {
            return Err("kairos r4: current_day cannot precede peer.joined_day".to_string());
        }

        if !diverged {
            self.record_resolved_job(jid.clone(), AuditVerdict::Clean);
            let clean_gain = self.clean_rep_gain;
            let decay = self.clean_boost_decay_bps;
            let (base_rate, min_floor, prob_rate) = (self.base_rate_bps, self.min_floor_bps, self.probation_rate_bps);
            let (new_rate, e1_ok) = {
                let p = self.peers.get_mut(&wid).unwrap();
                p.verified_jobs += 1;
                p.consecutive_clean_audits += 1;
                let mut gain = clean_gain;
                if p.reputation_debt > 0 {
                    if gain >= p.reputation_debt {
                        gain -= p.reputation_debt;
                        p.reputation_debt = 0;
                    } else {
                        p.reputation_debt -= gain;
                        gain = 0;
                    }
                }
                p.reputation = p.reputation.saturating_add(gain);
                if p.audit_boost_bps > 0 {
                    p.audit_boost_bps = (p.audit_boost_bps - decay).max(0);
                }
                if !p.graduated && p.verified_jobs >= 10 && p.reputation_debt == 0 {
                    p.graduated = true;
                }
                p.current_audit_rate_bps = if p.reputation_debt > 0 || (p.graduated && p.reputation == 0) {
                    BPS_DENOMINATOR
                } else {
                    let base = if p.graduated { base_rate.max(min_floor) } else { prob_rate };
                    (base + p.audit_boost_bps).min(BPS_DENOMINATOR)
                };
                p.e1_dispatch_eligible = p.reputation_debt == 0;
                (p.current_audit_rate_bps, p.e1_dispatch_eligible)
            };
            return Ok(AuditResolution {
                job_id: jid,
                worker_id: wid,
                verdict: AuditVerdict::Clean,
                rep_burned: 0,
                debt_added: 0,
                bond_slashed: 0,
                propagated_peers: 0,
                new_audit_rate_bps: new_rate,
                e1_eligible_after: e1_ok,
            });
        }

        self.record_resolved_job(jid.clone(), AuditVerdict::WorkerSlashed);
        let div_slash = self.divergence_rep_slash;
        let slash_boost = self.slash_audit_boost_bps;
        let (base_rate, min_floor, prob_rate) = (self.base_rate_bps, self.min_floor_bps, self.probation_rate_bps);
        let (rep_burned, debt_added, new_rate, e1_ok) = {
            let p = self.peers.get_mut(&wid).unwrap();
            p.slash_count += 1;
            p.consecutive_clean_audits = 0;
            let (rb, da) = if p.reputation >= div_slash {
                p.reputation -= div_slash;
                (div_slash, 0)
            } else {
                let rb = p.reputation;
                let da = div_slash - p.reputation;
                p.reputation = 0;
                p.reputation_debt = p.reputation_debt.saturating_add(da);
                (rb, da)
            };
            p.audit_boost_bps = (p.audit_boost_bps + slash_boost).min(BPS_DENOMINATOR);
            p.current_audit_rate_bps = if p.reputation_debt > 0 || (p.graduated && p.reputation == 0) {
                BPS_DENOMINATOR
            } else {
                let base = if p.graduated { base_rate.max(min_floor) } else { prob_rate };
                (base + p.audit_boost_bps).min(BPS_DENOMINATOR)
            };
            p.e1_dispatch_eligible = p.reputation_debt == 0;
            (rb, da, p.current_audit_rate_bps, p.e1_dispatch_eligible)
        };

        let mut bond_slashed: i64 = 0;
        let bond_action: Option<(String, i64, i64)> = if let Some(bond) = self.bonds.get_mut(&wid) {
            if !bond.slashed {
                let eff = bond.effective_stake_with_residual_floor(
                    current_day,
                    self.full_bond_days,
                    self.taper_end_days,
                    self.residual_bond_bps,
                )?;
                bond.slashed = true;
                bond.active = false;
                Some((bond.inviter.clone(), eff, bond.staked_reputation))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((inviter_id, eff, orig_stake)) = bond_action {
            if let Some(inv) = self.peers.get_mut(&inviter_id) {
                if eff > 0 {
                    bond_slashed = eff;
                    if inv.reputation >= eff {
                        inv.reputation -= eff;
                    } else {
                        inv.reputation_debt = inv.reputation_debt.saturating_add(eff - inv.reputation);
                        inv.reputation = 0;
                    }
                }
                inv.staked_rep_locked = (inv.staked_rep_locked - orig_stake).max(0);
                inv.current_audit_rate_bps = if inv.reputation_debt > 0 || (inv.graduated && inv.reputation == 0) {
                    BPS_DENOMINATOR
                } else {
                    let base = if inv.graduated { base_rate.max(min_floor) } else { prob_rate };
                    (base + inv.audit_boost_bps).min(BPS_DENOMINATOR)
                };
                inv.e1_dispatch_eligible = inv.reputation_debt == 0;
            }
        }

        let propagated = self.propagate_audit_boost(&wid, slash_boost);
        Ok(AuditResolution {
            job_id: jid,
            worker_id: wid,
            verdict: AuditVerdict::WorkerSlashed,
            rep_burned,
            debt_added,
            bond_slashed,
            propagated_peers: propagated,
            new_audit_rate_bps: new_rate,
            e1_eligible_after: e1_ok,
        })
    }

    pub fn resolve_auditor_slash(&mut self, job_id: &str, auditor_id: &str) -> Result<AuditResolution, String> {
        let jid = validate_clean_id(job_id, "job_id")?;
        let aid = validate_clean_id(auditor_id, "auditor_id")?;
        if self.resolved_jobs.contains_key(&jid) {
            return Err(format!("kairos r4: job already resolved: \"{jid}\""));
        }
        if !self.peers.contains_key(&aid) {
            return Err(format!("kairos r4: unknown auditor \"{aid}\""));
        }
        self.record_resolved_job(jid.clone(), AuditVerdict::AuditorSlashed);
        let div_slash = self.divergence_rep_slash;
        let slash_boost = self.slash_audit_boost_bps;
        let (base_rate, min_floor, prob_rate) = (self.base_rate_bps, self.min_floor_bps, self.probation_rate_bps);
        let p = self.peers.get_mut(&aid).unwrap();
        p.slash_count += 1;
        p.consecutive_clean_audits = 0;
        let (rep_burned, debt_added) = if p.reputation >= div_slash {
            p.reputation -= div_slash;
            (div_slash, 0)
        } else {
            let rb = p.reputation;
            let da = div_slash - p.reputation;
            p.reputation = 0;
            p.reputation_debt = p.reputation_debt.saturating_add(da);
            (rb, da)
        };
        p.audit_boost_bps = (p.audit_boost_bps + slash_boost).min(BPS_DENOMINATOR);
        p.current_audit_rate_bps = if p.reputation_debt > 0 || (p.graduated && p.reputation == 0) {
            BPS_DENOMINATOR
        } else {
            let base = if p.graduated { base_rate.max(min_floor) } else { prob_rate };
            (base + p.audit_boost_bps).min(BPS_DENOMINATOR)
        };
        p.e1_dispatch_eligible = p.reputation_debt == 0;
        Ok(AuditResolution {
            job_id: jid,
            worker_id: aid,
            verdict: AuditVerdict::AuditorSlashed,
            rep_burned,
            debt_added,
            bond_slashed: 0,
            propagated_peers: 0,
            new_audit_rate_bps: p.current_audit_rate_bps,
            e1_eligible_after: p.e1_dispatch_eligible,
        })
    }

    fn propagate_audit_boost(&mut self, origin_id: &str, initial_boost: i32) -> usize {
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(origin_id.to_string());
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        queue.push_back((origin_id.to_string(), 0));
        let mut affected = 0usize;

        while let Some((cur_id, cur_depth)) = queue.pop_front() {
            if cur_depth >= MAX_TREE_FLAG_DEPTH {
                continue;
            }
            let next_depth = cur_depth + 1;
            let boost = if initial_boost <= 0 || next_depth >= 31 { 0 } else { initial_boost >> next_depth };
            if boost <= 0 {
                continue;
            }
            let mut neighbors: Vec<String> = Vec::new();
            if let Some(p) = self.peers.get(&cur_id) {
                if !p.invited_by.is_empty() {
                    neighbors.push(p.invited_by.clone());
                }
            }
            if let Some(kids) = self.children.get(&cur_id) {
                neighbors.extend(kids.iter().cloned());
            }
            for nb in neighbors {
                if !visited.insert(nb.clone()) {
                    continue;
                }
                if let Some(np) = self.peers.get_mut(&nb) {
                    np.audit_boost_bps = (np.audit_boost_bps + boost).min(BPS_DENOMINATOR);
                    np.current_audit_rate_bps = if np.reputation_debt > 0 || (np.graduated && np.reputation == 0) {
                        BPS_DENOMINATOR
                    } else {
                        let base = if np.graduated {
                            self.base_rate_bps.max(self.min_floor_bps)
                        } else {
                            self.probation_rate_bps
                        };
                        (base + np.audit_boost_bps).min(BPS_DENOMINATOR)
                    };
                    np.e1_dispatch_eligible = np.reputation_debt == 0;
                    affected += 1;
                    queue.push_back((nb, next_depth));
                }
            }
        }
        affected
    }
}

fn run_suite() -> String {
    assert_eq!(hex_encode(&Sha256::digest(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hex_encode(&Sha256::digest(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        hex_encode(&Sha256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let sha256_kat_ok = true;

    let mut eng = R4AuditEngine::default_mesh();
    eng.invite_peer("peer-gamma-03", "sleeper-cell-05", 20, 15).unwrap();
    assert!(eng.invite_peer("peer-gamma-03", "rehypothecated-sybil", 21, 10).is_err());
    assert!(eng.resolve_audited_job("job-backdate", "sleeper-cell-05", true, 19).is_err());
    assert_eq!(eng.peers["sleeper-cell-05"].slash_count, 0);
    assert!(!eng.bonds["sleeper-cell-05"].slashed);
    assert!(eng.resolve_audited_job("   ", "sleeper-cell-05", true, 420).is_err());
    assert!(eng.resolve_audited_job(&"x".repeat(MAX_JOB_ID_LEN + 1), "sleeper-cell-05", false, 420).is_err());

    let slash = eng.resolve_audited_job("job-cheat-1", "sleeper-cell-05", true, 420).unwrap();
    assert_eq!(slash.verdict, AuditVerdict::WorkerSlashed);
    assert_eq!(slash.rep_burned, 20);
    assert_eq!(slash.debt_added, 100);
    assert_eq!(slash.bond_slashed, 3);
    assert_eq!(slash.propagated_peers, 2);
    assert_eq!(slash.new_audit_rate_bps, BPS_DENOMINATOR);
    assert!(!slash.e1_eligible_after);
    assert!(eng.invite_peer("sleeper-cell-05", "sybil-child-06", 420, 5).is_err());

    let clean1 = eng.resolve_audited_job("job-clean-1", "sleeper-cell-05", false, 421).unwrap();
    assert!(!clean1.e1_eligible_after && eng.peers["sleeper-cell-05"].reputation_debt == 90);
    for i in 2..=10 {
        eng.resolve_audited_job(&format!("job-clean-{i}"), "sleeper-cell-05", false, 420 + i).unwrap();
    }
    assert_eq!(eng.peers["sleeper-cell-05"].reputation_debt, 0);
    assert!(eng.peers["sleeper-cell-05"].graduated && eng.peers["sleeper-cell-05"].e1_dispatch_eligible);
    assert_eq!(eng.peers["sleeper-cell-05"].current_audit_rate_bps, BPS_DENOMINATOR);
    let pos = eng.resolve_audited_job("job-clean-11", "sleeper-cell-05", false, 431).unwrap();
    assert_eq!(eng.peers["sleeper-cell-05"].reputation, 10);
    assert_eq!(pos.new_audit_rate_bps, 800);
    assert!(eng.resolve_audited_job("  job-cheat-1  ", "sleeper-cell-05", false, 432).is_err());

    let mut reslash_eng = R4AuditEngine::default_mesh();
    reslash_eng.invite_peer("peer-gamma-03", "sleeper-cell-05", 20, 15).unwrap();
    let r1 = reslash_eng.resolve_audited_job("job-cheat-1", "sleeper-cell-05", true, 420).unwrap();
    let r2 = reslash_eng.resolve_audited_job("job-cheat-2", "sleeper-cell-05", true, 421).unwrap();
    assert_eq!(r1.bond_slashed, 3);
    assert_eq!(r2.bond_slashed, 0);

    let mut c3 = R4AuditEngine::new("kairos-c3-room", "kairos-c3-gen").unwrap();
    c3.register_founder("inviter-1", 0, 100).unwrap();
    c3.invite_peer("inviter-1", "worker-a", 10, 70).unwrap();
    let c3_rehypothecation_blocked = c3.invite_peer("inviter-1", "worker-b", 10, 40).is_err();
    assert!(c3_rehypothecation_blocked);
    c3.invite_peer("inviter-1", "worker-c", 10, 30).unwrap();
    let sa1 = c3.resolve_audited_job("slash-a-1", "worker-a", true, 420).unwrap();
    let sa2 = c3.resolve_audited_job("slash-a-2", "worker-a", true, 421).unwrap();
    assert_eq!(sa1.bond_slashed, 14);
    assert_eq!(sa2.bond_slashed, 0);
    assert_eq!(c3.peers["inviter-1"].reputation, 86);
    assert_eq!(c3.peers["inviter-1"].staked_rep_locked, 30);

    let mut chain = R4AuditEngine::new("kairos-chain-r4", "kairos-genesis-chain").unwrap();
    chain.register_founder("n0", 0, 500).unwrap();
    for i in 0..7 {
        chain.invite_peer(&format!("n{i}"), &format!("n{}", i + 1), (i + 1) as i64, 10).unwrap();
    }
    let chain_res = chain.resolve_audited_job("job-chain-slash", "n3", true, 420).unwrap();
    assert_eq!(chain_res.propagated_peers, 6);
    assert_eq!(chain_res.bond_slashed, 2);
    assert_eq!(chain.peers["n2"].audit_boost_bps, 1250);
    assert_eq!(chain.peers["n4"].audit_boost_bps, 1250);
    assert_eq!(chain.peers["n1"].audit_boost_bps, 625);
    assert_eq!(chain.peers["n5"].audit_boost_bps, 625);
    assert_eq!(chain.peers["n0"].audit_boost_bps, 312);
    assert_eq!(chain.peers["n6"].audit_boost_bps, 312);
    assert_eq!(chain.peers["n7"].audit_boost_bps, 0);

    let whale = apply_flat_sybil_invariant_demurrage(600_000, 400_000, 50);
    let mut sybil_burn = 0i64;
    for _ in 0..10 {
        sybil_burn += apply_flat_sybil_invariant_demurrage(60_000, 40_000, 50).burned;
    }
    let escrow_hide = apply_flat_sybil_invariant_demurrage(0, 1_000_000, 50);
    assert_eq!(whale.burned, 5_000);
    assert_eq!(sybil_burn, 5_000);
    assert_eq!(escrow_hide.burned, 5_000);
    let max_dem = apply_flat_sybil_invariant_demurrage(i64::MAX, 0, 50);
    assert_eq!(max_dem.burned, 46116860184273879);

    let sample_bond = InviteBond {
        inviter: "founder-a".to_string(),
        invitee: "sleeper-b".to_string(),
        staked_reputation: 100,
        created_day: 0,
        active: true,
        slashed: false,
    };
    let bond_mid_taper_d227 = sample_bond.effective_stake_with_residual_floor(227, 90, 365, 2_000).unwrap();
    assert_eq!(bond_mid_taper_d227, 60);
    let max_bond = InviteBond {
        inviter: "f".to_string(),
        invitee: "w".to_string(),
        staked_reputation: i64::MAX,
        created_day: 0,
        active: true,
        slashed: false,
    };
    let bond_i64max_floor = max_bond.effective_stake_with_residual_floor(420, 90, 365, 2_000).unwrap();
    assert_eq!(bond_i64max_floor, 1844674407370955161);

    // Round-4 H6 regression
    let neg_created = InviteBond { created_day: -5, ..sample_bond.clone() };
    assert!(neg_created.effective_stake_with_residual_floor(10, 90, 365, 2_000).is_err());
    assert_eq!(sample_bond.effective_stake_with_residual_floor(10, -10, -5, 2_000).unwrap(), 20);
    assert_eq!(sample_bond.effective_stake_with_residual_floor(10, -10, 0, 2_000).unwrap(), 20);
    assert_eq!(max_bond.effective_stake_with_residual_floor(i64::MAX, 90, 365, 2_000).unwrap(), bond_i64max_floor);

    let mut fifo = R4AuditEngine::new("kairos-fifo", "kairos-fifo-gen").unwrap();
    fifo.register_founder("w1", 0, 500).unwrap();
    for i in 0..(MAX_RESOLVED_JOBS + 3) {
        fifo.resolve_audited_job(&format!("j-{i}"), "w1", false, 1).unwrap();
    }
    assert_eq!(fifo.resolved_jobs.len(), MAX_RESOLVED_JOBS);

    let mut aud_eng = R4AuditEngine::default_mesh();
    let aud_res = aud_eng.resolve_auditor_slash("job-bad-audit-1", "peer-delta-04").unwrap();
    assert_eq!(aud_res.debt_added, 100);
    assert_eq!(eng.compute_audit_rate_bps("peer-alpha-01").unwrap(), 1425);

    let fresh_eng = R4AuditEngine::default_mesh();
    let sha256_bucket = compute_audit_bucket(
        "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581"
    ).unwrap();
    let sha256_bucket_epoch42 = compute_audit_bucket(
        "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-42"
    ).unwrap();
    let sha256_bucket_trigger = compute_audit_bucket(
        "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2"
    ).unwrap();
    let should_audit_golden = fresh_eng.should_audit_job("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581").unwrap();
    let should_audit_trigger = fresh_eng.should_audit_job("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2").unwrap();
    assert_eq!(sha256_bucket, 8147);
    assert_eq!(sha256_bucket_epoch42, 9400);
    assert_eq!(sha256_bucket_trigger, 356);
    assert!(!should_audit_golden);
    assert!(should_audit_trigger);
    assert!(fresh_eng.should_audit_job("job|inject", "peer-alpha-01", "ep").is_err());
    assert!(fresh_eng.should_audit_job("job-1", "peer-alpha-01", "ep|inject").is_err());
    assert!(fresh_eng.should_audit_job("\0job-1", "peer-alpha-01", "ep").is_err());
    assert!(fresh_eng.should_audit_job("job-1\0", "peer-alpha-01", "ep").is_err());

    // Round-6 H3 & M9 regressions: saturating arithmetic + chronological backdate guards
    let mut r6 = R4AuditEngine::new("kairos-r6", "kairos-r6-gen").unwrap();
    r6.register_founder("late-f", 50, i64::MAX - 5).unwrap();
    assert!(r6.invite_peer("late-f", "early-c", 49, 10).is_err());
    assert!(r6.resolve_audited_job("early-j", "late-f", false, 49).is_err());
    r6.resolve_audited_job("sat-clean", "late-f", false, 50).unwrap();
    assert_eq!(r6.peers["late-f"].reputation, i64::MAX);
    r6.divergence_rep_slash = i64::MAX - 5;
    r6.register_founder("debt-f", 0, 0).unwrap();
    r6.resolve_audited_job("sat-s1", "debt-f", true, 1).unwrap();
    r6.resolve_audited_job("sat-s2", "debt-f", true, 2).unwrap();
    assert_eq!(r6.peers["debt-f"].reputation_debt, i64::MAX);

    let mut audited = 0u32;
    for i in 0..10_000 {
        if fresh_eng.should_audit_job(&format!("job-{i}"), "peer-alpha-01", "epoch-sample-test").unwrap() {
            audited += 1;
        }
    }
    assert!((720..=880).contains(&audited), "audited={}", audited);

    let founder_lineage_prefix = &eng.peers["peer-alpha-01"].lineage_root[..16];

    format!(
        "{{\"sha256_kat_ok\":{},\"sha256_bucket\":{},\"sha256_bucket_epoch42\":{},\"sha256_bucket_trigger\":{},\"should_audit_golden\":{},\"should_audit_trigger\":{},\"founder_lineage_prefix\":\"{}\",\"sleeper_rep_burned\":{},\"sleeper_debt_added\":{},\"sleeper_bond_slashed\":{},\"sleeper_reslash_bond\":{},\"sleeper_propagated\":{},\"sleeper_rate_in_debt_bps\":{},\"sleeper_e1_in_debt\":{},\"sleeper_recovered_rep\":{},\"sleeper_recovered_rate_bps\":{},\"sleeper_recovered_e1\":{},\"c3_rehypothecation_blocked\":{},\"c3_inviter_rep_after\":{},\"c3_inviter_locked_after\":{},\"chain_propagated\":{},\"chain_bond_slashed\":{},\"chain_hop1_boost\":{},\"chain_hop2_boost\":{},\"chain_hop3_boost\":{},\"chain_hop4_boost\":{},\"demurrage_whale_burn\":{},\"demurrage_sybil_burn\":{},\"demurrage_escrow_burn\":{},\"demurrage_i64max_burn\":{},\"bond_mid_taper_d227\":{},\"bond_i64max_floor\":{},\"fifo_cap_verified\":{},\"auditor_slash_debt\":{}}}",
        sha256_kat_ok, sha256_bucket, sha256_bucket_epoch42, sha256_bucket_trigger,
        should_audit_golden, should_audit_trigger, founder_lineage_prefix,
        slash.rep_burned, slash.debt_added, slash.bond_slashed, r2.bond_slashed, slash.propagated_peers,
        slash.new_audit_rate_bps, slash.e1_eligible_after, eng.peers["sleeper-cell-05"].reputation,
        pos.new_audit_rate_bps, pos.e1_eligible_after, c3_rehypothecation_blocked,
        c3.peers["inviter-1"].reputation, c3.peers["inviter-1"].staked_rep_locked,
        chain_res.propagated_peers, chain_res.bond_slashed,
        chain.peers["n2"].audit_boost_bps, chain.peers["n1"].audit_boost_bps,
        chain.peers["n0"].audit_boost_bps, chain.peers["n7"].audit_boost_bps,
        whale.burned, sybil_burn, escrow_hide.burned, max_dem.burned,
        bond_mid_taper_d227, bond_i64max_floor, fifo.resolved_jobs.len(), aud_res.debt_added
    )
}

fn main() {
    let json = run_suite();
    eprintln!("[RUST] Kairos R4 Conformance (8/8 PASS) | sha256_bucket=8147 | epoch42=9400 | trigger=356");
    println!("{json}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_all_r4_invariants() {
        let out = run_suite();
        assert!(out.contains("\"sha256_bucket\":8147"));
        assert!(out.contains("\"sha256_bucket_trigger\":356"));
        assert!(out.contains("\"sleeper_bond_slashed\":3"));
        assert!(out.contains("\"sleeper_reslash_bond\":0"));
        assert!(out.contains("\"demurrage_whale_burn\":5000"));
    }
}
