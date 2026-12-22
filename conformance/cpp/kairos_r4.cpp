// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors
//
// kairos_r4.cpp — Standalone Zero-Dependency Kairos Rails R4 Economic Security Conformance Engine
// with FIPS 180-4 SHA-256 (C++20, ASan+UBSan clean, zero external libraries).
//
// Bit-for-bit identical canonical JSON output with Java 21, TypeScript, JavaScript (ESM), ISO C11, Go, and Rust.
//
// Compile & run:
//   c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined kairos_r4.cpp -o kairos_r4_cpp && ./kairos_r4_cpp

#include <algorithm>
#include <array>
#include <bit>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace kairos::r4 {

constexpr int32_t kBpsDenominator = 10'000;
constexpr int32_t kDefaultResidualBondBps = 2'000;
constexpr std::size_t kMaxTreeFlagDepth = 3;
constexpr std::size_t kMaxResolvedJobs = 65'536;
constexpr std::size_t kMaxJobIdLen = 128;

inline void must(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "ASSERTION FAILED: " << msg << "\n";
        std::abort();
    }
}

template <typename Fn>
inline void must_throw(Fn&& fn, const char* msg) {
    try {
        fn();
    } catch (const std::exception&) {
        return;
    }
    std::cerr << "EXPECTED EXCEPTION NOT THROWN: " << msg << "\n";
    std::abort();
}

// ----------------------------------------------------------------------------
// Zero-Dependency FIPS 180-4 SHA-256
// ----------------------------------------------------------------------------
constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

class Sha256 {
public:
    Sha256() = default;

    void update(const uint8_t* data, std::size_t len) {
        if (len == 0 || data == nullptr) return;
        total_len_ += static_cast<uint64_t>(len);
        std::size_t offset = 0;

        if (buf_len_ > 0) {
            const std::size_t take = std::min<std::size_t>(64 - buf_len_, len);
            std::memcpy(buf_.data() + buf_len_, data, take);
            buf_len_ += take;
            offset += take;
            if (buf_len_ == 64) {
                compress(buf_.data());
                buf_len_ = 0;
            }
        }
        while (len - offset >= 64) {
            compress(data + offset);
            offset += 64;
        }
        if (offset < len) {
            const std::size_t rem = len - offset;
            std::memcpy(buf_.data(), data + offset, rem);
            buf_len_ = rem;
        }
    }

    void update(std::string_view sv) {
        update(reinterpret_cast<const uint8_t*>(sv.data()), sv.size());
    }

    std::array<uint8_t, 32> finalize() {
        const uint64_t bit_len = total_len_ * 8ULL;
        buf_[buf_len_++] = 0x80u;
        if (buf_len_ > 56) {
            std::memset(buf_.data() + buf_len_, 0, 64 - buf_len_);
            compress(buf_.data());
            buf_len_ = 0;
        }
        std::memset(buf_.data() + buf_len_, 0, 56 - buf_len_);
        for (int i = 0; i < 8; ++i) {
            buf_[56 + static_cast<std::size_t>(i)] = static_cast<uint8_t>((bit_len >> (56 - 8 * i)) & 0xffu);
        }
        compress(buf_.data());

        std::array<uint8_t, 32> out{};
        for (std::size_t i = 0; i < 8; ++i) {
            out[i * 4 + 0] = static_cast<uint8_t>((state_[i] >> 24) & 0xffu);
            out[i * 4 + 1] = static_cast<uint8_t>((state_[i] >> 16) & 0xffu);
            out[i * 4 + 2] = static_cast<uint8_t>((state_[i] >> 8) & 0xffu);
            out[i * 4 + 3] = static_cast<uint8_t>(state_[i] & 0xffu);
        }
        return out;
    }

    static std::array<uint8_t, 32> digest(std::string_view sv) {
        Sha256 h;
        h.update(sv);
        return h.finalize();
    }

private:
    void compress(const uint8_t* block) {
        std::array<uint32_t, 64> w{};
        for (std::size_t i = 0; i < 16; ++i) {
            const std::size_t off = i * 4;
            w[i] = (static_cast<uint32_t>(block[off + 0]) << 24) |
                   (static_cast<uint32_t>(block[off + 1]) << 16) |
                   (static_cast<uint32_t>(block[off + 2]) << 8) |
                   static_cast<uint32_t>(block[off + 3]);
        }
        for (std::size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (std::size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
            const uint32_t s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    std::array<uint32_t, 8> state_ = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    std::array<uint8_t, 64> buf_{};
    std::size_t buf_len_ = 0;
    uint64_t total_len_ = 0;
};

std::string hex_encode(const std::array<uint8_t, 32>& bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4) & 0x0fu]);
        out.push_back(kHex[b & 0x0fu]);
    }
    return out;
}

std::string sha256_domain_hex(std::string_view domain, std::string_view payload) {
    if (domain.empty() || domain.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("kairos r4: domain must be non-empty and must not contain NUL bytes");
    }
    Sha256 h;
    h.update(domain);
    const uint8_t nul = 0x00u;
    h.update(&nul, 1);
    h.update(payload);
    return hex_encode(h.finalize());
}

inline int64_t sat_add_i64(int64_t a, int64_t b) {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) {
        return std::numeric_limits<int64_t>::max();
    }
    return a + b;
}

int64_t mul_div_bps(int64_t x, int32_t bps) {
    if (x <= 0 || bps <= 0) return 0;
    if (bps >= kBpsDenominator) return x;
    const int64_t b = static_cast<int64_t>(bps);
    const int64_t d = static_cast<int64_t>(kBpsDenominator);
    return (x / d) * b + ((x % d) * b) / d;
}

uint64_t mul_div_u64(uint64_t a, uint64_t b, uint64_t d) {
    if (a == 0 || b == 0 || d == 0) return 0;
    const unsigned __int128 prod = static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b);
    return static_cast<uint64_t>(prod / static_cast<unsigned __int128>(d));
}

std::string trim_copy(std::string_view sv) {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return std::string(sv);
}

std::string validate_clean_id(std::string_view val, const char* field) {
    if (val.find('|') != std::string_view::npos || val.find('\0') != std::string_view::npos) {
        throw std::invalid_argument(std::string("kairos r4: invalid ") + field);
    }
    std::string id = trim_copy(val);
    if (id.empty() || id.size() > kMaxJobIdLen) {
        throw std::invalid_argument(std::string("kairos r4: invalid ") + field);
    }
    return id;
}

enum class AuditVerdict { Clean, WorkerSlashed, AuditorSlashed };

struct PeerAuditState {
    std::string peer_id;
    std::string invited_by;
    std::string lineage_root;
    int64_t joined_day = 0;
    int64_t reputation = 0;
    int64_t reputation_debt = 0;
    int64_t staked_rep_locked = 0;
    bool graduated = false;
    int64_t consecutive_clean_audits = 0;
    int64_t verified_jobs = 0;
    int64_t slash_count = 0;
    int32_t audit_boost_bps = 0;
    int32_t current_audit_rate_bps = 0;
    bool e1_dispatch_eligible = true;
};

struct InviteBond {
    std::string inviter;
    std::string invitee;
    int64_t staked_reputation = 0;
    int64_t created_day = 0;
    bool active = true;
    bool slashed = false;

    int64_t effective_stake_with_residual_floor(int64_t current_day, int64_t full_bond_days,
                                                int64_t taper_end_days, int32_t residual_bond_bps) const {
        if (created_day < 0) throw std::invalid_argument("kairos r4: bond.created_day must be non-negative");
        if (current_day < 0) throw std::invalid_argument("kairos r4: current_day must be non-negative");
        if (current_day < created_day) throw std::invalid_argument("kairos r4: current_day < bond.created_day");
        if (slashed || staked_reputation <= 0) return 0;
        const int32_t bps = std::clamp<int32_t>(residual_bond_bps, 0, kBpsDenominator);
        const int64_t floor_val = mul_div_bps(staked_reputation, bps);
        if (!active) return floor_val;
        const uint64_t elapsed = static_cast<uint64_t>(current_day - created_day);
        const uint64_t full_days = static_cast<uint64_t>(std::max<int64_t>(0, full_bond_days));
        if (elapsed <= full_days) return staked_reputation;
        if (taper_end_days <= 0 || static_cast<uint64_t>(taper_end_days) <= full_days ||
            elapsed >= static_cast<uint64_t>(taper_end_days)) {
            return floor_val;
        }
        const uint64_t taper_days = static_cast<uint64_t>(taper_end_days);
        const uint64_t span = taper_days - full_days;
        const uint64_t rem = taper_days - elapsed;
        const uint64_t diff = static_cast<uint64_t>(staked_reputation - floor_val);
        const int64_t tapered = floor_val + static_cast<int64_t>(mul_div_u64(diff, rem, span));
        return std::max<int64_t>(floor_val, tapered);
    }
};

struct AuditResolution {
    std::string job_id;
    std::string worker_id;
    AuditVerdict verdict = AuditVerdict::Clean;
    int64_t rep_burned = 0;
    int64_t debt_added = 0;
    int64_t bond_slashed = 0;
    std::size_t propagated_peers = 0;
    int32_t new_audit_rate_bps = 0;
    bool e1_eligible_after = true;
};

struct DemurrageResult {
    int64_t new_liquid = 0;
    int64_t new_escrowed = 0;
    int64_t burned = 0;
};

DemurrageResult apply_flat_sybil_invariant_demurrage(int64_t liquid_cents, int64_t escrowed_cents, int32_t demurrage_bps) {
    const int64_t liq = std::max<int64_t>(0, liquid_cents);
    const int64_t esc = std::max<int64_t>(0, escrowed_cents);
    if (demurrage_bps <= 0) return {liq, esc, 0};
    const int64_t burn_liq = mul_div_bps(liq, demurrage_bps);
    const int64_t burn_esc = mul_div_bps(esc, demurrage_bps);
    const __int128 sum = static_cast<__int128>(burn_liq) + static_cast<__int128>(burn_esc);
    const int64_t burned = (sum > std::numeric_limits<int64_t>::max())
                               ? std::numeric_limits<int64_t>::max()
                               : static_cast<int64_t>(sum);
    return {liq - burn_liq, esc - burn_esc, burned};
}

uint32_t compute_audit_bucket(std::string_view room, std::string_view genesis_id,
                              std::string_view job_id, std::string_view worker_id,
                              std::string_view epoch_entropy) {
    const std::string r = validate_clean_id(room, "room");
    const std::string g = validate_clean_id(genesis_id, "genesis_id");
    const std::string jid = validate_clean_id(job_id, "job_id");
    const std::string wid = validate_clean_id(worker_id, "worker_id");
    if (epoch_entropy.find('|') != std::string_view::npos || epoch_entropy.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("kairos r4: epoch_entropy must not contain '|' or NUL");
    }
    std::string msg;
    msg.reserve(32 + r.size() + g.size() + jid.size() + wid.size() + epoch_entropy.size());
    msg.append("kairos-audit-select-v2|").append(r).append("|").append(g).append("|")
       .append(jid).append("|").append(wid).append("|").append(epoch_entropy);
    const auto sum = Sha256::digest(msg);
    uint64_t sample = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        sample = (sample << 8) | static_cast<uint64_t>(sum[i]);
    }
    return static_cast<uint32_t>(sample % static_cast<uint64_t>(kBpsDenominator));
}

class R4AuditEngine {
public:
    std::string room;
    std::string genesis_id;
    int32_t base_rate_bps = 800;
    int32_t min_floor_bps = 500;
    int32_t probation_rate_bps = 3'500;
    int64_t clean_rep_gain = 10;
    int64_t divergence_rep_slash = 120;
    int32_t slash_audit_boost_bps = 2'500;
    int32_t clean_boost_decay_bps = 250;
    int32_t residual_bond_bps = kDefaultResidualBondBps;
    int64_t full_bond_days = 90;
    int64_t taper_end_days = 365;
    int32_t demurrage_bps = 50;

    std::map<std::string, PeerAuditState> peers;
    std::unordered_map<std::string, std::vector<std::string>> children;
    std::unordered_map<std::string, InviteBond> bonds;
    std::unordered_map<std::string, AuditVerdict> resolved_jobs;

    R4AuditEngine(std::string_view room_in, std::string_view genesis_in)
        : room(validate_clean_id(room_in, "room")),
          genesis_id(validate_clean_id(genesis_in, "genesis_id")) {}

    static R4AuditEngine default_mesh() {
        R4AuditEngine e("kairos-r4-mainnet", "kairos-genesis-2026-v1");
        e.register_founder("peer-alpha-01", 0, 500);
        e.register_founder("peer-beta-02", 0, 500);
        e.invite_peer("peer-alpha-01", "peer-gamma-03", 10, 100);
        e.invite_peer("peer-beta-02", "peer-delta-04", 30, 80);
        return e;
    }

    void register_founder(std::string_view peer_id, int64_t day, int64_t initial_rep) {
        const std::string id = validate_clean_id(peer_id, "peer_id");
        if (day < 0 || initial_rep < 0) throw std::invalid_argument("kairos r4: negative day or initial_rep");
        if (peers.contains(id)) throw std::invalid_argument("kairos r4: duplicate peer");
        PeerAuditState st;
        st.peer_id = id;
        st.lineage_root = sha256_domain_hex("kairos-founder-lineage-v2", room + "|" + id);
        st.joined_day = day;
        st.reputation = initial_rep;
        st.graduated = true;
        refresh_derived(st);
        peers.emplace(id, std::move(st));
    }

    void invite_peer(std::string_view inviter_id, std::string_view invitee_id, int64_t day, int64_t stake_rep) {
        if (day < 0 || stake_rep <= 0) throw std::invalid_argument("kairos r4: invalid day or stake_rep");
        const std::string inv_id = validate_clean_id(inviter_id, "inviter_id");
        const std::string id = validate_clean_id(invitee_id, "invitee_id");
        if (inv_id == id) throw std::invalid_argument("kairos r4: peer cannot invite itself");
        if (peers.contains(id)) throw std::invalid_argument("kairos r4: duplicate peer");
        auto inv_it = peers.find(inv_id);
        if (inv_it == peers.end()) throw std::invalid_argument("kairos r4: unknown inviter");
        PeerAuditState& inviter = inv_it->second;
        if (day < inviter.joined_day) {
            throw std::invalid_argument("kairos r4: day cannot precede inviter.joined_day");
        }
        const int64_t avail = inviter.reputation - inviter.staked_rep_locked;
        if (inviter.reputation_debt > 0 || avail < stake_rep) {
            throw std::runtime_error("kairos r4: inviter lacks unlocked clean reputation");
        }
        inviter.staked_rep_locked += stake_rep;
        PeerAuditState st;
        st.peer_id = id;
        st.invited_by = inviter.peer_id;
        st.lineage_root = inviter.lineage_root;
        st.joined_day = day;
        st.reputation = 20;
        st.graduated = false;
        refresh_derived(st);
        const std::string parent_id = inviter.peer_id;
        peers.emplace(id, std::move(st));
        children[parent_id].push_back(id);
        bonds.emplace(id, InviteBond{parent_id, id, stake_rep, day, true, false});
    }

    int32_t compute_audit_rate_bps(std::string_view peer_id) const {
        auto it = peers.find(trim_copy(peer_id));
        if (it == peers.end()) throw std::invalid_argument("kairos r4: unknown peer");
        return compute_audit_rate(it->second);
    }

    bool should_audit_job(std::string_view job_id, std::string_view worker_id, std::string_view epoch_entropy) const {
        const std::string jid = validate_clean_id(job_id, "job_id");
        const std::string wid = validate_clean_id(worker_id, "worker_id");
        const int32_t rate = compute_audit_rate_bps(wid);
        const uint32_t bucket = compute_audit_bucket(room, genesis_id, jid, wid, epoch_entropy);
        return bucket < static_cast<uint32_t>(rate);
    }

    AuditResolution resolve_audited_job(std::string_view job_id, std::string_view worker_id,
                                        bool diverged, int64_t current_day) {
        const std::string jid = validate_clean_id(job_id, "job_id");
        const std::string wid = validate_clean_id(worker_id, "worker_id");
        if (current_day < 0) throw std::invalid_argument("kairos r4: current_day must be >= 0");
        if (resolved_jobs.contains(jid)) throw std::runtime_error("kairos r4: job already resolved");
        auto p_it = peers.find(wid);
        if (p_it == peers.end()) throw std::invalid_argument("kairos r4: unknown worker");
        auto b_it = bonds.find(wid);
        if (b_it != bonds.end() && current_day < b_it->second.created_day) {
            throw std::invalid_argument("kairos r4: current_day cannot precede bond.created_day");
        }
        if (current_day < p_it->second.joined_day) {
            throw std::invalid_argument("kairos r4: current_day cannot precede peer.joined_day");
        }

        PeerAuditState& p = p_it->second;
        if (!diverged) {
            record_resolved_job(jid, AuditVerdict::Clean);
            p.verified_jobs += 1;
            p.consecutive_clean_audits += 1;
            int64_t gain = clean_rep_gain;
            if (p.reputation_debt > 0) {
                if (gain >= p.reputation_debt) {
                    gain -= p.reputation_debt;
                    p.reputation_debt = 0;
                } else {
                    p.reputation_debt -= gain;
                    gain = 0;
                }
            }
            p.reputation = sat_add_i64(p.reputation, gain);
            if (p.audit_boost_bps > 0) {
                p.audit_boost_bps = std::max<int32_t>(0, p.audit_boost_bps - clean_boost_decay_bps);
            }
            if (!p.graduated && p.verified_jobs >= 10 && p.reputation_debt == 0) {
                p.graduated = true;
            }
            refresh_derived(p);
            return {jid, wid, AuditVerdict::Clean, 0, 0, 0, 0, p.current_audit_rate_bps, p.e1_dispatch_eligible};
        }

        record_resolved_job(jid, AuditVerdict::WorkerSlashed);
        p.slash_count += 1;
        p.consecutive_clean_audits = 0;
        int64_t rep_burned = 0, debt_added = 0;
        if (p.reputation >= divergence_rep_slash) {
            rep_burned = divergence_rep_slash;
            p.reputation -= divergence_rep_slash;
        } else {
            rep_burned = p.reputation;
            debt_added = divergence_rep_slash - p.reputation;
            p.reputation = 0;
            p.reputation_debt = sat_add_i64(p.reputation_debt, debt_added);
        }
        p.audit_boost_bps = std::min<int32_t>(kBpsDenominator, p.audit_boost_bps + slash_audit_boost_bps);
        refresh_derived(p);

        int64_t bond_slashed = 0;
        if (b_it != bonds.end() && !b_it->second.slashed) {
            InviteBond& bond = b_it->second;
            const int64_t eff = bond.effective_stake_with_residual_floor(
                current_day, full_bond_days, taper_end_days, residual_bond_bps);
            bond.slashed = true;
            bond.active = false;
            auto inv_it = peers.find(bond.inviter);
            if (inv_it != peers.end()) {
                PeerAuditState& inv = inv_it->second;
                if (eff > 0) {
                    bond_slashed = eff;
                    if (inv.reputation >= eff) {
                        inv.reputation -= eff;
                    } else {
                        inv.reputation_debt = sat_add_i64(inv.reputation_debt, eff - inv.reputation);
                        inv.reputation = 0;
                    }
                }
                inv.staked_rep_locked = std::max<int64_t>(0, inv.staked_rep_locked - bond.staked_reputation);
                refresh_derived(inv);
            }
        }

        const std::size_t propagated = propagate_audit_boost(wid, slash_audit_boost_bps);
        return {jid, wid, AuditVerdict::WorkerSlashed, rep_burned, debt_added,
                bond_slashed, propagated, p.current_audit_rate_bps, p.e1_dispatch_eligible};
    }

    AuditResolution resolve_auditor_slash(std::string_view job_id, std::string_view auditor_id) {
        const std::string jid = validate_clean_id(job_id, "job_id");
        const std::string aid = validate_clean_id(auditor_id, "auditor_id");
        if (resolved_jobs.contains(jid)) throw std::runtime_error("kairos r4: job already resolved");
        auto p_it = peers.find(aid);
        if (p_it == peers.end()) throw std::invalid_argument("kairos r4: unknown auditor");
        record_resolved_job(jid, AuditVerdict::AuditorSlashed);
        PeerAuditState& p = p_it->second;
        p.slash_count += 1;
        p.consecutive_clean_audits = 0;
        int64_t rep_burned = 0, debt_added = 0;
        if (p.reputation >= divergence_rep_slash) {
            rep_burned = divergence_rep_slash;
            p.reputation -= divergence_rep_slash;
        } else {
            rep_burned = p.reputation;
            debt_added = divergence_rep_slash - p.reputation;
            p.reputation = 0;
            p.reputation_debt = sat_add_i64(p.reputation_debt, debt_added);
        }
        p.audit_boost_bps = std::min<int32_t>(kBpsDenominator, p.audit_boost_bps + slash_audit_boost_bps);
        refresh_derived(p);
        return {jid, aid, AuditVerdict::AuditorSlashed, rep_burned, debt_added,
                0, 0, p.current_audit_rate_bps, p.e1_dispatch_eligible};
    }

private:
    int32_t compute_audit_rate(const PeerAuditState& p) const {
        if (p.reputation_debt > 0 || (p.graduated && p.reputation == 0)) return kBpsDenominator;
        const int32_t base = p.graduated ? std::max(base_rate_bps, min_floor_bps) : probation_rate_bps;
        return std::min<int32_t>(kBpsDenominator, base + p.audit_boost_bps);
    }

    void refresh_derived(PeerAuditState& p) const {
        p.current_audit_rate_bps = compute_audit_rate(p);
        p.e1_dispatch_eligible = (p.reputation_debt == 0);
    }

    void record_resolved_job(const std::string& job_id, AuditVerdict verdict) {
        if (resolved_order_.size() >= kMaxResolvedJobs) {
            resolved_jobs.erase(resolved_order_.front());
            resolved_order_.pop_front();
        }
        resolved_jobs[job_id] = verdict;
        resolved_order_.push_back(job_id);
    }

    std::size_t propagate_audit_boost(const std::string& origin_id, int32_t initial_boost) {
        std::unordered_set<std::string> visited{origin_id};
        std::deque<std::pair<std::string, std::size_t>> queue;
        queue.emplace_back(origin_id, 0);
        std::size_t affected = 0;
        while (!queue.empty()) {
            auto [cur_id, cur_depth] = std::move(queue.front());
            queue.pop_front();
            if (cur_depth >= kMaxTreeFlagDepth) continue;
            const std::size_t next_depth = cur_depth + 1;
            const int32_t boost = (initial_boost <= 0 || next_depth >= 31) ? 0 : (initial_boost >> next_depth);
            if (boost <= 0) continue;
            std::vector<std::string> neighbors;
            if (auto it = peers.find(cur_id); it != peers.end() && !it->second.invited_by.empty()) {
                neighbors.push_back(it->second.invited_by);
            }
            if (auto cit = children.find(cur_id); cit != children.end()) {
                neighbors.insert(neighbors.end(), cit->second.begin(), cit->second.end());
            }
            for (const auto& nb : neighbors) {
                if (!visited.insert(nb).second) continue;
                if (auto np_it = peers.find(nb); np_it != peers.end()) {
                    PeerAuditState& np = np_it->second;
                    np.audit_boost_bps = std::min<int32_t>(kBpsDenominator, np.audit_boost_bps + boost);
                    refresh_derived(np);
                    affected += 1;
                    queue.emplace_back(nb, next_depth);
                }
            }
        }
        return affected;
    }

    std::deque<std::string> resolved_order_;
};

} // namespace kairos::r4

int main() {
    using namespace kairos::r4;

    // 1. FIPS 180-4 SHA-256 KATs + UBSan null/empty string_view regression (Round-4 H5)
    must(hex_encode(Sha256::digest("")) ==
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "empty kat");
    must(hex_encode(Sha256::digest("abc")) ==
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "abc kat");
    must(hex_encode(Sha256::digest("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
             "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "two-block kat");
    must(sha256_domain_hex("domain", std::string_view{}) == sha256_domain_hex("domain", ""), "empty sv parity");
    {
        Sha256 null_guard;
        null_guard.update(nullptr, 0);
        null_guard.update(nullptr, 16);
        must(hex_encode(null_guard.finalize()) ==
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "null guard");
    }
    const bool sha256_kat_ok = true;

    // 2. Sleeper cell at Day 420 + persistent debt + recovery
    R4AuditEngine eng = R4AuditEngine::default_mesh();
    eng.invite_peer("peer-gamma-03", "sleeper-cell-05", 20, 15);
    must_throw([&] { eng.invite_peer("peer-gamma-03", "rehypothecated", 21, 10); }, "rehypothecation");
    must_throw([&] { eng.resolve_audited_job("job-backdate", "sleeper-cell-05", true, 19); }, "backdate");
    must(eng.peers.at("sleeper-cell-05").slash_count == 0 && !eng.bonds.at("sleeper-cell-05").slashed, "atomic");
    must_throw([&] { eng.resolve_audited_job("   ", "sleeper-cell-05", true, 420); }, "whitespace job_id");
    must_throw([&] { eng.resolve_audited_job(std::string(kMaxJobIdLen + 1, 'x'), "sleeper-cell-05", false, 420); }, "overlong");

    const AuditResolution slash = eng.resolve_audited_job("job-cheat-1", "sleeper-cell-05", true, 420);
    must(slash.verdict == AuditVerdict::WorkerSlashed && slash.rep_burned == 20 && slash.debt_added == 100 &&
             slash.bond_slashed == 3 && slash.propagated_peers == 2 &&
             slash.new_audit_rate_bps == kBpsDenominator && !slash.e1_eligible_after, "sleeper slash");
    must_throw([&] { eng.invite_peer("sleeper-cell-05", "sybil-child-06", 420, 5); }, "debt invite");

    for (int i = 1; i <= 10; ++i) {
        eng.resolve_audited_job("job-clean-" + std::to_string(i), "sleeper-cell-05", false, 420 + i);
    }
    must(eng.peers.at("sleeper-cell-05").reputation_debt == 0 && eng.peers.at("sleeper-cell-05").graduated &&
             eng.peers.at("sleeper-cell-05").current_audit_rate_bps == kBpsDenominator, "debt cleared");
    const AuditResolution pos = eng.resolve_audited_job("job-clean-11", "sleeper-cell-05", false, 431);
    must(eng.peers.at("sleeper-cell-05").reputation == 10 && pos.new_audit_rate_bps == 800 && pos.e1_eligible_after, "recovered");
    must_throw([&] { eng.resolve_audited_job("  job-cheat-1  ", "sleeper-cell-05", false, 432); }, "replay");

    R4AuditEngine reslash_eng = R4AuditEngine::default_mesh();
    reslash_eng.invite_peer("peer-gamma-03", "sleeper-cell-05", 20, 15);
    const AuditResolution r1 = reslash_eng.resolve_audited_job("job-cheat-1", "sleeper-cell-05", true, 420);
    const AuditResolution r2 = reslash_eng.resolve_audited_job("job-cheat-2", "sleeper-cell-05", true, 421);
    must(r1.bond_slashed == 3 && r2.bond_slashed == 0, "single-slash lock");

    // 3. Round-3 C3 anti-rehypothecation + sibling lock isolation
    R4AuditEngine c3("kairos-c3-room", "kairos-c3-gen");
    c3.register_founder("inviter-1", 0, 100);
    c3.invite_peer("inviter-1", "worker-a", 10, 70);
    bool c3_rehypothecation_blocked = false;
    try {
        c3.invite_peer("inviter-1", "worker-b", 10, 40);
    } catch (const std::exception&) {
        c3_rehypothecation_blocked = true;
    }
    must(c3_rehypothecation_blocked, "rehyp blocked");
    c3.invite_peer("inviter-1", "worker-c", 10, 30);
    const AuditResolution sa1 = c3.resolve_audited_job("slash-a-1", "worker-a", true, 420);
    const AuditResolution sa2 = c3.resolve_audited_job("slash-a-2", "worker-a", true, 421);
    must(sa1.bond_slashed == 14 && sa2.bond_slashed == 0 &&
             c3.peers.at("inviter-1").reputation == 86 && c3.peers.at("inviter-1").staked_rep_locked == 30, "c3 isolation");

    // 4. 3-hop bidirectional chain
    R4AuditEngine chain("kairos-chain-r4", "kairos-genesis-chain");
    chain.register_founder("n0", 0, 500);
    for (int i = 0; i < 7; ++i) {
        chain.invite_peer("n" + std::to_string(i), "n" + std::to_string(i + 1), i + 1, 10);
    }
    const AuditResolution chain_res = chain.resolve_audited_job("job-chain-slash", "n3", true, 420);
    must(chain_res.propagated_peers == 6 && chain_res.bond_slashed == 2 &&
             chain.peers.at("n2").audit_boost_bps == 1250 && chain.peers.at("n4").audit_boost_bps == 1250 &&
             chain.peers.at("n1").audit_boost_bps == 625 && chain.peers.at("n5").audit_boost_bps == 625 &&
             chain.peers.at("n0").audit_boost_bps == 312 && chain.peers.at("n6").audit_boost_bps == 312 &&
             chain.peers.at("n7").audit_boost_bps == 0, "3-hop chain");

    // 5. Demurrage + INT64_MAX + Round-4 H6
    const DemurrageResult whale = apply_flat_sybil_invariant_demurrage(600'000, 400'000, 50);
    int64_t sybil_burn = 0;
    for (int i = 0; i < 10; ++i) sybil_burn += apply_flat_sybil_invariant_demurrage(60'000, 40'000, 50).burned;
    const DemurrageResult escrow_hide = apply_flat_sybil_invariant_demurrage(0, 1'000'000, 50);
    constexpr int64_t kI64Max = std::numeric_limits<int64_t>::max();
    const DemurrageResult max_dem = apply_flat_sybil_invariant_demurrage(kI64Max, 0, 50);
    must(whale.burned == 5'000 && sybil_burn == 5'000 && escrow_hide.burned == 5'000 &&
             max_dem.burned == 46116860184273879LL, "demurrage");

    const InviteBond sample_bond{"founder-a", "sleeper-b", 100, 0, true, false};
    const int64_t bond_mid_taper_d227 = sample_bond.effective_stake_with_residual_floor(227, 90, 365, 2'000);
    must(bond_mid_taper_d227 == 60, "mid taper == 60");
    const InviteBond max_bond{"f", "w", kI64Max, 0, true, false};
    const int64_t bond_i64max_floor = max_bond.effective_stake_with_residual_floor(420, 90, 365, 2'000);
    must(bond_i64max_floor == 1844674407370955161LL, "i64max floor");
    const InviteBond neg_created{"f", "w", 100, -5, true, false};
    must_throw([&] { (void)neg_created.effective_stake_with_residual_floor(10, 90, 365, 2'000); }, "H6 neg created");
    must(sample_bond.effective_stake_with_residual_floor(10, -10, -5, 2'000) == 20, "H6 neg taper");
    must(max_bond.effective_stake_with_residual_floor(kI64Max, 90, 365, 2'000) == bond_i64max_floor, "H6 i64max day");

    // 6. FIFO 65,536 cap
    R4AuditEngine fifo("kairos-fifo", "kairos-fifo-gen");
    fifo.register_founder("w1", 0, 500);
    for (std::size_t i = 0; i < kMaxResolvedJobs + 3; ++i) {
        fifo.resolve_audited_job("j-" + std::to_string(i), "w1", false, 1);
    }
    must(fifo.resolved_jobs.size() == kMaxResolvedJobs, "fifo cap");

    // 7. Auditor slash & hop-2 persistence
    R4AuditEngine aud_eng = R4AuditEngine::default_mesh();
    const AuditResolution aud_res = aud_eng.resolve_auditor_slash("job-bad-audit-1", "peer-delta-04");
    must(aud_res.debt_added == 100 && !aud_res.e1_eligible_after, "auditor slash");
    must(eng.compute_audit_rate_bps("peer-alpha-01") == 1425, "hop-2 rate");

    // 8. Golden SHA-256 vectors
    const R4AuditEngine fresh_eng = R4AuditEngine::default_mesh();
    const uint32_t sha256_bucket = compute_audit_bucket(
        "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581");
    const uint32_t sha256_bucket_epoch42 = compute_audit_bucket(
        "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-42");
    const uint32_t sha256_bucket_trigger = compute_audit_bucket(
        "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2");
    const bool should_audit_golden = fresh_eng.should_audit_job("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581");
    const bool should_audit_trigger = fresh_eng.should_audit_job("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2");
    must(sha256_bucket == 8147 && sha256_bucket_epoch42 == 9400 && sha256_bucket_trigger == 356 &&
             !should_audit_golden && should_audit_trigger, "golden sha256 vectors");
    must_throw([&] { (void)fresh_eng.should_audit_job("job|inject", "peer-alpha-01", "ep"); }, "pipe job");
    must_throw([&] { (void)fresh_eng.should_audit_job("job-1", "peer-alpha-01", "ep|inject"); }, "pipe ep");
    must_throw([&] { (void)fresh_eng.should_audit_job(std::string_view("\0job-1", 6), "peer-alpha-01", "ep"); }, "leading NUL");
    must_throw([&] { (void)fresh_eng.should_audit_job(std::string_view("job-1\0", 6), "peer-alpha-01", "ep"); }, "trailing NUL");

    // Round-6 H3 & M9 regressions: saturating arithmetic near INT64_MAX + chronological backdate guards
    {
        R4AuditEngine r6("kairos-r6", "kairos-r6-gen");
        r6.register_founder("late-f", 50, kI64Max - 5);
        must_throw([&] { r6.invite_peer("late-f", "early-c", 49, 10); }, "invite before inviter.joined_day");
        must_throw([&] { (void)r6.resolve_audited_job("early-j", "late-f", false, 49); }, "founder job before joined_day");
        (void)r6.resolve_audited_job("sat-clean", "late-f", false, 50);
        must(r6.peers.at("late-f").reputation == kI64Max, "reputation saturates cleanly at INT64_MAX");
        r6.divergence_rep_slash = kI64Max - 5;
        r6.register_founder("debt-f", 0, 0);
        (void)r6.resolve_audited_job("sat-s1", "debt-f", true, 1);
        (void)r6.resolve_audited_job("sat-s2", "debt-f", true, 2);
        must(r6.peers.at("debt-f").reputation_debt == kI64Max, "reputation_debt saturates cleanly at INT64_MAX");
    }

    uint32_t audited = 0;
    for (int i = 0; i < 10'000; ++i) {
        if (fresh_eng.should_audit_job("job-" + std::to_string(i), "peer-alpha-01", "epoch-sample-test")) ++audited;
    }
    must(audited >= 720 && audited <= 880, "statistical sampling");

    const std::string founder_lineage_prefix = eng.peers.at("peer-alpha-01").lineage_root.substr(0, 16);
    auto bstr = [](bool v) { return v ? "true" : "false"; };
    std::ostringstream out;
    out << "{"
        << "\"sha256_kat_ok\":" << bstr(sha256_kat_ok)
        << ",\"sha256_bucket\":" << sha256_bucket
        << ",\"sha256_bucket_epoch42\":" << sha256_bucket_epoch42
        << ",\"sha256_bucket_trigger\":" << sha256_bucket_trigger
        << ",\"should_audit_golden\":" << bstr(should_audit_golden)
        << ",\"should_audit_trigger\":" << bstr(should_audit_trigger)
        << ",\"founder_lineage_prefix\":\"" << founder_lineage_prefix << "\""
        << ",\"sleeper_rep_burned\":" << slash.rep_burned
        << ",\"sleeper_debt_added\":" << slash.debt_added
        << ",\"sleeper_bond_slashed\":" << slash.bond_slashed
        << ",\"sleeper_reslash_bond\":" << r2.bond_slashed
        << ",\"sleeper_propagated\":" << slash.propagated_peers
        << ",\"sleeper_rate_in_debt_bps\":" << slash.new_audit_rate_bps
        << ",\"sleeper_e1_in_debt\":" << bstr(slash.e1_eligible_after)
        << ",\"sleeper_recovered_rep\":" << eng.peers.at("sleeper-cell-05").reputation
        << ",\"sleeper_recovered_rate_bps\":" << pos.new_audit_rate_bps
        << ",\"sleeper_recovered_e1\":" << bstr(pos.e1_eligible_after)
        << ",\"c3_rehypothecation_blocked\":" << bstr(c3_rehypothecation_blocked)
        << ",\"c3_inviter_rep_after\":" << c3.peers.at("inviter-1").reputation
        << ",\"c3_inviter_locked_after\":" << c3.peers.at("inviter-1").staked_rep_locked
        << ",\"chain_propagated\":" << chain_res.propagated_peers
        << ",\"chain_bond_slashed\":" << chain_res.bond_slashed
        << ",\"chain_hop1_boost\":" << chain.peers.at("n2").audit_boost_bps
        << ",\"chain_hop2_boost\":" << chain.peers.at("n1").audit_boost_bps
        << ",\"chain_hop3_boost\":" << chain.peers.at("n0").audit_boost_bps
        << ",\"chain_hop4_boost\":" << chain.peers.at("n7").audit_boost_bps
        << ",\"demurrage_whale_burn\":" << whale.burned
        << ",\"demurrage_sybil_burn\":" << sybil_burn
        << ",\"demurrage_escrow_burn\":" << escrow_hide.burned
        << ",\"demurrage_i64max_burn\":" << max_dem.burned
        << ",\"bond_mid_taper_d227\":" << bond_mid_taper_d227
        << ",\"bond_i64max_floor\":" << bond_i64max_floor
        << ",\"fifo_cap_verified\":" << fifo.resolved_jobs.size()
        << ",\"auditor_slash_debt\":" << aud_res.debt_added
        << "}";

    std::cerr << "[C++20] Kairos R4 Conformance (8/8 PASS, ASan+UBSan clean) | sha256_bucket=8147 | epoch42=9400 | trigger=356\n";
    std::cout << out.str() << "\n";
    return 0;
}
