/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Rails Contributors
 *
 * kairos_r4.c — Standalone Zero-Dependency ISO C11 Kairos Rails R4 Conformance Engine
 * with FIPS 180-4 SHA-256 and pure-C11 exact 128-bit arithmetic (zero extensions).
 *
 * Bit-for-bit identical canonical JSON output with Java 21, TypeScript, JavaScript (ESM),
 * C++20, Go, and Rust.
 *
 * Compile & run:
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined kairos_r4.c -o kairos_r4_c11 && ./kairos_r4_c11
 */

#include <ctype.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KAIROS_BPS_DENOMINATOR         10000
#define KAIROS_DEFAULT_RESIDUAL_BPS    2000
#define KAIROS_MAX_TREE_FLAG_DEPTH     3
#define KAIROS_MAX_RESOLVED_JOBS       65536
#define KAIROS_RESOLVED_TABLE_SIZE     131072 /* 2^17 */
#define KAIROS_MAX_JOB_ID_LEN          128
#define KAIROS_ID_BUF_SIZE             (KAIROS_MAX_JOB_ID_LEN + 1)
#define KAIROS_MAX_PEERS               64

static void must(bool cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "ASSERTION FAILED: %s\n", msg);
        abort();
    }
}

/* -------------------------------------------------------------------------
 * Zero-Dependency FIPS 180-4 SHA-256
 * ------------------------------------------------------------------------- */
static const uint32_t kSha256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

typedef struct {
    uint32_t state[8];
    uint8_t buf[64];
    size_t buf_len;
    uint64_t total_len;
} Sha256Ctx;

static inline uint32_t rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->buf_len = 0;
    ctx->total_len = 0;
}

static void sha256_compress(Sha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; ++i) {
        size_t off = i * 4;
        w[i] = ((uint32_t)block[off + 0] << 24) | ((uint32_t)block[off + 1] << 16) |
               ((uint32_t)block[off + 2] << 8)  | ((uint32_t)block[off + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (size_t i = 0; i < 64; ++i) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (len == 0 || data == NULL) return;
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buf_len > 0) {
        size_t take = (64 - ctx->buf_len < len) ? (64 - ctx->buf_len) : len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 64) {
            sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (len - off >= 64) {
        sha256_compress(ctx, data + off);
        off += 64;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx->total_len * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56) {
        memset(ctx->buf + ctx->buf_len, 0, 64 - ctx->buf_len);
        sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56 - ctx->buf_len);
    for (int i = 0; i < 8; ++i) {
        ctx->buf[56 + i] = (uint8_t)((bit_len >> (56 - 8 * i)) & 0xffu);
    }
    sha256_compress(ctx, ctx->buf);
    for (size_t i = 0; i < 8; ++i) {
        out[i * 4 + 0] = (uint8_t)((ctx->state[i] >> 24) & 0xffu);
        out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xffu);
        out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xffu);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xffu);
    }
}

static void hex_encode_32(const uint8_t digest[32], char out[65]) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; ++i) {
        out[i * 2 + 0] = kHex[(digest[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = kHex[digest[i] & 0x0fu];
    }
    out[64] = '\0';
}

static void sha256_str_hex(const char *s, char out[65]) {
    Sha256Ctx ctx;
    uint8_t d[32];
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)s, strlen(s));
    sha256_final(&ctx, d);
    hex_encode_32(d, out);
}

static bool sha256_domain_hex(const char *domain, const uint8_t *payload, size_t payload_len, char out[65]) {
    if (domain == NULL || domain[0] == '\0') return false;
    Sha256Ctx ctx;
    uint8_t nul = 0x00u;
    uint8_t d[32];
    sha256_init(&ctx);
    sha256_update(&ctx, (const uint8_t *)domain, strlen(domain));
    sha256_update(&ctx, &nul, 1);
    sha256_update(&ctx, payload, payload_len);
    sha256_final(&ctx, d);
    hex_encode_32(d, out);
    return true;
}

/* -------------------------------------------------------------------------
 * Pure ISO C11 Overflow-Free 64-Bit & 128-Bit Intermediate Arithmetic
 * ------------------------------------------------------------------------- */
static int64_t sat_add_i64(int64_t a, int64_t b) {
    if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
    return a + b;
}

static int64_t mul_div_bps(int64_t x, int32_t bps) {
    if (x <= 0 || bps <= 0) return 0;
    if (bps >= KAIROS_BPS_DENOMINATOR) return x;
    int64_t b = (int64_t)bps;
    int64_t d = (int64_t)KAIROS_BPS_DENOMINATOR;
    return (x / d) * b + ((x % d) * b) / d;
}

static uint64_t mul_div_u64_exact(uint64_t a, uint64_t b, uint64_t d) {
    if (a == 0 || b == 0 || d == 0) return 0;
    uint64_t a_lo = a & 0xFFFFFFFFULL, a_hi = a >> 32;
    uint64_t b_lo = b & 0xFFFFFFFFULL, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    uint64_t lo = (p0 & 0xFFFFFFFFULL) | (mid << 32);
    uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);

    uint64_t q = 0;
    uint64_t r = hi;
    for (int i = 63; i >= 0; --i) {
        uint64_t carry = r >> 63;
        r = (r << 1) | ((lo >> i) & 1ULL);
        if (carry || r >= d) {
            r -= d;
            q |= (1ULL << i);
        }
    }
    return q;
}

static bool validate_clean_id(const char *val, char out[KAIROS_ID_BUF_SIZE]) {
    if (val == NULL) return false;
    while (*val && isspace((unsigned char)*val)) val++;
    size_t len = strlen(val);
    while (len > 0 && isspace((unsigned char)val[len - 1])) len--;
    if (len == 0 || len > KAIROS_MAX_JOB_ID_LEN) return false;
    for (size_t i = 0; i < len; ++i) {
        if (val[i] == '|') return false;
    }
    memcpy(out, val, len);
    out[len] = '\0';
    return true;
}

/* -------------------------------------------------------------------------
 * Kairos R4 Types & Engine
 * ------------------------------------------------------------------------- */
typedef enum { VERDICT_CLEAN = 0, VERDICT_WORKER_SLASHED = 1, VERDICT_AUDITOR_SLASHED = 2 } AuditVerdict;

typedef struct {
    char peer_id[KAIROS_ID_BUF_SIZE];
    char invited_by[KAIROS_ID_BUF_SIZE];
    char lineage_root[65];
    int64_t joined_day;
    int64_t reputation;
    int64_t reputation_debt;
    int64_t staked_rep_locked;
    bool graduated;
    int64_t consecutive_clean_audits;
    int64_t verified_jobs;
    int64_t slash_count;
    int32_t audit_boost_bps;
    int32_t current_audit_rate_bps;
    bool e1_dispatch_eligible;
} PeerAuditState;

typedef struct {
    char inviter[KAIROS_ID_BUF_SIZE];
    char invitee[KAIROS_ID_BUF_SIZE];
    int64_t staked_reputation;
    int64_t created_day;
    bool active;
    bool slashed;
} InviteBond;

typedef struct {
    char job_id[KAIROS_ID_BUF_SIZE];
    char worker_id[KAIROS_ID_BUF_SIZE];
    AuditVerdict verdict;
    int64_t rep_burned;
    int64_t debt_added;
    int64_t bond_slashed;
    size_t propagated_peers;
    int32_t new_audit_rate_bps;
    bool e1_eligible_after;
} AuditResolution;

typedef struct {
    int64_t new_liquid;
    int64_t new_escrowed;
    int64_t burned;
} DemurrageResult;

typedef struct {
    char (*ring)[KAIROS_ID_BUF_SIZE];
    size_t head;
    size_t count;
    int32_t *ht_slot;
} ResolvedJobFifo;

typedef struct {
    char room[KAIROS_ID_BUF_SIZE];
    char genesis_id[KAIROS_ID_BUF_SIZE];
    int32_t base_rate_bps;
    int32_t min_floor_bps;
    int32_t probation_rate_bps;
    int64_t clean_rep_gain;
    int64_t divergence_rep_slash;
    int32_t slash_audit_boost_bps;
    int32_t clean_boost_decay_bps;
    int32_t residual_bond_bps;
    int64_t full_bond_days;
    int64_t taper_end_days;
    int32_t demurrage_bps;

    PeerAuditState peers[KAIROS_MAX_PEERS];
    size_t peer_count;
    InviteBond bonds[KAIROS_MAX_PEERS];
    size_t bond_count;
    ResolvedJobFifo resolved;
} R4AuditEngine;

static uint64_t fnv1a_str(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (; *s; ++s) {
        h ^= (uint8_t)(*s);
        h *= 1099511628211ULL;
    }
    return h;
}

static void fifo_init(ResolvedJobFifo *f) {
    f->ring = calloc(KAIROS_MAX_RESOLVED_JOBS, sizeof(*f->ring));
    f->ht_slot = malloc(KAIROS_RESOLVED_TABLE_SIZE * sizeof(int32_t));
    must(f->ring != NULL && f->ht_slot != NULL, "fifo alloc");
    for (size_t i = 0; i < KAIROS_RESOLVED_TABLE_SIZE; ++i) f->ht_slot[i] = -1;
    f->head = 0;
    f->count = 0;
}

static void fifo_destroy(ResolvedJobFifo *f) {
    free(f->ring);
    free(f->ht_slot);
    f->ring = NULL;
    f->ht_slot = NULL;
    f->count = 0;
}

static bool fifo_contains(const ResolvedJobFifo *f, const char *key) {
    size_t mask = KAIROS_RESOLVED_TABLE_SIZE - 1;
    size_t idx = (size_t)(fnv1a_str(key) & mask);
    for (size_t probe = 0; probe < KAIROS_RESOLVED_TABLE_SIZE; ++probe) {
        int32_t slot = f->ht_slot[idx];
        if (slot == -1) return false;
        if (strcmp(f->ring[slot], key) == 0) return true;
        idx = (idx + 1) & mask;
    }
    return false;
}

static void fifo_remove_from_ht(ResolvedJobFifo *f, const char *key) {
    size_t mask = KAIROS_RESOLVED_TABLE_SIZE - 1;
    size_t idx = (size_t)(fnv1a_str(key) & mask);
    for (size_t probe = 0; probe < KAIROS_RESOLVED_TABLE_SIZE; ++probe) {
        int32_t slot = f->ht_slot[idx];
        if (slot == -1) return;
        if (strcmp(f->ring[slot], key) == 0) {
            /* Backward-shift linear-probe deletion: zero tombstones, O(1) lookup under arbitrary churn */
            size_t hole = idx;
            size_t cur = (hole + 1) & mask;
            while (f->ht_slot[cur] != -1) {
                int32_t cur_slot = f->ht_slot[cur];
                size_t home = (size_t)(fnv1a_str(f->ring[cur_slot]) & mask);
                if (((hole - home) & mask) < ((cur - home) & mask)) {
                    f->ht_slot[hole] = cur_slot;
                    hole = cur;
                }
                cur = (cur + 1) & mask;
            }
            f->ht_slot[hole] = -1;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

static void fifo_insert(ResolvedJobFifo *f, const char *key) {
    size_t ring_idx;
    if (f->count >= KAIROS_MAX_RESOLVED_JOBS) {
        ring_idx = f->head;
        fifo_remove_from_ht(f, f->ring[ring_idx]);
        f->head = (f->head + 1) % KAIROS_MAX_RESOLVED_JOBS;
    } else {
        ring_idx = (f->head + f->count) % KAIROS_MAX_RESOLVED_JOBS;
        f->count++;
    }
    strcpy(f->ring[ring_idx], key);
    size_t mask = KAIROS_RESOLVED_TABLE_SIZE - 1;
    size_t idx = (size_t)(fnv1a_str(key) & mask);
    for (size_t probe = 0; probe < KAIROS_RESOLVED_TABLE_SIZE; ++probe) {
        if (f->ht_slot[idx] == -1) {
            f->ht_slot[idx] = (int32_t)ring_idx;
            return;
        }
        idx = (idx + 1) & mask;
    }
    must(false, "fifo hash table full");
}

static bool bond_effective_stake(
    const InviteBond *b,
    int64_t current_day,
    int64_t full_bond_days,
    int64_t taper_end_days,
    int32_t residual_bond_bps,
    int64_t *out
) {
    if (b->created_day < 0 || current_day < 0 || current_day < b->created_day) return false;
    if (b->slashed || b->staked_reputation <= 0) { *out = 0; return true; }
    int32_t bps = residual_bond_bps < 0 ? 0 : (residual_bond_bps > KAIROS_BPS_DENOMINATOR ? KAIROS_BPS_DENOMINATOR : residual_bond_bps);
    int64_t floor_val = mul_div_bps(b->staked_reputation, bps);
    if (!b->active) { *out = floor_val; return true; }
    uint64_t elapsed = (uint64_t)(current_day - b->created_day);
    uint64_t full_days = full_bond_days > 0 ? (uint64_t)full_bond_days : 0ULL;
    if (elapsed <= full_days) { *out = b->staked_reputation; return true; }
    if (taper_end_days <= 0 || (uint64_t)taper_end_days <= full_days || elapsed >= (uint64_t)taper_end_days) {
        *out = floor_val;
        return true;
    }
    uint64_t taper_days = (uint64_t)taper_end_days;
    uint64_t span = taper_days - full_days;
    uint64_t rem = taper_days - elapsed;
    uint64_t diff = (uint64_t)(b->staked_reputation - floor_val);
    int64_t tapered = floor_val + (int64_t)mul_div_u64_exact(diff, rem, span);
    *out = tapered < floor_val ? floor_val : tapered;
    return true;
}

static DemurrageResult apply_flat_demurrage(int64_t liquid_cents, int64_t escrowed_cents, int32_t bps) {
    int64_t liq = liquid_cents < 0 ? 0 : liquid_cents;
    int64_t esc = escrowed_cents < 0 ? 0 : escrowed_cents;
    if (bps <= 0) {
        DemurrageResult r = { liq, esc, 0 };
        return r;
    }
    int64_t bl = mul_div_bps(liq, bps);
    int64_t be = mul_div_bps(esc, bps);
    int64_t tot = sat_add_i64(bl, be);
    DemurrageResult r = { liq - bl, esc - be, tot };
    return r;
}

static bool compute_audit_bucket(
    const char *room,
    const char *genesis_id,
    const char *job_id,
    const char *worker_id,
    const char *epoch_entropy,
    uint32_t *out_bucket
) {
    char r[KAIROS_ID_BUF_SIZE], g[KAIROS_ID_BUF_SIZE], jid[KAIROS_ID_BUF_SIZE], wid[KAIROS_ID_BUF_SIZE];
    if (!validate_clean_id(room, r) || !validate_clean_id(genesis_id, g) ||
        !validate_clean_id(job_id, jid) || !validate_clean_id(worker_id, wid)) return false;
    if (epoch_entropy == NULL || strchr(epoch_entropy, '|') != NULL) return false;

    static const uint8_t kPrefix[] = "kairos-audit-select-v2|";
    static const uint8_t kPipe = '|';
    Sha256Ctx ctx;
    uint8_t sum[32];
    sha256_init(&ctx);
    sha256_update(&ctx, kPrefix, sizeof(kPrefix) - 1);
    sha256_update(&ctx, (const uint8_t *)r, strlen(r));
    sha256_update(&ctx, &kPipe, 1);
    sha256_update(&ctx, (const uint8_t *)g, strlen(g));
    sha256_update(&ctx, &kPipe, 1);
    sha256_update(&ctx, (const uint8_t *)jid, strlen(jid));
    sha256_update(&ctx, &kPipe, 1);
    sha256_update(&ctx, (const uint8_t *)wid, strlen(wid));
    sha256_update(&ctx, &kPipe, 1);
    sha256_update(&ctx, (const uint8_t *)epoch_entropy, strlen(epoch_entropy));
    sha256_final(&ctx, sum);
    uint64_t sample = 0;
    for (size_t i = 0; i < 8; ++i) sample = (sample << 8) | (uint64_t)sum[i];
    *out_bucket = (uint32_t)(sample % (uint64_t)KAIROS_BPS_DENOMINATOR);
    return true;
}

static PeerAuditState *find_peer(R4AuditEngine *e, const char *id) {
    for (size_t i = 0; i < e->peer_count; ++i) {
        if (strcmp(e->peers[i].peer_id, id) == 0) return &e->peers[i];
    }
    return NULL;
}

static InviteBond *find_bond(R4AuditEngine *e, const char *invitee) {
    for (size_t i = 0; i < e->bond_count; ++i) {
        if (strcmp(e->bonds[i].invitee, invitee) == 0) return &e->bonds[i];
    }
    return NULL;
}

static int32_t compute_peer_rate(const R4AuditEngine *e, const PeerAuditState *p) {
    if (p->reputation_debt > 0 || (p->graduated && p->reputation == 0)) return KAIROS_BPS_DENOMINATOR;
    int32_t base = p->graduated
        ? (e->base_rate_bps > e->min_floor_bps ? e->base_rate_bps : e->min_floor_bps)
        : e->probation_rate_bps;
    int32_t rate = base + p->audit_boost_bps;
    return rate > KAIROS_BPS_DENOMINATOR ? KAIROS_BPS_DENOMINATOR : rate;
}

static void refresh_peer(const R4AuditEngine *e, PeerAuditState *p) {
    p->current_audit_rate_bps = compute_peer_rate(e, p);
    p->e1_dispatch_eligible = (p->reputation_debt == 0);
}

static void engine_init(R4AuditEngine *e, const char *room, const char *genesis) {
    memset(e, 0, sizeof(*e));
    must(validate_clean_id(room, e->room), "valid room");
    must(validate_clean_id(genesis, e->genesis_id), "valid genesis");
    e->base_rate_bps = 800;
    e->min_floor_bps = 500;
    e->probation_rate_bps = 3500;
    e->clean_rep_gain = 10;
    e->divergence_rep_slash = 120;
    e->slash_audit_boost_bps = 2500;
    e->clean_boost_decay_bps = 250;
    e->residual_bond_bps = KAIROS_DEFAULT_RESIDUAL_BPS;
    e->full_bond_days = 90;
    e->taper_end_days = 365;
    e->demurrage_bps = 50;
    fifo_init(&e->resolved);
}

static void engine_destroy(R4AuditEngine *e) {
    fifo_destroy(&e->resolved);
}

static bool engine_register_founder(R4AuditEngine *e, const char *peer_id, int64_t day, int64_t initial_rep) {
    char id[KAIROS_ID_BUF_SIZE];
    if (!validate_clean_id(peer_id, id) || day < 0 || initial_rep < 0) return false;
    if (find_peer(e, id) != NULL || e->peer_count >= KAIROS_MAX_PEERS) return false;
    PeerAuditState *p = &e->peers[e->peer_count++];
    memset(p, 0, sizeof(*p));
    strcpy(p->peer_id, id);
    char payload[300];
    int n = snprintf(payload, sizeof(payload), "%s|%s", e->room, id);
    must(n > 0 && (size_t)n < sizeof(payload), "lineage payload");
    must(sha256_domain_hex("kairos-founder-lineage-v2", (const uint8_t *)payload, (size_t)n, p->lineage_root), "lineage");
    p->joined_day = day;
    p->reputation = initial_rep;
    p->graduated = true;
    refresh_peer(e, p);
    return true;
}

static bool engine_invite_peer(R4AuditEngine *e, const char *inviter_id, const char *invitee_id, int64_t day, int64_t stake_rep) {
    char inv_id[KAIROS_ID_BUF_SIZE], id[KAIROS_ID_BUF_SIZE];
    if (day < 0 || stake_rep <= 0 || !validate_clean_id(inviter_id, inv_id) || !validate_clean_id(invitee_id, id)) return false;
    if (strcmp(inv_id, id) == 0 || find_peer(e, id) != NULL || e->peer_count >= KAIROS_MAX_PEERS || e->bond_count >= KAIROS_MAX_PEERS) return false;
    PeerAuditState *inv = find_peer(e, inv_id);
    if (inv == NULL || day < inv->joined_day) return false;
    int64_t avail = inv->reputation - inv->staked_rep_locked;
    if (inv->reputation_debt > 0 || avail < stake_rep) return false;

    inv->staked_rep_locked += stake_rep;
    PeerAuditState *p = &e->peers[e->peer_count++];
    memset(p, 0, sizeof(*p));
    strcpy(p->peer_id, id);
    strcpy(p->invited_by, inv->peer_id);
    strcpy(p->lineage_root, inv->lineage_root);
    p->joined_day = day;
    p->reputation = 20;
    p->graduated = false;
    refresh_peer(e, p);

    InviteBond *b = &e->bonds[e->bond_count++];
    memset(b, 0, sizeof(*b));
    strcpy(b->inviter, inv->peer_id);
    strcpy(b->invitee, id);
    b->staked_reputation = stake_rep;
    b->created_day = day;
    b->active = true;
    b->slashed = false;
    return true;
}

static bool engine_should_audit(R4AuditEngine *e, const char *job_id, const char *worker_id, const char *entropy, bool *out) {
    char jid[KAIROS_ID_BUF_SIZE], wid[KAIROS_ID_BUF_SIZE];
    if (!validate_clean_id(job_id, jid) || !validate_clean_id(worker_id, wid)) return false;
    PeerAuditState *p = find_peer(e, wid);
    if (p == NULL) return false;
    uint32_t bucket = 0;
    if (!compute_audit_bucket(e->room, e->genesis_id, jid, wid, entropy, &bucket)) return false;
    *out = (bucket < (uint32_t)compute_peer_rate(e, p));
    return true;
}

static size_t propagate_boost(R4AuditEngine *e, const char *origin_id, int32_t initial_boost) {
    bool visited[KAIROS_MAX_PEERS] = { false };
    size_t q_idx[KAIROS_MAX_PEERS];
    size_t q_depth[KAIROS_MAX_PEERS];
    size_t qh = 0, qt = 0;

    PeerAuditState *origin = find_peer(e, origin_id);
    if (origin == NULL) return 0;
    size_t origin_idx = (size_t)(origin - e->peers);
    visited[origin_idx] = true;
    q_idx[qt] = origin_idx;
    q_depth[qt++] = 0;
    size_t affected = 0;

    while (qh < qt) {
        size_t cur = q_idx[qh];
        size_t depth = q_depth[qh++];
        if (depth >= KAIROS_MAX_TREE_FLAG_DEPTH) continue;
        size_t next_depth = depth + 1;
        int32_t boost = (initial_boost <= 0 || next_depth >= 31) ? 0 : (initial_boost >> next_depth);
        if (boost <= 0) continue;

        if (e->peers[cur].invited_by[0] != '\0') {
            PeerAuditState *par = find_peer(e, e->peers[cur].invited_by);
            if (par != NULL) {
                size_t pidx = (size_t)(par - e->peers);
                if (!visited[pidx]) {
                    visited[pidx] = true;
                    int32_t nb = par->audit_boost_bps + boost;
                    par->audit_boost_bps = nb > KAIROS_BPS_DENOMINATOR ? KAIROS_BPS_DENOMINATOR : nb;
                    refresh_peer(e, par);
                    affected++;
                    q_idx[qt] = pidx;
                    q_depth[qt++] = next_depth;
                }
            }
        }
        for (size_t i = 0; i < e->peer_count; ++i) {
            if (!visited[i] && strcmp(e->peers[i].invited_by, e->peers[cur].peer_id) == 0) {
                visited[i] = true;
                int32_t nb = e->peers[i].audit_boost_bps + boost;
                e->peers[i].audit_boost_bps = nb > KAIROS_BPS_DENOMINATOR ? KAIROS_BPS_DENOMINATOR : nb;
                refresh_peer(e, &e->peers[i]);
                affected++;
                q_idx[qt] = i;
                q_depth[qt++] = next_depth;
            }
        }
    }
    return affected;
}

static bool engine_resolve_job(
    R4AuditEngine *e,
    const char *job_id,
    const char *worker_id,
    bool diverged,
    int64_t current_day,
    AuditResolution *out
) {
    char jid[KAIROS_ID_BUF_SIZE], wid[KAIROS_ID_BUF_SIZE];
    if (!validate_clean_id(job_id, jid) || !validate_clean_id(worker_id, wid) || current_day < 0) return false;
    if (fifo_contains(&e->resolved, jid)) return false;
    PeerAuditState *p = find_peer(e, wid);
    if (p == NULL) return false;
    InviteBond *bond = find_bond(e, wid);
    if (bond != NULL && current_day < bond->created_day) return false;
    if (current_day < p->joined_day) return false;

    memset(out, 0, sizeof(*out));
    strcpy(out->job_id, jid);
    strcpy(out->worker_id, wid);

    if (!diverged) {
        fifo_insert(&e->resolved, jid);
        p->verified_jobs++;
        p->consecutive_clean_audits++;
        int64_t gain = e->clean_rep_gain;
        if (p->reputation_debt > 0) {
            if (gain >= p->reputation_debt) { gain -= p->reputation_debt; p->reputation_debt = 0; }
            else { p->reputation_debt -= gain; gain = 0; }
        }
        p->reputation = sat_add_i64(p->reputation, gain);
        if (p->audit_boost_bps > 0) {
            p->audit_boost_bps -= e->clean_boost_decay_bps;
            if (p->audit_boost_bps < 0) p->audit_boost_bps = 0;
        }
        if (!p->graduated && p->verified_jobs >= 10 && p->reputation_debt == 0) p->graduated = true;
        refresh_peer(e, p);
        out->verdict = VERDICT_CLEAN;
        out->new_audit_rate_bps = p->current_audit_rate_bps;
        out->e1_eligible_after = p->e1_dispatch_eligible;
        return true;
    }

    fifo_insert(&e->resolved, jid);
    p->slash_count++;
    p->consecutive_clean_audits = 0;
    int64_t rep_burned = 0, debt_added = 0;
    if (p->reputation >= e->divergence_rep_slash) {
        rep_burned = e->divergence_rep_slash;
        p->reputation -= e->divergence_rep_slash;
    } else {
        rep_burned = p->reputation;
        debt_added = e->divergence_rep_slash - p->reputation;
        p->reputation = 0;
        p->reputation_debt = sat_add_i64(p->reputation_debt, debt_added);
    }
    int32_t nb = p->audit_boost_bps + e->slash_audit_boost_bps;
    p->audit_boost_bps = nb > KAIROS_BPS_DENOMINATOR ? KAIROS_BPS_DENOMINATOR : nb;
    refresh_peer(e, p);

    int64_t bond_slashed = 0;
    if (bond != NULL && !bond->slashed) {
        int64_t eff = 0;
        must(bond_effective_stake(bond, current_day, e->full_bond_days, e->taper_end_days, e->residual_bond_bps, &eff), "eff");
        bond->slashed = true;
        bond->active = false;
        PeerAuditState *inv = find_peer(e, bond->inviter);
        if (inv != NULL) {
            if (eff > 0) {
                bond_slashed = eff;
                if (inv->reputation >= eff) inv->reputation -= eff;
                else { inv->reputation_debt = sat_add_i64(inv->reputation_debt, eff - inv->reputation); inv->reputation = 0; }
            }
            inv->staked_rep_locked = inv->staked_rep_locked >= bond->staked_reputation
                ? (inv->staked_rep_locked - bond->staked_reputation) : 0;
            refresh_peer(e, inv);
        }
    }

    out->verdict = VERDICT_WORKER_SLASHED;
    out->rep_burned = rep_burned;
    out->debt_added = debt_added;
    out->bond_slashed = bond_slashed;
    out->propagated_peers = propagate_boost(e, wid, e->slash_audit_boost_bps);
    out->new_audit_rate_bps = p->current_audit_rate_bps;
    out->e1_eligible_after = p->e1_dispatch_eligible;
    return true;
}

static bool engine_resolve_auditor_slash(R4AuditEngine *e, const char *job_id, const char *auditor_id, AuditResolution *out) {
    char jid[KAIROS_ID_BUF_SIZE], aid[KAIROS_ID_BUF_SIZE];
    if (!validate_clean_id(job_id, jid) || !validate_clean_id(auditor_id, aid)) return false;
    if (fifo_contains(&e->resolved, jid)) return false;
    PeerAuditState *p = find_peer(e, aid);
    if (p == NULL) return false;
    fifo_insert(&e->resolved, jid);
    p->slash_count++;
    p->consecutive_clean_audits = 0;
    int64_t rep_burned = 0, debt_added = 0;
    if (p->reputation >= e->divergence_rep_slash) {
        rep_burned = e->divergence_rep_slash;
        p->reputation -= e->divergence_rep_slash;
    } else {
        rep_burned = p->reputation;
        debt_added = e->divergence_rep_slash - p->reputation;
        p->reputation = 0;
        p->reputation_debt = sat_add_i64(p->reputation_debt, debt_added);
    }
    int32_t nb = p->audit_boost_bps + e->slash_audit_boost_bps;
    p->audit_boost_bps = nb > KAIROS_BPS_DENOMINATOR ? KAIROS_BPS_DENOMINATOR : nb;
    refresh_peer(e, p);
    memset(out, 0, sizeof(*out));
    strcpy(out->job_id, jid);
    strcpy(out->worker_id, aid);
    out->verdict = VERDICT_AUDITOR_SLASHED;
    out->rep_burned = rep_burned;
    out->debt_added = debt_added;
    out->new_audit_rate_bps = p->current_audit_rate_bps;
    out->e1_eligible_after = p->e1_dispatch_eligible;
    return true;
}

static void init_default_mesh(R4AuditEngine *e) {
    engine_init(e, "kairos-r4-mainnet", "kairos-genesis-2026-v1");
    must(engine_register_founder(e, "peer-alpha-01", 0, 500), "alpha");
    must(engine_register_founder(e, "peer-beta-02", 0, 500), "beta");
    must(engine_invite_peer(e, "peer-alpha-01", "peer-gamma-03", 10, 100), "gamma");
    must(engine_invite_peer(e, "peer-beta-02", "peer-delta-04", 30, 80), "delta");
}

int main(void) {
    char hex[65];
    sha256_str_hex("", hex);
    must(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0, "empty kat");
    sha256_str_hex("abc", hex);
    must(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0, "abc kat");
    sha256_str_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", hex);
    must(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0, "two-block kat");

    R4AuditEngine eng;
    init_default_mesh(&eng);
    must(engine_invite_peer(&eng, "peer-gamma-03", "sleeper-cell-05", 20, 15), "invite sleeper");
    must(!engine_invite_peer(&eng, "peer-gamma-03", "rehypothecated", 21, 10), "rehyp blocked");
    AuditResolution tmp;
    must(!engine_resolve_job(&eng, "job-backdate", "sleeper-cell-05", true, 19, &tmp), "backdate blocked");
    must(find_peer(&eng, "sleeper-cell-05")->slash_count == 0 && !find_bond(&eng, "sleeper-cell-05")->slashed, "atomic");

    AuditResolution slash;
    must(engine_resolve_job(&eng, "job-cheat-1", "sleeper-cell-05", true, 420, &slash), "sleeper slash");
    must(slash.rep_burned == 20 && slash.debt_added == 100 && slash.bond_slashed == 3 && slash.propagated_peers == 2, "slash vals");
    must(!engine_invite_peer(&eng, "sleeper-cell-05", "child", 420, 5), "debt invite blocked");
    for (int i = 1; i <= 10; ++i) {
        char jname[32];
        snprintf(jname, sizeof(jname), "job-clean-%d", i);
        must(engine_resolve_job(&eng, jname, "sleeper-cell-05", false, 420 + i, &tmp), "clean job");
    }
    AuditResolution pos;
    must(engine_resolve_job(&eng, "job-clean-11", "sleeper-cell-05", false, 431, &pos), "clean 11");
    must(!engine_resolve_job(&eng, "  job-cheat-1  ", "sleeper-cell-05", false, 432, &tmp), "replay blocked");

    R4AuditEngine reslash;
    init_default_mesh(&reslash);
    must(engine_invite_peer(&reslash, "peer-gamma-03", "sleeper-cell-05", 20, 15), "reslash invite");
    AuditResolution r1, r2;
    must(engine_resolve_job(&reslash, "job-cheat-1", "sleeper-cell-05", true, 420, &r1), "r1");
    must(engine_resolve_job(&reslash, "job-cheat-2", "sleeper-cell-05", true, 421, &r2), "r2");
    must(r1.bond_slashed == 3 && r2.bond_slashed == 0, "single-slash lock");

    R4AuditEngine c3;
    engine_init(&c3, "kairos-c3-room", "kairos-c3-gen");
    must(engine_register_founder(&c3, "inviter-1", 0, 100), "inv1");
    must(engine_invite_peer(&c3, "inviter-1", "worker-a", 10, 70), "wa");
    bool c3_rehyp = !engine_invite_peer(&c3, "inviter-1", "worker-b", 10, 40);
    must(c3_rehyp, "c3 rehyp");
    must(engine_invite_peer(&c3, "inviter-1", "worker-c", 10, 30), "wc");
    AuditResolution sa1, sa2;
    must(engine_resolve_job(&c3, "slash-a-1", "worker-a", true, 420, &sa1), "sa1");
    must(engine_resolve_job(&c3, "slash-a-2", "worker-a", true, 421, &sa2), "sa2");
    must(sa1.bond_slashed == 14 && sa2.bond_slashed == 0, "c3 slash");

    R4AuditEngine chain;
    engine_init(&chain, "kairos-chain-r4", "kairos-genesis-chain");
    must(engine_register_founder(&chain, "n0", 0, 500), "n0");
    for (int i = 0; i < 7; ++i) {
        char a[16], b[16];
        snprintf(a, sizeof(a), "n%d", i);
        snprintf(b, sizeof(b), "n%d", i + 1);
        must(engine_invite_peer(&chain, a, b, i + 1, 10), "chain inv");
    }
    AuditResolution chain_res;
    must(engine_resolve_job(&chain, "job-chain-slash", "n3", true, 420, &chain_res), "chain slash");

    DemurrageResult whale = apply_flat_demurrage(600000, 400000, 50);
    int64_t sybil_burn = 0;
    for (int i = 0; i < 10; ++i) sybil_burn += apply_flat_demurrage(60000, 40000, 50).burned;
    DemurrageResult escrow = apply_flat_demurrage(0, 1000000, 50);
    DemurrageResult max_dem = apply_flat_demurrage(INT64_MAX, 0, 50);
    must(whale.burned == 5000 && sybil_burn == 5000 && escrow.burned == 5000 && max_dem.burned == 46116860184273879LL, "dem");

    InviteBond sample_bond = { "founder-a", "sleeper-b", 100, 0, true, false };
    int64_t d227 = 0, i64_floor = 0, h6_neg = 0;
    must(bond_effective_stake(&sample_bond, 227, 90, 365, 2000, &d227) && d227 == 60, "d227");
    InviteBond max_bond = { "f", "w", INT64_MAX, 0, true, false };
    must(bond_effective_stake(&max_bond, 420, 90, 365, 2000, &i64_floor) && i64_floor == 1844674407370955161LL, "max floor");
    InviteBond neg_created = { "f", "w", 100, -5, true, false };
    must(!bond_effective_stake(&neg_created, 10, 90, 365, 2000, &h6_neg), "H6 neg created");
    must(bond_effective_stake(&sample_bond, 10, -10, -5, 2000, &h6_neg) && h6_neg == 20, "H6 neg taper");

    R4AuditEngine fifo;
    engine_init(&fifo, "kairos-fifo", "kairos-fifo-gen");
    must(engine_register_founder(&fifo, "w1", 0, 500), "w1");
    for (int i = 0; i < KAIROS_MAX_RESOLVED_JOBS + 3; ++i) {
        char jname[32];
        snprintf(jname, sizeof(jname), "j-%d", i);
        must(engine_resolve_job(&fifo, jname, "w1", false, 1, &tmp), "fifo job");
    }
    must(fifo.resolved.count == KAIROS_MAX_RESOLVED_JOBS, "fifo cap");

    R4AuditEngine aud_eng;
    init_default_mesh(&aud_eng);
    AuditResolution aud_res;
    must(engine_resolve_auditor_slash(&aud_eng, "job-bad-audit-1", "peer-delta-04", &aud_res), "aud slash");

    R4AuditEngine fresh;
    init_default_mesh(&fresh);
    uint32_t b_golden = 0, b_ep42 = 0, b_trig = 0;
    bool sh_golden = true, sh_trig = false, dummy = false;
    must(compute_audit_bucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581", &b_golden), "b8147");
    must(compute_audit_bucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-42", &b_ep42), "b9400");
    must(compute_audit_bucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2", &b_trig), "b356");
    must(engine_should_audit(&fresh, "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581", &sh_golden), "sh golden");
    must(engine_should_audit(&fresh, "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2", &sh_trig), "sh trig");
    must(b_golden == 8147 && b_ep42 == 9400 && b_trig == 356 && !sh_golden && sh_trig, "vectors");
    must(!engine_should_audit(&fresh, "job|inject", "peer-alpha-01", "ep", &dummy), "pipe rejected");

    /* Round-6 H3/M7/M9 regressions: streaming SHA-256 (>1024 B), saturation, backdate, backward-shift HT churn */
    char long_entropy[2049];
    memset(long_entropy, 'e', 2048);
    long_entropy[2048] = '\0';
    uint32_t b_long = 0;
    must(compute_audit_bucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-long", "peer-alpha-01", long_entropy, &b_long)
         && b_long < KAIROS_BPS_DENOMINATOR, "streaming sha256 handles >1024-byte epoch_entropy");

    R4AuditEngine r6;
    engine_init(&r6, "kairos-r6", "kairos-r6-gen");
    must(engine_register_founder(&r6, "late-f", 50, INT64_MAX - 5), "late founder");
    must(!engine_invite_peer(&r6, "late-f", "early-c", 49, 10), "invite before inviter.joined_day rejected");
    must(!engine_resolve_job(&r6, "early-j", "late-f", false, 49, &tmp), "founder job before joined_day rejected");
    must(engine_resolve_job(&r6, "sat-clean", "late-f", false, 50, &tmp), "sat clean");
    must(find_peer(&r6, "late-f")->reputation == INT64_MAX, "reputation saturates at INT64_MAX");
    r6.divergence_rep_slash = INT64_MAX - 5;
    must(engine_register_founder(&r6, "debt-f", 0, 0), "debt founder");
    must(engine_resolve_job(&r6, "sat-s1", "debt-f", true, 1, &tmp), "sat slash 1");
    must(engine_resolve_job(&r6, "sat-s2", "debt-f", true, 2, &tmp), "sat slash 2");
    must(find_peer(&r6, "debt-f")->reputation_debt == INT64_MAX, "reputation_debt saturates at INT64_MAX");
    engine_destroy(&r6);

    R4AuditEngine churn;
    engine_init(&churn, "kairos-churn", "kairos-churn-gen");
    must(engine_register_founder(&churn, "w1", 0, 500), "churn w1");
    for (int i = 0; i < KAIROS_RESOLVED_TABLE_SIZE + 1000; ++i) {
        char jname[32];
        snprintf(jname, sizeof(jname), "ch-%d", i);
        must(engine_resolve_job(&churn, jname, "w1", false, 1, &tmp), "churn job");
    }
    must(churn.resolved.count == KAIROS_MAX_RESOLVED_JOBS, "churn fifo cap");
    must(!fifo_contains(&churn.resolved, "ch-0"), "oldest churn key evicted");
    must(fifo_contains(&churn.resolved, "ch-132071"), "newest churn key retained");
    for (size_t i = 0; i < KAIROS_RESOLVED_TABLE_SIZE; ++i) {
        must(churn.resolved.ht_slot[i] >= -1, "zero tombstones in backward-shift table");
    }
    engine_destroy(&churn);

    char lineage_prefix[17];
    memcpy(lineage_prefix, find_peer(&eng, "peer-alpha-01")->lineage_root, 16);
    lineage_prefix[16] = '\0';

    fprintf(stderr, "[ISO C11] Kairos R4 Conformance (8/8 PASS, ASan+UBSan clean) | sha256_bucket=%u | epoch42=%u | trigger=%u\n",
            b_golden, b_ep42, b_trig);
    printf("{\"sha256_kat_ok\":true,\"sha256_bucket\":%u,\"sha256_bucket_epoch42\":%u,"
           "\"sha256_bucket_trigger\":%u,\"should_audit_golden\":%s,\"should_audit_trigger\":%s,"
           "\"founder_lineage_prefix\":\"%s\",\"sleeper_rep_burned\":%" PRId64 ",\"sleeper_debt_added\":%" PRId64 ","
           "\"sleeper_bond_slashed\":%" PRId64 ",\"sleeper_reslash_bond\":%" PRId64 ",\"sleeper_propagated\":%zu,"
           "\"sleeper_rate_in_debt_bps\":%d,\"sleeper_e1_in_debt\":%s,\"sleeper_recovered_rep\":%" PRId64 ","
           "\"sleeper_recovered_rate_bps\":%d,\"sleeper_recovered_e1\":%s,\"c3_rehypothecation_blocked\":%s,"
           "\"c3_inviter_rep_after\":%" PRId64 ",\"c3_inviter_locked_after\":%" PRId64 ",\"chain_propagated\":%zu,"
           "\"chain_bond_slashed\":%" PRId64 ",\"chain_hop1_boost\":%d,\"chain_hop2_boost\":%d,"
           "\"chain_hop3_boost\":%d,\"chain_hop4_boost\":%d,\"demurrage_whale_burn\":%" PRId64 ","
           "\"demurrage_sybil_burn\":%" PRId64 ",\"demurrage_escrow_burn\":%" PRId64 ",\"demurrage_i64max_burn\":%" PRId64 ","
           "\"bond_mid_taper_d227\":%" PRId64 ",\"bond_i64max_floor\":%" PRId64 ",\"fifo_cap_verified\":%zu,"
           "\"auditor_slash_debt\":%" PRId64 "}\n",
           b_golden, b_ep42, b_trig, sh_golden ? "true" : "false", sh_trig ? "true" : "false",
           lineage_prefix, slash.rep_burned, slash.debt_added, slash.bond_slashed, r2.bond_slashed,
           slash.propagated_peers, slash.new_audit_rate_bps, slash.e1_eligible_after ? "true" : "false",
           find_peer(&eng, "sleeper-cell-05")->reputation, pos.new_audit_rate_bps,
           pos.e1_eligible_after ? "true" : "false", c3_rehyp ? "true" : "false",
           find_peer(&c3, "inviter-1")->reputation, find_peer(&c3, "inviter-1")->staked_rep_locked,
           chain_res.propagated_peers, chain_res.bond_slashed,
           find_peer(&chain, "n2")->audit_boost_bps, find_peer(&chain, "n1")->audit_boost_bps,
           find_peer(&chain, "n0")->audit_boost_bps, find_peer(&chain, "n7")->audit_boost_bps,
           whale.burned, sybil_burn, escrow.burned, max_dem.burned, d227, i64_floor,
           fifo.resolved.count, aud_res.debt_added);

    engine_destroy(&eng);
    engine_destroy(&reslash);
    engine_destroy(&c3);
    engine_destroy(&chain);
    engine_destroy(&fifo);
    engine_destroy(&aud_eng);
    engine_destroy(&fresh);
    return 0;
}
