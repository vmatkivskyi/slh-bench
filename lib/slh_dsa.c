/* SLH-DSA (FIPS 205), SHA2, security category 1. Algorithm numbers follow FIPS 205. */
#include "slh_dsa.h"
#include <string.h>

/* ------------------------------------------------------------------ parameters */

static uint32_t ilog2(uint32_t x) {
    uint32_t r = 0;
    while (x >>= 1) r++;
    return r;
}

int slh_params_init(slh_params *p, const char *name, uint32_t n, uint32_t h, uint32_t d, uint32_t hp, uint32_t a,
                    uint32_t k, uint32_t lgw, uint32_t m) {
    memset(p, 0, sizeof *p);
    p->name = name;
    p->n = n; p->h = h; p->d = d; p->hp = hp; p->a = a; p->k = k; p->lgw = lgw; p->m = m;
    if (n != SLH_N) return -1;                 /* category 1 only (SHA-256 for every function) */
    if (d == 0 || h != d * hp) return -2;
    if (hp == 0 || hp > 30 || a == 0 || a > SLH_MAX_A || k == 0 || k > SLH_MAX_K) return -3;
    if (lgw == 0 || lgw > 8 || (8 % lgw) != 0) return -4;
    p->w = 1u << lgw;
    p->len1 = (8 * n + lgw - 1) / lgw;                      /* ceil(8n / lg_w) */
    p->len2 = ilog2(p->len1 * (p->w - 1)) / lgw + 1;       /* floor(log2(len1 (w-1)) / lg_w) + 1 */
    p->len = p->len1 + p->len2;
    if (p->len > SLH_MAX_LEN) return -5;
    p->md_bytes = (k * a + 7) / 8;
    p->tree_bytes = (h - hp + 7) / 8;
    p->leaf_bytes = (hp + 7) / 8;
    if (h - hp > 63 || p->tree_bytes > 8) return -6;
    if (m != p->md_bytes + p->tree_bytes + p->leaf_bytes || m > SLH_MAX_M) return -7;
    p->sig_bytes = n * (1 + k * (1 + a) + h + d * p->len);
    p->pk_bytes = 2 * n;
    p->sk_bytes = 4 * n;
    return 0;
}

const slh_params *slh_params_get(const char *name) {
    static slh_params tab[3];
    static int ready = 0;
    if (!ready) {
        /*                        name                   n   h   d   h'  a   k  lgw  m */
        slh_params_init(&tab[0], "SLH-DSA-SHA2-128s",  16, 63,  7,  9, 12, 14, 4, 30);
        slh_params_init(&tab[1], "SLH-DSA-SHA2-128f",  16, 66, 22,  3,  6, 33, 4, 34);
        slh_params_init(&tab[2], "SLH-DSA-SHA2-128-24", 16, 22, 1, 22, 24,  6, 2, 21);
        ready = 1;
    }
    for (int i = 0; i < 3; i++) {
        const char *full = tab[i].name;
        if (strcmp(name, full) == 0 || strcmp(name, full + strlen("SLH-DSA-SHA2-")) == 0) return &tab[i];
    }
    return NULL;
}

void slh_stats_add(slh_stats *d, const slh_stats *s) {
    d->f += s->f; d->h += s->h; d->t += s->t; d->prf += s->prf; d->hmsg += s->hmsg; d->prfmsg += s->prfmsg;
    d->sha_calls += s->sha_calls; d->blocks += s->blocks;
    d->ob += s->ob; d->ob_cont += s->ob_cont;
}

void slh_ctx_setup(slh_ctx *c, const slh_params *p, const slh_hash_backend *hb) {
    memset(c, 0, sizeof *c);
    c->p = p;
    c->hb = hb;
}

/* ------------------------------------------------------------------ SHA-256 wrappers with counting */

static void hs_init(slh_ctx *c, slh_hash_ctx *h) {
    c->hb->init(h);
    h->len = 0;
}
static void hs_upd(slh_ctx *c, slh_hash_ctx *h, const uint8_t *in, size_t len) {
    if (len) c->hb->update(h, in, len);
    h->len += len;
}
/* base_blocks: how many compressions are already folded into the starting state (1 for seeded). */
static void hs_fin(slh_ctx *c, slh_hash_ctx *h, uint8_t out[32], uint64_t base_blocks) {
    c->hb->final(h, out);
    c->st.sha_calls++;
    c->st.blocks += (h->len + 9 + 63) / 64 - base_blocks;
}

void slh_ctx_seed(slh_ctx *c, const uint8_t *pk_seed, const uint8_t *sk_seed) {
    uint8_t block[64];
    memcpy(c->pk_seed, pk_seed, SLH_N);
    if (sk_seed) memcpy(c->sk_seed, sk_seed, SLH_N);
    else memset(c->sk_seed, 0, SLH_N);
    memset(block, 0, sizeof block);
    memcpy(block, pk_seed, SLH_N); /* PK.seed || toByte(0, 64 - n) */
    hs_init(c, &c->seeded);
    hs_upd(c, &c->seeded, block, 64);
    c->st.blocks += 1; /* the first block is compressed here, once */
}

/* The single block ADRSc || in1 || in2 || 0x80 || 0* || bit length (inl = 22 + l1 + l2 <= 55). */
static inline __attribute__((always_inline)) void one_block_fill(uint8_t blk[64], const uint8_t *adrs, const uint8_t *in1, size_t l1, const uint8_t *in2,
                           size_t l2) {
    size_t inl = SLH_ADRS_BYTES + l1 + l2;
    uint32_t bits = (uint32_t)(64 + inl) * 8;
    memcpy(blk, adrs, SLH_ADRS_BYTES);
    memcpy(blk + SLH_ADRS_BYTES, in1, l1);
    if (l2) memcpy(blk + SLH_ADRS_BYTES + l1, in2, l2);
    blk[inl] = 0x80;
    /* inl <= 55, so the bit length 8 * (64 + inl) < 2^16 and only the last two bytes are non-zero. Written
     * directly: an 8-iteration loop of 64-bit shifts here cost ~72 cycles per call on the ESP32-C3. */
    memset(blk + inl + 1, 0, 61 - inl);
    blk[62] = (uint8_t)(bits >> 8);
    blk[63] = (uint8_t)bits;
}

/* One-block tweakable hash: after the cached PK.seed block, ADRSc || in1 || in2 || padding is exactly one block
 * (inl = 22 + l1 + l2 <= 55), so assemble it here instead of going through update/final. Always inlined, so that
 * F, H and PRF get it with their lengths as constants and without a call into the generic thash() (on the
 * ESP32-C3 that call cost ~84 cycles per hash). cont: the next step of a WOTS+ chain through the backend's
 * one_block_cont (see slh_hash.h). Counters as in the generic path. */
static inline __attribute__((always_inline)) void thash_1b(slh_ctx *c, const uint8_t *adrs, const uint8_t *in1,
                                                           size_t l1, const uint8_t *in2, size_t l2, uint8_t *out,
                                                           int cont) {
    uint8_t blk[64] __attribute__((aligned(4)));
    uint8_t dg[32] __attribute__((aligned(4)));
    one_block_fill(blk, adrs, in1, l1, in2, l2);
    if (cont) c->hb->one_block_cont(&c->seeded, blk, dg);
    else c->hb->one_block(&c->seeded, blk, dg);
    c->st.sha_calls++;
    c->st.blocks += 1;
#ifdef SLH_LL_DECOMP
    c->st.ob++;
    if (cont) c->st.ob_cont++;
#endif
    memcpy(out, dg, SLH_N);
}

/* Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || in1 || in2)) through update/final (T, and F/H/PRF for
 * backends without one_block). */
static void thash(slh_ctx *c, const uint8_t adrs[SLH_ADRS_BYTES], const uint8_t *in1, size_t l1, const uint8_t *in2,
                  size_t l2, uint8_t *out) {
    slh_hash_ctx h;
    uint8_t dg[32] __attribute__((aligned(4)));
    if (c->hb->one_block && SLH_ADRS_BYTES + l1 + l2 <= 55) {
        thash_1b(c, adrs, in1, l1, in2, l2, out, 0);
        return;
    }
    c->hb->copy(&h, &c->seeded);
    h.len = 64;
    hs_upd(c, &h, adrs, SLH_ADRS_BYTES);
    hs_upd(c, &h, in1, l1);
    if (l2) hs_upd(c, &h, in2, l2);
    hs_fin(c, &h, dg, 1);
    memcpy(out, dg, SLH_N);
}

static inline __attribute__((always_inline)) void slh_F(slh_ctx *c, const uint8_t *adrs, const uint8_t *in, uint8_t *out) {
    c->st.f++;
    if (c->hb->one_block) thash_1b(c, adrs, in, SLH_N, NULL, 0, out, 0);
    else thash(c, adrs, in, SLH_N, NULL, 0, out);
}
/* F for the next step of a chain (the previous step was F of the same chain); only for backends with
 * one_block_cont. Counters as slh_F. */
static inline __attribute__((always_inline)) void slh_F_cont(slh_ctx *c, const uint8_t *adrs, const uint8_t *in, uint8_t *out) {
    c->st.f++;
    thash_1b(c, adrs, in, SLH_N, NULL, 0, out, 1);
}
/* F, H and PRF are inlined at every call site: backends with one_block get the block with constant lengths, the
 * others call thash() directly, as before (no extra call level for them). */
static inline __attribute__((always_inline)) void slh_H_in(slh_ctx *c, const uint8_t *adrs, const uint8_t *l, const uint8_t *r,
                                                     uint8_t *out) {
    c->st.h++;
    if (c->hb->one_block) thash_1b(c, adrs, l, SLH_N, r, SLH_N, out, 0);
    else thash(c, adrs, l, SLH_N, r, SLH_N, out);
}
void slh_H(slh_ctx *c, const uint8_t *adrs, const uint8_t *l, const uint8_t *r, uint8_t *out) {
    slh_H_in(c, adrs, l, r, out);
}
static void slh_T(slh_ctx *c, const uint8_t *adrs, const uint8_t *in, size_t len, uint8_t *out) {
    c->st.t++;
    thash(c, adrs, in, len, NULL, 0, out);
}
/* PRF(PK.seed, SK.seed, ADRS) */
static inline __attribute__((always_inline)) void slh_PRF(slh_ctx *c, const uint8_t *adrs, uint8_t *out) {
    c->st.prf++;
    if (c->hb->one_block) thash_1b(c, adrs, c->sk_seed, SLH_N, NULL, 0, out, 0);
    else thash(c, adrs, c->sk_seed, SLH_N, NULL, 0, out);
}

static void hash_msg_segs(slh_ctx *c, slh_hash_ctx *h, const slh_msg *M) {
    for (int i = 0; i < M->nseg; i++) hs_upd(c, h, M->seg[i], M->len[i]);
}

/* PRF_msg(SK.prf, opt_rand, M) = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M)) */
static void slh_PRF_msg(slh_ctx *c, const uint8_t *sk_prf, const uint8_t *opt_rand, const slh_msg *M, uint8_t *out) {
    uint8_t pad[64], inner[32], dg[32];
    slh_hash_ctx h;
    c->st.prfmsg++;
    memset(pad, 0x36, 64);
    for (int i = 0; i < SLH_N; i++) pad[i] ^= sk_prf[i];
    hs_init(c, &h);
    hs_upd(c, &h, pad, 64);
    hs_upd(c, &h, opt_rand, SLH_N);
    hash_msg_segs(c, &h, M);
    hs_fin(c, &h, inner, 0);
    memset(pad, 0x5c, 64);
    for (int i = 0; i < SLH_N; i++) pad[i] ^= sk_prf[i];
    hs_init(c, &h);
    hs_upd(c, &h, pad, 64);
    hs_upd(c, &h, inner, 32);
    hs_fin(c, &h, dg, 0);
    memcpy(out, dg, SLH_N);
}

/* H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m) */
static void slh_H_msg(slh_ctx *c, const uint8_t *R, const uint8_t *pk_seed, const uint8_t *pk_root, const slh_msg *M,
                      uint8_t *out, uint32_t m) {
    uint8_t seed[2 * SLH_N + 32 + 4], dg[32];
    slh_hash_ctx h;
    uint32_t done = 0, ctr = 0;
    c->st.hmsg++;
    hs_init(c, &h);
    hs_upd(c, &h, R, SLH_N);
    hs_upd(c, &h, pk_seed, SLH_N);
    hs_upd(c, &h, pk_root, SLH_N);
    hash_msg_segs(c, &h, M);
    memcpy(seed, R, SLH_N);
    memcpy(seed + SLH_N, pk_seed, SLH_N);
    hs_fin(c, &h, seed + 2 * SLH_N, 0);
    while (done < m) {
        slh_put32(seed + 2 * SLH_N + 32, ctr++);
        hs_init(c, &h);
        hs_upd(c, &h, seed, sizeof seed);
        hs_fin(c, &h, dg, 0);
        uint32_t take = (m - done < 32) ? m - done : 32;
        memcpy(out + done, dg, take);
        done += take;
    }
}

/* ------------------------------------------------------------------ utilities */

/* Alg. 4 base_2b */
static void base_2b(const uint8_t *X, uint32_t b, uint32_t out_len, uint32_t *out) {
    uint32_t in = 0, bits = 0;
    uint64_t total = 0;
    for (uint32_t o = 0; o < out_len; o++) {
        while (bits < b) {
            total = (total << 8) | X[in++];
            bits += 8;
        }
        bits -= b;
        out[o] = (uint32_t)((total >> bits) & ((1u << b) - 1));
    }
}

static uint64_t to_int(const uint8_t *X, uint32_t n) {
    uint64_t t = 0;
    for (uint32_t i = 0; i < n; i++) t = (t << 8) | X[i];
    return t;
}

/* ------------------------------------------------------------------ WOTS+ */

/* A chain op (slh_hash.h) builds block words with little-endian arithmetic and needs hash addresses < 2^16. */
static int chain_op_ok(void) {
    const uint32_t one = 1;
    return *(const uint8_t *)&one == 1;
}

/* Alg. 5 chain */
static void chain(slh_ctx *c, uint8_t *out, const uint8_t *in, uint32_t i, uint32_t s, uint8_t *adrs) {
    memcpy(out, in, SLH_N);
    if (s && c->hb->chain && c->hb->one_block && chain_op_ok()) {
        /* The whole chain in the backend: the block of the first step is built here, the backend derives the
         * others (slh_hash.h). Leaves adrs and the counters exactly as the loop below would. */
        uint8_t blk[64] __attribute__((aligned(4)));
        slh_adrs_set_hash(adrs, i);
        one_block_fill(blk, adrs, out, SLH_N, NULL, 0);
        c->hb->chain(&c->seeded, blk, i, s, out);
        slh_adrs_set_hash(adrs, i + s - 1);
        c->st.f += s;
        c->st.sha_calls += s;
        c->st.blocks += s;
#ifdef SLH_LL_DECOMP
        c->st.ob += s;
        c->st.ob_cont += s - 1;
#endif
        return;
    }
    for (uint32_t j = i; j < i + s; j++) {
        slh_adrs_set_hash(adrs, j);
        if (j > i && c->hb->one_block_cont) slh_F_cont(c, adrs, out, out); /* same chain, previous step was F */
        else slh_F(c, adrs, out, out);
    }
}

static void wots_digits(const slh_params *p, const uint8_t *M, uint32_t *dg) {
    uint32_t csum = 0;
    uint8_t cb[4];
    base_2b(M, p->lgw, p->len1, dg);
    for (uint32_t i = 0; i < p->len1; i++) csum += p->w - 1 - dg[i];
    csum <<= (8 - ((p->len2 * p->lgw) % 8)) % 8;
    uint32_t nb = (p->len2 * p->lgw + 7) / 8;
    for (uint32_t i = 0; i < nb; i++) cb[i] = (uint8_t)(csum >> (8 * (nb - 1 - i)));
    base_2b(cb, p->lgw, p->len2, dg + p->len1);
}

static void wots_sk_adrs(const uint8_t *adrs, uint8_t *sk_adrs) {
    memcpy(sk_adrs, adrs, SLH_ADRS_BYTES);
    slh_adrs_set_type_clear(sk_adrs, SLH_WOTS_PRF);
    slh_adrs_set_keypair(sk_adrs, slh_adrs_get_keypair(adrs));
}

/* Alg. 6 wots_pkGen; adrs: type WOTS_HASH with the keypair set */
static void wots_pkgen(slh_ctx *c, uint8_t *adrs, uint8_t *pk) {
    const slh_params *p = c->p;
    uint8_t tmp[SLH_MAX_LEN * SLH_N], sk[SLH_N], sk_adrs[SLH_ADRS_BYTES], pk_adrs[SLH_ADRS_BYTES];
    wots_sk_adrs(adrs, sk_adrs);
    for (uint32_t i = 0; i < p->len; i++) {
        slh_adrs_set_chain(sk_adrs, i);
        slh_PRF(c, sk_adrs, sk);
        slh_adrs_set_chain(adrs, i);
        chain(c, tmp + i * SLH_N, sk, 0, p->w - 1, adrs);
    }
    memcpy(pk_adrs, adrs, SLH_ADRS_BYTES);
    slh_adrs_set_type_clear(pk_adrs, SLH_WOTS_PK);
    slh_adrs_set_keypair(pk_adrs, slh_adrs_get_keypair(adrs));
    slh_T(c, pk_adrs, tmp, (size_t)p->len * SLH_N, pk);
}

/* Alg. 7 wots_sign */
static void wots_sign(slh_ctx *c, const uint8_t *M, uint8_t *adrs, uint8_t *sig) {
    const slh_params *p = c->p;
    uint32_t dg[SLH_MAX_LEN];
    uint8_t sk[SLH_N], sk_adrs[SLH_ADRS_BYTES];
    wots_digits(p, M, dg);
    wots_sk_adrs(adrs, sk_adrs);
    for (uint32_t i = 0; i < p->len; i++) {
        slh_adrs_set_chain(sk_adrs, i);
        slh_PRF(c, sk_adrs, sk);
        slh_adrs_set_chain(adrs, i);
        chain(c, sig + i * SLH_N, sk, 0, dg[i], adrs);
    }
}

/* Alg. 8 wots_pkFromSig */
static void wots_pk_from_sig(slh_ctx *c, const uint8_t *sig, const uint8_t *M, uint8_t *adrs, uint8_t *pk) {
    const slh_params *p = c->p;
    uint32_t dg[SLH_MAX_LEN];
    uint8_t tmp[SLH_MAX_LEN * SLH_N], pk_adrs[SLH_ADRS_BYTES];
    wots_digits(p, M, dg);
    for (uint32_t i = 0; i < p->len; i++) {
        slh_adrs_set_chain(adrs, i);
        chain(c, tmp + i * SLH_N, sig + i * SLH_N, dg[i], p->w - 1 - dg[i], adrs);
    }
    memcpy(pk_adrs, adrs, SLH_ADRS_BYTES);
    slh_adrs_set_type_clear(pk_adrs, SLH_WOTS_PK);
    slh_adrs_set_keypair(pk_adrs, slh_adrs_get_keypair(adrs));
    slh_T(c, pk_adrs, tmp, (size_t)p->len * SLH_N, pk);
}

/* ------------------------------------------------------------------ XMSS / hypertree */

/* Alg. 9 xmss_node (ADRS is copied: the call does not modify the caller's ADRS) */
void slh_xmss_node(slh_ctx *c, uint32_t i, uint32_t z, const uint8_t *adrs_in, uint8_t *out) {
    uint8_t adrs[SLH_ADRS_BYTES];
    if (c->xmss_hook && c->xmss_hook(c, i, z, adrs_in, out)) return;
    memcpy(adrs, adrs_in, SLH_ADRS_BYTES);
    if (z == 0) {
        slh_adrs_set_type_clear(adrs, SLH_WOTS_HASH);
        slh_adrs_set_keypair(adrs, i);
        wots_pkgen(c, adrs, out);
    } else {
        uint8_t lr[2 * SLH_N];
        slh_xmss_node(c, 2 * i, z - 1, adrs, lr);
        slh_xmss_node(c, 2 * i + 1, z - 1, adrs, lr + SLH_N);
        slh_adrs_set_type_clear(adrs, SLH_TREE);
        slh_adrs_set_height(adrs, z);
        slh_adrs_set_index(adrs, i);
        slh_H_in(c, adrs, lr, lr + SLH_N, out);
    }
}

/* Alg. 10 xmss_sign: SIG_XMSS = sig || AUTH */
static void xmss_sign(slh_ctx *c, const uint8_t *M, uint32_t idx, uint8_t *adrs, uint8_t *sx) {
    const slh_params *p = c->p;
    uint8_t *auth = sx + p->len * SLH_N;
    for (uint32_t j = 0; j < p->hp; j++) {
        uint32_t k = (idx >> j) ^ 1u;
        slh_xmss_node(c, k, j, adrs, auth + j * SLH_N);
    }
    slh_adrs_set_type_clear(adrs, SLH_WOTS_HASH);
    slh_adrs_set_keypair(adrs, idx);
    wots_sign(c, M, adrs, sx);
}

/* Alg. 11 xmss_pkFromSig */
static void xmss_pk_from_sig(slh_ctx *c, uint32_t idx, const uint8_t *sx, const uint8_t *M, uint8_t *adrs,
                             uint8_t *root) {
    const slh_params *p = c->p;
    const uint8_t *auth = sx + p->len * SLH_N;
    uint8_t node[SLH_N];
    slh_adrs_set_type_clear(adrs, SLH_WOTS_HASH);
    slh_adrs_set_keypair(adrs, idx);
    wots_pk_from_sig(c, sx, M, adrs, node);
    slh_adrs_set_type_clear(adrs, SLH_TREE);
    slh_adrs_set_index(adrs, idx);
    for (uint32_t k = 0; k < p->hp; k++) {
        slh_adrs_set_height(adrs, k + 1);
        uint32_t ti = slh_adrs_get_index(adrs);
        if (((idx >> k) & 1u) == 0) {
            slh_adrs_set_index(adrs, ti / 2);
            slh_H_in(c, adrs, node, auth + k * SLH_N, node);
        } else {
            slh_adrs_set_index(adrs, (ti - 1) / 2);
            slh_H_in(c, adrs, auth + k * SLH_N, node, node);
        }
    }
    memcpy(root, node, SLH_N);
}

static uint32_t xmss_bytes(const slh_params *p) { return (p->len + p->hp) * SLH_N; }

/* Alg. 12 ht_sign */
static void ht_sign(slh_ctx *c, const uint8_t *M, uint64_t idx_tree, uint32_t idx_leaf, uint8_t *sig) {
    const slh_params *p = c->p;
    uint8_t adrs[SLH_ADRS_BYTES], root[SLH_N];
    memset(adrs, 0, sizeof adrs);
    slh_adrs_set_tree(adrs, idx_tree);
    xmss_sign(c, M, idx_leaf, adrs, sig);
    xmss_pk_from_sig(c, idx_leaf, sig, M, adrs, root);
    for (uint32_t j = 1; j < p->d; j++) {
        idx_leaf = (uint32_t)(idx_tree & ((1ull << p->hp) - 1));
        idx_tree >>= p->hp;
        slh_adrs_set_layer(adrs, j);
        slh_adrs_set_tree(adrs, idx_tree);
        uint8_t *sx = sig + j * xmss_bytes(p);
        xmss_sign(c, root, idx_leaf, adrs, sx);
        if (j < p->d - 1) xmss_pk_from_sig(c, idx_leaf, sx, root, adrs, root);
    }
}

/* Alg. 13 ht_verify */
static int ht_verify(slh_ctx *c, const uint8_t *M, const uint8_t *sig, uint64_t idx_tree, uint32_t idx_leaf,
                     const uint8_t *pk_root) {
    const slh_params *p = c->p;
    uint8_t adrs[SLH_ADRS_BYTES], node[SLH_N];
    memset(adrs, 0, sizeof adrs);
    slh_adrs_set_tree(adrs, idx_tree);
    xmss_pk_from_sig(c, idx_leaf, sig, M, adrs, node);
    for (uint32_t j = 1; j < p->d; j++) {
        idx_leaf = (uint32_t)(idx_tree & ((1ull << p->hp) - 1));
        idx_tree >>= p->hp;
        slh_adrs_set_layer(adrs, j);
        slh_adrs_set_tree(adrs, idx_tree);
        xmss_pk_from_sig(c, idx_leaf, sig + j * xmss_bytes(p), node, adrs, node);
    }
    return memcmp(node, pk_root, SLH_N) == 0;
}

/* ------------------------------------------------------------------ FORS */

/* Alg. 14 fors_skGen */
static void fors_skgen(slh_ctx *c, const uint8_t *adrs, uint32_t idx, uint8_t *sk) {
    uint8_t sk_adrs[SLH_ADRS_BYTES];
    memcpy(sk_adrs, adrs, SLH_ADRS_BYTES);
    slh_adrs_set_type_clear(sk_adrs, SLH_FORS_PRF);
    slh_adrs_set_keypair(sk_adrs, slh_adrs_get_keypair(adrs));
    slh_adrs_set_index(sk_adrs, idx);
    slh_PRF(c, sk_adrs, sk);
}

/* Alg. 15 fors_node */
void slh_fors_node(slh_ctx *c, uint32_t i, uint32_t z, const uint8_t *adrs_in, uint8_t *out) {
    uint8_t adrs[SLH_ADRS_BYTES];
    if (c->fors_hook && c->fors_hook(c, i, z, adrs_in, out)) return;
    memcpy(adrs, adrs_in, SLH_ADRS_BYTES);
    if (z == 0) {
        uint8_t sk[SLH_N];
        fors_skgen(c, adrs, i, sk);
        slh_adrs_set_height(adrs, 0);
        slh_adrs_set_index(adrs, i);
        slh_F(c, adrs, sk, out);
    } else {
        uint8_t lr[2 * SLH_N];
        slh_fors_node(c, 2 * i, z - 1, adrs, lr);
        slh_fors_node(c, 2 * i + 1, z - 1, adrs, lr + SLH_N);
        slh_adrs_set_height(adrs, z);
        slh_adrs_set_index(adrs, i);
        slh_H_in(c, adrs, lr, lr + SLH_N, out);
    }
}

/* Alg. 16 fors_sign */
static void fors_sign(slh_ctx *c, const uint8_t *md, const uint8_t *adrs, uint8_t *sig) {
    const slh_params *p = c->p;
    uint32_t idx[SLH_MAX_K];
    base_2b(md, p->a, p->k, idx);
    for (uint32_t i = 0; i < p->k; i++) {
        uint8_t *s = sig + i * (p->a + 1) * SLH_N;
        fors_skgen(c, adrs, (i << p->a) + idx[i], s);
        for (uint32_t j = 0; j < p->a; j++) {
            uint32_t sib = (idx[i] >> j) ^ 1u;
            slh_fors_node(c, (i << (p->a - j)) + sib, j, adrs, s + (j + 1) * SLH_N);
        }
    }
}

/* Alg. 17 fors_pkFromSig */
static void fors_pk_from_sig(slh_ctx *c, const uint8_t *sig, const uint8_t *md, const uint8_t *adrs_in, uint8_t *pk) {
    const slh_params *p = c->p;
    uint32_t idx[SLH_MAX_K];
    uint8_t roots[SLH_MAX_K * SLH_N], adrs[SLH_ADRS_BYTES], pk_adrs[SLH_ADRS_BYTES];
    memcpy(adrs, adrs_in, SLH_ADRS_BYTES);
    base_2b(md, p->a, p->k, idx);
    for (uint32_t i = 0; i < p->k; i++) {
        const uint8_t *sk = sig + i * (p->a + 1) * SLH_N;
        const uint8_t *auth = sk + SLH_N;
        uint8_t node[SLH_N];
        slh_adrs_set_height(adrs, 0);
        slh_adrs_set_index(adrs, (i << p->a) + idx[i]);
        slh_F(c, adrs, sk, node);
        for (uint32_t j = 0; j < p->a; j++) {
            slh_adrs_set_height(adrs, j + 1);
            uint32_t ti = slh_adrs_get_index(adrs);
            if (((idx[i] >> j) & 1u) == 0) {
                slh_adrs_set_index(adrs, ti / 2);
                slh_H_in(c, adrs, node, auth + j * SLH_N, node);
            } else {
                slh_adrs_set_index(adrs, (ti - 1) / 2);
                slh_H_in(c, adrs, auth + j * SLH_N, node, node);
            }
        }
        memcpy(roots + i * SLH_N, node, SLH_N);
    }
    memcpy(pk_adrs, adrs, SLH_ADRS_BYTES);
    slh_adrs_set_type_clear(pk_adrs, SLH_FORS_ROOTS);
    slh_adrs_set_keypair(pk_adrs, slh_adrs_get_keypair(adrs));
    slh_T(c, pk_adrs, roots, (size_t)p->k * SLH_N, pk);
}

/* ------------------------------------------------------------------ top level */

static void split_digest(const slh_params *p, const uint8_t *dg, uint64_t *idx_tree, uint32_t *idx_leaf) {
    uint32_t tb = p->h - p->hp;
    uint64_t t = to_int(dg + p->md_bytes, p->tree_bytes);
    uint64_t l = to_int(dg + p->md_bytes + p->tree_bytes, p->leaf_bytes);
    *idx_tree = (tb == 0) ? 0 : (t & ((tb >= 64) ? ~0ull : ((1ull << tb) - 1)));
    *idx_leaf = (uint32_t)(l & ((1ull << p->hp) - 1));
}

/* Alg. 18 slh_keygen_internal */
int slh_keygen_internal(slh_ctx *c, const uint8_t *sk_seed, const uint8_t *sk_prf, const uint8_t *pk_seed,
                        uint8_t *sk, uint8_t *pk) {
    const slh_params *p = c->p;
    uint8_t adrs[SLH_ADRS_BYTES], root[SLH_N];
    slh_ctx_seed(c, pk_seed, sk_seed);
    memset(adrs, 0, sizeof adrs);
    slh_adrs_set_layer(adrs, p->d - 1);
    slh_xmss_node(c, 0, p->hp, adrs, root);
    memcpy(sk, sk_seed, SLH_N);
    memcpy(sk + SLH_N, sk_prf, SLH_N);
    memcpy(sk + 2 * SLH_N, pk_seed, SLH_N);
    memcpy(sk + 3 * SLH_N, root, SLH_N);
    memcpy(pk, pk_seed, SLH_N);
    memcpy(pk + SLH_N, root, SLH_N);
    return 0;
}

/* Alg. 19 slh_sign_internal */
int slh_sign_internal(slh_ctx *c, const slh_msg *M, const uint8_t *sk, const uint8_t *addrnd, uint8_t *sig) {
    const slh_params *p = c->p;
    const uint8_t *sk_seed = sk, *sk_prf = sk + SLH_N, *pk_seed = sk + 2 * SLH_N, *pk_root = sk + 3 * SLH_N;
    uint8_t dg[SLH_MAX_M], adrs[SLH_ADRS_BYTES], pk_fors[SLH_N];
    uint64_t idx_tree;
    uint32_t idx_leaf;
    slh_ctx_seed(c, pk_seed, sk_seed);
    slh_PRF_msg(c, sk_prf, addrnd ? addrnd : pk_seed, M, sig);
    slh_H_msg(c, sig, pk_seed, pk_root, M, dg, p->m);
    split_digest(p, dg, &idx_tree, &idx_leaf);
    memset(adrs, 0, sizeof adrs);
    slh_adrs_set_tree(adrs, idx_tree);
    slh_adrs_set_type_clear(adrs, SLH_FORS_TREE);
    slh_adrs_set_keypair(adrs, idx_leaf);
    uint8_t *sig_fors = sig + SLH_N;
    fors_sign(c, dg, adrs, sig_fors);
    fors_pk_from_sig(c, sig_fors, dg, adrs, pk_fors);
    ht_sign(c, pk_fors, idx_tree, idx_leaf, sig_fors + p->k * (p->a + 1) * SLH_N);
    return 0;
}

/* Alg. 20 slh_verify_internal */
int slh_verify_internal(slh_ctx *c, const slh_msg *M, const uint8_t *sig, size_t siglen, const uint8_t *pk) {
    const slh_params *p = c->p;
    const uint8_t *pk_seed = pk, *pk_root = pk + SLH_N;
    uint8_t dg[SLH_MAX_M], adrs[SLH_ADRS_BYTES], pk_fors[SLH_N];
    uint64_t idx_tree;
    uint32_t idx_leaf;
    if (siglen != p->sig_bytes) return 0;
    slh_ctx_seed(c, pk_seed, NULL);
    slh_H_msg(c, sig, pk_seed, pk_root, M, dg, p->m);
    split_digest(p, dg, &idx_tree, &idx_leaf);
    memset(adrs, 0, sizeof adrs);
    slh_adrs_set_tree(adrs, idx_tree);
    slh_adrs_set_type_clear(adrs, SLH_FORS_TREE);
    slh_adrs_set_keypair(adrs, idx_leaf);
    const uint8_t *sig_fors = sig + SLH_N;
    fors_pk_from_sig(c, sig_fors, dg, adrs, pk_fors);
    return ht_verify(c, pk_fors, sig_fors + p->k * (p->a + 1) * SLH_N, idx_tree, idx_leaf, pk_root);
}

/* Alg. 22 / 24 — pure SLH-DSA */
static int build_mprime(slh_msg *Mp, uint8_t hdr[2], const uint8_t *msg, size_t mlen, const uint8_t *ctxstr,
                        size_t ctxlen) {
    if (ctxlen > 255) return -1;
    hdr[0] = 0;
    hdr[1] = (uint8_t)ctxlen;
    Mp->nseg = 3;
    Mp->seg[0] = hdr; Mp->len[0] = 2;
    Mp->seg[1] = ctxstr; Mp->len[1] = ctxlen;
    Mp->seg[2] = msg; Mp->len[2] = mlen;
    return 0;
}

int slh_sign(slh_ctx *c, const uint8_t *msg, size_t mlen, const uint8_t *ctxstr, size_t ctxlen, const uint8_t *sk,
             const uint8_t *addrnd, uint8_t *sig) {
    slh_msg Mp;
    uint8_t hdr[2];
    if (build_mprime(&Mp, hdr, msg, mlen, ctxstr, ctxlen)) return -1;
    return slh_sign_internal(c, &Mp, sk, addrnd, sig);
}

int slh_verify(slh_ctx *c, const uint8_t *msg, size_t mlen, const uint8_t *ctxstr, size_t ctxlen, const uint8_t *sig,
               size_t siglen, const uint8_t *pk) {
    slh_msg Mp;
    uint8_t hdr[2];
    if (build_mprime(&Mp, hdr, msg, mlen, ctxstr, ctxlen)) return 0;
    return slh_verify_internal(c, &Mp, sig, siglen, pk);
}
