/* Minimal portable SLH-DSA (FIPS 205), the SHA2 instantiation of category 1 only (n = 16,
 * FIPS 205 §11.2.1: SHA-256, compressed ADRS (22 bytes), PK.seed padded to a 64-byte block).
 * Parameters are given at run time as the tuple (n, h, d, h', a, k, lg_w, m); len1/len2
 * are derived from lg_w, so the same code covers both FIPS 205 (lg_w = 4) and the
 * SP 800-230 ipd sets with lg_w = 2 (for example SLH-DSA-SHA2-128-24).
 *
 * Not constant-time and not hardened against side channels: this code is for cross-checking and
 * benchmarking signature verification, not a library for signing in production. */
#ifndef SLH_DSA_H
#define SLH_DSA_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "slh_hash.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SLH_N 16
#define SLH_ADRS_BYTES 22 /* compressed ADRSc */
#define SLH_MAX_LEN 68    /* WOTS+ chains at n = 16, lg_w = 2 */
#define SLH_MAX_K 35
#define SLH_MAX_A 24
#define SLH_MAX_M 64

typedef struct {
    const char *name;
    /* input tuple */
    uint32_t n, h, d, hp, a, k, lgw, m;
    /* derived */
    uint32_t w, len1, len2, len;
    uint32_t md_bytes, tree_bytes, leaf_bytes;
    uint32_t sig_bytes, pk_bytes, sk_bytes;
} slh_params;

/* Fills in the derived fields and checks consistency. Returns 0 on success. */
int slh_params_init(slh_params *p, const char *name, uint32_t n, uint32_t h, uint32_t d,
                    uint32_t hp, uint32_t a, uint32_t k, uint32_t lgw, uint32_t m);
/* "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128-24" (also the short forms "128s"...). */
const slh_params *slh_params_get(const char *name);

typedef struct {
    uint64_t f, h, t, prf, hmsg, prfmsg; /* calls to the SLH-DSA hash functions */
    uint64_t sha_calls;                  /* complete SHA-256 computations (including HMAC/MGF1) */
    uint64_t blocks;                     /* SHA-256 compressions actually performed */
    uint64_t ob, ob_cont;                /* one-block calls and chain continuations (counted only with -DSLH_LL_DECOMP) */
} slh_stats;

typedef struct slh_ctx slh_ctx;
/* Optional hook to speed up large trees (on the Mac: threads and a cache).
 * Returns 1 if it computed the node, 0 to fall back to the plain algorithm. */
typedef int (*slh_node_hook)(slh_ctx *c, uint32_t i, uint32_t z, const uint8_t adrs[SLH_ADRS_BYTES],
                             uint8_t out[SLH_N]);

struct slh_ctx {
    const slh_params *p;
    const slh_hash_backend *hb;
    uint8_t pk_seed[SLH_N];
    uint8_t sk_seed[SLH_N];
    slh_hash_ctx seeded; /* SHA-256 state after PK.seed || toByte(0, 64 - n) */
    slh_stats st;
    slh_node_hook xmss_hook;
    slh_node_hook fors_hook;
    void *user;
};

/* A message as up to four fragments (M' = 0x00 || |ctx| || ctx || M without copying). */
typedef struct {
    const uint8_t *seg[4];
    size_t len[4];
    int nseg;
} slh_msg;

void slh_ctx_setup(slh_ctx *c, const slh_params *p, const slh_hash_backend *hb);

/* FIPS 205 Alg. 18/19/20 (internal). sk = SK.seed||SK.prf||PK.seed||PK.root, pk = PK.seed||PK.root.
 * addrnd == NULL selects the deterministic variant (opt_rand = PK.seed). */
int slh_keygen_internal(slh_ctx *c, const uint8_t *sk_seed, const uint8_t *sk_prf, const uint8_t *pk_seed,
                        uint8_t *sk, uint8_t *pk);
int slh_sign_internal(slh_ctx *c, const slh_msg *M, const uint8_t *sk, const uint8_t *addrnd, uint8_t *sig);
/* 1: the signature is valid, 0: it is not. */
int slh_verify_internal(slh_ctx *c, const slh_msg *M, const uint8_t *sig, size_t siglen, const uint8_t *pk);

/* FIPS 205 Alg. 22/24, pure SLH-DSA, M' = 0x00 || |ctx| || ctx || M. ctxlen <= 255. */
int slh_sign(slh_ctx *c, const uint8_t *msg, size_t mlen, const uint8_t *ctxstr, size_t ctxlen, const uint8_t *sk,
             const uint8_t *addrnd, uint8_t *sig);
int slh_verify(slh_ctx *c, const uint8_t *msg, size_t mlen, const uint8_t *ctxstr, size_t ctxlen, const uint8_t *sig,
               size_t siglen, const uint8_t *pk);

/* ---- internal primitives, exposed for the Mac accelerator ---- */
enum { SLH_WOTS_HASH = 0, SLH_WOTS_PK = 1, SLH_TREE = 2, SLH_FORS_TREE = 3, SLH_FORS_ROOTS = 4,
       SLH_WOTS_PRF = 5, SLH_FORS_PRF = 6 };

/* ADRSc: [0] layer | [1..8] tree (8 bytes BE) | [9] type | [10..13] keypair |
 *        [14..17] chain / tree height | [18..21] hash / tree index */
static inline void slh_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline uint32_t slh_get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline void slh_adrs_set_layer(uint8_t *a, uint32_t l) { a[0] = (uint8_t)l; }
static inline void slh_adrs_set_tree(uint8_t *a, uint64_t t) {
    for (int i = 0; i < 8; i++) a[1 + i] = (uint8_t)(t >> (56 - 8 * i));
}
static inline void slh_adrs_set_type_clear(uint8_t *a, uint32_t type) {
    a[9] = (uint8_t)type;
    memset(a + 10, 0, 12);
}
static inline void slh_adrs_set_keypair(uint8_t *a, uint32_t kp) { slh_put32(a + 10, kp); }
static inline uint32_t slh_adrs_get_keypair(const uint8_t *a) { return slh_get32(a + 10); }
static inline void slh_adrs_set_chain(uint8_t *a, uint32_t v) { slh_put32(a + 14, v); }
static inline void slh_adrs_set_height(uint8_t *a, uint32_t v) { slh_put32(a + 14, v); }
static inline void slh_adrs_set_hash(uint8_t *a, uint32_t v) { slh_put32(a + 18, v); }
static inline void slh_adrs_set_index(uint8_t *a, uint32_t v) { slh_put32(a + 18, v); }
static inline uint32_t slh_adrs_get_index(const uint8_t *a) { return slh_get32(a + 18); }

/* Sets PK.seed / SK.seed and precomputes the SHA-256 state after the first block. sk_seed may be NULL. */
void slh_ctx_seed(slh_ctx *c, const uint8_t *pk_seed, const uint8_t *sk_seed);
void slh_H(slh_ctx *c, const uint8_t *adrs, const uint8_t *l, const uint8_t *r, uint8_t *out);
void slh_xmss_node(slh_ctx *c, uint32_t i, uint32_t z, const uint8_t *adrs, uint8_t *out);
void slh_fors_node(slh_ctx *c, uint32_t i, uint32_t z, const uint8_t *adrs, uint8_t *out);
void slh_stats_add(slh_stats *dst, const slh_stats *src);

#ifdef __cplusplus
}
#endif

#endif
