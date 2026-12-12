/* Backend implementations of the slh_hash.h interface. */
#include "slh_hash.h"
#include <string.h>

/* ---- sw: portable SHA-256 ---- */
static void sw_init(slh_hash_ctx *c) { sha256_sw_init(&c->u.sw); }
static void sw_update(slh_hash_ctx *c, const uint8_t *in, size_t len) { sha256_sw_update(&c->u.sw, in, len); }
static void sw_final(slh_hash_ctx *c, uint8_t out[32]) { sha256_sw_final(&c->u.sw, out); }
static void sw_copy(slh_hash_ctx *d, const slh_hash_ctx *s) { d->u.sw = s->u.sw; }

const slh_hash_backend slh_hash_sw = {"sw", sw_init, sw_update, sw_final, sw_copy, NULL, NULL, NULL};

static void sw_one_block(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    uint32_t st[8];
    memcpy(st, seeded->u.sw.state, sizeof st);
    sha256_sw_compress(st, blk);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(st[i] >> 24);
        out[4 * i + 1] = (uint8_t)(st[i] >> 16);
        out[4 * i + 2] = (uint8_t)(st[i] >> 8);
        out[4 * i + 3] = (uint8_t)st[i];
    }
}
const slh_hash_backend slh_hash_sw1b = {"sw-1b", sw_init, sw_update, sw_final, sw_copy, sw_one_block, NULL, NULL};
#ifdef SLH_LL_DECOMP
/* Diagnostic: sw-1b through the chain-continuation code path (the continuation is a full one-block call). */
const slh_hash_backend slh_hash_sw1bc = {"sw-1b-c", sw_init, sw_update, sw_final, sw_copy, sw_one_block,
                                         sw_one_block, NULL};
#endif

#if !defined(SLH_HAVE_HWDIRECT)
static _Thread_local uint8_t s_retained[64];
static void swc_compress_retained(const slh_hash_ctx *seeded, uint8_t out[32]) {
    uint32_t st[8];
    memcpy(st, seeded->u.sw.state, sizeof st);
    sha256_sw_compress(st, s_retained);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(st[i] >> 24);
        out[4 * i + 1] = (uint8_t)(st[i] >> 16);
        out[4 * i + 2] = (uint8_t)(st[i] >> 8);
        out[4 * i + 3] = (uint8_t)st[i];
    }
}
static void swc_one_block(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    memcpy(s_retained, blk, 64);
    swc_compress_retained(seeded, out);
}
static void swc_one_block_cont(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    memcpy(s_retained + 16, blk + 16, 24); /* words 4..9 only */
    swc_compress_retained(seeded, out);
}
const slh_hash_backend slh_hash_sw1bcont = {"sw-1b-cont", sw_init, sw_update, sw_final, sw_copy,
                                            swc_one_block, swc_one_block_cont, NULL};

static void swch_chain(const slh_hash_ctx *seeded, const uint8_t blk[64], uint32_t first, uint32_t steps,
                       uint8_t out[16]) {
    uint32_t b[16], x[4];
    memcpy(b, blk, 64);
    for (uint32_t k = 0; k < steps; k++) {
        uint32_t st[8];
        if (k) slh_chain_words(b + 5, first + k, x);
        memcpy(st, seeded->u.sw.state, sizeof st);
        sha256_sw_compress(st, (const uint8_t *)b);
        for (int i = 0; i < 4; i++) x[i] = __builtin_bswap32(st[i]); /* digest bytes as little-endian words */
    }
    memcpy(out, x, 16);
}
const slh_hash_backend slh_hash_sw1bchain = {"sw-1b-chain", sw_init, sw_update, sw_final, sw_copy,
                                             sw_one_block, NULL, swch_chain};
#endif

/* ---- mbedtls: on the ESP32-C3 this is the hardware SHA (CONFIG_MBEDTLS_HARDWARE_SHA=y in the Arduino core) ---- */
#ifdef SLH_HAVE_MBEDTLS
static void mb_init(slh_hash_ctx *c) {
    mbedtls_sha256_init(&c->u.mb);
    (void)mbedtls_sha256_starts(&c->u.mb, 0);
}
static void mb_update(slh_hash_ctx *c, const uint8_t *in, size_t len) {
    (void)mbedtls_sha256_update(&c->u.mb, in, len);
}
static void mb_final(slh_hash_ctx *c, uint8_t out[32]) {
    (void)mbedtls_sha256_finish(&c->u.mb, out);
    mbedtls_sha256_free(&c->u.mb);
}
static void mb_copy(slh_hash_ctx *d, const slh_hash_ctx *s) {
    mbedtls_sha256_init(&d->u.mb);
    mbedtls_sha256_clone(&d->u.mb, &s->u.mb);
}

const slh_hash_backend slh_hash_mbedtls = {"hw-mbedtls", mb_init, mb_update, mb_final, mb_copy, NULL, NULL, NULL};
#endif

/* ---- hwdirect: the ESP32 hardware SHA without mbedtls, peripheral held for the whole operation ---- */
#ifdef SLH_HAVE_HWDIRECT
void slh_hash_hwdirect_begin(void) {
    esp_sha_acquire_hardware();
    esp_sha_set_mode(SHA2_256);
}
void slh_hash_hwdirect_end(void) { esp_sha_release_hardware(); }

static void hwd_block(slh_hwd_ctx *c, const uint8_t *blk) {
    if (c->started) esp_sha_write_digest_state(SHA2_256, c->state);
    esp_sha_block(SHA2_256, blk, !c->started);
    esp_sha_read_digest_state(SHA2_256, c->state);
    c->started = 1;
}
static void hwd_init(slh_hash_ctx *h) {
    h->u.hwd.total = 0;
    h->u.hwd.buflen = 0;
    h->u.hwd.started = 0;
}
/* update/final shared by hw-direct (ESP-IDF esp_sha_* calls) and the hw-ll backends (inline register helpers);
 * the block function is a constant at each use, so it is called directly. */
typedef void (*hwx_block_fn)(slh_hwd_ctx *c, const uint8_t *blk);
static inline __attribute__((always_inline)) void hwx_update(slh_hash_ctx *h, const uint8_t *in, size_t len,
                                                             hwx_block_fn block) {
    slh_hwd_ctx *c = &h->u.hwd;
    c->total += len;
    if (c->buflen) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, in, take);
        c->buflen += (uint32_t)take;
        in += take;
        len -= take;
        if (c->buflen < 64) return;
        block(c, c->buf);
        c->buflen = 0;
    }
    while (len >= 64) {
        block(c, in);
        in += 64;
        len -= 64;
    }
    if (len) {
        memcpy(c->buf, in, len);
        c->buflen = (uint32_t)len;
    }
}
static inline __attribute__((always_inline)) void hwx_final(slh_hash_ctx *h, uint8_t out[32], hwx_block_fn block) {
    slh_hwd_ctx *c = &h->u.hwd;
    uint64_t bits = c->total * 8;
    uint32_t n = c->buflen;
    c->buf[n++] = 0x80;
    if (n > 56) {
        memset(c->buf + n, 0, 64 - n);
        block(c, c->buf);
        n = 0;
    }
    memset(c->buf + n, 0, 56 - n);
    for (int i = 0; i < 8; i++) c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    block(c, c->buf);
    memcpy(out, c->state, 32); /* after the padding block the hardware state is the digest (big-endian bytes) */
}
static void hwd_update(slh_hash_ctx *h, const uint8_t *in, size_t len) { hwx_update(h, in, len, hwd_block); }
static void hwd_final(slh_hash_ctx *h, uint8_t out[32]) { hwx_final(h, out, hwd_block); }

/* The same block on the inline register helpers (hal/sha_ll.h): the first block of a hash starts from the
 * hardware's initial value, later ones continue from the saved state. With this, a verification on a hw-ll backend
 * makes no esp_sha_* call: the ESP-IDF driver is used only by slh_hash_hwdirect_begin/end (lock and peripheral
 * clock around the whole verification). */
static void hwll_block(slh_hwd_ctx *c, const uint8_t *blk) {
    if (c->started) sha_ll_write_digest(SHA2_256, c->state, 8);
    sha_ll_fill_text_block(blk, 16);
    if (c->started) sha_ll_continue_block(SHA2_256);
    else sha_ll_start_block(SHA2_256);
    while (sha_ll_busy()) {
    }
    sha_ll_read_digest(SHA2_256, c->state, 8);
    c->started = 1;
}
static void hwll_update(slh_hash_ctx *h, const uint8_t *in, size_t len) { hwx_update(h, in, len, hwll_block); }
static void hwll_final(slh_hash_ctx *h, uint8_t out[32]) { hwx_final(h, out, hwll_block); }
static void hwd_copy(slh_hash_ctx *d, const slh_hash_ctx *s) { d->u.hwd = s->u.hwd; }

const slh_hash_backend slh_hash_hwdirect = {"hw-direct", hwd_init, hwd_update, hwd_final, hwd_copy, NULL, NULL, NULL};

/* One block from the seeded state: write the state, compress, read the state (= the digest after a padded block). */
static void hwd_one_block(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    esp_sha_write_digest_state(SHA2_256, (void *)seeded->u.hwd.state);
    esp_sha_block(SHA2_256, blk, false);
    esp_sha_read_digest_state(SHA2_256, out);
}
const slh_hash_backend slh_hash_hwdirect1b = {"hw-direct-1b", hwd_init, hwd_update, hwd_final, hwd_copy,
                                              hwd_one_block, NULL, NULL};

/* One block through the inline register helpers: write the 8 state words, the 16 block words, continue,
 * wait until idle, read the 8 state words (= the digest after a padded block). Buffers are word-aligned. */
static void hwll_one_block(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    sha_ll_write_digest(SHA2_256, (void *)seeded->u.hwd.state, 8);
    sha_ll_fill_text_block(blk, 16);
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) {
    }
    sha_ll_read_digest(SHA2_256, out, 8);
}
const slh_hash_backend slh_hash_hwll1b = {"hw-ll-1b", hwd_init, hwll_update, hwll_final, hwd_copy, hwll_one_block,
                                          NULL, NULL};

#ifdef SLH_HW_CROSSCHECK
uint32_t slh_hw_xcheck_n, slh_hw_xcheck_bad;
static void hwll2_xcheck(const slh_hash_ctx *seeded, const uint8_t blk[64], const uint8_t out[32]) {
    uint32_t st[8];
    uint8_t ref[16];
    const uint8_t *s = seeded->u.hwd.state; /* hardware format = digest byte order */
    for (int i = 0; i < 8; i++)
        st[i] = ((uint32_t)s[4 * i] << 24) | ((uint32_t)s[4 * i + 1] << 16) | ((uint32_t)s[4 * i + 2] << 8) | s[4 * i + 3];
    sha256_sw_compress(st, blk);
    for (int i = 0; i < 4; i++) {
        ref[4 * i] = (uint8_t)(st[i] >> 24);
        ref[4 * i + 1] = (uint8_t)(st[i] >> 16);
        ref[4 * i + 2] = (uint8_t)(st[i] >> 8);
        ref[4 * i + 3] = (uint8_t)st[i];
    }
    slh_hw_xcheck_n++;
    if (memcmp(ref, out, 16) != 0) slh_hw_xcheck_bad++;
}
#define HWLL2_XCHECK(s, b, o) hwll2_xcheck(s, b, o)
#else
#define HWLL2_XCHECK(s, b, o) ((void)0)
#endif

/* Full block written; only the 4 state words of a 16-byte output are read. */
static void hwll2_one_block(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    sha_ll_write_digest(SHA2_256, (void *)seeded->u.hwd.state, 8);
    sha_ll_fill_text_block(blk, 16);
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) {
    }
    sha_ll_read_digest(SHA2_256, out, 4);
    HWLL2_XCHECK(seeded, blk, out);
}
/* Next step of a chain: the engine still holds the previous block; write words 4..9 only. */
static void hwll2_one_block_cont(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    const uint32_t *w = (const uint32_t *)blk;
    sha_ll_write_digest(SHA2_256, (void *)seeded->u.hwd.state, 8);
    for (int i = 4; i < 10; i++) REG_WRITE(SHA_TEXT_BASE + 4 * i, w[i]);
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) {
    }
    sha_ll_read_digest(SHA2_256, out, 4);
    HWLL2_XCHECK(seeded, blk, out);
}
const slh_hash_backend slh_hash_hwll2 = {"hw-ll-2", hwd_init, hwll_update, hwll_final, hwd_copy, hwll2_one_block,
                                         hwll2_one_block_cont, NULL};

/* A whole chain on the registers: the first step writes the full block, later steps only words 5..9. */
static void hwll3_chain(const slh_hash_ctx *seeded, const uint8_t blk[64], uint32_t first, uint32_t steps,
                        uint8_t out[16]) {
    uint32_t x[4] __attribute__((aligned(4)));
#ifdef SLH_HW_CROSSCHECK
    uint32_t b[16];
    memcpy(b, blk, 64);
#endif
    sha_ll_write_digest(SHA2_256, (void *)seeded->u.hwd.state, 8);
    sha_ll_fill_text_block(blk, 16);
    sha_ll_continue_block(SHA2_256);
    while (sha_ll_busy()) {
    }
    sha_ll_read_digest(SHA2_256, x, 4);
    HWLL2_XCHECK(seeded, (const uint8_t *)b, (const uint8_t *)x);
    for (uint32_t k = 1; k < steps; k++) {
        uint32_t w[5];
        slh_chain_words(w, first + k, x);
        sha_ll_write_digest(SHA2_256, (void *)seeded->u.hwd.state, 8);
        for (int i = 0; i < 5; i++) REG_WRITE(SHA_TEXT_BASE + 4 * (5 + i), w[i]);
        sha_ll_continue_block(SHA2_256);
        while (sha_ll_busy()) {
        }
        sha_ll_read_digest(SHA2_256, x, 4);
#ifdef SLH_HW_CROSSCHECK
        memcpy(b + 5, w, sizeof w);
#endif
        HWLL2_XCHECK(seeded, (const uint8_t *)b, (const uint8_t *)x);
    }
    memcpy(out, x, 16);
}
const slh_hash_backend slh_hash_hwll3 = {"hw-ll-3", hwd_init, hwll_update, hwll_final, hwd_copy, hwll2_one_block,
                                         hwll2_one_block_cont, hwll3_chain};

#ifdef SLH_LL_DECOMP
/* Diagnostic steps between hw-ll-1b and hw-ll-2 (only in a -DSLH_LL_DECOMP build):
 * hw-ll-r4: only the 4-word read; hw-ll-c16: plus the chain-continuation code path in slh_dsa.c, but the
 * continuation still writes all 16 block words. hw-ll-2 then differs from hw-ll-c16 only by the skipped writes. */
const slh_hash_backend slh_hash_hwllr4 = {"hw-ll-r4", hwd_init, hwll_update, hwll_final, hwd_copy, hwll2_one_block,
                                          NULL, NULL};
const slh_hash_backend slh_hash_hwllc16 = {"hw-ll-c16", hwd_init, hwll_update, hwll_final, hwd_copy,
                                           hwll2_one_block, hwll2_one_block, NULL};
#endif
#endif

/* ---- CommonCrypto (macOS) ---- */
#ifdef SLH_HAVE_COMMONCRYPTO
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static void cc_init(slh_hash_ctx *c) { CC_SHA256_Init(&c->u.cc); }
static void cc_update(slh_hash_ctx *c, const uint8_t *in, size_t len) {
    while (len > 0x40000000u) {
        CC_SHA256_Update(&c->u.cc, in, 0x40000000u);
        in += 0x40000000u;
        len -= 0x40000000u;
    }
    CC_SHA256_Update(&c->u.cc, in, (CC_LONG)len);
}
static void cc_final(slh_hash_ctx *c, uint8_t out[32]) { CC_SHA256_Final(out, &c->u.cc); }
static void cc_copy(slh_hash_ctx *d, const slh_hash_ctx *s) { d->u.cc = s->u.cc; }
#pragma clang diagnostic pop

const slh_hash_backend slh_hash_cc = {"commoncrypto", cc_init, cc_update, cc_final, cc_copy, NULL, NULL, NULL};
#endif
