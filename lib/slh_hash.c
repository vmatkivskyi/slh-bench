/* Backend implementations of the slh_hash.h interface. */
#include "slh_hash.h"
#include <string.h>

/* ---- sw: portable SHA-256 ---- */
static void sw_init(slh_hash_ctx *c) { sha256_sw_init(&c->u.sw); }
static void sw_update(slh_hash_ctx *c, const uint8_t *in, size_t len) { sha256_sw_update(&c->u.sw, in, len); }
static void sw_final(slh_hash_ctx *c, uint8_t out[32]) { sha256_sw_final(&c->u.sw, out); }
static void sw_copy(slh_hash_ctx *d, const slh_hash_ctx *s) { d->u.sw = s->u.sw; }

const slh_hash_backend slh_hash_sw = {"sw", sw_init, sw_update, sw_final, sw_copy, NULL};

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
const slh_hash_backend slh_hash_sw1b = {"sw-1b", sw_init, sw_update, sw_final, sw_copy, sw_one_block};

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

const slh_hash_backend slh_hash_mbedtls = {"hw-mbedtls", mb_init, mb_update, mb_final, mb_copy, NULL};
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
static void hwd_update(slh_hash_ctx *h, const uint8_t *in, size_t len) {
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
        hwd_block(c, c->buf);
        c->buflen = 0;
    }
    while (len >= 64) {
        hwd_block(c, in);
        in += 64;
        len -= 64;
    }
    if (len) {
        memcpy(c->buf, in, len);
        c->buflen = (uint32_t)len;
    }
}
static void hwd_final(slh_hash_ctx *h, uint8_t out[32]) {
    slh_hwd_ctx *c = &h->u.hwd;
    uint64_t bits = c->total * 8;
    uint32_t n = c->buflen;
    c->buf[n++] = 0x80;
    if (n > 56) {
        memset(c->buf + n, 0, 64 - n);
        hwd_block(c, c->buf);
        n = 0;
    }
    memset(c->buf + n, 0, 56 - n);
    for (int i = 0; i < 8; i++) c->buf[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
    hwd_block(c, c->buf);
    memcpy(out, c->state, 32); /* after the padding block the hardware state is the digest (big-endian bytes) */
}
static void hwd_copy(slh_hash_ctx *d, const slh_hash_ctx *s) { d->u.hwd = s->u.hwd; }

const slh_hash_backend slh_hash_hwdirect = {"hw-direct", hwd_init, hwd_update, hwd_final, hwd_copy, NULL};

/* One block from the seeded state: write the state, compress, read the state (= the digest after a padded block). */
static void hwd_one_block(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]) {
    esp_sha_write_digest_state(SHA2_256, (void *)seeded->u.hwd.state);
    esp_sha_block(SHA2_256, blk, false);
    esp_sha_read_digest_state(SHA2_256, out);
}
const slh_hash_backend slh_hash_hwdirect1b = {"hw-direct-1b", hwd_init, hwd_update, hwd_final, hwd_copy,
                                              hwd_one_block};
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

const slh_hash_backend slh_hash_cc = {"commoncrypto", cc_init, cc_update, cc_final, cc_copy, NULL};
#endif
