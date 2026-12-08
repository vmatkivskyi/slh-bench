/* SHA-256 hash backend interface for SLH-DSA.
 * One small vtable: init / update / final / copy. Backends:
 *   slh_hash_sw      — portable software SHA-256 (sha256_sw.c), available everywhere;
 *   slh_hash_mbedtls — mbedtls (on the ESP32-C3: the hardware SHA through ESP-IDF), ESP32 only;
 *   slh_hash_cc      — CommonCrypto, macOS only (an independent cross-check of the software implementation);
 *   slh_hash_sw1b / slh_hash_hwdirect1b — the same with the one-block path for F and H (see one_block below);
 *   slh_hash_hwdirect — the ESP32 hardware SHA driven directly (esp_sha_block); the peripheral is acquired ONCE
 *                       for the whole operation: the caller wraps it in slh_hash_hwdirect_begin() / _end().
 *                       Buffering and padding are done in software, compression in hardware; the state is
 *                       carried between calls by writing and reading the state registers.
 * The backend is chosen at run time (a pointer in slh_ctx), so one firmware image
 * measures both hw and sw. */
#ifndef SLH_HASH_H
#define SLH_HASH_H

#include <stddef.h>
#include <stdint.h>
#include "sha256_sw.h"

#if (defined(ESP_PLATFORM) || defined(ARDUINO_ARCH_ESP32)) && !defined(SLH_NO_MBEDTLS)
#define SLH_HAVE_MBEDTLS 1
#include "mbedtls/sha256.h"
#include "sha/sha_core.h"
#define SLH_HAVE_HWDIRECT 1
#endif

#if defined(__APPLE__) && !defined(SLH_NO_COMMONCRYPTO)
#define SLH_HAVE_COMMONCRYPTO 1
#include <CommonCrypto/CommonDigest.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifdef SLH_HAVE_HWDIRECT
typedef struct {
    uint8_t state[32];   /* intermediate state in the hardware's format (after the last block: the digest itself) */
    uint64_t total;      /* bytes absorbed */
    uint8_t buf[64];
    uint32_t buflen;
    uint32_t started;    /* 0: no block yet, so the first block starts from the hardware IV */
} slh_hwd_ctx;
#endif

typedef struct slh_hash_ctx {
    union {
        sha256_sw_ctx sw;
#ifdef SLH_HAVE_MBEDTLS
        mbedtls_sha256_context mb;
#endif
#ifdef SLH_HAVE_HWDIRECT
        slh_hwd_ctx hwd;
#endif
#ifdef SLH_HAVE_COMMONCRYPTO
        CC_SHA256_CTX cc;
#endif
    } u;
    uint64_t len; /* bytes absorbed; kept by the wrapper in slh_dsa.c to count blocks */
} slh_hash_ctx;

typedef struct slh_hash_backend {
    const char *name;
    void (*init)(slh_hash_ctx *c);
    void (*update)(slh_hash_ctx *c, const uint8_t *in, size_t len);
    void (*final)(slh_hash_ctx *c, uint8_t out[32]);
    void (*copy)(slh_hash_ctx *dst, const slh_hash_ctx *src);
    /* Optional (NULL if absent): compress ONE complete, already padded 64-byte block starting from the state of
     * `seeded`, which must have absorbed exactly one full block and nothing else; write the 32-byte digest.
     * slh_dsa.c uses it for F and H, whose ADRSc || input || padding fits one block after the PK.seed block. */
    void (*one_block)(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]);
} slh_hash_backend;

extern const slh_hash_backend slh_hash_sw;
extern const slh_hash_backend slh_hash_sw1b;
#ifdef SLH_HAVE_MBEDTLS
extern const slh_hash_backend slh_hash_mbedtls;
#endif
#ifdef SLH_HAVE_COMMONCRYPTO
extern const slh_hash_backend slh_hash_cc;
#endif
#ifdef SLH_HAVE_HWDIRECT
extern const slh_hash_backend slh_hash_hwdirect;
extern const slh_hash_backend slh_hash_hwdirect1b;
/* Acquire the hardware SHA (and the crypto DMA) and select SHA-256 mode; _end releases it.
 * In between, no other code may use the hardware SHA (mbedtls included). */
void slh_hash_hwdirect_begin(void);
void slh_hash_hwdirect_end(void);
#endif

#ifdef __cplusplus
}
#endif

#endif
