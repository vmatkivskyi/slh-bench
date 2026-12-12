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
#include "hal/sha_ll.h"
#if !defined(SHA_TEXT_BASE) && defined(SHA_M_MEM)
/* ESP32-C6 and later call the message registers SHA_M_MEM (same offset 0x80 from the SHA base as on the C3). */
#define SHA_TEXT_BASE SHA_M_MEM
#endif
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
     * `seeded`, which must have absorbed exactly one full block and nothing else; write at least the first 16
     * bytes of the digest to `out` (the only bytes slh_dsa.c reads; a backend may leave the rest unwritten).
     * slh_dsa.c uses it for F, H and PRF, whose ADRSc || input || padding fits one block after PK.seed. */
    void (*one_block)(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]);
    /* Optional (NULL if absent): the same, for the next step of a WOTS+ chain. The previous call of this
     * operation was one_block or one_block_cont of the same chain, with no other hashing in between, and `blk`
     * differs from that block only in words 4..9 (bytes 16..39: hash address, input, start of padding). A
     * backend whose engine keeps the block may write only those words. Called only from chain() in slh_dsa.c. */
    void (*one_block_cont)(const slh_hash_ctx *seeded, const uint8_t blk[64], uint8_t out[32]);
    /* Optional (NULL if absent; only with one_block): a whole WOTS+ chain of `steps` >= 1 applications of F.
     * `blk` is the complete one-block input of the first step (hash address `first`, input in bytes 22..37);
     * each later step takes the previous step's 16-byte output as input and hash address first + k. Writes the
     * last output to `out`. Hash addresses stay below 2^16 (w <= 16), so only bytes 20..21 of the block change,
     * and words 5..9 of step k are slh_chain_words(first + k, previous output). Called only from chain(). */
    void (*chain)(const slh_hash_ctx *seeded, const uint8_t blk[64], uint32_t first, uint32_t steps,
                  uint8_t out[16]);
} slh_hash_backend;

/* Words 5..9 (bytes 20..39) of a chain step's block, as little-endian words, from the hash address j (< 2^16) and
 * the 16-byte input given as 4 little-endian words: bytes 20..21 = j (big-endian), 22..37 = input, 38 = 0x80,
 * 39 = 0. The input starts 2 bytes into word 5, hence the 16-bit shifts. Little-endian targets only (the ESP32
 * family and the Mac); slh_dsa.c checks the byte order at run time before using a chain op. */
static inline void slh_chain_words(uint32_t w[5], uint32_t j, const uint32_t x[4]) {
    uint32_t a = ((j >> 8) & 0xffu) | ((j & 0xffu) << 8);
    w[0] = a | (x[0] << 16);
    w[1] = (x[0] >> 16) | (x[1] << 16);
    w[2] = (x[1] >> 16) | (x[2] << 16);
    w[3] = (x[2] >> 16) | (x[3] << 16);
    w[4] = (x[3] >> 16) | (0x80u << 16);
}

extern const slh_hash_backend slh_hash_sw;
extern const slh_hash_backend slh_hash_sw1b;
#ifdef SLH_LL_DECOMP
extern const slh_hash_backend slh_hash_sw1bc;
#endif
#if !defined(SLH_HAVE_HWDIRECT)
/* Test backend (host only): emulates an engine that keeps the block between calls, so one_block_cont copies
 * only words 4..9 into a per-thread retained block. Validates the chain() contract against ACVP on the host. */
extern const slh_hash_backend slh_hash_sw1bcont;
/* Test backend (host only): the portable compression through the chain op (slh_chain_words), so that the
 * chain() contract and the word arithmetic are validated against ACVP on the host before hw-ll-3 uses them. */
extern const slh_hash_backend slh_hash_sw1bchain;
#endif
#ifdef SLH_HAVE_MBEDTLS
extern const slh_hash_backend slh_hash_mbedtls;
#endif
#ifdef SLH_HAVE_COMMONCRYPTO
extern const slh_hash_backend slh_hash_cc;
#endif
#ifdef SLH_HAVE_HWDIRECT
extern const slh_hash_backend slh_hash_hwdirect;
extern const slh_hash_backend slh_hash_hwdirect1b;
/* As hw-direct-1b, but the one-block path drives the SHA registers through the inline hal/sha_ll.h helpers
 * (no function calls, no all-zero state check) instead of esp_sha_write_digest_state / esp_sha_block /
 * esp_sha_read_digest_state. Same locking: wrap the operation in slh_hash_hwdirect_begin() / _end(). */
extern const slh_hash_backend slh_hash_hwll1b;
/* hw-ll-1b plus one_block_cont (only words 4..9 of the block are written in a chain) and reads of only the 4
 * state words a 16-byte output needs. Relies on SHA_M_n_REG keeping their content after a compression: an
 * experimentally checked property of ESP32-C3 rev 4 (the TRM describes them as R/W storage). */
extern const slh_hash_backend slh_hash_hwll2;
/* hw-ll-2 plus the chain op: a whole WOTS+ chain stays in one loop on the registers; per step only the 8 state
 * words and words 5..9 are written (computed from the previous output with slh_chain_words, no block rebuilt in
 * memory) and 4 state words read. Same reliance on SHA_M_n_REG keeping their content as hw-ll-2. */
extern const slh_hash_backend slh_hash_hwll3;
#ifdef SLH_LL_DECOMP
extern const slh_hash_backend slh_hash_hwllr4, slh_hash_hwllc16;
#endif
#ifdef SLH_HW_CROSSCHECK
/* Cross-check build: every hardware one-block result of hw-ll-2 is compared with the portable compression. */
extern uint32_t slh_hw_xcheck_n, slh_hw_xcheck_bad;
#endif
/* Acquire the hardware SHA (and the crypto DMA) and select SHA-256 mode; _end releases it.
 * In between, no other code may use the hardware SHA (mbedtls included). */
void slh_hash_hwdirect_begin(void);
void slh_hash_hwdirect_end(void);
#endif

#ifdef __cplusplus
}
#endif

#endif
