/* Portable software SHA-256 (FIPS 180-4) with no dependencies.
 * Used as the "sw" backend on the Mac and on the ESP32-C3. */
#ifndef SHA256_SW_H
#define SHA256_SW_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t state[8];
    uint64_t total;      /* bytes processed (including the buffer) */
    uint8_t buf[64];
    uint32_t buflen;
} sha256_sw_ctx;

void sha256_sw_init(sha256_sw_ctx *c);
void sha256_sw_update(sha256_sw_ctx *c, const uint8_t *in, size_t len);
void sha256_sw_final(sha256_sw_ctx *c, uint8_t out[32]);
void sha256_sw_compress(uint32_t state[8], const uint8_t block[64]);

#ifdef __cplusplus
}
#endif

#endif
