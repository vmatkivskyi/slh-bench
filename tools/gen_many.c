/* Generate ~100 valid SLH-DSA-SHA2-128s signatures with varying keys and message lengths,
 * emitting lines "int <pkHex> - <msgHex> <sigHex> 1" for the Lean compiled verifier.
 * Covers the SHA-256 padding-boundary message lengths (0,1,55,56,64) plus larger ones.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "../lib/slh_dsa.c"
#include "../lib/slh_hash.h"

static void emith(const uint8_t *b, int n) { for (int i = 0; i < n; i++) printf("%02x", b[i]); }

int main(void) {
    slh_ctx c;
    const slh_params *p = slh_params_get("128s");
    slh_ctx_setup(&c, p, &slh_hash_sw);
    const int mlens[] = { 0, 1, 2, 31, 32, 33, 55, 56, 57, 63, 64, 65, 100, 127, 128, 129, 500, 1000, 3000, 8192 };
    const int NL = (int)(sizeof mlens / sizeof mlens[0]);
    uint8_t msg[8192];
    int total = 0;
    for (int key = 0; key < 5; key++) {
        uint8_t ss[16], sp[16], ps[16];
        for (int i = 0; i < 16; i++) { ss[i] = (uint8_t)(0x11 * key + i); sp[i] = (uint8_t)(0x33 * key + i); ps[i] = (uint8_t)(0x55 * key + i); }
        uint8_t sk[64], pk[32];
        slh_keygen_internal(&c, ss, sp, ps, sk, pk);
        for (int li = 0; li < NL; li++) {
            int mlen = mlens[li];
            for (int b = 0; b < mlen; b++) msg[b] = (uint8_t)(b * 7 + key * 3 + 1);
            slh_msg M; M.nseg = (mlen ? 1 : 0); M.seg[0] = msg; M.len[0] = (size_t)mlen;
            uint8_t sig[8000];
            slh_sign_internal(&c, &M, sk, NULL, sig);
            printf("int ");
            emith(pk, 32);
            printf(" - ");
            if (mlen == 0) printf("-"); else emith(msg, mlen);
            printf(" ");
            emith(sig, (int)p->sig_bytes);
            printf(" 1\n");
            total++;
        }
    }
    fprintf(stderr, "generated %d signatures\n", total);
    return 0;
}
