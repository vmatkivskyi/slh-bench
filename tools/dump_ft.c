/* Dump single slh_F and slh_T primitive calls for Lean differential testing.
 * slh_F and slh_T are `static` in slh_dsa.c; rather than change the measured
 * code, we #include the translation unit so the statics are reachable here.
 * Link only the other deps (sha256_sw.c, slh_hash.c), NOT slh_dsa.c again.
 *
 * Covers:
 *   F with WOTS-chain address (type WOTS_HASH) and with FORS-leaf address (type FORS_TREE);
 *   T at real lengths: WOTS pk compress = len*n = 35*16 = 560 B (type WOTS_PK),
 *                      FORS roots compress = k*n = 14*16 = 224 B (type FORS_ROOTS).
 * All addresses are built with set_type_clear (which zeros bytes [10..21] after
 * writing the type at [9]) and then the realistic fields, so Lean must reproduce
 * both the big-endian field layout AND the type-clear zeroing.
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "../lib/slh_dsa.c"
#include "../lib/slh_hash.h"

static void hex(const char *lab, const uint8_t *b, int n) {
    printf("%s=", lab);
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(void) {
    slh_ctx c;
    const slh_params *p = slh_params_get("128s");
    if (!p) { printf("no params 128s\n"); return 1; }
    slh_ctx_setup(&c, p, &slh_hash_sw);
    uint8_t pk_seed[16]; for (int i = 0; i < 16; i++) pk_seed[i] = (uint8_t)i;
    slh_ctx_seed(&c, pk_seed, NULL);
    hex("pk_seed", pk_seed, 16);

    /* ---- F with WOTS-chain address (SLH_WOTS_HASH = 0) ---- */
    {
        uint8_t adrs[22]; memset(adrs, 0, 22);
        slh_adrs_set_layer(adrs, 0x05u);
        slh_adrs_set_tree(adrs, 0x0012345678abcdefULL);
        slh_adrs_set_type_clear(adrs, SLH_WOTS_HASH);   /* zeros [10..21] */
        slh_adrs_set_keypair(adrs, 0x11223344u);
        slh_adrs_set_chain(adrs, 0x00556677u);
        slh_adrs_set_hash(adrs, 0x008899aau);
        uint8_t in[16]; for (int i = 0; i < 16; i++) in[i] = (uint8_t)(0x40 + i);
        uint8_t out[16];
        slh_F(&c, adrs, in, out);
        hex("F_wots_adrs", adrs, 22);
        hex("F_wots_in", in, 16);
        hex("F_wots_out", out, 16);
    }

    /* ---- F with FORS-leaf address (SLH_FORS_TREE = 3) ---- */
    {
        uint8_t adrs[22]; memset(adrs, 0, 22);
        slh_adrs_set_layer(adrs, 0x00u);                /* FORS lives at layer 0 */
        slh_adrs_set_tree(adrs, 0x0012345678abcdefULL);
        slh_adrs_set_type_clear(adrs, SLH_FORS_TREE);
        slh_adrs_set_keypair(adrs, 0x11223344u);
        slh_adrs_set_height(adrs, 0x00000000u);         /* leaf: tree height 0 */
        slh_adrs_set_index(adrs, 0x0000abcdu);
        uint8_t in[16]; for (int i = 0; i < 16; i++) in[i] = (uint8_t)(0x90 + i);
        uint8_t out[16];
        slh_F(&c, adrs, in, out);
        hex("F_fors_adrs", adrs, 22);
        hex("F_fors_in", in, 16);
        hex("F_fors_out", out, 16);
    }

    /* ---- T on WOTS public key (SLH_WOTS_PK = 1), len*n = 35*16 = 560 B ---- */
    {
        size_t L = (size_t)p->len * SLH_N;   /* 35 * 16 = 560 */
        uint8_t adrs[22]; memset(adrs, 0, 22);
        slh_adrs_set_layer(adrs, 0x05u);
        slh_adrs_set_tree(adrs, 0x0012345678abcdefULL);
        slh_adrs_set_type_clear(adrs, SLH_WOTS_PK);
        slh_adrs_set_keypair(adrs, 0x11223344u);
        uint8_t in[35 * 16];
        for (size_t i = 0; i < L; i++) in[i] = (uint8_t)(i * 7 + 1);
        uint8_t out[16];
        slh_T(&c, adrs, in, L, out);
        printf("T_wotspk_len=%zu\n", L);
        hex("T_wotspk_adrs", adrs, 22);
        hex("T_wotspk_in", in, (int)L);
        hex("T_wotspk_out", out, 16);
    }

    /* ---- T on FORS roots (SLH_FORS_ROOTS = 4), k*n = 14*16 = 224 B ---- */
    {
        size_t L = (size_t)p->k * SLH_N;     /* 14 * 16 = 224 */
        uint8_t adrs[22]; memset(adrs, 0, 22);
        slh_adrs_set_layer(adrs, 0x00u);
        slh_adrs_set_tree(adrs, 0x0012345678abcdefULL);
        slh_adrs_set_type_clear(adrs, SLH_FORS_ROOTS);
        slh_adrs_set_keypair(adrs, 0x11223344u);
        uint8_t in[14 * 16];
        for (size_t i = 0; i < L; i++) in[i] = (uint8_t)(i * 13 + 5);
        uint8_t out[16];
        slh_T(&c, adrs, in, L, out);
        printf("T_forsroots_len=%zu\n", L);
        hex("T_forsroots_adrs", adrs, 22);
        hex("T_forsroots_in", in, (int)L);
        hex("T_forsroots_out", out, 16);
    }

    return 0;
}
