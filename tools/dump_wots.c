/* Dump a WOTS+ pkFromSig computation for Lean differential testing (bottom-up, layer 2).
 * wots_sign / wots_pk_from_sig / chain are static; reach them by #including the TU.
 * The message is crafted so the base-w digits include BOTH edge digits 0 and 15
 * (digit 15 ⇒ the verifier does zero chain steps and returns the signature element unchanged).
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
    slh_ctx_setup(&c, p, &slh_hash_sw);
    uint8_t sk_seed[16], sk_prf[16], pk_seed[16];
    for (int i = 0; i < 16; i++) { sk_seed[i] = (uint8_t)(0x10 + i); sk_prf[i] = (uint8_t)(0x20 + i); pk_seed[i] = (uint8_t)i; }
    uint8_t sk[64], pk[32];
    slh_keygen_internal(&c, sk_seed, sk_prf, pk_seed, sk, pk);

    const uint32_t n = SLH_N, len = p->len; /* 35 */
    uint64_t tree = 0x0012345678abcdefULL & ((1ull << (p->h - p->hp)) - 1);
    uint32_t keypair = 0x1a7u;              /* WOTS keypair = XMSS leaf index */
    uint8_t adrs[22]; memset(adrs, 0, 22);
    slh_adrs_set_layer(adrs, 0x05u);
    slh_adrs_set_tree(adrs, tree);
    slh_adrs_set_type_clear(adrs, SLH_WOTS_HASH);
    slh_adrs_set_keypair(adrs, keypair);

    /* M crafted: M[0]=0xf0 (digits 15,0), M[1]=0x0f (digits 0,15), rest varied. */
    uint8_t M[16]; M[0] = 0xf0; M[1] = 0x0f;
    for (int i = 2; i < 16; i++) M[i] = (uint8_t)(i * 31 + 3);

    uint32_t dg[SLH_MAX_LEN];
    wots_digits(p, M, dg);
    hex("pk_seed", pk_seed, 16);
    hex("wots_adrs", adrs, 22);
    hex("M", M, 16);
    printf("wots_dg=");
    for (uint32_t i = 0; i < len; i++) printf("%s%u", i ? "," : "", dg[i]);
    printf("\n");

    uint8_t sig[SLH_MAX_LEN * 16];
    uint8_t a1[22]; memcpy(a1, adrs, 22);
    wots_sign(&c, M, a1, sig);
    uint8_t wpk[16];
    uint8_t a2[22]; memcpy(a2, adrs, 22);
    wots_pk_from_sig(&c, sig, M, a2, wpk);
    printf("wots_sig_len=%u\n", len * n);
    hex("wots_sig", sig, (int)(len * n));
    hex("wots_pk", wpk, 16);

    /* Per-chunk recomputed public elements (what verification feeds to T), for Lean per-chunk checks. */
    uint8_t tmp[SLH_MAX_LEN * 16];
    for (uint32_t i = 0; i < len; i++) {
        uint8_t ad[22]; memcpy(ad, adrs, 22);
        slh_adrs_set_chain(ad, i);
        chain(&c, tmp + i * n, sig + i * n, dg[i], p->w - 1 - dg[i], ad);
    }
    hex("wots_tmp", tmp, (int)(len * n));
    return 0;
}
