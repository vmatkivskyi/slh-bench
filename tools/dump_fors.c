/* Dump a FORS pkFromSig computation for Lean differential testing (bottom-up, layer 1).
 * fors_sign / fors_pk_from_sig are static; reach them by #including the TU.
 * Produces a self-consistent vector: keygen → craft md → fors_sign → fors_pkFromSig,
 * plus the k per-tree roots (recomputed in-harness from F/H to cross-check Lean's
 * instantiation of the Merkle framework) and the base_2b indices.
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
    /* ctx now seeded with pk_seed; sk_seed loaded for PRF */

    const uint32_t n = SLH_N, a = p->a, k = p->k;
    /* FORS base address: fixed idx_tree / idx_leaf (keypair). */
    uint64_t idx_tree = 0x0012345678abcdefULL & ((1ull << (p->h - p->hp)) - 1);
    uint32_t idx_leaf = 0x1a7u & ((1u << p->hp) - 1);   /* 9-bit */
    uint8_t adrs[22]; memset(adrs, 0, 22);
    slh_adrs_set_tree(adrs, idx_tree);
    slh_adrs_set_type_clear(adrs, SLH_FORS_TREE);
    slh_adrs_set_keypair(adrs, idx_leaf);

    /* md: 21 distinct bytes (first ceil(k*a/8) bytes of a digest). */
    uint8_t md[21]; for (int i = 0; i < 21; i++) md[i] = (uint8_t)(0x30 + i);

    uint32_t idx[SLH_MAX_K];
    base_2b(md, a, k, idx);
    printf("idx_tree=%llu idx_leaf=%u\n", (unsigned long long)idx_tree, idx_leaf);
    hex("pk_seed", pk_seed, 16);
    hex("sk_seed", sk_seed, 16);
    hex("fors_adrs", adrs, 22);
    hex("md", md, 21);
    printf("fors_idx=");
    for (uint32_t i = 0; i < k; i++) printf("%s%u", i ? "," : "", idx[i]);
    printf("\n");

    /* Sign, then verify-reconstruct the public key. */
    uint8_t sig[SLH_MAX_K * (SLH_MAX_A + 1) * 16];
    fors_sign(&c, md, adrs, sig);
    uint8_t fpk[16];
    fors_pk_from_sig(&c, sig, md, adrs, fpk);
    printf("fors_sig_len=%u\n", k * (a + 1) * n);
    hex("fors_sig", sig, (int)(k * (a + 1) * n));
    hex("fors_pk", fpk, 16);

    /* Per-tree roots, recomputed here from F/H exactly as the verifier does, so Lean's
     * framework instantiation can be checked against them one tree at a time. */
    uint8_t roots[SLH_MAX_K * 16];
    for (uint32_t i = 0; i < k; i++) {
        const uint8_t *sk_i = sig + i * (a + 1) * n;
        const uint8_t *auth = sk_i + n;
        uint8_t node[16], ad[22]; memcpy(ad, adrs, 22);
        slh_adrs_set_height(ad, 0);
        slh_adrs_set_index(ad, (i << a) + idx[i]);
        slh_F(&c, ad, sk_i, node);
        for (uint32_t j = 0; j < a; j++) {
            slh_adrs_set_height(ad, j + 1);
            uint32_t ti = slh_adrs_get_index(ad);
            if (((idx[i] >> j) & 1u) == 0) { slh_adrs_set_index(ad, ti / 2); slh_H(&c, ad, node, auth + j * n, node); }
            else                           { slh_adrs_set_index(ad, (ti - 1) / 2); slh_H(&c, ad, auth + j * n, node, node); }
        }
        memcpy(roots + i * n, node, n);
        printf("root_%u=", i);
        for (uint32_t b = 0; b < n; b++) printf("%02x", node[b]);
        printf("\n");
    }
    hex("roots_concat", roots, (int)(k * n));
    return 0;
}
