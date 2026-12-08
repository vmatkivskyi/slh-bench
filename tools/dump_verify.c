/* Dump a full SLH-DSA-SHA2-128s keypair + signature + verify result for Lean's end-to-end
 * differential test of `slhVerifyInternal`. Also dumps the 7 per-layer (tree,leaf) pairs and
 * the 7 XMSS roots (recomputed in-harness) to validate the hypertree index arithmetic in `mk`.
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

    const uint8_t msg[3] = { 'a', 'b', 'c' };
    slh_msg M; M.nseg = 1; M.seg[0] = msg; M.len[0] = 3;
    uint8_t sig[8000];
    /* deterministic variant (addrnd = NULL ⇒ opt_rand = pk_seed) */
    slh_sign_internal(&c, &M, sk, NULL, sig);
    int ok = slh_verify_internal(&c, &M, sig, p->sig_bytes, pk);

    hex("pk", pk, 32);
    hex("msg", msg, 3);
    printf("siglen=%u verify=%d\n", p->sig_bytes, ok);
    hex("sig", sig, (int)p->sig_bytes);

    /* Recompute digest/indices/FORS pk and the per-layer (tree,leaf) and roots. */
    slh_ctx_seed(&c, pk_seed, NULL);
    uint8_t dg[SLH_MAX_M], adrs[22], pk_fors[16];
    uint64_t idx_tree; uint32_t idx_leaf;
    slh_H_msg(&c, sig, pk_seed, pk + 16, &M, dg, p->m);
    split_digest(p, dg, &idx_tree, &idx_leaf);
    printf("idx_tree=%llu idx_leaf=%u\n", (unsigned long long)idx_tree, idx_leaf);
    memset(adrs, 0, 22);
    slh_adrs_set_tree(adrs, idx_tree);
    slh_adrs_set_type_clear(adrs, SLH_FORS_TREE);
    slh_adrs_set_keypair(adrs, idx_leaf);
    fors_pk_from_sig(&c, sig + 16, dg, adrs, pk_fors);
    hex("pk_fors", pk_fors, 16);

    const uint8_t *sig_ht = sig + 16 + p->k * (p->a + 1) * 16;
    uint8_t node[16];
    uint64_t it = idx_tree; uint32_t il = idx_leaf;
    memset(adrs, 0, 22);
    slh_adrs_set_tree(adrs, it);
    printf("layer0 tree=%llu leaf=%u\n", (unsigned long long)it, il);
    xmss_pk_from_sig(&c, il, sig_ht, pk_fors, adrs, node);
    hex("root0", node, 16);
    for (uint32_t j = 1; j < p->d; j++) {
        il = (uint32_t)(it & ((1ull << p->hp) - 1));
        it >>= p->hp;
        slh_adrs_set_layer(adrs, j);
        slh_adrs_set_tree(adrs, it);
        printf("layer%u tree=%llu leaf=%u\n", j, (unsigned long long)it, il);
        xmss_pk_from_sig(&c, il, sig_ht + j * (p->len + p->hp) * 16, node, adrs, node);
        printf("root%u=", j);
        for (int b = 0; b < 16; b++) printf("%02x", node[b]);
        printf("\n");
    }

    /* Per-segment single-byte mutations: each must make C verification FAIL (0). */
    int offs[8] = { 0, 16, 32, 2928, 3488, 7152, 7712, 7855 };
    const char *names[8] = { "R", "FORS_sk", "FORS_auth", "WOTS_sig_L0", "XMSS_auth_L0",
                             "WOTS_sig_L6", "XMSS_auth_L6", "last_byte" };
    printf("mut=");
    for (int i = 0; i < 8; i++) {
        uint8_t save = sig[offs[i]];
        sig[offs[i]] ^= 0x01;
        int r = slh_verify_internal(&c, &M, sig, p->sig_bytes, pk);
        sig[offs[i]] = save;
        printf("%s%s:%d", i ? "," : "", names[i], r);
    }
    printf("\n");
    return 0;
}
