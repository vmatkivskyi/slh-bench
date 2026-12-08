/* Dump H_msg, digest split, and FORS indices for Lean differential testing.
 * slh_H_msg, split_digest, base_2b are `static`; reach them by #including the TU
 * (do NOT also link slh_dsa.c). Link only sha256_sw.c + slh_hash.c.
 *
 * The Lean side is written FROM the FIPS 205 §11.2 text first; this C output is
 * then the oracle it must match.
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

static void run_hmsg(slh_ctx *c, const char *tag, const uint8_t *R, const uint8_t *pk_seed,
                     const uint8_t *pk_root, const uint8_t *msg, size_t mlen, uint32_t m) {
    slh_msg M; M.nseg = 1; M.seg[0] = msg; M.len[0] = mlen;
    if (mlen == 0) { M.nseg = 0; }
    uint8_t dg[34];
    slh_H_msg(c, R, pk_seed, pk_root, &M, dg, m);
    printf("%s_mlen=%zu\n", tag, mlen);
    hex(tag, dg, (int)m);
}

int main(void) {
    slh_ctx c;
    const slh_params *p = slh_params_get("128s");
    if (!p) { printf("no params 128s\n"); return 1; }
    slh_ctx_setup(&c, p, &slh_hash_sw);
    uint8_t pk_seed[16]; for (int i = 0; i < 16; i++) pk_seed[i] = (uint8_t)i;
    slh_ctx_seed(&c, pk_seed, NULL);
    uint8_t R[16];       for (int i = 0; i < 16; i++) R[i] = (uint8_t)(0x40 + i);
    uint8_t pk_root[16]; for (int i = 0; i < 16; i++) pk_root[i] = (uint8_t)(0x80 + i);
    printf("m=%u md_bytes=%u tree_bytes=%u leaf_bytes=%u a=%u k=%u hp=%u h=%u\n",
           p->m, p->md_bytes, p->tree_bytes, p->leaf_bytes, p->a, p->k, p->hp, p->h);
    hex("pk_seed", pk_seed, 16);
    hex("R", R, 16);
    hex("pk_root", pk_root, 16);

    /* --- Part A: real H_msg over M = "abc", then split + FORS indices --- */
    const uint8_t abc[3] = { 'a', 'b', 'c' };
    slh_msg M; M.nseg = 1; M.seg[0] = abc; M.len[0] = 3;
    uint8_t dg[34];
    slh_H_msg(&c, R, pk_seed, pk_root, &M, dg, p->m);
    hex("dg_abc", dg, p->m);
    uint64_t idx_tree; uint32_t idx_leaf;
    split_digest(p, dg, &idx_tree, &idx_leaf);
    printf("idx_tree_abc=%llu\n", (unsigned long long)idx_tree);
    printf("idx_leaf_abc=%u\n", idx_leaf);
    uint32_t fidx[SLH_MAX_K];
    base_2b(dg, p->a, p->k, fidx);
    printf("fors_abc=");
    for (uint32_t i = 0; i < p->k; i++) printf("%s%u", i ? "," : "", fidx[i]);
    printf("\n");

    /* --- Part B: crafted digest to EXERCISE THE MASKS ---
     * tree region first byte 0xFF (top 2 bits must be dropped: 54-bit mask),
     * leaf region first byte 0xFF (top 7 bits dropped: 9-bit mask).            */
    uint8_t cd[30];
    for (int i = 0; i < 30; i++) cd[i] = (uint8_t)(0x30 + i);       /* md part: distinct */
    cd[21] = 0xFF; cd[22] = 0xFF; cd[23] = 0xFF; cd[24] = 0xFF;      /* tree 7 bytes [21..27] */
    cd[25] = 0xFF; cd[26] = 0xFF; cd[27] = 0xFF;
    cd[28] = 0xFF; cd[29] = 0xFF;                                    /* leaf 2 bytes [28..29] */
    hex("cd", cd, 30);
    uint64_t ct; uint32_t cl;
    split_digest(p, cd, &ct, &cl);
    printf("cd_idx_tree=%llu\n", (unsigned long long)ct);           /* expect 2^54 - 1 */
    printf("cd_idx_leaf=%u\n", cl);                                 /* expect 2^9 - 1 = 511 */
    uint32_t cfidx[SLH_MAX_K];
    base_2b(cd, p->a, p->k, cfidx);
    printf("cd_fors=");
    for (uint32_t i = 0; i < p->k; i++) printf("%s%u", i ? "," : "", cfidx[i]);
    printf("\n");

    /* --- Part C: empty and long messages for H_msg --- */
    run_hmsg(&c, "dg_empty", R, pk_seed, pk_root, NULL, 0, p->m);
    uint8_t longm[200]; for (int i = 0; i < 200; i++) longm[i] = (uint8_t)(i * 3 + 7);
    run_hmsg(&c, "dg_long", R, pk_seed, pk_root, longm, 200, p->m);

    return 0;
}
