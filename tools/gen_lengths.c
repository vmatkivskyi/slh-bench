/* Valid SLH-DSA-SHA2-128s signatures (pure, deterministic, key A from data/) with different message and context
 * lengths, for the board check of the multi-block hash path (README, "H_msg at other lengths").
 *
 * The inner hash of H_msg is SHA-256(R || PK.seed || PK.root || M') with M' = 0x00 || |ctx| || ctx || M, so its
 * input is L = 48 + 2 + |ctx| + |M| bytes. The cases put L mod 64 on 55 (padding fits), 56 (padding needs one
 * more block) and 0 (a full block, then a padding block), each also with L over two blocks, plus a realistic
 * firmware case (19-byte context, 32-byte digest), an empty message, the longest context, and long messages.
 *
 * Every signature is verified on the Mac with sw, sw-1b and commoncrypto (Apple's SHA-256, independent of ours);
 * a flipped context byte and a flipped last message byte must be rejected. Only then is the header written.
 *
 * Build and run from the repository root:
 *   cc -O2 -std=c11 -o build/gen_lengths tools/gen_lengths.c lib/sha256_sw.c lib/slh_hash.c
 *   ./build/gen_lengths data/SLH-DSA-SHA2-128s esp32/slh_verify_bench/length_vectors.h
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "../lib/slh_dsa.c"
#include "../lib/slh_hash.h"

typedef struct { int ctxlen, mlen; const char *why; } lcase;

static const lcase kCases[] = {
    {19, 32, "firmware: 19-byte context, 32-byte digest"},
    {0, 0, "empty message, empty context"},
    {0, 5, "L=55: padding fits in the block"},
    {0, 6, "L=56: padding needs a second block"},
    {0, 14, "L=64: full block, padding block"},
    {0, 78, "L=128: two full blocks, padding block"},
    {19, 114, "L=183 (mod 64 = 55), three blocks"},
    {19, 115, "L=184 (mod 64 = 56), four blocks"},
    {19, 123, "L=192 (mod 64 = 0), four blocks"},
    {14, 50, "context ends at offset 64, message starts a block"},
    {255, 0, "longest context, empty message"},
    {255, 79, "L=384 (mod 64 = 0), longest context"},
    {7, 1000, "1000-byte message"},
    {0, 4038, "L=4088 (mod 64 = 56), 4038-byte message"},
};
#define NCASES ((int)(sizeof kCases / sizeof kCases[0]))

static uint8_t *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long l = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc(l > 0 ? (size_t)l : 1);
    if (fread(b, 1, (size_t)l, f) != (size_t)l) { fclose(f); free(b); return NULL; }
    fclose(f);
    *n = (size_t)l;
    return b;
}

static void emit(FILE *f, const char *name, const uint8_t *b, size_t n) {
    fprintf(f, "static const uint8_t %s[%zu] = {", name, n ? n : 1);
    if (!n) fprintf(f, "0");
    for (size_t i = 0; i < n; i++) fprintf(f, "%s0x%02x%s", i % 16 ? "" : "\n    ", b[i], i + 1 < n ? "," : "");
    fprintf(f, "\n};\n");
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: gen_lengths <data/SLH-DSA-SHA2-128s> <out.h>\n"); return 2; }
    const slh_params *p = slh_params_get("128s");
    char path[1024];
    size_t lsk, lpk;
    snprintf(path, sizeof path, "%s/sk_A.bin", argv[1]);
    uint8_t *sk = read_file(path, &lsk);
    snprintf(path, sizeof path, "%s/pk_A.bin", argv[1]);
    uint8_t *pk = read_file(path, &lpk);
    if (!sk || !pk || lsk != 64 || lpk != 32) { fprintf(stderr, "cannot read key A from %s\n", argv[1]); return 2; }

    const slh_hash_backend *bks[] = {&slh_hash_sw, &slh_hash_sw1b, &slh_hash_cc};
    static uint8_t msg[8192], ctx[255], sig[NCASES][7856];
    uint64_t blocks[NCASES];
    int fails = 0;
    for (int i = 0; i < NCASES; i++) {
        const lcase *k = &kCases[i];
        int L = 50 + k->ctxlen + k->mlen;
        uint8_t *s = sig[i];
        for (int b = 0; b < k->ctxlen; b++) ctx[b] = (uint8_t)(0xa0 + b * 13 + i);
        if (i == 0) memcpy(ctx, "vendor-fw-v1-sha256", 19);
        for (int b = 0; b < k->mlen; b++) msg[b] = (uint8_t)(b * 7 + i * 31 + 1);
        slh_ctx c;
        slh_ctx_setup(&c, p, &slh_hash_sw);
        if (slh_sign(&c, msg, (size_t)k->mlen, ctx, (size_t)k->ctxlen, sk, NULL, s) != 0) {
            fprintf(stderr, "sign failed for case %d\n", i);
            return 1;
        }
        printf("case %2d ctx=%3d msg=%4d L=%4d L%%64=%2d inner_blocks=%2d", i, k->ctxlen, k->mlen, L, L % 64,
               (L + 9 + 63) / 64);
        for (int b = 0; b < 3; b++) {
            slh_ctx v;
            slh_ctx_setup(&v, p, bks[b]);
            int ok = slh_verify(&v, msg, (size_t)k->mlen, ctx, (size_t)k->ctxlen, s, p->sig_bytes, pk);
            if (b == 0) blocks[i] = v.st.blocks;
            int bad_ctx = -1, bad_msg = -1;
            if (k->ctxlen) {
                ctx[k->ctxlen - 1] ^= 1;
                slh_ctx_setup(&v, p, bks[b]);
                bad_ctx = slh_verify(&v, msg, (size_t)k->mlen, ctx, (size_t)k->ctxlen, s, p->sig_bytes, pk);
                ctx[k->ctxlen - 1] ^= 1;
            }
            if (k->mlen) {
                msg[k->mlen - 1] ^= 1;
                slh_ctx_setup(&v, p, bks[b]);
                bad_msg = slh_verify(&v, msg, (size_t)k->mlen, ctx, (size_t)k->ctxlen, s, p->sig_bytes, pk);
                msg[k->mlen - 1] ^= 1;
            }
            int pass = ok == 1 && bad_ctx != 1 && bad_msg != 1;
            if (!pass) fails++;
            printf(" %s=%s", bks[b]->name, pass ? "PASS" : "FAIL");
        }
        printf(" blocks=%llu  # %s\n", (unsigned long long)blocks[i], k->why);
    }
    if (fails) { fprintf(stderr, "%d checks failed, not writing the header\n", fails); return 1; }

    FILE *f = fopen(argv[2], "w");
    if (!f) return 2;
    fprintf(f, "/* Generated by: tools/gen_lengths.c. SLH-DSA-SHA2-128s, key A, pure, deterministic signatures with\n"
               " * different message and context lengths (H_msg inner hash L = 50 + ctx + msg bytes). Verified on the\n"
               " * Mac with sw, sw-1b and commoncrypto before writing. Used only with -DSLH_LENGTH_CHECK. */\n");
    fprintf(f, "#pragma once\n#include <stdint.h>\n#include <stddef.h>\n\n");
    emit(f, "len_pk", pk, 32);
    for (int i = 0; i < NCASES; i++) {
        const lcase *k = &kCases[i];
        char nm[32];
        for (int b = 0; b < k->ctxlen; b++) ctx[b] = (uint8_t)(0xa0 + b * 13 + i);
        if (i == 0) memcpy(ctx, "vendor-fw-v1-sha256", 19);
        for (int b = 0; b < k->mlen; b++) msg[b] = (uint8_t)(b * 7 + i * 31 + 1);
        fprintf(f, "/* case %d: %s */\n", i, k->why);
        snprintf(nm, sizeof nm, "len_ctx_%d", i);
        emit(f, nm, ctx, (size_t)k->ctxlen);
        snprintf(nm, sizeof nm, "len_msg_%d", i);
        emit(f, nm, msg, (size_t)k->mlen);
        snprintf(nm, sizeof nm, "len_sig_%d", i);
        emit(f, nm, sig[i], p->sig_bytes);
    }
    fprintf(f, "struct LenCase {\n  const uint8_t *ctx, *msg, *sig;\n  size_t ctx_len, msg_len;\n  uint32_t mac_blocks;\n};\n");
    fprintf(f, "static const LenCase kLenCases[] = {\n");
    for (int i = 0; i < NCASES; i++)
        fprintf(f, "  {len_ctx_%d, len_msg_%d, len_sig_%d, %d, %d, %lluu},\n", i, i, i, kCases[i].ctxlen,
                kCases[i].mlen, (unsigned long long)blocks[i]);
    fprintf(f, "};\n");
    fclose(f);
    printf("wrote %s (%d cases)\n", argv[2], NCASES);
    return 0;
}
