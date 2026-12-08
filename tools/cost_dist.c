/* cost_dist — distribution of SLH-DSA verification cost (SHA-256 calls / compressions) across signatures.
 * The cost is NOT a constant of the parameter set: every WOTS+ chain is walked (w - 1 - digit) steps,
 * so the number of F calls depends on the signed message. This tool reports:
 *   1. the dump_verify.c vector (128s, key 10..1f/20..2f/00..0f, msg "abc", internal) — to tie old numbers;
 *   2. real signatures: key A from data/, N fresh 32-byte messages, sign + verify (128s, 128f);
 *   3. proxy: one fixed real signature, N random messages (verification fails, but walks chains whose
 *      digits come from hash outputs exactly as in the valid case) — validated against (2), and the
 *      only cheap way to sample 128-24, where signing costs minutes;
 *   4. hard upper bound of the cost, for firmware timeouts.
 * Build: cc -O3 -o build/cost_dist tools/cost_dist.c lib/sha256_sw.c lib/slh_hash.c lib/slh_dsa.c
 * Run:   build/cost_dist data [n_real_128s] [n_real_128f] [n_proxy] */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../lib/slh_dsa.h"

typedef struct {
    double n, sum, sum2, min, max;
} acc;
static void acc_add(acc *a, double v) {
    if (a->n == 0 || v < a->min) a->min = v;
    if (a->n == 0 || v > a->max) a->max = v;
    a->n++; a->sum += v; a->sum2 += v * v;
}
static void acc_print(const char *label, const acc *calls, const acc *blocks, const acc *f) {
    double mc = calls->sum / calls->n, mb = blocks->sum / blocks->n;
    double sd = sqrt(blocks->sum2 / blocks->n - mb * mb);
    printf("  %-34s n=%-5.0f calls mean=%.1f min=%.0f max=%.0f | blocks mean=%.1f sd=%.1f min=%.0f max=%.0f | F mean=%.1f\n",
           label, calls->n, mc, calls->min, calls->max, mb, sd, blocks->min, blocks->max, f->sum / f->n);
}

static uint8_t *read_file(const char *dir, const char *set, const char *name, size_t *n) {
    char path[1200];
    snprintf(path, sizeof path, "%s/%s/%s", dir, set, name);
    FILE *fp = fopen(path, "rb");
    if (!fp) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    uint8_t *b = malloc((size_t)sz + 1);
    *n = fread(b, 1, (size_t)sz, fp);
    fclose(fp);
    return b;
}

static void fresh_msg(uint8_t msg[32], const char *tag, int i) {
    char lbl[96];
    sha256_sw_ctx h;
    snprintf(lbl, sizeof lbl, "slh-bench/cost-dist/%s/%d", tag, i);
    sha256_sw_init(&h);
    sha256_sw_update(&h, (const uint8_t *)lbl, strlen(lbl));
    sha256_sw_final(&h, msg);
}

int main(int argc, char **argv) {
    const char *data = argc > 1 ? argv[1] : "data";
    int n_real[3] = {argc > 2 ? atoi(argv[2]) : 100, argc > 3 ? atoi(argv[3]) : 300, 0};
    int n_proxy = argc > 4 ? atoi(argv[4]) : 5000;
    const char *sets[3] = {"128s", "128f", "128-24"};
    int fails = 0;

    { /* 1. the dump_verify.c vector */
        const slh_params *p = slh_params_get("128s");
        slh_ctx c, v;
        uint8_t sk_seed[16], sk_prf[16], pk_seed[16], sk[64], pk[32], sig[8000];
        const uint8_t msg[3] = {'a', 'b', 'c'};
        slh_msg M = {{msg}, {3}, 1};
        for (int i = 0; i < 16; i++) { sk_seed[i] = (uint8_t)(0x10 + i); sk_prf[i] = (uint8_t)(0x20 + i); pk_seed[i] = (uint8_t)i; }
        slh_ctx_setup(&c, p, &slh_hash_sw);
        slh_keygen_internal(&c, sk_seed, sk_prf, pk_seed, sk, pk);
        slh_sign_internal(&c, &M, sk, NULL, sig);
        slh_ctx_setup(&v, p, &slh_hash_sw);
        int ok = slh_verify_internal(&v, &M, sig, p->sig_bytes, pk);
        fails += !ok;
        printf("dump_verify vector (128s, msg \"abc\", internal): verify=%d F=%llu H=%llu T=%llu H_msg=%llu "
               "thash=%llu sha256_calls=%llu blocks=%llu\n",
               ok, (unsigned long long)v.st.f, (unsigned long long)v.st.h, (unsigned long long)v.st.t,
               (unsigned long long)v.st.hmsg, (unsigned long long)(v.st.f + v.st.h + v.st.t),
               (unsigned long long)v.st.sha_calls, (unsigned long long)v.st.blocks);
    }

    for (int s = 0; s < 3; s++) {
        const slh_params *p = slh_params_get(sets[s]);
        size_t lsk, lpk, lsig, lmsg;
        uint8_t *sk = read_file(data, p->name, "sk_A.bin", &lsk), *pk = read_file(data, p->name, "pk_A.bin", &lpk);
        uint8_t *sig = malloc(p->sig_bytes), msg[32];
        printf("%s\n", p->name);

        /* stored real signatures */
        acc ac = {0}, ab = {0}, af = {0};
        for (int i = 0; i < 3; i++) {
            char nm[32];
            snprintf(nm, sizeof nm, "sig_%d.bin", i);
            uint8_t *sg = read_file(data, p->name, nm, &lsig);
            snprintf(nm, sizeof nm, "msg_%d.bin", i);
            uint8_t *m = read_file(data, p->name, nm, &lmsg);
            slh_ctx v;
            slh_ctx_setup(&v, p, &slh_hash_sw);
            int ok = slh_verify(&v, m, lmsg, NULL, 0, sg, lsig, pk);
            fails += !ok;
            printf("  stored sig_%d: verify=%d sha256_calls=%llu blocks=%llu\n", i, ok,
                   (unsigned long long)v.st.sha_calls, (unsigned long long)v.st.blocks);
            acc_add(&ac, (double)v.st.sha_calls); acc_add(&ab, (double)v.st.blocks); acc_add(&af, (double)v.st.f);
            free(sg); free(m);
        }

        /* 2. fresh real signatures */
        if (n_real[s] > 0) {
            acc c2 = {0}, b2 = {0}, f2 = {0};
            for (int i = 0; i < n_real[s]; i++) {
                slh_ctx c, v;
                fresh_msg(msg, "real", i);
                slh_ctx_setup(&c, p, &slh_hash_sw);
                slh_sign(&c, msg, 32, NULL, 0, sk, NULL, sig);
                slh_ctx_setup(&v, p, &slh_hash_sw);
                int ok = slh_verify(&v, msg, 32, NULL, 0, sig, p->sig_bytes, pk);
                fails += !ok;
                acc_add(&c2, (double)v.st.sha_calls); acc_add(&b2, (double)v.st.blocks); acc_add(&f2, (double)v.st.f);
            }
            acc_print("real signatures (valid)", &c2, &b2, &f2);
        }

        /* 3. proxy: fixed real signature, random messages */
        {
            acc c3 = {0}, b3 = {0}, f3 = {0};
            uint8_t *sg = read_file(data, p->name, "sig_0.bin", &lsig);
            for (int i = 0; i < n_proxy; i++) {
                slh_ctx v;
                fresh_msg(msg, "proxy", i);
                slh_ctx_setup(&v, p, &slh_hash_sw);
                int r = slh_verify(&v, msg, 32, NULL, 0, sg, lsig, pk);
                if (r) fails++; /* a random message must not verify */
                acc_add(&c3, (double)v.st.sha_calls); acc_add(&b3, (double)v.st.blocks); acc_add(&f3, (double)v.st.f);
            }
            acc_print("proxy (fixed sig, random msg)", &c3, &b3, &f3);
            free(sg);
        }

        /* 4. hard upper bound. One WOTS+ signature costs at most the steps for the all-zero message:
         * len1*(w-1) message steps plus the steps of its checksum digits; maximise honestly over csum. */
        {
            uint32_t worst = 0;
            for (uint32_t msteps = 0; msteps <= p->len1 * (p->w - 1); msteps++) {
                /* msteps = sum(w-1-d_i) = csum; checksum digits are the base-w digits of csum */
                uint32_t cs = msteps, st = msteps;
                for (uint32_t j = 0; j < p->len2; j++) { st += p->w - 1 - (cs % p->w); cs /= p->w; }
                if (st > worst) worst = st;
            }
            unsigned long long fmax = p->k + (unsigned long long)p->d * worst;
            unsigned long long hh = (unsigned long long)p->k * p->a + (unsigned long long)p->d * p->hp;
            unsigned long long tt = 1 + p->d;
            /* blocks beyond the PK.seed block: F=1, H=1, T over k*n and len*n bytes, H_msg for a 32-byte message
             * with empty context (pure): SHA-256(R||seed||root||M') = 82 B -> 2 blocks, MGF1 (68 B) -> 2 per 32 B out */
            unsigned long long tb = (22 + (unsigned long long)p->k * 16 + 9 + 63) / 64 +
                                    p->d * ((22 + (unsigned long long)p->len * 16 + 9 + 63) / 64);
            unsigned long long hm = 2 + 2 * ((p->m + 31) / 32);
            printf("  upper bound (32-byte msg, pure, empty ctx): F<=%llu H=%llu T=%llu -> sha256_calls<=%llu blocks<=%llu "
                   "(max WOTS+ steps per layer=%u)\n",
                   fmax, hh, tt, fmax + hh + tt + 1 + (p->m + 31) / 32, 1 + fmax + hh + tb + hm, worst);
        }
        free(sk); free(pk); free(sig);
    }
    printf("cost_dist: %s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
