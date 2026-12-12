/* slh_tool, the Mac tool: SHA-256 self-test, KAT run (ACVP), key and signature generation,
 * verification benchmark, header generation for the ESP32-C3 sketch. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include "../lib/slh_dsa.h"
#include "par.h"

/* ---------------------------------------------------------------- utilities */

static int hexval(int ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

/* "-" means empty. Returns a malloc'd buffer (at least 1 byte) and its length in *len. */
static uint8_t *unhex(const char *s, size_t *len) {
    if (strcmp(s, "-") == 0) {
        *len = 0;
        return (uint8_t *)calloc(1, 1);
    }
    size_t n = strlen(s);
    if (n % 2) return NULL;
    uint8_t *b = (uint8_t *)malloc(n / 2 + 1);
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(b);
            return NULL;
        }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *len = n / 2;
    return b;
}

static const slh_hash_backend *backend_by_name(const char *n) {
    if (!n || strcmp(n, "sw") == 0) return &slh_hash_sw;
    if (strcmp(n, "sw-1b") == 0) return &slh_hash_sw1b;
    if (strcmp(n, "sw-1b-cont") == 0) return &slh_hash_sw1bcont;
    if (strcmp(n, "sw-1b-chain") == 0) return &slh_hash_sw1bchain;
#ifdef SLH_HAVE_COMMONCRYPTO
    if (strcmp(n, "cc") == 0 || strcmp(n, "commoncrypto") == 0) return &slh_hash_cc;
#endif
    fprintf(stderr, "unknown backend %s\n", n);
    exit(2);
}

static const char *opt_str(int argc, char **argv, const char *name, const char *def) {
    for (int i = 0; i < argc - 1; i++)
        if (strcmp(argv[i], name) == 0) return argv[i + 1];
    return def;
}
static int opt_flag(int argc, char **argv, const char *name) {
    for (int i = 0; i < argc; i++)
        if (strcmp(argv[i], name) == 0) return 1;
    return 0;
}

static void sha256_once(const uint8_t *in, size_t len, uint8_t out[32]) {
    sha256_sw_ctx h;
    sha256_sw_init(&h);
    sha256_sw_update(&h, in, len);
    sha256_sw_final(&h, out);
}

static int write_file(const char *path, const uint8_t *p, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(p, 1, n, f);
    fclose(f);
    return w == n ? 0 : -1;
}

static uint8_t *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *b = (uint8_t *)malloc(sz > 0 ? (size_t)sz : 1);
    *n = fread(b, 1, (size_t)sz, f);
    fclose(f);
    return b;
}

/* ---------------------------------------------------------------- selftest */

static int cmd_selftest(void) {
    /* FIPS 180-2 examples */
    static const struct {
        const char *msg;
        const char *dg;
    } tv[] = {
        {"", "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"},
        {"abc", "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
         "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1"},
    };
    int fails = 0;
    const slh_hash_backend *bks[2] = {&slh_hash_sw,
#ifdef SLH_HAVE_COMMONCRYPTO
                                      &slh_hash_cc
#else
                                      NULL
#endif
    };
    for (int b = 0; b < 2; b++) {
        if (!bks[b]) continue;
        for (size_t i = 0; i < sizeof tv / sizeof tv[0]; i++) {
            slh_hash_ctx h;
            uint8_t out[32];
            size_t el;
            uint8_t *exp = unhex(tv[i].dg, &el);
            bks[b]->init(&h);
            bks[b]->update(&h, (const uint8_t *)tv[i].msg, strlen(tv[i].msg));
            bks[b]->final(&h, out);
            int ok = memcmp(out, exp, 32) == 0;
            fails += !ok;
            printf("sha256 %-12s vector %zu: %s\n", bks[b]->name, i, ok ? "PASS" : "FAIL");
            free(exp);
        }
        /* 1 000 000 x 'a' in chunks of varying length: exercises the update buffering */
        {
            slh_hash_ctx h;
            uint8_t out[32], chunk[1000];
            size_t el, done = 0, step = 1;
            uint8_t *exp = unhex("CDC76E5C9914FB9281A1C7E284D73E67F1809A48A497200E046D39CCC7112CD0", &el);
            memset(chunk, 'a', sizeof chunk);
            bks[b]->init(&h);
            while (done < 1000000) {
                size_t take = step;
                if (take > 1000000 - done) take = 1000000 - done;
                bks[b]->update(&h, chunk, take);
                done += take;
                step = step % 997 + 1;
            }
            bks[b]->final(&h, out);
            int ok = memcmp(out, exp, 32) == 0;
            fails += !ok;
            printf("sha256 %-12s 1M x 'a' (chunked): %s\n", bks[b]->name, ok ? "PASS" : "FAIL");
            free(exp);
        }
    }
    /* clone: the state after a prefix + different continuations */
    {
        slh_hash_ctx a, b2;
        uint8_t o1[32], o2[32];
        slh_hash_sw.init(&a);
        slh_hash_sw.update(&a, (const uint8_t *)"ab", 2);
        slh_hash_sw.copy(&b2, &a);
        slh_hash_sw.update(&b2, (const uint8_t *)"c", 1);
        slh_hash_sw.final(&b2, o1);
        sha256_once((const uint8_t *)"abc", 3, o2);
        int ok = memcmp(o1, o2, 32) == 0;
        fails += !ok;
        printf("sha256 sw copy semantics: %s\n", ok ? "PASS" : "FAIL");
    }
    const char *names[3] = {"128s", "128f", "128-24"};
    printf("%-22s %3s %3s %3s %3s %3s %3s %4s %3s | %3s %4s %4s %4s %6s\n", "set", "n", "h", "d", "h'", "a", "k",
           "lg_w", "m", "w", "len1", "len2", "len", "sig");
    for (int i = 0; i < 3; i++) {
        const slh_params *p = slh_params_get(names[i]);
        printf("%-22s %3u %3u %3u %3u %3u %3u %4u %3u | %3u %4u %4u %4u %6u\n", p->name, p->n, p->h, p->d, p->hp,
               p->a, p->k, p->lgw, p->m, p->w, p->len1, p->len2, p->len, p->sig_bytes);
    }
    const uint32_t exp_sig[3] = {7856, 17088, 3856};
    for (int i = 0; i < 3; i++) {
        const slh_params *p = slh_params_get(names[i]);
        int ok = p->sig_bytes == exp_sig[i];
        fails += !ok;
        printf("sig size %s = %u (expected %u): %s\n", p->name, p->sig_bytes, exp_sig[i], ok ? "PASS" : "FAIL");
    }
    printf("selftest: %s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}

/* ---------------------------------------------------------------- kat */

typedef struct {
    char key[128];
    int pass, fail, skip;
} tally;

static tally tallies[256];
static int ntallies;

static tally *get_tally(const char *file, const char *set, const char *kind) {
    char key[128];
    snprintf(key, sizeof key, "%s|%s|%s", file, set, kind);
    for (int i = 0; i < ntallies; i++)
        if (strcmp(tallies[i].key, key) == 0) return &tallies[i];
    if (ntallies == (int)(sizeof tallies / sizeof tallies[0])) {
        /* A real vector file has a few dozen (file, set, kind) groups; more means a malformed or hostile input. */
        fprintf(stderr, "too many (file, set, kind) groups (limit %d), refusing the input\n", ntallies);
        exit(2);
    }
    strcpy(tallies[ntallies].key, key);
    return &tallies[ntallies++];
}

static int cmd_kat(int argc, char **argv) {
    const char *path = argv[0];
    const slh_hash_backend *hb = backend_by_name(opt_str(argc, argv, "--backend", "sw"));
    int nthreads = atoi(opt_str(argc, argv, "--threads", "16"));
    int nohooks = opt_flag(argc, argv, "--nohooks");
    const char *only_set = opt_str(argc, argv, "--set", NULL);
    const char *only_kind = opt_str(argc, argv, "--kind", NULL);
    long max_per = atol(opt_str(argc, argv, "--max-per-group", "0"));
    FILE *f = strcmp(path, "-") == 0 ? stdin : fopen(path, "r");
    if (!f) {
        perror(path);
        return 2;
    }
    par_state ps;
    par_init(&ps, nthreads, NULL);
    char *line = NULL;
    size_t cap = 0;
    char file[64] = "?";
    int total_fail = 0;
    double t_start = now_s();
    while (getline(&line, &cap, f) > 0) {
        char *save = NULL;
        char *tok[16];
        int nt = 0;
        line[strcspn(line, "\r\n")] = 0;
        for (char *t = strtok_r(line, " ", &save); t && nt < 16; t = strtok_r(NULL, " ", &save)) tok[nt++] = t;
        if (nt == 0) continue;
        if (strcmp(tok[0], "F") == 0) {
            if (nt != 2) {
                fprintf(stderr, "malformed F line, tokens=%d\n", nt);
                total_fail++;
                continue;
            }
            snprintf(file, sizeof file, "%s", tok[1]);
            continue;
        }
        /* tok[1] (set), tok[2] (tcId) and, except for K lines, tok[3] (mode) are read below before the per-kind
           token count is checked, so a short line must stop here. */
        if (nt < 3 || (tok[0][0] != 'K' && nt < 4)) {
            fprintf(stderr, "malformed line kind=%s tokens=%d\n", tok[0], nt);
            total_fail++;
            continue;
        }
        const slh_params *p = slh_params_get(tok[1]);
        char kind[16];
        snprintf(kind, sizeof kind, "%s%s%s", tok[0], (tok[0][0] == 'K') ? "" : "-", (tok[0][0] == 'K') ? "" : tok[3]);
        if (!p) continue;
        if (only_set && strcmp(only_set, tok[1]) != 0) continue;
        if (only_kind && strcmp(only_kind, kind) != 0) continue;
        tally *ty = get_tally(file, tok[1], kind);
        if (max_per && ty->pass + ty->fail >= max_per) {
            ty->skip++;
            continue;
        }
        slh_ctx c;
        slh_ctx_setup(&c, p, hb);
        if (!nohooks) par_attach(&c, &ps);
        int ok = 0;
        double t0 = now_s();
        if (tok[0][0] == 'K' && nt == 8) {
            size_t l1, l2, l3, l4, l5;
            uint8_t *sks = unhex(tok[3], &l1), *skp = unhex(tok[4], &l2), *pks = unhex(tok[5], &l3);
            uint8_t *esk = unhex(tok[6], &l4), *epk = unhex(tok[7], &l5);
            uint8_t sk[4 * SLH_N], pk[2 * SLH_N];
            slh_keygen_internal(&c, sks, skp, pks, sk, pk);
            ok = l4 == p->sk_bytes && l5 == p->pk_bytes && memcmp(sk, esk, l4) == 0 && memcmp(pk, epk, l5) == 0;
            free(sks); free(skp); free(pks); free(esk); free(epk);
        } else if (tok[0][0] == 'V' && nt == 9) {
            size_t lc, lm, lp, ls;
            uint8_t *cx = unhex(tok[4], &lc), *msg = unhex(tok[5], &lm), *pk = unhex(tok[6], &lp),
                    *sig = unhex(tok[7], &ls);
            int expect = atoi(tok[8]);
            int got;
            if (lp != p->pk_bytes) got = 0;
            else if (tok[3][0] == 'E') got = slh_verify(&c, msg, lm, cx, lc, sig, ls, pk);
            else {
                slh_msg M = {{msg}, {lm}, 1};
                got = slh_verify_internal(&c, &M, sig, ls, pk);
            }
            ok = (got == expect);
            free(cx); free(msg); free(pk); free(sig);
        } else if (tok[0][0] == 'G' && nt == 9) {
            size_t la, lc, lm, lk, ls;
            uint8_t *ar = unhex(tok[4], &la), *cx = unhex(tok[5], &lc), *msg = unhex(tok[6], &lm),
                    *sk = unhex(tok[7], &lk), *esig = unhex(tok[8], &ls);
            uint8_t *sig = (uint8_t *)malloc(p->sig_bytes);
            const uint8_t *addrnd = la ? ar : NULL;
            if (la && la != SLH_N) ok = 0;
            else if (lk != p->sk_bytes) ok = 0;
            else {
                if (tok[3][0] == 'E') slh_sign(&c, msg, lm, cx, lc, sk, addrnd, sig);
                else {
                    slh_msg M = {{msg}, {lm}, 1};
                    slh_sign_internal(&c, &M, sk, addrnd, sig);
                }
                ok = ls == p->sig_bytes && memcmp(sig, esig, ls) == 0;
                /* and check our own signature with our own verify */
                if (ok) {
                    slh_ctx v;
                    slh_ctx_setup(&v, p, hb);
                    if (tok[3][0] == 'E') ok = slh_verify(&v, msg, lm, cx, lc, sig, p->sig_bytes, sk + 2 * SLH_N);
                    else {
                        slh_msg M = {{msg}, {lm}, 1};
                        ok = slh_verify_internal(&v, &M, sig, p->sig_bytes, sk + 2 * SLH_N);
                    }
                }
            }
            free(ar); free(cx); free(msg); free(sk); free(esig); free(sig);
        } else {
            fprintf(stderr, "malformed line kind=%s tokens=%d\n", tok[0], nt);
            ok = 0;
        }
        double dt = now_s() - t0;
        if (ok) ty->pass++;
        else {
            ty->fail++;
            total_fail++;
            printf("FAIL %s %s %s tcId=%s\n", file, tok[1], kind, tok[2]);
        }
        if (dt > 2.0) {
            printf("  progress: %s %s %s tcId=%s %s (%.1f s)\n", file, tok[1], kind, tok[2], ok ? "PASS" : "FAIL", dt);
            fflush(stdout);
        }
    }
    free(line);
    if (f != stdin) fclose(f);
    par_free(&ps);
    printf("%-34s %-20s %-8s %6s %6s %6s\n", "file", "set", "kind", "pass", "fail", "skip");
    for (int i = 0; i < ntallies; i++) {
        char k[128];
        strcpy(k, tallies[i].key);
        char *a = strtok(k, "|"), *b = strtok(NULL, "|"), *c3 = strtok(NULL, "|");
        printf("%-34s %-20s %-8s %6d %6d %6d\n", a, b, c3, tallies[i].pass, tallies[i].fail, tallies[i].skip);
    }
    printf("backend=%s hooks=%s elapsed=%.1f s total_fail=%d\n", hb->name, nohooks ? "off" : "on",
           now_s() - t_start, total_fail);
    return total_fail ? 1 : 0;
}

/* ---------------------------------------------------------------- gen */

/* deterministic test seeds: SHA-256(label)[0:16] */
static void derive(const char *label, const char *set, const char *what, uint8_t out[SLH_N]) {
    char buf[256];
    uint8_t dg[32];
    snprintf(buf, sizeof buf, "slh-bench/%s/%s/%s", label, set, what);
    sha256_once((const uint8_t *)buf, strlen(buf), dg);
    memcpy(out, dg, SLH_N);
}

static void mkdir_p(const char *d) {
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s", d);
    for (char *p = tmp + 1; *p; p++)
        if (*p == '/') {
            *p = 0;
            mkdir(tmp, 0755);
            *p = '/';
        }
    mkdir(tmp, 0755);
}

static int cmd_gen(int argc, char **argv) {
    const slh_params *p = slh_params_get(argv[0]);
    const char *outdir = argv[1];
    const slh_hash_backend *hb = backend_by_name(opt_str(argc, argv, "--backend", "sw"));
    int nthreads = atoi(opt_str(argc, argv, "--threads", "16"));
    int nmsg = atoi(opt_str(argc, argv, "--nmsg", "3"));
    const char *cache_dir = opt_str(argc, argv, "--cache", NULL);
    int nohooks = opt_flag(argc, argv, "--nohooks");
    if (!p) return 2;
    char dir[1024], path[1200];
    snprintf(dir, sizeof dir, "%s/%s", outdir, p->name);
    mkdir_p(dir);
    if (cache_dir) mkdir_p(cache_dir);
    par_state ps;
    par_init(&ps, nthreads, cache_dir);
    FILE *log = NULL;
    snprintf(path, sizeof path, "%s/gen_log.txt", dir);
    log = fopen(path, "a");
    const char *keys[2] = {"A", "B"};
    uint8_t skA[4 * SLH_N], pkA[2 * SLH_N];
    for (int kk = 0; kk < 2; kk++) {
        uint8_t sks[SLH_N], skp[SLH_N], pks[SLH_N], sk[4 * SLH_N], pk[2 * SLH_N];
        derive(keys[kk], p->name, "sk_seed", sks);
        derive(keys[kk], p->name, "sk_prf", skp);
        derive(keys[kk], p->name, "pk_seed", pks);
        slh_ctx c;
        slh_ctx_setup(&c, p, hb);
        if (!nohooks) par_attach(&c, &ps);
        double t0 = now_s();
        slh_keygen_internal(&c, sks, skp, pks, sk, pk);
        double dt = now_s() - t0;
        printf("%s keygen key=%s: %.3f s wall (threads=%d, hooks=%s, tree_from_disk=%d), sha256 blocks=%llu\n",
               p->name, keys[kk], dt, nohooks ? 1 : nthreads, nohooks ? "off" : "on", ps.last_loaded_from_disk,
               (unsigned long long)c.st.blocks);
        if (log)
            fprintf(log, "keygen key=%s wall_s=%.3f threads=%d hooks=%s from_disk=%d blocks=%llu backend=%s\n",
                    keys[kk], dt, nohooks ? 1 : nthreads, nohooks ? "off" : "on", ps.last_loaded_from_disk,
                    (unsigned long long)c.st.blocks, hb->name);
        snprintf(path, sizeof path, "%s/pk_%s.bin", dir, keys[kk]);
        write_file(path, pk, sizeof pk);
        snprintf(path, sizeof path, "%s/sk_%s.bin", dir, keys[kk]);
        write_file(path, sk, sizeof sk);
        if (kk == 0) {
            memcpy(skA, sk, sizeof sk);
            memcpy(pkA, pk, sizeof pk);
        }
    }
    /* message: 32 bytes (like a firmware image digest); pure signature, empty context, deterministic */
    int fails = 0;
    uint8_t *sig = (uint8_t *)malloc(p->sig_bytes);
    for (int i = 0; i < nmsg; i++) {
        char lbl[64];
        uint8_t msg[32];
        snprintf(lbl, sizeof lbl, "slh-bench/message/%d", i);
        sha256_once((const uint8_t *)lbl, strlen(lbl), msg);
        slh_ctx c;
        slh_ctx_setup(&c, p, hb);
        if (!nohooks) par_attach(&c, &ps);
        double t0 = now_s();
        slh_sign(&c, msg, sizeof msg, NULL, 0, skA, NULL, sig);
        double dt = now_s() - t0;
        slh_ctx v;
        slh_ctx_setup(&v, p, hb);
        double t1 = now_s();
        int ok = slh_verify(&v, msg, sizeof msg, NULL, 0, sig, p->sig_bytes, pkA);
        double dv = now_s() - t1;
        fails += !ok;
        printf("%s sign msg=%d: %.3f s wall (blocks=%llu), sig=%u bytes, verify=%s (%.3f ms)\n", p->name, i, dt,
               (unsigned long long)c.st.blocks, p->sig_bytes, ok ? "PASS" : "FAIL", dv * 1e3);
        if (log)
            fprintf(log, "sign msg=%d wall_s=%.3f blocks=%llu sig_bytes=%u verify=%s backend=%s threads=%d hooks=%s\n",
                    i, dt, (unsigned long long)c.st.blocks, p->sig_bytes, ok ? "PASS" : "FAIL", hb->name,
                    nohooks ? 1 : nthreads, nohooks ? "off" : "on");
        snprintf(path, sizeof path, "%s/msg_%d.bin", dir, i);
        write_file(path, msg, sizeof msg);
        snprintf(path, sizeof path, "%s/sig_%d.bin", dir, i);
        write_file(path, sig, p->sig_bytes);
    }
    free(sig);
    if (log) fclose(log);
    par_free(&ps);
    return fails ? 1 : 0;
}

/* Sign message 0 entirely without hooks (the reference single-threaded path) and compare with sig_0.bin */
static int cmd_refsign(int argc, char **argv) {
    const slh_params *p = slh_params_get(argv[0]);
    const char *outdir = argv[1];
    const slh_hash_backend *hb = backend_by_name(opt_str(argc, argv, "--backend", "sw"));
    char dir[1024], path[1200];
    size_t lsk, lm, ls;
    snprintf(dir, sizeof dir, "%s/%s", outdir, p->name);
    snprintf(path, sizeof path, "%s/sk_A.bin", dir);
    uint8_t *sk = read_file(path, &lsk);
    snprintf(path, sizeof path, "%s/msg_0.bin", dir);
    uint8_t *msg = read_file(path, &lm);
    snprintf(path, sizeof path, "%s/sig_0.bin", dir);
    uint8_t *esig = read_file(path, &ls);
    if (!sk || !msg || !esig) return 2;
    uint8_t *sig = (uint8_t *)malloc(p->sig_bytes);
    slh_ctx c;
    slh_ctx_setup(&c, p, hb);
    double t0 = now_s();
    slh_sign(&c, msg, lm, NULL, 0, sk, NULL, sig);
    double dt = now_s() - t0;
    int same = ls == p->sig_bytes && memcmp(sig, esig, ls) == 0;
    printf("%s reference sign (single thread, no hooks, backend=%s): %.1f s, blocks=%llu, identical to sig_0.bin: %s\n",
           p->name, hb->name, dt, (unsigned long long)c.st.blocks, same ? "YES" : "NO");
    snprintf(path, sizeof path, "%s/gen_log.txt", dir);
    FILE *log = fopen(path, "a");
    if (log) {
        fprintf(log, "refsign msg=0 wall_s=%.1f blocks=%llu threads=1 hooks=off backend=%s identical=%s\n", dt,
                (unsigned long long)c.st.blocks, hb->name, same ? "YES" : "NO");
        fclose(log);
    }
    return same ? 0 : 1;
}

/* ---------------------------------------------------------------- bench */

static int cmd_bench(int argc, char **argv) {
    const slh_params *p = slh_params_get(argv[0]);
    const char *outdir = argv[1];
    const slh_hash_backend *hb = backend_by_name(opt_str(argc, argv, "--backend", "sw"));
    int iters = atoi(opt_str(argc, argv, "--iters", "200"));
    char dir[1024], path[1200];
    size_t lpk, lpkb, lm, ls;
    snprintf(dir, sizeof dir, "%s/%s", outdir, p->name);
    snprintf(path, sizeof path, "%s/pk_A.bin", dir);
    uint8_t *pk = read_file(path, &lpk);
    snprintf(path, sizeof path, "%s/pk_B.bin", dir);
    uint8_t *pkB = read_file(path, &lpkb);
    snprintf(path, sizeof path, "%s/msg_0.bin", dir);
    uint8_t *msg = read_file(path, &lm);
    snprintf(path, sizeof path, "%s/sig_0.bin", dir);
    uint8_t *sig = read_file(path, &ls);
    if (!pk || !pkB || !msg || !sig) return 2;
    uint8_t *sig2 = (uint8_t *)malloc(ls), *msg2 = (uint8_t *)malloc(lm);
    memcpy(sig2, sig, ls);
    sig2[ls / 2] ^= 0x01;
    memcpy(msg2, msg, lm);
    msg2[0] ^= 0x01;
    struct {
        const char *name;
        const uint8_t *pk, *m, *s;
        int expect;
    } cases[4] = {{"valid", pk, msg, sig, 1},
                  {"sig_byte_flipped", pk, msg, sig2, 0},
                  {"msg_byte_flipped", pk, msg2, sig, 0},
                  {"wrong_public_key", pkB, msg, sig, 0}};
    int fails = 0;
    for (int ci = 0; ci < 4; ci++) {
        slh_ctx c;
        slh_ctx_setup(&c, p, hb);
        int r = slh_verify(&c, cases[ci].m, lm, NULL, 0, cases[ci].s, ls, cases[ci].pk);
        slh_stats one = c.st;
        double t0 = now_s();
        int allok = 1;
        for (int i = 0; i < iters; i++) {
            slh_ctx_setup(&c, p, hb);
            allok &= (slh_verify(&c, cases[ci].m, lm, NULL, 0, cases[ci].s, ls, cases[ci].pk) == r);
        }
        double us = (now_s() - t0) / iters * 1e6;
        int ok = (r == cases[ci].expect) && allok;
        fails += !ok;
        printf("%-20s %-17s result=%-7s expected=%-7s %s  avg=%9.1f us  sha256_calls=%llu blocks=%llu "
               "(F=%llu H=%llu T=%llu H_msg=%llu)  backend=%s iters=%d\n",
               p->name, cases[ci].name, r ? "valid" : "invalid", cases[ci].expect ? "valid" : "invalid",
               ok ? "PASS" : "FAIL", us, (unsigned long long)one.sha_calls, (unsigned long long)one.blocks,
               (unsigned long long)one.f, (unsigned long long)one.h, (unsigned long long)one.t,
               (unsigned long long)one.hmsg, hb->name, iters);
    }
    return fails ? 1 : 0;
}

/* ---------------------------------------------------------------- header for the ESP32 */

static void emit_array(FILE *f, const char *name, const uint8_t *p, size_t n) {
    fprintf(f, "static const uint8_t %s[%zu] = {", name, n);
    for (size_t i = 0; i < n; i++) fprintf(f, "%s0x%02x%s", (i % 16) ? "" : "\n    ", p[i], (i + 1 < n) ? "," : "");
    fprintf(f, "\n};\n");
}

static int cmd_header(int argc, char **argv) {
    const char *outdir = argv[0];
    const char *out = argv[1];
    (void)argc;
    const char *sets[3] = {"128s", "128f", "128-24"};
    const char *ids[3] = {"s128s", "s128f", "s128_24"};
    FILE *f = fopen(out, "w");
    if (!f) return 2;
    fprintf(f, "/* Generated by: slh_tool header. Keys A/B, message 0 and its signature (pure SLH-DSA, empty context,\n"
               " * deterministic). Verified on the Mac before writing. Do not edit by hand. */\n");
    fprintf(f, "#pragma once\n#include <stdint.h>\n\n");
    for (int i = 0; i < 3; i++) {
        const slh_params *p = slh_params_get(sets[i]);
        char dir[1024], path[1200], nm[64];
        size_t l1, l2, l3, l4;
        snprintf(dir, sizeof dir, "%s/%s", outdir, p->name);
        snprintf(path, sizeof path, "%s/pk_A.bin", dir);
        uint8_t *pk = read_file(path, &l1);
        snprintf(path, sizeof path, "%s/pk_B.bin", dir);
        uint8_t *pkB = read_file(path, &l2);
        snprintf(path, sizeof path, "%s/msg_0.bin", dir);
        uint8_t *msg = read_file(path, &l3);
        snprintf(path, sizeof path, "%s/sig_0.bin", dir);
        uint8_t *sig = read_file(path, &l4);
        if (!pk || !pkB || !msg || !sig || l4 != p->sig_bytes) {
            fprintf(stderr, "missing data for %s\n", p->name);
            return 2;
        }
        slh_ctx c;
        slh_ctx_setup(&c, p, &slh_hash_sw);
        if (!slh_verify(&c, msg, l3, NULL, 0, sig, l4, pk)) {
            fprintf(stderr, "signature for %s does not verify, refusing to emit\n", p->name);
            return 1;
        }
        fprintf(f, "/* %s: sig %u bytes, verify on Mac (sw): %llu SHA-256 calls, %llu compressions */\n", p->name,
                p->sig_bytes, (unsigned long long)c.st.sha_calls, (unsigned long long)c.st.blocks);
        snprintf(nm, sizeof nm, "%s_pk", ids[i]);
        emit_array(f, nm, pk, l1);
        snprintf(nm, sizeof nm, "%s_pk_other", ids[i]);
        emit_array(f, nm, pkB, l2);
        snprintf(nm, sizeof nm, "%s_msg", ids[i]);
        emit_array(f, nm, msg, l3);
        snprintf(nm, sizeof nm, "%s_sig", ids[i]);
        emit_array(f, nm, sig, l4);
        fprintf(f, "static const uint32_t %s_mac_blocks = %lluu;\n\n", ids[i], (unsigned long long)c.st.blocks);
    }
    fclose(f);
    printf("wrote %s\n", out);
    return 0;
}

/* ---------------------------------------------------------------- SHA-256 speed */

static int cmd_shaspeed(int argc, char **argv) {
    (void)argc;
    (void)argv;
    const slh_hash_backend *bks[2] = {&slh_hash_sw,
#ifdef SLH_HAVE_COMMONCRYPTO
                                      &slh_hash_cc
#else
                                      NULL
#endif
    };
    for (int b = 0; b < 2; b++) {
        if (!bks[b]) continue;
        const slh_params *p = slh_params_get("128s");
        slh_ctx c;
        uint8_t adrs[SLH_ADRS_BYTES] = {0}, x[16] = {1}, y[16];
        slh_ctx_setup(&c, p, bks[b]);
        slh_ctx_seed(&c, x, x);
        int N = 2000000;
        double t0 = now_s();
        for (int i = 0; i < N; i++) {
            slh_H(&c, adrs, x, x, y);
            x[0] ^= y[0];
        }
        double dt = now_s() - t0;
        printf("backend %-12s: %.1f ns per H() call (1 SHA-256 compression + clone/final)\n", bks[b]->name,
               dt / N * 1e9);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr,
                "usage: slh_tool selftest | shaspeed | kat <lines|-> [--backend sw|sw-1b|cc] [--threads N] [--nohooks]"
                " [--set S] [--kind K] [--max-per-group N]\n"
                "       gen <set> <outdir> [--threads N] [--cache DIR] [--nmsg N] [--nohooks]\n"
                "       refsign <set> <outdir> | bench <set> <outdir> [--iters N] [--backend sw|sw-1b|cc]\n"
                "       header <outdir> <out.h>\n");
        return 2;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "selftest") == 0) return cmd_selftest();
    if (strcmp(cmd, "shaspeed") == 0) return cmd_shaspeed(argc - 2, argv + 2);
    if (strcmp(cmd, "kat") == 0 && argc >= 3) return cmd_kat(argc - 2, argv + 2);
    if (strcmp(cmd, "gen") == 0 && argc >= 4) return cmd_gen(argc - 2, argv + 2);
    if (strcmp(cmd, "refsign") == 0 && argc >= 4) return cmd_refsign(argc - 2, argv + 2);
    if (strcmp(cmd, "bench") == 0 && argc >= 4) return cmd_bench(argc - 2, argv + 2);
    if (strcmp(cmd, "header") == 0 && argc >= 4) return cmd_header(argc - 2, argv + 2);
    fprintf(stderr, "bad command\n");
    return 2;
}
