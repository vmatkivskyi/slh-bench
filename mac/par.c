#include "par.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

double now_s(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + ts.tv_nsec * 1e-9;
}

void par_init(par_state *ps, int nthreads, const char *cache_dir) {
    memset(ps, 0, sizeof *ps);
    ps->nthreads = nthreads > 0 ? nthreads : 1;
    ps->xmss_min_hp = 16;
    ps->fors_min_z = 14;
    ps->cache_dir = cache_dir;
}

void par_free(par_state *ps) {
    free(ps->nodes);
    ps->nodes = NULL;
    ps->have = 0;
}

/* ---------------------------------------------------------------- parallel for */

typedef struct par_job par_job;
typedef void (*par_fn)(slh_ctx *wc, uint64_t begin, uint64_t end, void *arg);

struct par_job {
    const slh_ctx *parent;
    par_fn fn;
    void *arg;
    uint64_t count, chunk;
    _Atomic uint64_t next;
    slh_stats *stats; /* one per thread */
};

typedef struct {
    par_job *job;
    int id;
} par_worker;

static void *par_thread(void *vp) {
    par_worker *w = (par_worker *)vp;
    par_job *j = w->job;
    slh_ctx wc = *j->parent; /* a copy: its own counters and its own copy of the seeded state */
    wc.xmss_hook = NULL;
    wc.fors_hook = NULL;
    memset(&wc.st, 0, sizeof wc.st);
    for (;;) {
        uint64_t b = atomic_fetch_add(&j->next, j->chunk);
        if (b >= j->count) break;
        uint64_t e = b + j->chunk;
        if (e > j->count) e = j->count;
        j->fn(&wc, b, e, j->arg);
    }
    j->stats[w->id] = wc.st;
    return NULL;
}

static void par_for(slh_ctx *c, int nthreads, uint64_t count, uint64_t chunk, par_fn fn, void *arg) {
    par_job job;
    pthread_t th[256];
    par_worker wk[256];
    slh_stats st[256];
    if (nthreads > 256) nthreads = 256;
    if ((uint64_t)nthreads > count) nthreads = (int)count;
    if (nthreads < 1) nthreads = 1;
    job.parent = c;
    job.fn = fn;
    job.arg = arg;
    job.count = count;
    job.chunk = chunk ? chunk : 1;
    atomic_init(&job.next, 0);
    job.stats = st;
    for (int i = 0; i < nthreads; i++) {
        wk[i].job = &job;
        wk[i].id = i;
        pthread_create(&th[i], NULL, par_thread, &wk[i]);
    }
    for (int i = 0; i < nthreads; i++) {
        pthread_join(th[i], NULL);
        slh_stats_add(&c->st, &st[i]);
    }
}

/* ---------------------------------------------------------------- XMSS: full tree */

typedef struct {
    const uint8_t *adrs;
    uint8_t *nodes;
    uint64_t in_off, out_off;
    uint32_t level;
} xmss_arg;

static void leaf_fn(slh_ctx *wc, uint64_t b, uint64_t e, void *vp) {
    xmss_arg *a = (xmss_arg *)vp;
    for (uint64_t i = b; i < e; i++) slh_xmss_node(wc, (uint32_t)i, 0, a->adrs, a->nodes + i * SLH_N);
}

static void level_fn(slh_ctx *wc, uint64_t b, uint64_t e, void *vp) {
    xmss_arg *a = (xmss_arg *)vp;
    uint8_t adrs[SLH_ADRS_BYTES];
    memcpy(adrs, a->adrs, SLH_ADRS_BYTES);
    slh_adrs_set_type_clear(adrs, SLH_TREE);
    slh_adrs_set_height(adrs, a->level);
    for (uint64_t i = b; i < e; i++) {
        const uint8_t *ch = a->nodes + (a->in_off + 2 * i) * SLH_N;
        slh_adrs_set_index(adrs, (uint32_t)i);
        slh_H(wc, adrs, ch, ch + SLH_N, a->nodes + (a->out_off + i) * SLH_N);
    }
}

static uint64_t level_off(uint32_t hp, uint32_t z) {
    uint64_t off = 0;
    for (uint32_t l = 0; l < z; l++) off += 1ull << (hp - l);
    return off;
}

static void hexs(char *dst, const uint8_t *p, size_t n) {
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        dst[2 * i] = hx[p[i] >> 4];
        dst[2 * i + 1] = hx[p[i] & 15];
    }
    dst[2 * n] = 0;
}

static void cache_path(par_state *ps, slh_ctx *c, const uint8_t *adrs, char *out, size_t outlen) {
    /* name without SK.seed: PK.seed + tree address + a short fingerprint SHA-256(SK.seed || PK.seed) */
    sha256_sw_ctx h;
    uint8_t dg[32];
    char a[2 * SLH_N + 1], t[19], f[9];
    sha256_sw_init(&h);
    sha256_sw_update(&h, c->sk_seed, SLH_N);
    sha256_sw_update(&h, c->pk_seed, SLH_N);
    sha256_sw_final(&h, dg);
    hexs(a, c->pk_seed, SLH_N);
    hexs(t, adrs, 9);
    hexs(f, dg, 4);
    snprintf(out, outlen, "%s/xmss_%s_%s_%s.bin", ps->cache_dir, a, t, f);
}

static int ensure_tree(par_state *ps, slh_ctx *c, const uint8_t *adrs) {
    uint8_t key[sizeof ps->key];
    uint32_t hp = c->p->hp;
    uint64_t total = level_off(hp, hp) + 1;
    memcpy(key, c->pk_seed, SLH_N);
    memcpy(key + SLH_N, c->sk_seed, SLH_N);
    memcpy(key + 2 * SLH_N, adrs, 9); /* layer + tree address */
    if (ps->have && ps->hp == hp && memcmp(ps->key, key, sizeof key) == 0) return 0;
    free(ps->nodes);
    ps->have = 0;
    ps->nodes = (uint8_t *)malloc(total * SLH_N);
    if (!ps->nodes) return -1;
    double t0 = now_s();
    char path[1024];
    ps->last_loaded_from_disk = 0;
    if (ps->cache_dir) {
        cache_path(ps, c, adrs, path, sizeof path);
        FILE *fp = fopen(path, "rb");
        if (fp) {
            size_t rd = fread(ps->nodes, SLH_N, total, fp);
            fclose(fp);
            if (rd == total) {
                /* spot check of the cache: recompute 8 leaves from scratch */
                int ok = 1;
                slh_ctx wc = *c;
                wc.xmss_hook = NULL;
                wc.fors_hook = NULL;
                for (int s = 0; s < 8 && ok; s++) {
                    uint32_t i = (uint32_t)(((uint64_t)s * 2654435761u) % (1ull << hp));
                    uint8_t leaf[SLH_N];
                    slh_xmss_node(&wc, i, 0, adrs, leaf);
                    ok = memcmp(leaf, ps->nodes + (uint64_t)i * SLH_N, SLH_N) == 0;
                }
                if (ok) {
                    ps->last_loaded_from_disk = 1;
                    goto done;
                }
                fprintf(stderr, "cache %s failed spot check, rebuilding\n", path);
            }
        }
    }
    {
        xmss_arg a;
        a.adrs = adrs;
        a.nodes = ps->nodes;
        par_for(c, ps->nthreads, 1ull << hp, 256, leaf_fn, &a);
        for (uint32_t z = 1; z <= hp; z++) {
            a.in_off = level_off(hp, z - 1);
            a.out_off = level_off(hp, z);
            a.level = z;
            par_for(c, ps->nthreads, 1ull << (hp - z), 4096, level_fn, &a);
        }
    }
    if (ps->cache_dir) {
        FILE *fp = fopen(path, "wb");
        if (fp) {
            fwrite(ps->nodes, SLH_N, total, fp);
            fclose(fp);
        }
    }
done:
    ps->last_build_s = now_s() - t0;
    memcpy(ps->key, key, sizeof key);
    ps->hp = hp;
    ps->have = 1;
    return 0;
}

static int xmss_hook(slh_ctx *c, uint32_t i, uint32_t z, const uint8_t *adrs, uint8_t *out) {
    par_state *ps = (par_state *)c->user;
    if (c->p->hp < ps->xmss_min_hp || z == 0) return 0;
    if (ensure_tree(ps, c, adrs)) return 0;
    memcpy(out, ps->nodes + (level_off(ps->hp, z) + i) * SLH_N, SLH_N);
    return 1;
}

/* ---------------------------------------------------------------- FORS: subtrees in parallel */

typedef struct {
    const uint8_t *adrs;
    uint32_t base, zsub;
    uint8_t *sub;
} fors_arg;

static void fors_fn(slh_ctx *wc, uint64_t b, uint64_t e, void *vp) {
    fors_arg *a = (fors_arg *)vp;
    for (uint64_t t = b; t < e; t++) slh_fors_node(wc, a->base + (uint32_t)t, a->zsub, a->adrs, a->sub + t * SLH_N);
}

static int fors_hook(slh_ctx *c, uint32_t i, uint32_t z, const uint8_t *adrs_in, uint8_t *out) {
    par_state *ps = (par_state *)c->user;
    const uint32_t s = 6;
    uint8_t sub[(1u << 6) * SLH_N], adrs[SLH_ADRS_BYTES];
    if (z < ps->fors_min_z || z < s) return 0;
    fors_arg a;
    a.adrs = adrs_in;
    a.base = i << s;
    a.zsub = z - s;
    a.sub = sub;
    par_for(c, ps->nthreads, 1u << s, 1, fors_fn, &a);
    memcpy(adrs, adrs_in, SLH_ADRS_BYTES);
    for (uint32_t l = 1; l <= s; l++) {
        uint32_t cnt = 1u << (s - l);
        slh_adrs_set_height(adrs, z - s + l);
        for (uint32_t t = 0; t < cnt; t++) {
            slh_adrs_set_index(adrs, (i << (s - l)) + t);
            slh_H(c, adrs, sub + 2 * t * SLH_N, sub + (2 * t + 1) * SLH_N, sub + t * SLH_N);
        }
    }
    memcpy(out, sub, SLH_N);
    return 1;
}

void par_attach(slh_ctx *c, par_state *ps) {
    c->user = ps;
    c->xmss_hook = xmss_hook;
    c->fors_hook = fors_hook;
}
