/* Mac accelerator: slh_ctx hooks that compute large trees with threads
 * and keep (optionally on disk) the full XMSS tree for SLH-DSA-SHA2-128-24 (h' = 22).
 * The SLH-DSA logic itself stays in lib/slh_dsa.c: the hook only parallelises the same
 * slh_xmss_node / slh_fors_node calls and combines nodes with the same slh_H. */
#ifndef PAR_H
#define PAR_H

#include "../lib/slh_dsa.h"

typedef struct {
    int nthreads;
    uint32_t xmss_min_hp; /* XMSS hook only for trees with h' >= this (default 16) */
    uint32_t fors_min_z;  /* FORS hook for nodes of height >= this (default 14) */
    const char *cache_dir;/* NULL: do not store the tree on disk */
    /* single-entry cache of the full XMSS tree */
    int have;
    uint8_t key[SLH_N * 2 + 9];
    uint32_t hp;
    uint8_t *nodes;
    double last_build_s;
    int last_loaded_from_disk;
} par_state;

void par_init(par_state *ps, int nthreads, const char *cache_dir);
void par_free(par_state *ps);
void par_attach(slh_ctx *c, par_state *ps);
double now_s(void);

#endif
