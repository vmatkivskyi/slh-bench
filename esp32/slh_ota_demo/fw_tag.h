/* Version tag of the OTA demo firmware (README, "Post-quantum signed OTA demo").
 *
 * Every image carries one fw_tag with its own version. The receiver reads the new image back from flash, finds
 * the tag by its magic and refuses the update unless the tag's version equals the signed version, so a package
 * cannot label an image with a version it was not built as. tools/ota_sign checks the same before signing.
 *
 * The magic is random. The firmware compares against the magic of its own tag object, never against a second
 * copy of these bytes, so the magic occurs exactly once in an image; the receiver and the signer both require that.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define FW_TAG_MAGIC {0x55, 0xcb, 0x84, 0x99, 0x78, 0xf8, 0x5d, 0xdb, 0xa9, 0x11, 0xa6, 0x1f, 0xe9, 0xf6, 0xf9, 0x63}

typedef struct {
    uint8_t magic[16];
    uint8_t version_be[4];     /* big-endian, like the package header */
    uint8_t version_inv_be[4]; /* bitwise complement of version, so a stray copy of the magic is not taken as a tag */
} fw_tag;

static inline uint32_t fw_tag_get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* Scanner over an image given in pieces. Feed every piece in order; afterwards count is the number of places
 * where magic occurs, and version is valid when count == 1 and the complement matched. */
typedef struct {
    const uint8_t *magic;
    uint8_t tail[sizeof(fw_tag) - 1];
    size_t ntail;
    unsigned count;
    int complement_ok;
    uint32_t version;
} fw_tag_scan;

static inline void fw_tag_scan_init(fw_tag_scan *s, const uint8_t *magic) {
    s->magic = magic;
    s->ntail = 0;
    s->count = 0;
    s->complement_ok = 0;
    s->version = 0;
}

static inline void fw_tag_scan_check(fw_tag_scan *s, const uint8_t *t) {
    for (int i = 0; i < 16; i++)
        if (t[i] != s->magic[i]) return;
    s->count++;
    uint32_t v = fw_tag_get32(t + 16), inv = fw_tag_get32(t + 20);
    s->version = v;
    s->complement_ok = (inv == (uint32_t)~v);
}

/* Checks every start position whose whole tag lies in tail || piece. A tag that has not fully arrived yet stays
 * in the tail and is checked with the next piece; one that never completes does not count. */
static inline void fw_tag_scan_feed(fw_tag_scan *s, const uint8_t *p, size_t n) {
    const size_t T = sizeof(fw_tag);
    uint8_t win[2 * sizeof(fw_tag)];
    /* starts inside the tail: assemble tail || first bytes of the piece */
    size_t take = n < T ? n : T;
    for (size_t i = 0; i < s->ntail; i++) win[i] = s->tail[i];
    for (size_t i = 0; i < take; i++) win[s->ntail + i] = p[i];
    size_t wlen = s->ntail + take;
    for (size_t st = 0; st < s->ntail && st + T <= wlen; st++) fw_tag_scan_check(s, win + st);
    /* starts inside the piece */
    for (size_t st = 0; st + T <= n; st++) fw_tag_scan_check(s, p + st);
    /* new tail: the last T-1 bytes of tail || piece */
    if (n >= T - 1) {
        for (size_t i = 0; i < T - 1; i++) s->tail[i] = p[n - (T - 1) + i];
        s->ntail = T - 1;
    } else {
        size_t keep = s->ntail + n > T - 1 ? T - 1 : s->ntail + n;
        uint8_t all[2 * sizeof(fw_tag)];
        for (size_t i = 0; i < s->ntail; i++) all[i] = s->tail[i];
        for (size_t i = 0; i < n; i++) all[s->ntail + i] = p[i];
        for (size_t i = 0; i < keep; i++) s->tail[i] = all[s->ntail + n - keep + i];
        s->ntail = keep;
    }
}
