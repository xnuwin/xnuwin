// .xz (one stream, its first block, LZMA2 filter only) as pbzx chunks hold it.
// The whole output is the dictionary: a pbzx chunk is decoded at once into a
// buffer of its known size, so matches reach back into it directly.
//
// LZMA2 chunks: 0x00 end; 0x01/0x02 stored (with/without dictionary reset);
// 0x80..0xFF LZMA, bits 5-6 = what is reset (state, +properties, +dictionary),
// unpacked size in bits 0-4 and two bytes, packed size in two bytes, then the
// properties byte when they change. Every LZMA chunk starts a new range coder.
#include "decode.h"
#include <stdlib.h>
#include <string.h>

#define NPROB_BITS 11
#define PROB_INIT (1 << (NPROB_BITS - 1))
#define MOVE_BITS 5

typedef uint16_t prob;

typedef struct {
    const uint8_t *in, *end;
    uint32_t range, code;
    int bad;
} rc;

static void rc_init(rc *r, const uint8_t *in, const uint8_t *end) {
    r->in = in; r->end = end; r->range = 0xFFFFFFFF; r->code = 0; r->bad = 0;
    if (end - in < 5 || in[0]) { r->bad = 1; return; }
    for (int i = 1; i < 5; i++) r->code = r->code << 8 | in[i];
    r->in += 5;
}
static inline void rc_norm(rc *r) {
    if (r->range < (1u << 24)) {
        r->range <<= 8;
        r->code = r->code << 8 | (r->in < r->end ? *r->in++ : (r->bad = 1, 0));
    }
}
static inline int rc_bit(rc *r, prob *p) {
    rc_norm(r);
    uint32_t bound = (r->range >> NPROB_BITS) * *p;
    if (r->code < bound) { r->range = bound; *p += ((1 << NPROB_BITS) - *p) >> MOVE_BITS; return 0; }
    r->range -= bound; r->code -= bound; *p -= *p >> MOVE_BITS;
    return 1;
}
static inline uint32_t rc_direct(rc *r, int n) {
    uint32_t v = 0;
    while (n--) {
        rc_norm(r);
        r->range >>= 1;
        uint32_t t = (r->code - r->range) >> 31;             // 1 if code < range
        r->code -= r->range & (t - 1);
        v = v << 1 | (1 - t);
    }
    return v;
}
static uint32_t tree(rc *r, prob *p, int nbits) {
    uint32_t m = 1;
    for (int i = 0; i < nbits; i++) m = m << 1 | (uint32_t)rc_bit(r, p + m);
    return m - (1u << nbits);
}
static uint32_t rtree(rc *r, prob *p, int nbits) {           // reverse bit order
    uint32_t m = 1, v = 0;
    for (int i = 0; i < nbits; i++) { int b = rc_bit(r, p + m); m = m << 1 | (uint32_t)b; v |= (uint32_t)b << i; }
    return v;
}

typedef struct { prob choice, choice2, low[16][8], mid[16][8], high[256]; } lenc;

typedef struct {
    int lc, lp, pb;
    uint32_t state, rep[4];
    prob is_match[12 << 4], is_rep[12], is_rep_g0[12], is_rep_g1[12], is_rep_g2[12], is_rep0_long[12 << 4];
    prob pos_slot[4][64], pos_special[115], align[16];
    lenc len, rep_len;
    prob *lit;
    size_t lit_n;
} lzma;

static void probs_reset(prob *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = PROB_INIT; }

static void lzma_reset(lzma *z) {
    z->state = 0;
    memset(z->rep, 0, sizeof z->rep);
    probs_reset(z->is_match, sizeof z->is_match / sizeof(prob));
    probs_reset(z->is_rep, 12); probs_reset(z->is_rep_g0, 12); probs_reset(z->is_rep_g1, 12); probs_reset(z->is_rep_g2, 12);
    probs_reset(z->is_rep0_long, sizeof z->is_rep0_long / sizeof(prob));
    probs_reset(&z->pos_slot[0][0], sizeof z->pos_slot / sizeof(prob));
    probs_reset(z->pos_special, 115); probs_reset(z->align, 16);
    probs_reset((prob *)&z->len, sizeof z->len / sizeof(prob));
    probs_reset((prob *)&z->rep_len, sizeof z->rep_len / sizeof(prob));
    probs_reset(z->lit, z->lit_n);
}

static int set_props(lzma *z, uint8_t p) {
    if (p >= 9 * 5 * 5) return -1;
    z->lc = p % 9; p /= 9; z->lp = p % 5; z->pb = p / 5;
    if (z->lc + z->lp > 4) return -1;                     // LZMA2's limit
    size_t n = (size_t)0x300 << (z->lc + z->lp);
    if (n > z->lit_n) { free(z->lit); z->lit = malloc(n * sizeof(prob)); z->lit_n = n; }
    if (!z->lit) return -1;
    return 0;
}

static uint32_t len_decode(rc *r, lenc *l, uint32_t pos_state) {
    if (!rc_bit(r, &l->choice)) return tree(r, l->low[pos_state], 3);
    if (!rc_bit(r, &l->choice2)) return 8 + tree(r, l->mid[pos_state], 3);
    return 16 + tree(r, l->high, 8);
}

// One LZMA chunk: unpacked bytes into out[*pos ..], from packed[0 .. plen)
static int lzma_chunk(lzma *z, const uint8_t *packed, size_t plen, uint8_t *out, size_t *pos, size_t unpacked) {
    rc r;
    rc_init(&r, packed, packed + plen);
    size_t p = *pos, end = p + unpacked;
    uint32_t pb_mask = (1u << z->pb) - 1, lp_mask = (1u << z->lp) - 1;
    while (p < end && !r.bad) {
        uint32_t ps = (uint32_t)p & pb_mask, s = z->state;
        if (!rc_bit(&r, &z->is_match[(s << 4) + ps])) {               // literal
            uint8_t prev = p ? out[p - 1] : 0;
            prob *lp = z->lit + 0x300 * ((((uint32_t)p & lp_mask) << z->lc) + ((uint32_t)prev >> (8 - z->lc)));
            uint32_t sym = 1;
            if (s >= 7) {                                              // matched literal
                if (z->rep[0] >= p) return -1;
                uint32_t mb = out[p - z->rep[0] - 1];
                do {
                    uint32_t mbit = (mb >> 7) & 1;
                    mb <<= 1;
                    int b = rc_bit(&r, lp + ((1 + mbit) << 8) + sym);
                    sym = sym << 1 | (uint32_t)b;
                    if (mbit != (uint32_t)b) break;
                } while (sym < 0x100);
            }
            while (sym < 0x100) sym = sym << 1 | (uint32_t)rc_bit(&r, lp + sym);
            out[p++] = (uint8_t)sym;
            z->state = s < 4 ? 0 : s < 10 ? s - 3 : s - 6;
            continue;
        }
        uint32_t len;
        if (rc_bit(&r, &z->is_rep[s])) {                              // a repeated distance
            if (!rc_bit(&r, &z->is_rep_g0[s])) {
                if (!rc_bit(&r, &z->is_rep0_long[(s << 4) + ps])) {    // short rep: one byte at rep0
                    if (z->rep[0] >= p) return -1;
                    out[p] = out[p - z->rep[0] - 1]; p++;
                    z->state = s < 7 ? 9 : 11;
                    continue;
                }
            } else {
                uint32_t d;
                if (!rc_bit(&r, &z->is_rep_g1[s])) d = z->rep[1];
                else {
                    if (!rc_bit(&r, &z->is_rep_g2[s])) d = z->rep[2];
                    else { d = z->rep[3]; z->rep[3] = z->rep[2]; }
                    z->rep[2] = z->rep[1];
                }
                z->rep[1] = z->rep[0]; z->rep[0] = d;
            }
            len = len_decode(&r, &z->rep_len, ps);
            z->state = s < 7 ? 8 : 11;
        } else {                                                       // a new distance
            z->rep[3] = z->rep[2]; z->rep[2] = z->rep[1]; z->rep[1] = z->rep[0];
            len = len_decode(&r, &z->len, ps);
            z->state = s < 7 ? 7 : 10;
            uint32_t slot = tree(&r, z->pos_slot[len < 4 ? len : 3], 6), dist;
            if (slot < 4) dist = slot;
            else {
                int nd = (int)(slot >> 1) - 1;
                dist = (2 | (slot & 1)) << nd;
                if (slot < 14) dist += rtree(&r, z->pos_special + dist - slot, nd);
                else { dist += rc_direct(&r, nd - 4) << 4; dist += rtree(&r, z->align, 4); }
                if (dist == 0xFFFFFFFF) break;                         // end marker (not used in LZMA2)
            }
            z->rep[0] = dist;
        }
        len += 2;
        if (z->rep[0] >= p || p + len > end) return -1;
        uint8_t *o = out + p;
        size_t back = (size_t)z->rep[0] + 1;
        for (uint32_t i = 0; i < len; i++) o[i] = o[(ptrdiff_t)i - (ptrdiff_t)back];
        p += len;
    }
    if (r.bad || p != end) return -1;
    *pos = p;
    return 0;
}

static int varint(const uint8_t **p, const uint8_t *end, uint64_t *v) {
    *v = 0;
    for (int i = 0; i < 9; i++) {
        if (*p >= end) return -1;
        uint8_t b = *(*p)++;
        *v |= (uint64_t)(b & 0x7F) << (7 * i);
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

int xz_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len) {
    static const uint8_t magic[6] = { 0xFD, '7', 'z', 'X', 'Z', 0 };
    if (in_len < 12 + 12 || memcmp(in, magic, 6)) return -1;
    const uint8_t *p = in + 12, *end = in + in_len;
    size_t hs = ((size_t)p[0] + 1) * 4;                    // block header
    if (!p[0] || p + hs > end) return -1;
    const uint8_t *h = p + 2, *hend = p + hs - 4;
    uint8_t flags = p[1];
    uint64_t v;
    if ((flags & 0x03) != 0) return -1;                   // one filter: LZMA2
    if (flags & 0x40) { if (varint(&h, hend, &v)) return -1; }   // compressed size
    if (flags & 0x80) { if (varint(&h, hend, &v)) return -1; }   // uncompressed size
    uint64_t id, psize;
    if (varint(&h, hend, &id) || id != 0x21 || varint(&h, hend, &psize) || psize != 1) return -1;
    p += hs;

    lzma z;
    memset(&z, 0, sizeof z);
    size_t pos = 0;
    int need_props = 1, ok = -1;
    while (p < end) {
        uint8_t c = *p++;
        if (c == 0) { ok = pos == out_len ? 0 : -1; break; }
        if (c == 1 || c == 2) {                            // stored
            if (end - p < 2) break;
            size_t n = ((size_t)p[0] << 8 | p[1]) + 1;
            p += 2;
            if ((size_t)(end - p) < n || pos + n > out_len) break;
            memcpy(out + pos, p, n);
            p += n; pos += n;
            continue;
        }
        if (c < 0x80 || end - p < 4) break;
        size_t un = ((size_t)(c & 0x1F) << 16 | (size_t)p[0] << 8 | p[1]) + 1;
        size_t pk = ((size_t)p[2] << 8 | p[3]) + 1;
        p += 4;
        int reset = (c >> 5) & 3;
        if (reset >= 2) {
            if (p >= end || set_props(&z, *p++)) break;
            need_props = 0;
        }
        if (need_props) break;
        if (reset >= 1) lzma_reset(&z);
        if ((size_t)(end - p) < pk || pos + un > out_len) break;
        if (lzma_chunk(&z, p, pk, out, &pos, un)) break;
        p += pk;
    }
    free(z.lit);
    return ok;
}
