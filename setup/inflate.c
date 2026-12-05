// Deflate (RFC 1951) decoding: stored, fixed and dynamic Huffman blocks.
// Canonical Huffman codes are decoded a bit at a time from per-length counts,
// which is short and fast enough for the few hundred MB setup inflates.
#include "decode.h"
#include <string.h>

typedef struct {
    const uint8_t *in; size_t in_len, pos;
    uint32_t bitbuf; int bitcnt;
    uint8_t *out; size_t cap, n;
    int bad;
} st;

static int bits(st *s, int need) {
    uint32_t v = s->bitbuf;
    while (s->bitcnt < need) {
        if (s->pos >= s->in_len) { s->bad = 1; return 0; }
        v |= (uint32_t)s->in[s->pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
    s->bitbuf = v >> need;
    s->bitcnt -= need;
    return (int)(v & ((1u << need) - 1));
}

typedef struct { short count[16], symbol[320]; } huff;

static int decode(st *s, const huff *h) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len < 16; len++) {
        code |= bits(s, 1);
        int count = h->count[len];
        if (code - count < first) return h->symbol[index + (code - first)];
        index += count; first += count;
        first <<= 1; code <<= 1;
        if (s->bad) return -1;
    }
    s->bad = 1;
    return -1;
}

static int build(huff *h, const short *len, int n) {
    short offs[16];
    memset(h->count, 0, sizeof h->count);
    for (int i = 0; i < n; i++) h->count[len[i]]++;
    if (h->count[0] == n) return 0;
    int left = 1;
    for (int l = 1; l < 16; l++) { left <<= 1; left -= h->count[l]; if (left < 0) return -1; }
    offs[1] = 0;
    for (int l = 1; l < 15; l++) offs[l + 1] = (short)(offs[l] + h->count[l]);
    for (int i = 0; i < n; i++) if (len[i]) h->symbol[offs[len[i]]++] = (short)i;
    return left;                                         // > 0: incomplete (allowed for single codes)
}

static const short lbase[29] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const short lext[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const short dbase[30] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
                                 4097, 6145, 8193, 12289, 16385, 24577 };
static const short dext[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

static int codes(st *s, const huff *lh, const huff *dh) {
    for (;;) {
        int sym = decode(s, lh);
        if (sym < 0 || s->bad) return -1;
        if (sym < 256) {
            if (s->n >= s->cap) return -1;
            s->out[s->n++] = (uint8_t)sym;
        } else if (sym == 256) return 0;
        else {
            sym -= 257;
            if (sym >= 29) return -1;
            int len = lbase[sym] + bits(s, lext[sym]);
            int ds = decode(s, dh);
            if (ds < 0 || ds >= 30) return -1;
            size_t dist = (size_t)dbase[ds] + (size_t)bits(s, dext[ds]);
            if (s->bad || dist > s->n || s->n + (size_t)len > s->cap) return -1;
            uint8_t *o = s->out + s->n;
            for (int i = 0; i < len; i++) o[i] = o[(ptrdiff_t)i - (ptrdiff_t)dist];
            s->n += (size_t)len;
        }
    }
}

static int fixed(st *s) {
    static huff lh, dh;
    static int ready;
    if (!ready) {
        short l[320];
        int i = 0;
        for (; i < 144; i++) l[i] = 8;
        for (; i < 256; i++) l[i] = 9;
        for (; i < 280; i++) l[i] = 7;
        for (; i < 288; i++) l[i] = 8;
        build(&lh, l, 288);
        for (i = 0; i < 30; i++) l[i] = 5;
        build(&dh, l, 30);
        ready = 1;
    }
    return codes(s, &lh, &dh);
}

static int dynamic(st *s) {
    static const short order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    short lengths[320];
    huff lh, dh;
    int nlen = bits(s, 5) + 257, ndist = bits(s, 5) + 1, ncode = bits(s, 4) + 4;
    if (s->bad || nlen > 286 || ndist > 30) return -1;
    int i = 0;
    for (; i < ncode; i++) lengths[order[i]] = (short)bits(s, 3);
    for (; i < 19; i++) lengths[order[i]] = 0;
    if (build(&lh, lengths, 19) != 0) return -1;
    for (i = 0; i < nlen + ndist;) {
        int sym = decode(s, &lh);
        if (sym < 0) return -1;
        if (sym < 16) lengths[i++] = (short)sym;
        else {
            short len = 0;
            int rep;
            if (sym == 16) { if (!i) return -1; len = lengths[i - 1]; rep = 3 + bits(s, 2); }
            else if (sym == 17) rep = 3 + bits(s, 3);
            else rep = 11 + bits(s, 7);
            if (i + rep > nlen + ndist) return -1;
            while (rep--) lengths[i++] = len;
        }
    }
    if (!lengths[256]) return -1;
    int e = build(&lh, lengths, nlen);
    if (e < 0 || (e > 0 && nlen - lh.count[0] != 1)) return -1;
    e = build(&dh, lengths + nlen, ndist);
    if (e < 0 || (e > 0 && ndist - dh.count[0] != 1)) return -1;
    return codes(s, &lh, &dh);
}

int inflate_raw(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    st s = { in, in_len, 0, 0, 0, out, out_cap, 0, 0 };
    int last;
    do {
        last = bits(&s, 1);
        int type = bits(&s, 2);
        if (s.bad) return -1;
        if (type == 0) {                                 // stored
            s.bitbuf = 0; s.bitcnt = 0;
            if (s.pos + 4 > in_len) return -1;
            unsigned len = in[s.pos] | (unsigned)in[s.pos + 1] << 8;
            s.pos += 4;
            if (s.pos + len > in_len || s.n + len > out_cap) return -1;
            memcpy(out + s.n, in + s.pos, len);
            s.pos += len; s.n += len;
        } else if (type == 1) { if (fixed(&s)) return -1; }
        else if (type == 2) { if (dynamic(&s)) return -1; }
        else return -1;
    } while (!last);
    *out_len = s.n;
    return 0;
}

int inflate_zlib(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (in_len < 2 || (in[0] & 0x0F) != 8 || ((in[0] << 8) | in[1]) % 31 || (in[1] & 0x20)) return -1;
    return inflate_raw(in + 2, in_len - 2, out, out_cap, out_len);
}
