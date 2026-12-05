// A file out of an HFS+ volume inside a UDIF disk image (SharedSupport.dmg).
//
// UDIF: a "koly" trailer points at an XML plist whose blkx entries are base64
// "mish" blocks, one per partition: runs of 512-byte sectors, each raw (1),
// zero (0, 2) or compressed. SharedSupport.dmg is all raw; compressed runs are
// refused. The HFS+ partition is the one with "H+" at byte 1024.
// HFS+: the catalog B-tree's leaf records name every file; a file record holds
// its first 8 extents, the extents B-tree the rest.
#include "setup.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t be64(const uint8_t *p) { return (uint64_t)be32(p) << 32 | be32(p + 4); }

static HANDLE img;
static uint64_t fork_off;                     // koly's data fork offset
typedef struct { uint32_t type; uint64_t sector, count, off, len; } run;
static run *runs;
static uint32_t nruns;

static int pread_img(uint64_t off, void *buf, DWORD len) {
    OVERLAPPED o = { 0 };
    o.Offset = (DWORD)off; o.OffsetHigh = (DWORD)(off >> 32);
    DWORD got = 0;
    return ReadFile(img, buf, len, &got, &o) && got == len ? 0 : -1;
}

// bytes of the partition (sector 0 = its first) into buf
static int pread_part(uint64_t off, uint8_t *buf, uint64_t len) {
    while (len) {
        uint64_t sec = off / 512;
        uint32_t lo = 0, hi = nruns;
        while (lo < hi) { uint32_t m = (lo + hi) / 2; if (runs[m].sector + runs[m].count <= sec) lo = m + 1; else hi = m; }
        if (lo == nruns || runs[lo].sector > sec) return -1;
        run *r = &runs[lo];
        uint64_t in = off - r->sector * 512, n = r->count * 512 - in;
        if (n > len) n = len;
        if (n > 0x4000000) n = 0x4000000;
        if (r->type == 1) { if (pread_img(fork_off + r->off + in, buf, (DWORD)n)) return -1; }
        else if (r->type == 0 || r->type == 2) memset(buf, 0, n);
        else { fprintf(stderr, "xnuwin-setup: compressed disk image runs (type 0x%x) are not supported\n", r->type); return -1; }
        buf += n; off += n; len -= n;
    }
    return 0;
}

static int b64(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}
static uint8_t *unbase64(const char *s, const char *end, size_t *n) {
    uint8_t *o = malloc((size_t)(end - s) * 3 / 4 + 4);
    uint32_t acc = 0; int bits = 0;
    *n = 0;
    for (; s < end; s++) {
        int v = b64(*s);
        if (v < 0) continue;
        acc = acc << 6 | (uint32_t)v; bits += 6;
        if (bits >= 8) { bits -= 8; o[(*n)++] = (uint8_t)(acc >> bits); }
    }
    return o;
}

// the partition with an HFS+ volume: its runs
static int find_hfs(void) {
    uint8_t k[512];
    LARGE_INTEGER sz;
    GetFileSizeEx(img, &sz);
    if (pread_img((uint64_t)sz.QuadPart - 512, k, 512) || memcmp(k, "koly", 4)) FAIL("not a UDIF disk image (no koly trailer)\n");
    fork_off = be64(k + 0x18);
    uint64_t xo = be64(k + 0xD8), xl = be64(k + 0xE0);
    char *xml = malloc(xl + 1);
    if (!xml || pread_img(xo, xml, (DWORD)xl)) FAIL("cannot read the disk image's plist\n");
    xml[xl] = 0;
    for (char *d = strstr(xml, "<data>"); d; d = strstr(d + 6, "<data>")) {
        char *e = strstr(d, "</data>");
        if (!e) break;
        size_t n;
        uint8_t *m = unbase64(d + 6, e, &n);
        if (n >= 204 && !memcmp(m, "mish", 4)) {
            uint32_t c = be32(m + 200);
            if (204 + 40ull * c <= n) {
                free(runs);
                runs = malloc(sizeof *runs * (c ? c : 1)); nruns = 0;
                for (uint32_t i = 0; i < c; i++) {
                    const uint8_t *q = m + 204 + 40 * i;
                    uint32_t t = be32(q);
                    if (t == 0x7FFFFFFE || t == 0xFFFFFFFF) continue;         // comment, end
                    runs[nruns++] = (run){ t, be64(q + 8), be64(q + 16), be64(q + 24), be64(q + 32) };
                }
                uint8_t vh[2];
                if (nruns && !pread_part(1024, vh, 2) && (!memcmp(vh, "H+", 2) || !memcmp(vh, "HX", 2))) { free(m); free(xml); return 0; }
            }
        }
        free(m);
    }
    free(xml);
    FAIL("no HFS+ volume in the disk image\n");
}

typedef struct { uint32_t start, count; } ext;
static uint32_t bsize;

static int read_fork(const ext *e, int ne, uint64_t off, uint8_t *buf, uint64_t len) {
    uint64_t base = 0;
    for (int i = 0; i < ne && len; i++) {
        uint64_t elen = (uint64_t)e[i].count * bsize;
        if (off < base + elen) {
            uint64_t in = off - base, n = elen - in < len ? elen - in : len;
            if (pread_part((uint64_t)e[i].start * bsize + in, buf, n)) return -1;
            buf += n; off += n; len -= n;
        }
        base += elen;
    }
    return len ? -1 : 0;
}

// Every leaf record of a B-tree (a fork), to cb(record, length); cb returns nonzero to stop
static int btree_leaves(const ext *e, int ne, int (*cb)(const uint8_t *, uint32_t, void *), void *ctx) {
    uint8_t h[512];
    if (read_fork(e, ne, 0, h, 512)) return -1;
    uint32_t node = be32(h + 14 + 10);
    uint16_t nsize = be16(h + 14 + 18);
    uint8_t *nb = malloc(nsize);
    while (node) {
        if (read_fork(e, ne, (uint64_t)node * nsize, nb, nsize)) { free(nb); return -1; }
        uint16_t nrec = be16(nb + 10);
        for (uint16_t i = 0; i < nrec; i++) {
            uint16_t o = be16(nb + nsize - 2 * (i + 1)), o2 = be16(nb + nsize - 2 * (i + 2));
            if (o >= nsize || o2 > nsize || o2 <= o) continue;
            if (cb(nb + o, (uint32_t)(o2 - o), ctx)) { free(nb); return 0; }
        }
        node = be32(nb);                                  // fLink
    }
    free(nb);
    return 0;
}

typedef struct { const char *suffix; uint32_t id; uint64_t size; ext e[8]; char name[256]; } want;

static int cat_cb(const uint8_t *r, uint32_t len, void *ctx) {
    want *w = ctx;
    uint16_t kl = be16(r);
    if (len < 2u + kl + 88 + 80) return 0;
    const uint8_t *d = r + 2 + kl + (kl & 1);
    if (be16(d) != 2) return 0;                           // a file record
    uint16_t nl = be16(r + 6);
    char name[256];
    int k = 0;
    for (uint16_t i = 0; i < nl && k < 255; i++) { uint16_t c = be16(r + 8 + 2 * i); name[k++] = c < 128 ? (char)c : '?'; }
    name[k] = 0;
    size_t sl = strlen(w->suffix);
    uint64_t size = be64(d + 88);
    if ((size_t)k < sl || _stricmp(name + k - sl, w->suffix) || size <= w->size) return 0;
    w->id = be32(d + 8); w->size = size;
    for (int i = 0; i < 8; i++) { w->e[i].start = be32(d + 88 + 16 + 8 * i); w->e[i].count = be32(d + 88 + 20 + 8 * i); }
    snprintf(w->name, sizeof w->name, "%s", name);
    return 0;
}

typedef struct { uint32_t id; ext *e; int n, cap; } more;
static int ext_cb(const uint8_t *r, uint32_t len, void *ctx) {
    more *m = ctx;
    if (len < 12 + 64 || be16(r) != 10 || r[2] != 0 || be32(r + 4) != m->id) return 0;
    for (int i = 0; i < 8; i++) {
        uint32_t s = be32(r + 12 + 8 * i), c = be32(r + 16 + 8 * i);
        if (!c) continue;
        if (m->n == m->cap) { m->cap = m->cap ? m->cap * 2 : 16; m->e = realloc(m->e, sizeof *m->e * (size_t)m->cap); }
        m->e[m->n++] = (ext){ s, c };
    }
    return 0;
}

int dmg_extract(const WCHAR *dmg, const char *suffix, const WCHAR *out) {
    img = CreateFileW(dmg, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (img == INVALID_HANDLE_VALUE) FAIL("cannot open %ls\n", dmg);
    if (find_hfs()) return -1;
    uint8_t vh[512];
    if (pread_part(1024, vh, 512)) FAIL("cannot read the HFS+ volume header\n");
    bsize = be32(vh + 40);
    ext cat[8], exts[8];
    for (int i = 0; i < 8; i++) {
        cat[i] = (ext){ be32(vh + 0x110 + 16 + 8 * i), be32(vh + 0x110 + 20 + 8 * i) };
        exts[i] = (ext){ be32(vh + 0xC0 + 16 + 8 * i), be32(vh + 0xC0 + 20 + 8 * i) };
    }
    want w = { suffix, 0, 0, { { 0, 0 } }, "" };
    if (btree_leaves(cat, 8, cat_cb, &w) || !w.id) FAIL("no *%s file in the HFS+ volume\n", suffix);
    // its extents: the first 8 in the record, the rest in the extents B-tree
    uint64_t have = 0;
    for (int i = 0; i < 8; i++) have += w.e[i].count;
    more m = { w.id, NULL, 0, 0 };
    for (int i = 0; i < 8; i++) if (w.e[i].count) { if (m.n == m.cap) { m.cap = m.cap ? m.cap * 2 : 16; m.e = realloc(m.e, sizeof *m.e * (size_t)m.cap); } m.e[m.n++] = w.e[i]; }
    if (have * bsize < w.size) btree_leaves(exts, 8, ext_cb, &m);
    SAY("%s: %.2f GB in %d extents\n", w.name, (double)w.size / (1 << 30), m.n);
    // "-": to stdout, a pipe (tar takes the members it wants out of the update zip as it goes by, without the zip on disk)
    int to_stdout = !wcscmp(out, L"-");
    HANDLE o = to_stdout ? GetStdHandle(STD_OUTPUT_HANDLE) : create_out(out);
    if (o == INVALID_HANDLE_VALUE) FAIL("cannot create %ls\n", out);
    uint8_t *buf = malloc(1 << 24);
    for (uint64_t off = 0; off < w.size;) {
        uint64_t n = w.size - off < (1 << 24) ? w.size - off : (1 << 24);
        DWORD put;
        if (read_fork(m.e, m.n, off, buf, n) || !WriteFile(o, buf, (DWORD)n, &put, NULL) || put != n) { CloseHandle(o); FAIL("copying %s failed at %llu\n", w.name, (unsigned long long)off); }
        off += n;
        if (verbose && !(off % (1ull << 30))) SAY("  %.0f GB\n", (double)off / (1 << 30));
    }
    CloseHandle(o);
    CloseHandle(img);
    free(buf);
    return 0;
}
