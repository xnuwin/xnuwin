// The macOS system volume, read-only, from the installer's own archive: the
// decoded payload (system.aar, an Apple Archive) and xnuwin-setup's index of it
// (system.idx, common/sysidx.h). Both are mapped; a file's contents are a range
// of the archive, handed out as a view of one file-backed section. What a
// sealed system volume is on macOS, with Apple's format as the image.
#include "sysvol.h"
#include "../common/sysidx.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct sysvol {
    HANDLE idxf, idxm, aarf, aarm;     // files and their mappings
    const uint8_t *idx;
    const sysidx_header *h;
    const sysidx_inode *inodes;
    const sysidx_dent *dents;
    const char *names;
    uint64_t aar_size;
    uint32_t *up;                      // sysvol_path: each inode index's folder (an inode index; the root: itself) and
    uint32_t *upname;                  //   its name there (a dent), made on first use; a hard link keeps one of its names
};

static void fail(char *err, size_t n, const char *what, const WCHAR *path) { snprintf(err, n, "%s %ls (%lu)", what, path, GetLastError()); }

sysvol *sysvol_open(const WCHAR *dir, char *err, size_t errlen) {
    WCHAR ip[1024], ap[1024];
    _snwprintf(ip, 1024, L"%ls\\system.idx", dir);
    _snwprintf(ap, 1024, L"%ls\\system.aar", dir);
    sysvol *v = calloc(1, sizeof *v);
    v->idxf = CreateFileW(ip, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (v->idxf == INVALID_HANDLE_VALUE) { fail(err, errlen, "cannot open", ip); free(v); return NULL; }
    v->idxm = CreateFileMappingW(v->idxf, NULL, PAGE_READONLY, 0, 0, NULL);
    v->idx = v->idxm ? MapViewOfFile(v->idxm, FILE_MAP_READ, 0, 0, 0) : NULL;
    LARGE_INTEGER isz; GetFileSizeEx(v->idxf, &isz);
    v->h = (const sysidx_header *)v->idx;
    if (!v->idx || (uint64_t)isz.QuadPart < sizeof *v->h || memcmp(v->h->magic, SYSIDX_MAGIC, 8) ||
        v->h->names_off + v->h->names_size > (uint64_t)isz.QuadPart || !v->h->ninodes) {
        fail(err, errlen, "not a system volume index:", ip); sysvol_close(v); return NULL;
    }
    v->inodes = (const sysidx_inode *)(v->idx + v->h->inodes_off);
    v->dents = (const sysidx_dent *)(v->idx + v->h->dents_off);
    v->names = (const char *)(v->idx + v->h->names_off);
    v->aarf = CreateFileW(ap, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_RANDOM_ACCESS, NULL);
    LARGE_INTEGER asz;
    if (v->aarf == INVALID_HANDLE_VALUE || !GetFileSizeEx(v->aarf, &asz) || (uint64_t)asz.QuadPart != v->h->aar_size) {
        fail(err, errlen, "the archive does not match its index:", ap); sysvol_close(v); return NULL;
    }
    v->aar_size = (uint64_t)asz.QuadPart;
    v->aarm = CreateFileMappingW(v->aarf, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!v->aarm) { fail(err, errlen, "cannot map", ap); sysvol_close(v); return NULL; }
    return v;
}

void sysvol_close(sysvol *v) {
    if (!v) return;
    if (v->idx) UnmapViewOfFile(v->idx);
    if (v->idxm) CloseHandle(v->idxm);
    if (v->idxf && v->idxf != INVALID_HANDLE_VALUE) CloseHandle(v->idxf);
    if (v->aarm) CloseHandle(v->aarm);
    if (v->aarf && v->aarf != INVALID_HANDLE_VALUE) CloseHandle(v->aarf);
    free(v->up); free(v->upname);
    free(v);
}

// ids are index + 2, so the root is 2 as on APFS (CoreServices assumes it: file reference URLs, its file-id tree),
// and 0 and 1 are never one
static const sysidx_inode *ino(sysvol *v, uint64_t id) { return id >= 2 && id - 2 < v->h->ninodes ? &v->inodes[id - 2] : NULL; }

int sysvol_inode_get(sysvol *v, uint64_t id, apfs_inode *out) {
    const sysidx_inode *n = ino(v, id);
    memset(out, 0, sizeof *out);
    if (!n) return -1;
    out->id = id; out->private_id = id;
    out->size = n->size;
    out->create_ns = out->mod_ns = out->change_ns = out->access_ns = n->mtime_ns;
    out->uid = n->uid; out->gid = n->gid; out->nlink = n->nlink;
    out->mode = (uint16_t)n->mode;
    if ((n->mode & 0170000) == 040000) out->nlink = n->count;   // as APFS reports directories: children
    return 0;
}

int sysvol_dir_lookup(sysvol *v, uint64_t dir, const char *name, uint64_t *id) {
    const sysidx_inode *d = ino(v, dir);
    if (!d || (d->mode & 0170000) != 040000) return -1;
    int64_t lo = d->first, hi = (int64_t)d->first + d->count - 1;
    while (lo <= hi) {
        int64_t m = (lo + hi) / 2;
        int c = sysidx_cmp(v->names + v->dents[m].name, name);
        if (!c) { *id = (uint64_t)v->dents[m].inode + 2; return 0; }
        if (c < 0) lo = m + 1; else hi = m - 1;
    }
    return -1;
}

int sysvol_readdir(sysvol *v, uint64_t dir, int (*cb)(void *, const char *, uint64_t, int), void *ctx) {
    const sysidx_inode *d = ino(v, dir);
    if (!d) return -1;
    for (uint32_t i = d->first; i < d->first + d->count; i++) {
        const sysidx_inode *n = &v->inodes[v->dents[i].inode];
        unsigned t = n->mode & 0170000;
        if (cb(ctx, v->names + v->dents[i].name, (uint64_t)v->dents[i].inode + 2, t == 040000 ? 4 : t == 0120000 ? 10 : 8)) break;
    }
    return 0;
}

int sysvol_link(sysvol *v, uint64_t id, char *out, size_t n) {
    const sysidx_inode *x = ino(v, id);
    if (!x || (x->mode & 0170000) != 0120000) return -1;
    snprintf(out, n, "%s", v->names + x->link);
    return 0;
}

HANDLE sysvol_section(sysvol *v, uint64_t id, uint64_t *size, uint64_t *offset) {
    const sysidx_inode *x = ino(v, id);
    if (!x || (x->mode & 0170000) != 0100000 || x->data + x->size > v->aar_size) return NULL;
    HANDLE d = NULL;
    DuplicateHandle(GetCurrentProcess(), v->aarm, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
    *size = x->size; *offset = x->data;
    return d;
}

int64_t sysvol_read(sysvol *v, uint64_t id, uint64_t off, void *buf, uint64_t len) {
    const sysidx_inode *x = ino(v, id);
    if (!x) return -1;
    if (off >= x->size) return 0;
    if (len > x->size - off) len = x->size - off;
    OVERLAPPED o = { 0 };
    uint64_t at = x->data + off;
    o.Offset = (DWORD)at; o.OffsetHigh = (DWORD)(at >> 32);
    DWORD got = 0;
    return ReadFile(v->aarf, buf, (DWORD)len, &got, &o) ? (int64_t)got : -1;
}

uint32_t sysvol_firmlinks(sysvol *v, const char **first) {
    *first = v->names + v->h->firm_off;
    return v->h->nfirm;
}

// the path of inode id in the volume, "" for the root, from the folders up (what fsgetpath asks); 0, or -1
int sysvol_path(sysvol *v, uint64_t id, char *out, size_t n) {
    if (!ino(v, id) || n < 2) return -1;
    if (!v->up) {                                          // every entry's folder, once: 425,000 inodes, ~3 MB
        uint32_t ni = v->h->ninodes;
        v->up = malloc((size_t)ni * 4); v->upname = malloc((size_t)ni * 4);
        if (!v->up || !v->upname) { free(v->up); free(v->upname); v->up = v->upname = NULL; return -1; }
        memset(v->up, 0xff, (size_t)ni * 4);
        v->up[0] = 0;                                      // the root (index 0, id 2)
        for (uint32_t d = 0; d < ni; d++) {
            const sysidx_inode *x = &v->inodes[d];
            if ((x->mode & 0170000) != 040000) continue;
            for (uint32_t i = x->first; i < x->first + x->count && i < v->h->ndents; i++) {
                uint32_t c = v->dents[i].inode;
                if (c < ni && v->up[c] == 0xffffffffu) { v->up[c] = d; v->upname[c] = i; }
            }
        }
    }
    const char *parts[256];
    int np = 0;
    for (uint32_t i = (uint32_t)(id - 2); i != 0; i = v->up[i]) {
        if (v->up[i] == 0xffffffffu || np == 256) return -1;   // not reachable from the root
        parts[np++] = v->names + v->dents[v->upname[i]].name;
    }
    size_t o = 0;
    out[0] = 0;
    while (np--) {
        int w = snprintf(out + o, n - o, "/%s", parts[np]);
        if (w < 0 || (size_t)w >= n - o) return -1;
        o += (size_t)w;
    }
    return 0;
}
