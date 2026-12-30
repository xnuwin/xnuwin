// The shared region: what XNU's vm_shared_region.c does for dyld's shared cache.
//
// The first process's dyld calls shared_region_map_and_slide_2_np with the
// cache files (fds of a mounted cryptex), their mappings and a slide. That
// slide then holds for every process this server serves, as XNU's does until
// reboot. The region is built here once, as sections every process maps:
//   - a mapping whose file offset Windows can map directly (64 KB aligned, no
//     slide info): the cache file's own section (server/vfs.c), at that offset
//   - any other: copied into a section of its own; with mappings that share a
//     64 KB granule (contiguous, the next one not aligned) in the same one
//   - slide info (version 2, x86_64) is applied to the copy once, as XNU's
//     pager does page by page: processes then share the slid pages until they
//     write to them (copy-on-write views in the loader)
#include "vfs.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "../common/logline.h"
#define LOG(...) log_line("[xnuwin-server] " __VA_ARGS__)
#define GRAN 0x10000ull                // Windows' allocation granularity: views start on it

#define MAX_VIEWS 64
static SRWLOCK lk = SRWLOCK_INIT;
static struct {
    int up;
    uint64_t slide;
    int n;
    xw_srview v[MAX_VIEWS];            // section: an index into sec[]
    HANDLE sec[MAX_VIEWS];
    int nsec;
} sr;

static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }

// dyld_cache_slide_info2: version, page_size, page_starts_offset/count, page_extras_offset/count,
// delta_mask, value_add. Each page's first pointer is page_starts[i] * 4; each pointer holds
// the distance to the next in its delta bits.
static int rebase_chain(uint8_t *page, uint32_t psize, uint32_t off, uint64_t delta_mask, uint64_t value_add, uint64_t slide) {
    unsigned shift = (unsigned)__builtin_ctzll(delta_mask) - 2;
    uint64_t delta;
    do {
        if (off + 8 > psize) return -1;
        uint64_t raw = rd64(page + off), value = raw & ~delta_mask;
        delta = (raw & delta_mask) >> shift;
        if (value) value += value_add + slide;
        memcpy(page + off, &value, 8);
        off += (uint32_t)delta;
    } while (delta);
    return 0;
}
static int slide_v2(uint8_t *data, uint64_t size, const uint8_t *si, uint32_t sl, uint64_t slide) {
    if (sl < 40 || rd32(si) != 2) { LOG("slide info version %u: only version 2 is supported\n", sl >= 4 ? rd32(si) : 0); return -1; }
    uint32_t psize = rd32(si + 4), so = rd32(si + 8), sc = rd32(si + 12), eo = rd32(si + 16), ec = rd32(si + 20);
    uint64_t delta_mask = rd64(si + 24), value_add = rd64(si + 32);
    if (!psize || !delta_mask || so + 2ull * sc > sl || eo + 2ull * ec > sl || (uint64_t)sc * psize > size + psize) return -1;
    for (uint32_t i = 0; i < sc; i++) {
        uint16_t e = rd16(si + so + 2 * i);
        uint8_t *page = data + (uint64_t)i * psize;
        if (e == 0x4000) continue;                            // DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE
        if (e & 0x8000) {                                     // ..._ATTR_EXTRA: several chains
            for (uint32_t j = e & 0x3FFF; j < ec; j++) {
                uint16_t x = rd16(si + eo + 2 * j);
                if (rebase_chain(page, psize, (uint32_t)(x & 0x3FFF) * 4, delta_mask, value_add, slide)) return -1;
                if (x & 0x8000) break;                        // ..._ATTR_END
            }
        } else if (rebase_chain(page, psize, (uint32_t)e * 4, delta_mask, value_add, slide)) return -1;
    }
    return 0;
}

static void reset(void) {
    for (int i = 0; i < sr.nsec; i++) if (sr.sec[i]) CloseHandle(sr.sec[i]);
    memset(&sr, 0, sizeof sr);
}

// One request's mappings, in order, become views. A run of mappings whose later members start
// inside a 64 KB granule (contiguous, possibly from several files) shares one copied section.
static int build(const uint8_t *payload, uint32_t plen, uint64_t slide, uint32_t nfiles, uint32_t nmaps) {
    if (nfiles > 16 || nmaps > MAX_VIEWS) return 22;
    uint64_t need = (uint64_t)nfiles * sizeof(xw_srfile) + (uint64_t)nmaps * sizeof(xw_srmap);
    if (need > plen) return 22;
    const xw_srfile *files = (const xw_srfile *)payload;
    const xw_srmap *maps = (const xw_srmap *)(payload + nfiles * sizeof(xw_srfile));
    const uint8_t *tail = payload + need, *end = payload + plen;
    const uint8_t *data[MAX_VIEWS];
    uint32_t fof[MAX_VIEWS];                                  // each mapping's file
    for (uint32_t f = 0, k = 0; f < nfiles; f++)
        for (uint32_t c = 0; c < files[f].nmaps; c++, k++) { if (k >= nmaps) return 22; fof[k] = f; }
    for (uint32_t i = 0; i < nmaps; i++) {
        data[i] = maps[i].data_len ? tail : NULL; tail += maps[i].data_len;
        if (tail > end) return 22;
        if (files[fof[i]].mid < 0 && maps[i].data_len < maps[i].size) return 22;
    }
    DWORD t0 = GetTickCount();
    HANDLE fsec[16] = { 0 };
    uint64_t fsize[16] = { 0 };
    int fsid[16], rc = 0;
    for (uint32_t f = 0; f < nfiles; f++) {
        fsid[f] = -1;
        if (files[f].mid < 0) continue;
        int err = 0;
        uint64_t foff = 0;
        if (!(fsec[f] = vfs_file_section((uint64_t)files[f].mid, files[f].ino, &fsize[f], &foff, &err)) || foff) {
            LOG("shared region: cache file %u: error %d\n", f, err);
            rc = err ? err : 5; goto out;
        }
    }
    for (uint32_t i = 0; i < nmaps;) {
        uint32_t f = fof[i];
        if (files[f].mid >= 0 && maps[i].fileoff + maps[i].size > fsize[f]) { rc = 22; goto out; }
        uint32_t g = i + 1;
        uint64_t total = maps[i].size;
        while (g < nmaps && (maps[g].addr + slide) % GRAN) {
            if (maps[g].addr != maps[g - 1].addr + maps[g - 1].size) {
                LOG("shared region: mapping %u starts inside a 64 KB granule but not right after the one before\n", g);
                rc = 22; goto out;
            }
            total += maps[g].size; g++;
        }
        uint64_t round = (maps[i].size + GRAN - 1) & ~(GRAN - 1);
        if (g == i + 1 && files[f].mid >= 0 && !(maps[i].fileoff % GRAN) && !maps[i].slide_len &&
            maps[i].fileoff + round <= ((fsize[f] + GRAN - 1) & ~(GRAN - 1))) {   // the file's own section
            if (fsid[f] < 0) {
                HANDLE d; DuplicateHandle(GetCurrentProcess(), fsec[f], GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
                fsid[f] = sr.nsec; sr.sec[sr.nsec++] = d;
            }
            sr.v[sr.n++] = (xw_srview){ maps[i].addr + slide, maps[i].size, maps[i].fileoff, (uint64_t)fsid[f], maps[i].fileoff, f, maps[i].maxprot, maps[i].initprot, 0 };
            i = g;
            continue;
        }
        uint64_t cap = (total + GRAN - 1) & ~(GRAN - 1);
        if (cap >= (32ull << 20)) LOG("shared region: a %llu MB section in memory\n", (unsigned long long)(cap >> 20));
        HANDLE s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, (DWORD)(cap >> 32), (DWORD)cap, NULL);
        uint8_t *dst = s ? MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        if (!dst) { if (s) CloseHandle(s); rc = 12; goto out; }
        int sid = sr.nsec;
        sr.sec[sr.nsec++] = s;
        uint64_t off = 0;
        for (uint32_t k = i; k < g; k++, off += maps[k - 1].size) {
            uint32_t fk = fof[k];
            if (data[k]) memcpy(dst + off, data[k], maps[k].size);
            else {
                uint64_t base = maps[k].fileoff & ~(GRAN - 1), lead = maps[k].fileoff - base;
                uint8_t *src = MapViewOfFile(fsec[fk], FILE_MAP_READ, (DWORD)(base >> 32), (DWORD)base, (SIZE_T)(lead + maps[k].size));
                if (!src) { UnmapViewOfFile(dst); rc = 12; goto out; }
                memcpy(dst + off, src + lead, maps[k].size);
                UnmapViewOfFile(src);
            }
            if (maps[k].slide_len) {                      // the slide info is in the cache file (its linkedit)
                uint64_t sb = maps[k].slide_off & ~(GRAN - 1), sl = maps[k].slide_off - sb;
                uint8_t *si = files[fk].mid >= 0 && maps[k].slide_off + maps[k].slide_len <= fsize[fk] ?
                    MapViewOfFile(fsec[fk], FILE_MAP_READ, (DWORD)(sb >> 32), (DWORD)sb, (SIZE_T)(sl + maps[k].slide_len)) : NULL;
                int bad = !si || slide_v2(dst + off, maps[k].size, si + sl, maps[k].slide_len, slide);
                if (si) UnmapViewOfFile(si);
                if (bad) { LOG("shared region: bad slide info for mapping %u\n", k); UnmapViewOfFile(dst); rc = 22; goto out; }
            }
            sr.v[sr.n++] = (xw_srview){ maps[k].addr + slide, maps[k].size, off, (uint64_t)sid, maps[k].fileoff, fk, maps[k].maxprot, maps[k].initprot, 0 };
        }
        UnmapViewOfFile(dst);
        i = g;
    }
    sr.slide = slide;
    sr.up = 1;
    LOG("shared region: %u files, %d mappings in %d sections, slide 0x%llx, ready in %lu ms\n",
        nfiles, sr.n, sr.nsec, (unsigned long long)slide, GetTickCount() - t0);
out:
    for (uint32_t f = 0; f < nfiles; f++) if (fsec[f]) CloseHandle(fsec[f]);
    return rc;
}

// The views with section handles duplicated into the client (one handle per section)
static int give(DWORD client_pid, xw_resp *r, uint8_t **out, uint32_t *outlen) {
    HANDLE cp = OpenProcess(PROCESS_DUP_HANDLE, FALSE, client_pid);
    if (!cp) return 1;
    uint64_t theirs[MAX_VIEWS] = { 0 };
    for (int i = 0; i < sr.nsec; i++) {
        HANDLE t = NULL;
        if (!DuplicateHandle(GetCurrentProcess(), sr.sec[i], cp, &t, SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE, FALSE, 0)) { CloseHandle(cp); return 1; }
        theirs[i] = (uint64_t)t;
    }
    CloseHandle(cp);
    xw_srview *v = malloc(sizeof(xw_srview) * (size_t)sr.n);
    for (int i = 0; i < sr.n; i++) { v[i] = sr.v[i]; v[i].section = theirs[sr.v[i].section]; }
    *out = (uint8_t *)v; *outlen = (uint32_t)(sizeof(xw_srview) * (size_t)sr.n);
    r->o[0] = sr.slide;
    return 0;
}

void shreg_request(DWORD client_pid, const xw_req *q, const uint8_t *payload, uint32_t plen,
                   xw_resp *r, uint8_t **out, uint32_t *outlen) {
    AcquireSRWLockExclusive(&lk);              // held while building: a second dyld waits, then reuses it
    if (q->op == OP_SR_MAP && !sr.up) {
        int e = build(payload, plen, q->a[0], (uint32_t)q->a[1], (uint32_t)q->a[2]);
        if (e) { reset(); r->ret = e; }
    } else if (q->op == OP_SR_MAP && sr.up && q->a[0] != sr.slide) r->ret = 17;   // EEXIST: mapped with another slide
    if (!r->ret && sr.up && give(client_pid, r, out, outlen)) r->ret = 1;
    ReleaseSRWLockExclusive(&lk);
}
