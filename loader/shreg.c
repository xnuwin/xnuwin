// The shared region, the loader's side: dyld's shared cache in every process.
//
//   shared_region_map_and_slide_2_np (the first process): the cache files and
//     mappings dyld asks for go to xnuwin-server, which builds the region once
//     (server/shreg.c). The slide is rounded down to 64 KB, Windows' view
//     granularity; dyld reads the region back through shared_region_check_np,
//     so it follows.
//   shared_region_check_np (every process): maps the region the server has,
//     at its addresses, and returns its start.
//
// The views: code and read-only data are shared read-only views of the
// server's sections, so 4.6 GB of cache costs each process no commit. Data is
// copy-on-write. The 64 KB chunks of code that hold injection sites are
// private copies, patched (placeholders make room for them inside a view).
//
// A fork child maps the same views, copies the parent's patched chunks, and
// copies only the data pages the parent has written.
//
// XNUWIN_SHARED_CACHE=0 turns it off: dyld then loads each dylib on its own.
#include "bsd.h"
#include <psapi.h>

#define GRAN 0x10000ull

typedef PVOID (WINAPI *VirtualAlloc2_t)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
typedef PVOID (WINAPI *MapViewOfFile3_t)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
static VirtualAlloc2_t pVirtualAlloc2;
static MapViewOfFile3_t pMapViewOfFile3;
typedef LONG (NTAPI *NtProtectVirtualMemory_t)(HANDLE, PVOID *, PSIZE_T, ULONG, PULONG);
static NtProtectVirtualMemory_t pNtProtect;

static int enabled = -1;
static int mapped;
static uint64_t base, slide;
static xw_srview *views;
static int nviews;
typedef struct { uint64_t addr, size; int writable, exec; uint64_t section, offset; uint8_t *pg; } group;   // pg: see "the data"
static group groups[64];
static int ngroups;

int vfs_fd_file(int64_t fd, int *mid, uint64_t *ino);

static int is_enabled(void) {
    if (enabled < 0) {
        char v[8] = "";
        enabled = !(GetEnvironmentVariableA("XNUWIN_SHARED_CACHE", v, sizeof v) && v[0] == '0') &&
                  !GetEnvironmentVariableA("XNUWIN_NO_MOUNTS", v, sizeof v);
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        pVirtualAlloc2 = kb ? (VirtualAlloc2_t)(void *)GetProcAddress(kb, "VirtualAlloc2") : NULL;
        pMapViewOfFile3 = kb ? (MapViewOfFile3_t)(void *)GetProcAddress(kb, "MapViewOfFile3") : NULL;
        pNtProtect = (NtProtectVirtualMemory_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtProtectVirtualMemory");
        if (!pVirtualAlloc2 || !pMapViewOfFile3) enabled = 0;   // before Windows 10 1803
    }
    return enabled;
}
int shreg_enabled(void) { return is_enabled(); }
int shreg_writable(uint64_t addr) {                   // in the region's (copy-on-write) data
    for (int g = 0; mapped && g < ngroups; g++)
        if (groups[g].writable && addr >= groups[g].addr && addr < groups[g].addr + groups[g].size) return 1;
    return 0;
}
uint64_t shreg_base(void) { return mapped ? base : 0; }

// Crash reports: "libdispatch.dylib`_dispatch_foo+0x12" for an address in the cache,
// from the image list and each dylib's symbol table (its exported and other global
// symbols: the cache keeps local ones in a separate file). NULL if not in the cache.
static int readable(uint64_t a, uint64_t n) {
    MEMORY_BASIC_INFORMATION m;
    if (!VirtualQuery((void *)a, &m, sizeof m) || m.State != MEM_COMMIT || (m.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return 0;
    return a + n <= (uint64_t)m.BaseAddress + m.RegionSize;
}
// XNUWIN_DUMP_SYMS=a,b,... with XNUWIN_CRASH_CODE=<folder>: at exit, the first 0x600 bytes
// of each named global symbol in the cache, as <folder>\<name>-<address>.bin (tools/dev/crash-dis.sh)
void shreg_dump_syms(void) {
    char names[1024], dir[MAX_PATH];
    if (!mapped || !GetEnvironmentVariableA("XNUWIN_DUMP_SYMS", names, sizeof names) ||
        !GetEnvironmentVariableA("XNUWIN_CRASH_CODE", dir, sizeof dir) || memcmp((void *)base, "dyld_v1", 7)) return;
    // "ptr:0x...": the pointer stored there, named by the cache's symbol at exactly that address (stderr)
    uint64_t ptrs[16]; int nptr = 0;
    for (char *t = names; (t = strstr(t, "ptr:0x")) && nptr < 16; t += 6) {
        uint64_t a = _strtoui64(t + 4, NULL, 16);
        if (!IsBadReadPtr((void *)a, 8)) ptrs[nptr++] = *(uint64_t *)a;
        else LOG("ptr:%llx: not readable\n", (unsigned long long)a);
    }
    for (char *t = names; (t = strstr(t, "0x")); t += 2) {   // an address: its bytes (e.g. strings)
        if (t >= names + 4 && !strncmp(t - 4, "ptr:", 4)) continue;
        uint64_t a = _strtoui64(t, NULL, 16);
        char fn[MAX_PATH + 64];
        snprintf(fn, sizeof fn, "%s\\addr-%llx.bin", dir, (unsigned long long)a);
        FILE *f = !IsBadReadPtr((void *)a, 0x600) ? fopen(fn, "wb") : NULL;
        if (f) { fwrite((void *)a, 1, 0x600, f); fclose(f); }
    }
    const uint8_t *h = (const uint8_t *)base;
    uint32_t ioff = *(uint32_t *)(h + 0x1c0), icount = *(uint32_t *)(h + 0x1c4);
    for (uint32_t i = 0; i < icount; i++) {
        uint64_t mh = *(uint64_t *)(h + ioff + 32ull * i) + slide;
        if (*(uint32_t *)mh != 0xfeedfacf) continue;
        const uint8_t *lc = (const uint8_t *)mh + 32;
        uint64_t le_vm = 0, le_off = 0;
        const uint32_t *symtab = NULL;
        for (uint32_t c = 0; c < *(uint32_t *)(mh + 16); c++, lc += *(uint32_t *)(lc + 4)) {
            if (*(uint32_t *)lc == 0x19 && !strcmp((const char *)lc + 8, "__LINKEDIT")) { le_vm = *(uint64_t *)(lc + 24) + slide; le_off = *(uint64_t *)(lc + 40); }
            else if (*(uint32_t *)lc == 0x2) symtab = (const uint32_t *)lc;
        }
        if (!symtab || !le_vm) continue;
        {   // "img:<name>": the image's whole __TEXT, as <dir>\<name>-<address>.bin
            const char *path = (const char *)h + *(uint32_t *)(h + ioff + 32ull * i + 24), *nm = strrchr(path, '/');
            nm = nm ? nm + 1 : path;
            char want[1024], key[300];
            snprintf(want, sizeof want, ",%s,", names);
            snprintf(key, sizeof key, ",img:%s,", nm);
            const uint8_t *l2 = (const uint8_t *)mh + 32;
            for (uint32_t c = 0; strstr(want, key) && c < *(uint32_t *)(mh + 16); c++, l2 += *(uint32_t *)(l2 + 4))
                if (*(uint32_t *)l2 == 0x19 && !strcmp((const char *)l2 + 8, "__TEXT")) {
                    uint64_t vm = *(uint64_t *)(l2 + 24) + slide, vs = *(uint64_t *)(l2 + 32);
                    char fn[MAX_PATH + 320];
                    snprintf(fn, sizeof fn, "%s\\%s-%llx.bin", dir, nm, (unsigned long long)vm);
                    FILE *f = fopen(fn, "wb");
                    if (f) { fwrite((void *)vm, 1, vs, f); fclose(f); }
                }
        }
        const uint8_t *syms = (const uint8_t *)(le_vm + (symtab[2] - le_off));
        const char *strs = (const char *)(le_vm + (symtab[4] - le_off));
        for (uint32_t s = 0; s < symtab[3]; s++) {
            const uint8_t *nl = syms + 16ull * s;
            if ((nl[4] & 0xe0) || (nl[4] & 0x0e) != 0x0e) continue;
            const char *nm = strs + *(uint32_t *)nl;
            for (int k = 0; k < nptr; k++)
                if (*(uint64_t *)(nl + 8) + slide == ptrs[k]) LOG("ptr -> 0x%llx = %s\n", (unsigned long long)ptrs[k], nm);
            char want[1024];
            snprintf(want, sizeof want, ",%s,", names);
            char key[300];
            snprintf(key, sizeof key, ",%s,", nm[0] == '_' ? nm + 1 : nm);
            if (!strstr(want, key)) continue;
            uint64_t v = *(uint64_t *)(nl + 8) + slide;
            char fn[MAX_PATH + 320];
            snprintf(fn, sizeof fn, "%s\\%s-%llx.bin", dir, nm[0] == '_' ? nm + 1 : nm, (unsigned long long)v);
            FILE *f = fopen(fn, "wb");
            if (f) { fwrite((void *)v, 1, 0x600, f); fclose(f); }
        }
    }
}
const char *shreg_symbolize(uint64_t pc, char *out, size_t outn) {
    if (!mapped || !readable(base, 0x200) || memcmp((void *)base, "dyld_v1", 7)) return NULL;
    const uint8_t *h = (const uint8_t *)base;
    uint32_t ioff = *(uint32_t *)(h + 0x1c0), icount = *(uint32_t *)(h + 0x1c4);
    if (!ioff) { ioff = *(uint32_t *)(h + 0x18); icount = *(uint32_t *)(h + 0x1c); }
    for (uint32_t i = 0; i < icount; i++) {
        const uint8_t *ii = h + ioff + 32ull * i;
        uint64_t mh = *(uint64_t *)ii + slide;
        if (!readable(mh, 32) || *(uint32_t *)mh != 0xfeedfacf) continue;
        uint32_t ncmds = *(uint32_t *)(mh + 16);
        const uint8_t *lc = (const uint8_t *)mh + 32;
        uint64_t tlo = 0, thi = 0, le_vm = 0, le_off = 0;
        const uint32_t *symtab = NULL;
        for (uint32_t c = 0; c < ncmds; c++, lc += *(uint32_t *)(lc + 4)) {
            uint32_t cmd = *(uint32_t *)lc;
            if (cmd == 0x19) {                                 // LC_SEGMENT_64
                const char *seg = (const char *)lc + 8;
                uint64_t vm = *(uint64_t *)(lc + 24) + slide, vs = *(uint64_t *)(lc + 32);
                if (!strcmp(seg, "__TEXT")) { tlo = vm; thi = vm + vs; }
                if (!strcmp(seg, "__LINKEDIT")) { le_vm = vm; le_off = *(uint64_t *)(lc + 40); }
            } else if (cmd == 0x2) symtab = (const uint32_t *)lc;   // LC_SYMTAB
        }
        if (pc < tlo || pc >= thi) continue;
        const char *path = (const char *)h + *(uint32_t *)(ii + 24), *name = strrchr(path, '/');
        name = name ? name + 1 : path;
        const char *best = NULL;
        uint64_t bv = 0;
        if (symtab && le_vm) {
            uint64_t syms = le_vm + (symtab[2] - le_off), strs = le_vm + (symtab[4] - le_off);
            uint32_t nsyms = symtab[3];
            if (readable(syms, 16ull * nsyms))
                for (uint32_t s = 0; s < nsyms; s++) {
                    const uint8_t *nl = (const uint8_t *)syms + 16ull * s;
                    uint8_t type = nl[4];
                    if ((type & 0xe0) || (type & 0x0e) != 0x0e) continue;   // stabs; only N_SECT
                    uint64_t v = *(uint64_t *)(nl + 8) + slide;
                    if (v <= pc && v > bv) { bv = v; best = (const char *)strs + *(uint32_t *)nl; }
                }
        }
        if (best) snprintf(out, outn, "%s`%s+0x%llx", name, best, (unsigned long long)(pc - bv));
        else snprintf(out, outn, "%s+0x%llx", name, (unsigned long long)(pc - tlo));
        return out;
    }
    return NULL;
}

static DWORD win_prot(uint32_t p, int cow) {
    p &= 7;
    if (p & 4) return (p & 2) ? (cow ? PAGE_EXECUTE_WRITECOPY : PAGE_EXECUTE_READWRITE) : PAGE_EXECUTE_READ;
    if (p & 2) return cow ? PAGE_WRITECOPY : PAGE_READWRITE;
    return p & 1 ? PAGE_READONLY : PAGE_NOACCESS;
}

// ---- the data: charged only where written ----------------------------------------------------
// Windows charges a copy-on-write view's whole size to the commit limit when it is mapped: the cache's data, about
// 410 MB, in every process (a launchd session ran out of commit). A page's charge follows its protection, though,
// and a view mapped read-only (MapViewOfFile3) takes PAGE_WRITECOPY page by page. So the data is mapped read-only,
// a table keeps each page's protection as macOS has it (bits 0-2; ARMED once it is copy-on-write), and a writable
// page is made copy-on-write at its first write: shreg_first_write, from the exception handler, for writes from any
// code; shreg_arm before Windows itself writes there (ReadFile into such a page fails instead of faulting).
#define ARMED 8
// the system call itself: the exception handler may run with macOS's TSD in the TEB, and kernelbase's VirtualProtect
// writes the TEB's last error when it fails
static int protect(uint64_t a, uint64_t len, DWORD p) {
    PVOID at = (PVOID)a; SIZE_T sz = (SIZE_T)len; ULONG old;
    if (pNtProtect) return pNtProtect((HANDLE)-1, &at, &sz, p, &old) >= 0;
    DWORD o; return VirtualProtect((void *)a, (SIZE_T)len, p, &o);
}
static DWORD data_prot(uint8_t s) {
    uint32_t p = s & 7;
    if ((p & 2) && !(s & ARMED)) return (p & 4) ? PAGE_EXECUTE_READ : PAGE_READONLY;   // writable, not yet written
    return win_prot(p, 1);
}
static void data_apply(group *g, uint64_t i, uint64_t end) {   // pages [i, end) as the table says
    while (i < end) {
        DWORD p = data_prot(g->pg[i]);
        uint64_t j = i + 1;
        while (j < end && data_prot(g->pg[j]) == p) j++;
        protect(g->addr + (i << 12), (j - i) << 12, p);
        i = j;
    }
}
static group *data_group(uint64_t a) {
    for (int k = 0; k < ngroups; k++)
        if (groups[k].pg && a >= groups[k].addr && a < groups[k].addr + groups[k].size) return &groups[k];
    return NULL;
}
static int eager_data(void) { static int v = -1; if (v < 0) v = getenv("XNUWIN_EAGER_DATA") != NULL; return v; }
volatile LONG fault_data, fault_lazy;      // first writes and first touches taken as exceptions (XNUWIN_FAULT_STATS)
int shreg_first_write(uint64_t a) {        // a write fault at a: 1 if it was a first write (now allowed)
    group *g = data_group(a);
    if (!g) return 0;
    uint64_t i = (a - g->addr) >> 12;
    uint8_t s = g->pg[i];
    if (!(s & 2)) return 0;                // not writable for macOS either: a real fault
    InterlockedIncrement(&fault_data);
    g->pg[i] = s | ARMED;                  // (another thread may have armed it already: no harm)
    return protect(g->addr + (i << 12), 0x1000, win_prot(s & 7, 1));
}
void shreg_arm(uint64_t a, uint64_t len) { // Windows is about to write [a, a+len): arm its writable pages
    if (!len || !ngroups) return;
    for (int k = 0; k < ngroups; k++) {
        group *g = &groups[k];
        if (!g->pg || a + len <= g->addr || a >= g->addr + g->size) continue;
        uint64_t i = (a > g->addr ? a - g->addr : 0) >> 12, end = ((a + len < g->addr + g->size ? a + len : g->addr + g->size) - g->addr + 0xFFF) >> 12;
        int any = 0;
        for (uint64_t j = i; j < end; j++) if ((g->pg[j] & 2) && !(g->pg[j] & ARMED)) { g->pg[j] |= ARMED; any = 1; }
        if (any) data_apply(g, i, end);
    }
}
int shreg_protect(uint64_t a, uint64_t len, int prot) {   // mprotect / vm_protect: 1 if done here (inside the data)
    group *g = data_group(a);
    if (!g || !len || a + len > g->addr + g->size) return 0;
    uint64_t i = (a - g->addr) >> 12, end = (a + len - g->addr + 0xFFF) >> 12;
    for (uint64_t j = i; j < end; j++) g->pg[j] = (uint8_t)((g->pg[j] & ARMED) | (prot & 7));
    data_apply(g, i, end);
    return 1;
}

static void unmap_all(void) {
    for (int g = 0; g < ngroups; g++) {
        free(groups[g].pg); groups[g].pg = NULL;
        uint64_t a = groups[g].addr, end = a + ((groups[g].size + GRAN - 1) & ~(GRAN - 1));
        while (a < end) {                                      // views, private chunks, placeholders
            MEMORY_BASIC_INFORMATION m;
            if (!VirtualQuery((void *)a, &m, sizeof m) || m.State == MEM_FREE) { a += GRAN; continue; }
            if (m.Type == MEM_MAPPED) UnmapViewOfFile(m.AllocationBase);
            else VirtualFree(m.AllocationBase, 0, MEM_RELEASE);
            a = (uint64_t)m.BaseAddress + m.RegionSize;
        }
    }
    ngroups = 0;
}

// ---- injection sites in the cache's code -----------------------------------------------------
// The chunks of code views that hold sites, with their sites. Sites come per cache file,
// from the cache's index (or a scan of its ~3000 images the first time).
static inject_site *fsites[16];
static int fcounts[16];
static int sites_ready;

static int find_sites(uint32_t nfiles) {
    if (sites_ready) return 0;
    const uint8_t *h = (const uint8_t *)base;                 // the main cache's header
    if (memcmp(h, "dyld_v1", 7) || nfiles > 16) return -1;
    uint32_t io, ic;
    uint64_t dyld_mh;
    memcpy(&io, h + 0x1C0, 4); memcpy(&ic, h + 0x1C4, 4); memcpy(&dyld_mh, h + 120, 8);
    inject_map maps[16][8];
    const inject_map *fm[16];
    int fn[16] = { 0 };
    for (int i = 0; i < nviews; i++) {
        uint32_t f = views[i].file;
        if (f < nfiles && fn[f] < 8) maps[f][fn[f]++] = (inject_map){ views[i].fileoff, views[i].size, (const uint8_t *)views[i].addr };
    }
    for (uint32_t f = 0; f < nfiles; f++) fm[f] = maps[f];
    int n = 0;
    int *img_file = malloc(sizeof(int) * (ic + 1));
    uint64_t *img_off = malloc(sizeof(uint64_t) * (ic + 1));
    for (uint32_t k = 0; k <= ic; k++) {
        uint64_t a;
        if (k < ic) memcpy(&a, h + io + 32ull * k, 8); else a = dyld_mh;   // and dyld's own copy in the cache
        if (!a) continue;
        int listed = 0;
        for (uint32_t j = 0; k == ic && j < ic && !listed; j++) { uint64_t b; memcpy(&b, h + io + 32ull * j, 8); listed = b == a; }
        if (listed) continue;                                  // dyld is in the image list already
        a += slide;
        for (int i = 0; i < nviews; i++)
            if (a >= views[i].addr && a < views[i].addr + views[i].size && (views[i].initprot & 4)) {
                img_file[n] = (int)views[i].file; img_off[n] = views[i].fileoff + (a - views[i].addr); n++;
                break;
            }
    }
    uint8_t uuid[16];
    memcpy(uuid, h + 88, 16);
    inject_cache_sites(uuid, (int)nfiles, fm, fn, n, img_file, img_off, fsites, fcounts);
    free(img_file); free(img_off);
    sites_ready = 1;
    return 0;
}

// Chunks (64 KB, absolute addresses) of view i that hold sites, sorted; count returned
static int chunks_of(int vi, uint64_t *out, int max) {
    const xw_srview *v = &views[vi];
    int n = 0;
    uint32_t f = v->file;
    if (f >= 16) return 0;
    for (int k = 0; k < fcounts[f]; k++) {
        const inject_site *s = &fsites[f][k];
        if (s->off < v->fileoff || s->off + s->len > v->fileoff + v->size) continue;
        uint64_t a = v->addr + (s->off - v->fileoff);
        for (uint64_t c = a & ~(GRAN - 1); c <= ((a + s->len - 1) & ~(GRAN - 1)); c += GRAN) {
            int dup = 0;
            for (int j = 0; j < n; j++) if (out[j] == c) dup = 1;
            if (!dup && n < max) out[n++] = c;
        }
    }
    for (int i = 1; i < n; i++)                                // insertion sort: few chunks
        for (int j = i; j > 0 && out[j - 1] > out[j]; j--) { uint64_t t = out[j]; out[j] = out[j - 1]; out[j - 1] = t; }
    return n;
}

// A code view again, now as shared pieces around private, patched chunks
static int remap_code(int vi, group *g, const uint64_t *ch, int nch, HANDLE parent) {
    const xw_srview *v = &views[vi];
    uint64_t start = g->addr, end = start + ((g->size + GRAN - 1) & ~(GRAN - 1));
    HANDLE self = GetCurrentProcess();
    if (!UnmapViewOfFile((void *)start)) return -1;
    if (!pVirtualAlloc2(self, (void *)start, end - start, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0)) return -1;
    uint64_t a = start;
    int ci = 0;
    while (a < end) {
        int priv = ci < nch && ch[ci] == a, run = 0;
        while (priv && ci + run < nch && ch[ci + run] == a + (uint64_t)run * GRAN) run++;   // adjacent chunks: one piece
        uint64_t piece = priv ? (uint64_t)run * GRAN : (ci < nch ? ch[ci] : end) - a;
        if (a + piece < end && !VirtualFree((void *)a, piece, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) return -1;   // split it off
        uint64_t off = g->offset + (a - start);
        if (!priv) {
            if (!pMapViewOfFile3((HANDLE)g->section, self, (void *)a, off, piece, MEM_REPLACE_PLACEHOLDER, PAGE_EXECUTE_READ, NULL, 0)) return -1;
        } else {
            uint8_t *p = pVirtualAlloc2(self, (void *)a, piece, MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0);
            if (!p) return -1;
            if (parent) {                                      // a fork child: the parent's chunks as they are
                SIZE_T got = 0;
                if (!ReadProcessMemory(parent, p, p, piece, &got)) return -1;
            } else {
                uint8_t *src = MapViewOfFile((HANDLE)g->section, FILE_MAP_READ, (DWORD)(off >> 32), (DWORD)off, piece);
                if (!src) return -1;
                memcpy(p, src, piece);
                UnmapViewOfFile(src);
                inject_apply("shared cache", "cache index", fsites[v->file], fcounts[v->file], v->fileoff + (a - v->addr), p, piece);
            }
            DWORD old;
            VirtualProtect(p, piece, PAGE_EXECUTE_READ, &old);
            FlushInstructionCache(self, p, piece);
            ci += run;
        }
        a += piece;
    }
    return 0;
}

// A fork child: the data pages the parent has written (no longer the section's), from the parent
static void copy_dirty(group *g, HANDLE parent) {
    uint64_t npages = (g->size + 0xFFF) / 0x1000, copied = 0;
    PSAPI_WORKING_SET_EX_INFORMATION *ws = malloc(sizeof *ws * (size_t)npages);
    for (uint64_t i = 0; i < npages; i++) ws[i].VirtualAddress = (void *)(g->addr + i * 0x1000);
    if (!QueryWorkingSetEx(parent, ws, (DWORD)(sizeof *ws * npages))) {
        LOG("fork: cannot query the parent's shared cache data (error %lu, %llu pages)\n", GetLastError(), (unsigned long long)npages);
        free(ws); return;
    }
    for (uint64_t i = 0; i < npages;) {
        PSAPI_WORKING_SET_EX_BLOCK b = ws[i].VirtualAttributes;
        int dirty = b.Valid ? !b.Shared : !b.Invalid.Shared;   // private now: written since it was mapped
        if (!dirty) { i++; continue; }
        uint64_t j = i + 1;
        while (j < npages) {
            PSAPI_WORKING_SET_EX_BLOCK c = ws[j].VirtualAttributes;
            if (c.Valid ? c.Shared : c.Invalid.Shared) break;
            j++;
        }
        uint8_t *a = (uint8_t *)(g->addr + i * 0x1000);
        uint64_t len = (j - i) * 0x1000;
        DWORD old;
        MEMORY_BASIC_INFORMATION m;
        VirtualQuery(a, &m, sizeof m);
        VirtualProtect(a, len, PAGE_WRITECOPY, &old);
        SIZE_T got = 0;
        ReadProcessMemory(parent, a, a, len, &got);
        // protections as the parent has them, page run by page run
        for (uint64_t k = 0; k < len;) {
            MEMORY_BASIC_INFORMATION pm;
            if (!VirtualQueryEx(parent, a + k, &pm, sizeof pm)) break;
            uint64_t run = (uint64_t)pm.BaseAddress + pm.RegionSize - (uint64_t)(a + k);
            if (run > len - k) run = len - k;
            VirtualProtect(a + k, run, pm.Protect, &old);
            k += run;
        }
        copied += len;
        i = j;
    }
    free(ws);
    VLOG("fork: %llu KB of shared cache data copied from the parent\n", (unsigned long long)(copied >> 10));
}

// Maps the views (in views[]) at their addresses. parent: a fork child's parent, else NULL.
static int map_region(uint32_t nfiles, HANDLE parent) {
    uint64_t t0 = prof_now();
    ngroups = 0;
    for (int i = 0; i < nviews; i++) {                         // views of one section, back to back: one view
        xw_srview *v = &views[i];
        group *g = ngroups ? &groups[ngroups - 1] : NULL;
        if (g && g->section == v->section && g->offset + g->size == v->offset && g->addr + g->size == v->addr) g->size += v->size;
        else {
            if (ngroups == 64 || v->addr % GRAN || v->offset % GRAN) { LOG("shared region: view %d at 0x%llx cannot be mapped\n", i, (unsigned long long)v->addr); return -1; }
            groups[ngroups++] = (group){ v->addr, v->size, 0, 0, v->section, v->offset };
            g = &groups[ngroups - 1];
        }
        if (v->maxprot & 2) g->writable = 1;
        if (v->initprot & 4) g->exec = 1;
    }
    for (int k = 0; k < ngroups; k++) {
        group *g = &groups[k];
        VLOG("shared region: group %d at 0x%llx, %llu KB, %s\n", k, (unsigned long long)g->addr, (unsigned long long)(g->size >> 10),
             g->writable ? "data (copy-on-write)" : g->exec ? "code" : "read-only");
        DWORD access = FILE_MAP_READ | (g->exec ? FILE_MAP_EXECUTE : 0);
        SIZE_T size = g->exec ? (SIZE_T)((g->size + GRAN - 1) & ~(GRAN - 1)) : (SIZE_T)g->size;
        void *p = g->writable   // the data: read-only, copy-on-write page by page (see "the data")
            ? pMapViewOfFile3((HANDLE)g->section, GetCurrentProcess(), (void *)g->addr, g->offset, size, 0, g->exec ? PAGE_EXECUTE_READ : PAGE_READONLY, NULL, 0)
            : MapViewOfFileEx((HANDLE)g->section, access, (DWORD)(g->offset >> 32), (DWORD)g->offset, size, (void *)g->addr);
        if (p != (void *)g->addr) {
            LOG("shared region: cannot map 0x%llx..0x%llx (error %lu): is something of Windows' there?\n",
                (unsigned long long)g->addr, (unsigned long long)(g->addr + g->size), GetLastError());
            ngroups = k; unmap_all(); return -1;
        }
    }
    for (int k = 0; k < ngroups; k++) {                        // the data's pages: each mapping's initial protection
        group *g = &groups[k];
        if (!g->writable) continue;
        uint64_t npages = (g->size + 0xFFF) >> 12;
        g->pg = calloc(npages, 1);
        for (int i = 0; i < nviews; i++) {
            if (views[i].addr < g->addr || views[i].addr >= g->addr + g->size) continue;
            uint64_t a = (views[i].addr - g->addr) >> 12, e = (views[i].addr + views[i].size - g->addr + 0xFFF) >> 12;
            for (uint64_t j = a; j < e && j < npages; j++) g->pg[j] = (uint8_t)(views[i].initprot & 7);
        }
        if (parent) {                                          // a fork child: the parent's table (same address: same image)
            group pgr; SIZE_T got = 0;
            if (ReadProcessMemory(parent, g, &pgr, sizeof pgr, &got) && pgr.addr == g->addr && pgr.size == g->size && pgr.pg)
                ReadProcessMemory(parent, pgr.pg, g->pg, (SIZE_T)npages, &got);
        }
        if (eager_data()) for (uint64_t j = 0; j < npages; j++) g->pg[j] |= ARMED;
        data_apply(g, 0, npages);
    }
    mapped = 1;
    for (int i = 0; i < nviews; i++) if (views[i].file == 0 && views[i].fileoff == 0) base = views[i].addr;
    if (find_sites(nfiles)) { LOG("shared region: no cache header at 0x%llx\n", (unsigned long long)base); unmap_all(); mapped = 0; return -1; }
    int nchunks = 0;
    for (int k = 0; k < ngroups; k++) {                        // patched chunks in the code
        if (!groups[k].exec) continue;
        for (int i = 0; i < nviews; i++) {
            if (views[i].addr != groups[k].addr) continue;
            uint64_t ch[256];
            int n = chunks_of(i, ch, 256);
            if (n && remap_code(i, &groups[k], ch, n, parent)) {
                LOG("shared region: cannot place patched code in 0x%llx (error %lu)\n", (unsigned long long)groups[k].addr, GetLastError());
                unmap_all(); mapped = 0; return -1;
            }
            nchunks += n;
        }
    }
    if (parent) for (int k = 0; k < ngroups; k++) if (groups[k].writable) copy_dirty(&groups[k], parent);
    LARGE_INTEGER f; QueryPerformanceFrequency(&f);
    VLOG("shared region: %d views at 0x%llx (slide 0x%llx), %d patched chunks, %llu us\n", ngroups, (unsigned long long)base,
         (unsigned long long)slide, nchunks, (unsigned long long)((prof_now() - t0) * 1000000 / (uint64_t)f.QuadPart));
    return 0;
}

// The server's region, if it has one: 0 and mapped, or -1
static int attach(HANDLE parent) {
    uint64_t o[4];
    uint8_t *out = NULL;
    uint32_t outlen = 0;
    int64_t r = server_call(blk(), OP_SR_GET, NULL, 0, NULL, 0, o, &out, &outlen);
    if (r || outlen < sizeof(xw_srview)) { free(out); return -1; }
    views = (xw_srview *)out; nviews = (int)(outlen / sizeof(xw_srview)); slide = o[0];
    uint32_t nfiles = 0;
    for (int i = 0; i < nviews; i++) if (views[i].file + 1 > nfiles) nfiles = views[i].file + 1;
    return map_region(nfiles, parent);
}

void shreg_release(void) {             // execve: the old image's views (their copy-on-write commit)
    if (mapped) { unmap_all(); mapped = 0; }
}

void shreg_fork_child(HANDLE parent) {
    if (is_enabled() && attach(parent)) LOG("fork: the shared region could not be mapped again\n");
}

// ---- the syscalls ------------------------------------------------------------------------
#pragma pack(push, 4)
typedef struct { int32_t fd; uint32_t nmaps, slide; } d_shared_file;
#pragma pack(pop)
typedef struct { uint64_t addr, size, file_offset, slide_size, slide_start; uint32_t maxprot, initprot; } d_shared_mapping;

// dyld's slide is random, and on a PC with many programs Windows' own DLLs may lie in the 17 GB the cache spans: launchd
// then had no libraries at all. The first slide at or under dyld's with nothing in the way of any mapping (a DLL has one
// address in all processes until Windows starts again, so what is free here is free in the next ones, too).
static uint64_t free_slide(uint64_t s, uint32_t nmaps, const d_shared_mapping *maps) {
    for (uint32_t i = 0; i < nmaps;) {
        uint64_t a = (maps[i].addr + s) & ~(GRAN - 1), end = (maps[i].addr + maps[i].size + s + GRAN - 1) & ~(GRAN - 1), hit = 0;
        MEMORY_BASIC_INFORMATION mi;
        for (uint64_t q = a; q < end && !hit && VirtualQuery((void *)(uintptr_t)q, &mi, sizeof mi); q = (uint64_t)(uintptr_t)mi.BaseAddress + mi.RegionSize)
            if (mi.State != MEM_FREE) hit = (uint64_t)(uintptr_t)mi.AllocationBase;
        if (!hit) { i++; continue; }
        uint64_t down = (end - (hit & ~(GRAN - 1)) + GRAN - 1) & ~(GRAN - 1);   // its end goes to where that begins
        char what[MAX_PATH] = "?";
        GetModuleFileNameA((HMODULE)(uintptr_t)hit, what, sizeof what);
        VLOG("shared region: at slide 0x%llx, %s (0x%llx) is in the way\n", (unsigned long long)s, what, (unsigned long long)hit);
        if (down > s) return ~0ull;
        s -= down; i = 0;
    }
    return s;
}

static int map_and_slide(uint32_t nfiles, const d_shared_file *files, uint32_t nmaps, const d_shared_mapping *maps) {
    if (mapped) return D_EINVAL;
    if (!nfiles || nfiles > 16 || !nmaps || nmaps > 64) return D_EINVAL;
    uint64_t dslide = files[0].slide, s = dslide & ~(GRAN - 1);  // Windows maps at 64 KB: the kernel picks the slide
    // Windows loads apphelp.dll into a process whose program file it sees for the first time, and not again: its place must
    // be kept free, too (each program has a file name of its own, so the first start of each would find no libraries)
    HMODULE seen = GetModuleHandleA("apphelp.dll"), ah = seen ? NULL : LoadLibraryA("apphelp.dll");
    uint64_t fit = free_slide(s, nmaps, maps);
    if (ah) FreeLibrary(ah);
    if (fit == ~0ull) LOG("shared region: Windows' own DLLs leave no place for it (tried from slide 0x%llx down)\n", (unsigned long long)s);
    else s = fit;
    VLOG("shared region: dyld's slide 0x%llx, ours 0x%llx\n", (unsigned long long)dslide, (unsigned long long)s);
    uint64_t plen = nfiles * sizeof(xw_srfile) + nmaps * sizeof(xw_srmap);
    uint32_t k = 0;
    for (uint32_t f = 0; f < nfiles; f++)
        for (uint32_t c = 0; c < files[f].nmaps && k < nmaps; c++, k++) if (files[f].fd < 0) plen += maps[k].size;
    uint8_t *pl = malloc(plen), *tail;
    xw_srfile *xf = (xw_srfile *)pl;
    xw_srmap *xm = (xw_srmap *)(pl + nfiles * sizeof(xw_srfile));
    tail = (uint8_t *)(xm + nmaps);
    k = 0;
    for (uint32_t f = 0; f < nfiles; f++) {
        xf[f] = (xw_srfile){ -1, files[f].nmaps, 0 };
        if (files[f].fd >= 0 && vfs_fd_file(files[f].fd, &xf[f].mid, &xf[f].ino)) {
            VLOG("shared region: cache file fd %d is not in a mounted file system\n", files[f].fd);
            free(pl); return D_EINVAL;
        }
        for (uint32_t c = 0; c < files[f].nmaps; c++, k++) {
            if (k >= nmaps) { free(pl); return D_EINVAL; }
            const d_shared_mapping *m = &maps[k];
            uint64_t addr = m->addr;                       // not slid, dyld's own data (no file) included
            // its slide info: an address in one of this file's mappings (the linkedit), as a file offset
            uint64_t soff = 0;
            for (uint32_t j = k - c; m->slide_size && j < k - c + files[f].nmaps && j < nmaps; j++)
                if (m->slide_start >= maps[j].addr && m->slide_start + m->slide_size <= maps[j].addr + maps[j].size)
                    soff = maps[j].file_offset + (m->slide_start - maps[j].addr);
            if (m->slide_size && !soff) { free(pl); VLOG("shared region: slide info outside the file's mappings\n"); return D_EINVAL; }
            xm[k] = (xw_srmap){ addr, m->size, files[f].fd < 0 ? 0 : m->file_offset, soff, m->maxprot & 7, m->initprot & 7,
                                (uint32_t)m->slide_size, files[f].fd < 0 ? (uint32_t)m->size : 0 };
            VLOG("shared region: file %u (fd %d) map 0x%llx size 0x%llx off 0x%llx slide info %llu prot %u/%u\n", f, files[f].fd,
                 (unsigned long long)m->addr, (unsigned long long)m->size, (unsigned long long)m->file_offset,
                 (unsigned long long)m->slide_size, m->maxprot, m->initprot);
        }
    }
    for (uint32_t i = 0, f = 0, c = 0; i < nmaps; i++) {
        while (f < nfiles && c >= files[f].nmaps) { f++; c = 0; }
        if (f < nfiles && files[f].fd < 0) { memcpy(tail, (const void *)maps[i].file_offset, maps[i].size); tail += maps[i].size; }
        c++;
    }
    uint64_t args[3] = { s, nfiles, nmaps }, o[4];
    uint8_t *out = NULL;
    uint32_t outlen = 0;
    int64_t r = server_call(blk(), OP_SR_MAP, args, 3, pl, (uint32_t)plen, o, &out, &outlen);
    free(pl);
    if (r || outlen < sizeof(xw_srview)) { free(out); LOG("shared region: the server could not build it (error %lld)\n", (long long)r); return r > 0 ? (int)r : D_EINVAL; }
    views = (xw_srview *)out; nviews = (int)(outlen / sizeof(xw_srview)); slide = o[0];
    return map_region(nfiles, NULL) ? D_ENOMEM : 0;
}

int shreg_syscall(uint32_t n, const int64_t *a, int64_t *val, int *err) {
    switch (n) {
    case 294:                                              // shared_region_check_np(uint64_t *start)
        if (!is_enabled() || (!mapped && attach(NULL))) { *err = D_EINVAL; return 1; }
        if (a[0] && a[0] != -1) *(uint64_t *)a[0] = base;   // -1: dyld only asks whether there is one
        *val = 0;
        return 1;
    case 536:                                              // shared_region_map_and_slide_2_np(nfiles, files, nmaps, maps)
        if (!is_enabled()) { *err = D_ENOSYS; return 1; }
        *err = map_and_slide((uint32_t)a[0], (const d_shared_file *)a[1], (uint32_t)a[2], (const d_shared_mapping *)a[3]);
        return 1;
    }
    return 0;
}
