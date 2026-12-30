// Starting a process the way XNU's exec does, and letting Apple's own dyld do
// everything else.
//
// The kernel's part (bsd/kern/mach_loader.c, kern_exec.c) is small:
//   - map the main executable and /usr/lib/dyld (each at any slide)
//   - build the initial stack:  rsp -> [main mach_header] [argc] [argv...] 0
//                                       [envp...] 0 [apple...] 0, strings above
//   - jump to dyld's LC_UNIXTHREAD entry (__dyld_start)
//
// dyld then maps every dylib with open/fcntl/mmap, applies fixups, binds,
// runs initializers and calls main(). Our only job left is the syscalls; the
// stubs in each mapping are exchanged as it is mapped (inject.c).

#include "xnuwin.h"
#include "mem.h"

extern uint64_t xnuwin_stack_lo, xnuwin_stack_hi;     // the macOS main stack (fork.c)

typedef struct { uint8_t *mh; uint64_t entry; uint64_t base, span; } macho_map;

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

static uint8_t *read_file(const char *path, uint64_t *size) {
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    GetFileSizeEx(h, &sz);
    uint8_t *buf = malloc((size_t)sz.QuadPart + 1);
    DWORD got = 0;
    uint64_t total = 0;
    while (buf && total < (uint64_t)sz.QuadPart && ReadFile(h, buf + total, (DWORD)((uint64_t)sz.QuadPart - total), &got, NULL) && got)
        total += got;
    CloseHandle(h);
    *size = total;
    return buf;
}

// winpath: the file on NTFS; else name (its macOS path) in a mounted file system (the system volume)
static int map_macho(const char *winpath, const char *name, uint32_t want_type, macho_map *out) {
    uint64_t fsz = 0;
    uint8_t *f = read_file(winpath, &fsz);
    const uint8_t *whole = NULL;
    if (!f) {
        extern const uint8_t *vfs_slurp(const char *, uint64_t *);
        if ((whole = vfs_slurp(name, &fsz))) { f = malloc(fsz + 1); memcpy(f, whole, fsz); winpath = NULL; }
    }
    if (!f) { LOG("%s: cannot read %s\n", name, winpath ? winpath : name); return 0; }
    uint64_t slice = 0;
    if (fsz >= 8 && be32(f) == 0xCAFEBABE) {                    // fat: take the x86_64 slice
        uint32_t n = be32(f + 4);
        slice = ~0ull;
        for (uint32_t i = 0; i < n && 8 + 20ull * (i + 1) <= fsz; i++)
            if (be32(f + 8 + 20 * i) == 0x01000007) slice = be32(f + 8 + 20 * i + 8);
        if (slice == ~0ull) { LOG("%s: no x86_64 slice\n", name); free(f); return 0; }
    }
    uint8_t *h = f + slice;
    if (slice + 32 > fsz || *(uint32_t *)h != 0xFEEDFACF || *(uint32_t *)(h + 4) != 0x01000007 || *(uint32_t *)(h + 12) != want_type) {
        LOG("%s: not an x86_64 Mach-O of type %u\n", name, want_type); free(f); return 0;
    }
    uint32_t ncmds = *(uint32_t *)(h + 16);
    uint64_t lo = ~0ull, hi = 0, text_vm = 0, text_fs = 0, rip = 0;
    uint8_t *lc = h + 32;
    for (uint32_t i = 0; i < ncmds; lc += *(uint32_t *)(lc + 4), i++) {
        uint32_t cmd = *(uint32_t *)lc;
        if (cmd == 0x19) {                                          // LC_SEGMENT_64
            uint64_t vm = *(uint64_t *)(lc + 24), vs = *(uint64_t *)(lc + 32);
            uint32_t maxprot = *(uint32_t *)(lc + 56);
            if (!vs || !maxprot) continue;                          // __PAGEZERO
            if (!strncmp((char *)lc + 8, "__TEXT", 16)) { text_vm = vm; text_fs = *(uint64_t *)(lc + 48); }
            if (vm < lo) lo = vm;
            if (vm + vs > hi) hi = vm + vs;
        } else if (cmd == 0x5 && *(uint32_t *)(lc + 8) == 4)        // LC_UNIXTHREAD, x86_THREAD_STATE64
            rip = ((uint64_t *)(lc + 16))[16];
    }
    if (hi <= lo) { free(f); return 0; }
    // the image's own address if free (64 KB granularity), else anywhere: dyld slides
    uint64_t alo = lo & ~0xFFFFull, span = hi - alo;
    uint8_t *a = VirtualAlloc((void *)alo, span, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!a) a = VirtualAlloc(NULL, span, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!a) { LOG("%s: no room for 0x%llx bytes\n", name, (unsigned long long)span); free(f); return 0; }
    mem_track((uint64_t)a, span, MR_ANON);
    uint64_t slide = (uint64_t)a + (lo - alo) - lo;
    lc = h + 32;
    for (uint32_t i = 0; i < ncmds; lc += *(uint32_t *)(lc + 4), i++) {
        if (*(uint32_t *)lc != 0x19) continue;
        uint64_t vm = *(uint64_t *)(lc + 24), vs = *(uint64_t *)(lc + 32), fo = *(uint64_t *)(lc + 40), fs = *(uint64_t *)(lc + 48);
        if (!vs || !*(uint32_t *)(lc + 56)) continue;
        if (fs) memcpy((void *)(vm + slide), h + fo, fs > fsz - slice - fo ? fsz - slice - fo : fs);
    }
    uint8_t *mh = (uint8_t *)(text_vm + slide);
    inject_mapping(name, winpath, winpath ? NULL : f, winpath ? 0 : fsz, slice, mh, text_fs);   // __TEXT: the file's [slice, slice + text_fs)
    lc = h + 32;
    for (uint32_t i = 0; i < ncmds; lc += *(uint32_t *)(lc + 4), i++) {   // then each segment's initial protection
        if (*(uint32_t *)lc != 0x19) continue;
        uint64_t vm = *(uint64_t *)(lc + 24), vs = *(uint64_t *)(lc + 32);
        int ip = (int)*(uint32_t *)(lc + 60);
        if (!vs || !*(uint32_t *)(lc + 56)) continue;
        DWORD old, wp = (ip & 4) ? ((ip & 2) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ)
                                 : (ip & 2) ? PAGE_READWRITE : (ip & 1) ? PAGE_READONLY : PAGE_NOACCESS;
        VirtualProtect((void *)(vm + slide), vs, wp, &old);
    }
    FlushInstructionCache(GetCurrentProcess(), a, span);
    bsd_note_mapping(text_vm + slide, hi - text_vm, slice, name);
    out->mh = mh;
    out->entry = rip ? rip + slide : 0;
    out->base = (uint64_t)a; out->span = span;
    VLOG("mapped %s at %p (slide 0x%llx)\n", name, (void *)mh, (unsigned long long)slide);
    free(f);
    return 1;
}

// Does the program get OpenGL on the PC's GPU (gl/: XnuwinGL.dylib, there if it is installed)? When it names OpenGL or
// GLUT among its libraries, or is an app that isn't Apple's (a game's SDL opens OpenGL later).
// XNUWIN_GL=0 in Windows' environment: no program does.
#define XNUWIN_GL "/Library/Xnuwin/XnuwinGL.dylib"
static int wants_gl(const uint8_t *mh, const char *root, const char *exe_mac) {
    char p[MAX_PATH + 64], v[8];
    if (GetEnvironmentVariableA("XNUWIN_GL", v, sizeof v) && *v == '0') return 0;
    snprintf(p, sizeof p, "%s\\Library\\Xnuwin\\XnuwinGL.dylib", root);
    if (GetFileAttributesA(p) == INVALID_FILE_ATTRIBUTES) return 0;
    if (strstr(exe_mac, ".app/Contents/MacOS/") && strncmp(exe_mac, "/System/", 8)) return 1;
    const uint8_t *lc = mh + 32;
    for (uint32_t i = 0; i < *(const uint32_t *)(mh + 16); lc += *(const uint32_t *)(lc + 4), i++) {
        uint32_t cmd = *(const uint32_t *)lc & 0x7fffffff;
        if (cmd != 0xc && cmd != 0x18) continue;                    // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB
        const char *n = (const char *)lc + *(const uint32_t *)(lc + 8);
        if (strstr(n, "/OpenGL.framework/") || strstr(n, "/GLUT.framework/")) return 1;
    }
    return 0;
}

void xnuwin_dyld_boot(swapblk *b, const char *root, const char *exe_win, const char *exe_mac,
                      int argc, char **argv, char **envp, char **apple) {
    macho_map m, d;
    char dyld_path[MAX_PATH];
    snprintf(dyld_path, sizeof dyld_path, "%s\\usr\\lib\\dyld", root);
    if (!map_macho(exe_win, exe_mac, 2 /* MH_EXECUTE */, &m)) DIE("cannot map %s\n", exe_win);
    if (!map_macho(dyld_path, "/usr/lib/dyld", 7 /* MH_DYLINKER */, &d) || !d.entry) DIE("cannot map %s\n", dyld_path);

    const uint64_t ssz = 8ull << 20;
    uint8_t *stk = VirtualAlloc(NULL, ssz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!stk) DIE("cannot allocate the macOS main stack\n");
    mem_track((uint64_t)stk, ssz, MR_STACK);
    xnuwin_stack_lo = (uint64_t)stk; xnuwin_stack_hi = (uint64_t)stk + ssz;

    // strings at the top, the pointer block below them (as XNU's exec_copyout_strings)
    // MallocNanoZone=0 unless the program's environment says otherwise: the nano allocator
    // reserves 512 MB at 0x600000000000 that XNU backs page by page, but Windows commits
    // all of it, so each process would cost 512 MB of the commit limit (launchd's ~80 daemons:
    // more than the paging file holds)
    int ne = 0, na = 0, nano = 0, ins = 0;
    while (envp[ne]) { nano |= !strncmp(envp[ne], "MallocNanoZone=", 15); ins |= !strncmp(envp[ne++], "DYLD_INSERT_LIBRARIES=", 22); }
    int gl = !ins && wants_gl(m.mh, root, exe_mac);
    while (apple[na]) na++;
    if (!nano || gl) {
        char **e2 = _alloca(sizeof(char *) * (size_t)(ne + 3));
        memcpy(e2, envp, sizeof(char *) * (size_t)ne);
        if (!nano) e2[ne++] = "MallocNanoZone=0";
        if (gl) e2[ne++] = "DYLD_INSERT_LIBRARIES=" XNUWIN_GL;      // which takes it out again, for the programs this one starts
        e2[ne] = NULL;
        envp = e2;
    }
    char *sp = (char *)xnuwin_stack_hi - 16;
    char **sargv = _alloca(sizeof(char *) * (size_t)(argc + 1)), **senv = _alloca(sizeof(char *) * (size_t)(ne + 1)),
         **sapple = _alloca(sizeof(char *) * (size_t)(na + 1));
#define PUSH_STR(dst, s) do { size_t l_ = strlen(s) + 1; sp -= l_; memcpy(sp, (s), l_); (dst) = sp; } while (0)
    for (int k = na - 1; k >= 0; k--) PUSH_STR(sapple[k], apple[k]);
    for (int k = ne - 1; k >= 0; k--) PUSH_STR(senv[k], envp[k]);
    for (int k = argc - 1; k >= 0; k--) PUSH_STR(sargv[k], argv[k]);
    uint64_t nptr = 2 + (uint64_t)argc + 1 + (uint64_t)ne + 1 + (uint64_t)na + 1;
    uint64_t *v = (uint64_t *)(((uint64_t)sp - nptr * 8) & ~15ull);
    uint64_t *q = v;
    *q++ = (uint64_t)m.mh;
    *q++ = (uint64_t)argc;
    for (int k = 0; k < argc; k++) *q++ = (uint64_t)sargv[k];
    *q++ = 0;
    for (int k = 0; k < ne; k++) *q++ = (uint64_t)senv[k];
    *q++ = 0;
    for (int k = 0; k < na; k++) *q++ = (uint64_t)sapple[k];
    *q++ = 0;
    VLOG("entering dyld at %p, stack %p, main executable %p\n", (void *)d.entry, (void *)v, (void *)m.mh);
    fflush(stderr);

    gregs g = { 0 };
    g.rsp = (uint64_t)v;
    g.rip = d.entry;
    g.rflags = 0x202;
    uint64_t *t = teb64();             // fiber-style: the TEB describes the new stack (no Windows calls after this)
    t[TEB_STACK_BASE] = xnuwin_stack_hi;
    t[TEB_STACK_LIMIT] = xnuwin_stack_lo;
    swap_to_mac(b);
    xnuwin_resume_mac(&g);
}
