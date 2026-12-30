// Applying injection sites (common/inject.h) when a Mach-O is mapped
// executable: the only code in xnuwin that changes Apple's code.
//
// Sites come from the index xnuwin-prep wrote for the root (looked up by
// macOS path, checked against the file's size and modification time), else
// from scanning the file now. Each site's bytes are checked again before they
// change. XNUWIN_INJECT chooses the kinds: a comma list of syscall, gs, sidt,
// tsd, blit (the window server's drawing); default all, "none" for none (syscalls arriving another way, such as a
// kernel driver, need none of the syscall kinds).
//
// The exchanges, all in place and of the same length:
//   syscall stubs  B8 imm32 49 89 CA 0F 05  -> B8 imm32 E8 rel32   mov eax,N; call trampoline
//                  B8 imm32 0F 05           -> E8 rel32 66 90      call thunk; nop2
//     The trampoline (within +-2 GB) jumps to xnuwin_gate; the thunk first does
//     mov rcx,r10 and mov eax,N. rcx still holds argument 4, and the stack looks
//     like a call from the stub, so the gate needs no special case.
//   %gs:-0x30..-0x8   disp32 + 0x2000: the TEB's unused tail, where swap_to_mac
//     copies the struct _pthread fields XNU has just before the TSD.
//   sidt d8(slot)     andl $0, d8(slot): CPU 0 (UMIP makes sidt a ~570 ns trap).
//   pthread_setspecific  jmp to a hook that also writes the live %gs slot (the
//     TEB holds a swapped-in copy of the TSD while macOS code runs).
#include "xnuwin.h"
#include "mem.h"
#include "../common/inject.h"

static char root_dir[LD_PATH];        // for the shared cache's index
static unsigned kinds = ~0u;           // bit per SITE_* kind
static uint8_t *idx;                   // the index file, read whole
static inject_idx_header *ih;
static inject_idx_file *ifiles;
static inject_site *isites;
static uint32_t *ihash, ihash_n;       // open addressing: path hash -> file index + 1

static uint32_t fnv(const char *s) { uint32_t h = 2166136261u; for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u; return h; }

void inject_init(const char *root) {
    const char *e = getenv("XNUWIN_INJECT");
    if (e) {                           // comma-separated words
        kinds = 0;
        char w[256];
        snprintf(w, sizeof w, "%s", e);
        for (char *t = strtok(w, ", "); t; t = strtok(NULL, ", ")) {
            if (!strcmp(t, "all")) kinds = ~0u;
            else if (!strcmp(t, "syscall")) kinds |= 1u << SITE_SYSCALL10 | 1u << SITE_SYSCALL7;
            else if (!strcmp(t, "gs")) kinds |= 1u << SITE_GSNEG;
            else if (!strcmp(t, "sidt")) kinds |= 1u << SITE_SIDT;
            else if (!strcmp(t, "blit")) kinds |= 1u << SITE_BLITBUF;
            else if (!strcmp(t, "blend")) kinds |= 1u << SITE_BLEND;
            else if (!strcmp(t, "tsd")) kinds |= 1u << SITE_TSD | 1u << SITE_TSDCLEAR;
            else if (strcmp(t, "none")) LOG("XNUWIN_INJECT: unknown kind \"%s\" (all, none, syscall, gs, sidt, tsd, blit, blend)\n", t);
        }
    }
    snprintf(root_dir, sizeof root_dir, "%s", root);
    char path[LD_PATH];
    snprintf(path, sizeof path, "%s\\.xnuwin\\inject.idx", root);
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { VLOG("no injection index (%s): files are scanned as they are mapped (xnuwin-prep)\n", path); return; }
    LARGE_INTEGER sz;
    GetFileSizeEx(h, &sz);
    idx = malloc((size_t)sz.QuadPart);
    DWORD got = 0;
    BOOL ok = idx && ReadFile(h, idx, (DWORD)sz.QuadPart, &got, NULL) && got == (DWORD)sz.QuadPart;
    CloseHandle(h);
    ih = (inject_idx_header *)idx;
    if (!ok || got < sizeof *ih || memcmp(ih->magic, INJECT_IDX_MAGIC, 8) ||
        sizeof *ih + (uint64_t)ih->nfiles * sizeof(inject_idx_file) > got ||
        ih->sites_off + (uint64_t)ih->nsites * sizeof(inject_site) > got || ih->paths_off > got) {
        LOG("%s is not a valid injection index: ignored\n", path);
        free(idx); idx = NULL; return;
    }
    ifiles = (inject_idx_file *)(idx + sizeof *ih);
    isites = (inject_site *)(idx + ih->sites_off);
    for (ihash_n = 64; ihash_n < ih->nfiles * 2; ihash_n *= 2) {}
    ihash = calloc(ihash_n, sizeof *ihash);
    for (uint32_t i = 0; i < ih->nfiles; i++) {
        uint32_t k = fnv((const char *)idx + ih->paths_off + ifiles[i].path_off) & (ihash_n - 1);
        while (ihash[k]) k = (k + 1) & (ihash_n - 1);
        ihash[k] = i + 1;
    }
    VLOG("injection index: %u files, %u sites\n", ih->nfiles, ih->nsites);
}

static const inject_idx_file *index_lookup(const char *mac_path, const char *win_path) {
    if (!idx || !mac_path || !win_path) return NULL;
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExA(win_path, GetFileExInfoStandard, &a)) return NULL;
    uint64_t size = (uint64_t)a.nFileSizeHigh << 32 | a.nFileSizeLow;
    uint64_t mtime = (uint64_t)a.ftLastWriteTime.dwHighDateTime << 32 | a.ftLastWriteTime.dwLowDateTime;
    for (uint32_t k = fnv(mac_path) & (ihash_n - 1); ihash[k]; k = (k + 1) & (ihash_n - 1)) {
        const inject_idx_file *f = &ifiles[ihash[k] - 1];
        if (strcmp((const char *)idx + ih->paths_off + f->path_off, mac_path)) continue;
        if (f->size == size && f->mtime == mtime) return f;
        VLOG("%s changed since xnuwin-prep: scanning it\n", mac_path);
        return NULL;
    }
    return NULL;
}

// ---- trampolines --------------------------------------------------------------------
// A trampoline page (64 KB, within +-1.5 GB of the code it serves): 16 bytes of
// `jmp *0(%rip); .quad xnuwin_gate`, then thunks (7-byte stubs) and the hook.
#define TRAMP_SPAN 0x10000
static unsigned char *tramps[32];
static uint32_t tramp_used[32];
static int ntramps;

static int tramp_near(uint64_t code) {
    const int64_t reach = (int64_t)3 << 29;      // 1.5 GB: comfortably inside rel32
    for (int i = 0; i < ntramps; i++) {
        int64_t d = (int64_t)((uint64_t)tramps[i] - code);
        if (d < reach && d > -reach && tramp_used[i] + 64 <= TRAMP_SPAN) return i;
    }
    uint64_t start = code & ~0xFFFFull;
    for (uint64_t d = 0x10000; d < (1ull << 30) && ntramps < 32; d += 0x10000) {
        uint64_t cand[2] = { start - d, start + d };
        for (int k = 0; k < 2; k++) {
            if (cand[k] < 0x10000) continue;
            unsigned char *p = VirtualAlloc((void *)cand[k], TRAMP_SPAN, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (!p) continue;
            mem_track((uint64_t)p, TRAMP_SPAN, MR_CODE);
            p[0] = 0xFF; p[1] = 0x25; memset(p + 2, 0, 4);             // jmp *0(%rip)
            uint64_t target = (uint64_t)xnuwin_gate;
            memcpy(p + 6, &target, 8);
            tramps[ntramps] = p; tramp_used[ntramps] = 16;
            return ntramps++;
        }
    }
    return -1;
}

static unsigned char *tramp_alloc(int ti, uint32_t n) {
    if (tramp_used[ti] + n > TRAMP_SPAN) return NULL;
    unsigned char *p = tramps[ti] + tramp_used[ti];
    tramp_used[ti] += n;
    return p;
}

// ---- applying one site ----------------------------------------------------------------
static int apply_syscall10(unsigned char *p, int ti) {
    uint32_t imm;
    if (!inject_match_syscall10(p, &imm)) return 0;
    int32_t rel = (int32_t)((int64_t)tramps[ti] - (int64_t)(p + 10));
    p[0] = 0xB8; memcpy(p + 1, &imm, 4);
    p[5] = 0xE8; memcpy(p + 6, &rel, 4);
    return 1;
}
static int apply_syscall7(unsigned char *p, int ti) {
    uint32_t imm;
    if (!inject_match_syscall7(p, &imm)) return 0;
    unsigned char *th = tramp_alloc(ti, 16);
    if (!th) return 0;
    th[0] = 0x4C; th[1] = 0x89; th[2] = 0xD1;                  // mov rcx, r10
    th[3] = 0xB8; memcpy(th + 4, &imm, 4);                     // mov eax, imm32
    int32_t back = (int32_t)((int64_t)tramps[ti] - (int64_t)(th + 13));
    th[8] = 0xE9; memcpy(th + 9, &back, 4);                    // jmp trampoline
    th[13] = th[14] = th[15] = 0xCC;
    int32_t rel = (int32_t)((int64_t)th - (int64_t)(p + 5));
    p[0] = 0xE8; memcpy(p + 1, &rel, 4);
    p[5] = 0x66; p[6] = 0x90;                                  // 2-byte nop
    return 1;
}
static int apply_gsneg(unsigned char *q) {
    if (!inject_match_gsneg(q)) return 0;
    int32_t d;
    memcpy(&d, q + 5, 4);
    d += 0x2000;
    memcpy(q + 5, &d, 4);
    return 1;
}
static int apply_sidt(unsigned char *q, uint32_t len, uint64_t avail) {
    if ((uint32_t)inject_match_sidt(q, avail) != len) return 0;
    int rsp = len == 5;
    uint8_t d = q[len - 1];
    unsigned char r[5] = { 0x83, rsp ? 0x64 : 0x65, rsp ? 0x24 : d, rsp ? d : 0x00, 0x00 };
    memcpy(q, r, len);
    return 1;
}
static int apply_tsd(unsigned char *fn, int ti) {
    if (memcmp(fn, inject_setspecific_prologue, 9)) return 0;
    unsigned char *t = tramp_alloc(ti, 96), *p = t;
    if (!t) return 0;
    uint32_t tls_slot = SLOT_TLS_BASE + tls_idx;
    // only keys whose slot macOS owns: 10 <= key < 768, not the slots that keep Windows values
    #define SKIP_IF(cc) do { *p++ = (cc); *p++ = 0; } while (0)      // jcc rel8, patched below
    unsigned char *skips[4];
    memcpy(p, "\x48\x83\xFF\x0A", 4); p += 4; skips[0] = p; SKIP_IF(0x72);                        // cmp $10,%rdi; jb
    memcpy(p, "\x48\x81\xFF\x00\x03\x00\x00", 7); p += 7; skips[1] = p; SKIP_IF(0x73);            // cmp $768; jae
    memcpy(p, "\x48\x81\xFF", 3); p += 3; uint32_t k655 = SLOT_KEEP_DEALLOC; memcpy(p, &k655, 4); p += 4;
    skips[2] = p; SKIP_IF(0x74);                                                                    // cmp $655; je
    memcpy(p, "\x48\x81\xFF", 3); p += 3; memcpy(p, &tls_slot, 4); p += 4; skips[3] = p; SKIP_IF(0x74);   // our TLS slot
    memcpy(p, "\x65\x48\x89\x34\xFD\x00\x00\x00\x00", 9); p += 9;                                 // mov %rsi,%gs:(,%rdi,8)
    uint32_t tls_off = 0x1480 + tls_idx * 8, loff = SWAPBLK_LOADED_OFF;
    memcpy(p, "\x65\x4C\x8B\x1C\x25", 5); p += 5; memcpy(p, &tls_off, 4); p += 4;                // mov %gs:tls,%r11 (our swap block)
    memcpy(p, "\x4D\x85\xDB\x74\x08", 5); p += 5;                                                 // test %r11,%r11; jz: no block yet
    memcpy(p, "\x49\x89\xB4\xFB", 4); p += 4; memcpy(p, &loff, 4); p += 4;                        // mov %rsi,loaded(%r11,%rdi,8)
    for (int k = 0; k < 4; k++) skips[k][1] = (unsigned char)(p - (skips[k] + 2));
    memcpy(p, inject_setspecific_prologue, 9); p += 9;                                             // the original's first two
    *p = 0xE9; int32_t back = (int32_t)((fn + 9) - (p + 5)); memcpy(p + 1, &back, 4);             // jmp fn+9
    int32_t to = (int32_t)(t - (fn + 5));
    fn[0] = 0xE9; memcpy(fn + 1, &to, 4);                                                          // jmp hook
    memcpy(fn + 5, "\x0F\x1F\x40\x00", 4);                                                         // nop4
    return 1;
}

// _pthread_tsd_cleanup's  movq $0, disp(base,index,8)  into the pthread's tsd[] -> call a thunk that
// clears that slot and, when it is one macOS owns, the live %gs copy too: destructors read slots
// through %gs, and must see the slots cleared before them as NULL (libobjc's thread data, once freed).
// The value passed to the destructor was read from the tsd[] in memory just before (into %rdi), which lags the live
// %gs copy between syscalls: a destructor that changed another slot through %gs (libobjc's autorelease pool page,
// freed and its slot reset) left memory holding the old pointer, and the next pass called the destructor on freed
// memory. So for a slot macOS owns, %rdi is reloaded from %gs; NULL there means it was cleared since, and the
// destructor (in %rcx or %rax, compared with -1 right after) is skipped by setting its saved copy to -1.
static int apply_tsdclear(unsigned char *q, int ti) {
    if (!inject_match_tsdclear(q)) return 0;
    int dreg = q[12] == 0x48 && q[13] == 0x83 && q[15] == 0xFF ? (q[14] == 0xF9 ? 1 : q[14] == 0xF8 ? 2 : 0) : 0;   // rcx / rax
    unsigned char *t = tramp_alloc(ti, 128), *p = t;
    if (!t) return 0;
    uint32_t tls_off = (SLOT_TLS_BASE + tls_idx) * 8, keep_self = SLOT_KEEP_SELF * 8, keep_dealloc = SLOT_KEEP_DEALLOC * 8;
    *p++ = 0x9C; *p++ = 0x50; *p++ = 0x51;                                   // pushfq; push rax; push rcx
    *p++ = q[0]; *p++ = 0x8D; *p++ = 0x84; *p++ = q[3]; memcpy(p, q + 4, 4); p += 4;   // lea disp(base,index,s),%rax
    memcpy(p, "\x48\xC7\x00\x00\x00\x00\x00", 7); p += 7;                    // movq $0,(%rax)
    uint32_t tls_tsd = 0x1480 + tls_idx * 8;
    memcpy(p, "\x65\x48\x8B\x0C\x25", 5); p += 5; memcpy(p, &tls_tsd, 4); p += 4;   // mov %gs:tls,%rcx (our swap block)
    memcpy(p, "\x48\x2B\x01", 3); p += 3;                                    // sub (%rcx),%rax: the slot's offset (b->mac)
    unsigned char *skips[4];
    memcpy(p, "\x48\x3D\x00\x18\x00\x00", 6); p += 6; skips[0] = p; *p++ = 0x73; *p++ = 0;      // cmp $768*8; jae
    memcpy(p, "\x48\x3D", 2); p += 2; memcpy(p, &keep_self, 4); p += 4; skips[1] = p; *p++ = 0x74; *p++ = 0;
    memcpy(p, "\x48\x3D", 2); p += 2; memcpy(p, &keep_dealloc, 4); p += 4; skips[2] = p; *p++ = 0x74; *p++ = 0;
    memcpy(p, "\x48\x3D", 2); p += 2; memcpy(p, &tls_off, 4); p += 4; skips[3] = p; *p++ = 0x74; *p++ = 0;
    if (dreg) {
        memcpy(p, "\x65\x48\x8B\x38", 4); p += 4;                            // mov %gs:(%rax),%rdi: the live value
    }
    memcpy(p, "\x65\x48\xC7\x00\x00\x00\x00\x00", 8); p += 8;               // movq $0,%gs:(%rax)
    memcpy(p, "\x48\xC7\x84\x01", 4); p += 4;                                // movq $0,loaded(%rcx,%rax): b->loaded[slot]
    uint32_t loff = SWAPBLK_LOADED_OFF; memcpy(p, &loff, 4); p += 4; memset(p, 0, 4); p += 4;
    if (dreg) {
        memcpy(p, "\x48\x85\xFF", 3); p += 3;                                // test %rdi,%rdi
        *p++ = 0x75; *p++ = dreg == 1 ? 8 : 9;                               // jne: keep the destructor
        if (dreg == 1) { memcpy(p, "\x48\xC7\x04\x24\xFF\xFF\xFF\xFF", 8); p += 8; }        // movq $-1,(%rsp): saved rcx
        else { memcpy(p, "\x48\xC7\x44\x24\x08\xFF\xFF\xFF\xFF", 9); p += 9; }               // movq $-1,8(%rsp): saved rax
    }
    for (int k = 0; k < 4; k++) skips[k][1] = (unsigned char)(p - (skips[k] + 2));
    *p++ = 0x59; *p++ = 0x58; *p++ = 0x9D; *p++ = 0xC3;                     // pop rcx; pop rax; popfq; ret
    int32_t rel = (int32_t)(t - (q + 5));
    q[0] = 0xE8; memcpy(q + 1, &rel, 4);                                     // call thunk
    memcpy(q + 5, "\x0F\x1F\x80\x00\x00\x00\x00", 7);                        // nop7
    return 1;
}

// ---- the window server's vibrantColorMatrix ------------------------------------------------
// Core Animation's software renderer has no drawing for this compositing filter (its table says plain source-over in slot
// 0x2a): AppKit's tinted template images, such as Finder's sidebar icons and tag dots, came out black. This is what the
// Metal one does, and the renderer's own tex_vibrant_color_matrix: what is underneath goes through the matrix, and the
// source's alpha says how much of that is seen. Runs in macOS's code: no calls, nothing of Windows'.
// The matrix: the colours' address is 0x130 into the draw's state, that begins with the context; its state is at 0x10
// in there, and the matrix's address at 0x118 in that (4 columns and the constants: 20 floats).
static __attribute__((sysv_abi, target("sse4.1"), optimize("no-stack-protector"))) void
blend_vibrant(uint32_t *out, const uint32_t *under, const uint32_t *src, uint64_t n, const uint8_t *colors) {
    const uint8_t *ctx = *(const uint8_t *const *)(colors - 0x130), *st = *(const uint8_t *const *)(ctx + 0x10);
    const float *m = *(const float *const *)(st + 0x118);
    for (uint64_t i = 0; i < n; i++) {
        uint32_t s = src[i], d = under[i], a = s >> 24, v = 0;
        if (!a) { out[i] = d; continue; }
        if (!m) {                                                            // source over, as before
            for (int k = 0; k < 32; k += 8) { uint32_t c = (s >> k & 255) + ((d >> k & 255) * (255 - a) + 127) / 255; v |= (c > 255 ? 255 : c) << k; }
            out[i] = v;
            continue;
        }
        if (d >> 24) {
            float da = (float)(d >> 24), r = (float)(d >> 16 & 255) / da, g = (float)(d >> 8 & 255) / da, b = (float)(d & 255) / da, c[4];
            da /= 255.0f;
            for (int k = 0; k < 4; k++) {
                float x = m[k] * r + m[4 + k] * g + m[8 + k] * b + m[12 + k] * da + m[16 + k];
                c[k] = x > 0 ? x < 1 ? x : 1 : 0;
            }
            float al = c[3] * 255.0f;
            v = (uint32_t)(al + 0.5f) << 24 | (uint32_t)(c[0] * al + 0.5f) << 16 | (uint32_t)(c[1] * al + 0.5f) << 8 | (uint32_t)(c[2] * al + 0.5f);
        }
        uint32_t o = 0;
        for (int k = 0; k < 32; k += 8) { int x = (int)(d >> k & 255), y = (int)(v >> k & 255); o |= (uint32_t)(x + (y - x) * (int)a / 255) << k; }
        out[i] = o;
    }
}
// leaq table(%rip),%r8; movq (%r8,%rax,8),%rax -> call a thunk that gives ours for slot 0x2a
static int apply_blend(unsigned char *q, int ti) {
    if (memcmp(q, "\x4C\x8D\x05", 3) || memcmp(q + 7, "\x49\x8B\x04\xC0", 4)) return 0;
    unsigned char *t = tramp_alloc(ti, 48), *p = t;
    if (!t) return 0;
    int32_t disp;
    memcpy(&disp, q + 3, 4);
    uint64_t table = (uint64_t)q + 7 + (int64_t)disp, ours = (uint64_t)(void *)blend_vibrant;
    memcpy(p, "\x49\xB8", 2); memcpy(p + 2, &table, 8); p += 10;            // movabs table,%r8
    memcpy(p, "\x48\x83\xF8\x2A\x74\x05", 6); p += 6;                       // cmp $0x2a,%rax; je +5
    memcpy(p, "\x49\x8B\x04\xC0\xC3", 5); p += 5;                           // mov (%r8,%rax,8),%rax; ret
    memcpy(p, "\x48\xB8", 2); memcpy(p + 2, &ours, 8); p += 10; *p++ = 0xC3;   // movabs ours,%rax; ret
    int32_t rel = (int32_t)(t - (q + 5));
    q[0] = 0xE8; memcpy(q + 1, &rel, 4);
    memcpy(q + 5, "\x66\x0F\x1F\x44\x00\x00", 6);                         // nop6
    return 1;
}

// ---- a mapping -------------------------------------------------------------------------
// p holds the file's bytes [file_off, file_off + len) (one mmap, or the __TEXT of an
// image the loader mapped itself). The sites inside that range are applied.
void inject_mapping(const char *mac_path, const char *win_path, const uint8_t *whole, uint64_t whole_len,
                    uint64_t file_off, unsigned char *p, uint64_t len) {
    if (!kinds || len < 32) return;
    const inject_site *sites = NULL;
    inject_site *scanned = NULL;
    int n = 0;
    const char *from = "index";
    const inject_idx_file *f = index_lookup(mac_path, win_path);
    if (f) { sites = isites + f->first_site; n = (int)f->nsites; }
    else {
        if (*(uint32_t *)p != 0xFEEDFACF) return;              // not the start of an image: nothing to scan
        if (whole) {                                           // the file is in memory already (a mounted file system)
            int want = inject_scan_file(whole, whole_len, NULL, 0);
            if (want > 0 && (scanned = malloc(sizeof *scanned * (size_t)want))) n = inject_scan_file(whole, whole_len, scanned, want);
            sites = scanned;
            from = "scan";
            goto apply;
        }
        HANDLE h = CreateFileA(win_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) return;
        LARGE_INTEGER sz;
        GetFileSizeEx(h, &sz);
        uint8_t *buf = malloc((size_t)sz.QuadPart);
        uint64_t total = 0;
        DWORD got;
        while (buf && total < (uint64_t)sz.QuadPart &&
               ReadFile(h, buf + total, (DWORD)((uint64_t)sz.QuadPart - total > 0x10000000 ? 0x10000000 : (uint64_t)sz.QuadPart - total), &got, NULL) && got)
            total += got;
        CloseHandle(h);
        if (buf && total == (uint64_t)sz.QuadPart) {
            int want = inject_scan_file(buf, total, NULL, 0);
            if (want > 0 && (scanned = malloc(sizeof *scanned * (size_t)want))) n = inject_scan_file(buf, total, scanned, want);
        }
        free(buf);
        sites = scanned;
        from = "scan";
    }
apply:
    if (n > 0) inject_apply(mac_path, from, sites, n, file_off, p, len);
    free(scanned);
}

int is_window_server(void) {
    static int ws = -1;
    if (ws < 0) ws = strstr(GetCommandLineA(), "/WindowServer\"") != NULL;
    return ws;
}
// The sites inside [file_off, file_off + len) of a file, whose bytes there are at p
int inject_wants(uint32_t kind) {                          // SITE_BLITBUF, SITE_BLEND: the window server alone (a changed piece of code is a private copy)
    int ws = is_window_server();
    return (kinds & (1u << kind)) && ((kind != SITE_BLITBUF && kind != SITE_BLEND) || ws);
}
void inject_apply(const char *name, const char *from, const inject_site *sites, int n, uint64_t file_off, unsigned char *p, uint64_t len) {
    if (!kinds || n <= 0) return;
    const char *mac_path = name;
    int ti = tramp_near((uint64_t)p);
    if (ti < 0) DIE("%s: no room for a syscall trampoline near %p\n", mac_path, (void *)p);
    DWORD old, tmp;
    VirtualProtect(tramps[ti], TRAMP_SPAN, PAGE_READWRITE, &tmp);
    if (!VirtualProtect(p, len, PAGE_EXECUTE_READWRITE, &old))
        DIE("%s: cannot make the mapping writable for injection (error %lu)\n", mac_path, GetLastError());
    int done[SITE_KINDS] = { 0 }, bad = 0;
    for (int i = 0; i < n; i++) {
        const inject_site *s = &sites[i];
        if (!inject_wants(s->kind)) continue;
        if (s->off < file_off || s->off + s->len > file_off + len) continue;   // not in this mapping
        unsigned char *q = p + (s->off - file_off);
        uint64_t avail = file_off + len - s->off;
        int ok = s->kind == SITE_SYSCALL10 ? apply_syscall10(q, ti) : s->kind == SITE_SYSCALL7 ? apply_syscall7(q, ti) :
                 s->kind == SITE_GSNEG ? apply_gsneg(q) : s->kind == SITE_SIDT ? apply_sidt(q, s->len, avail) :
                 s->kind == SITE_TSD ? apply_tsd(q, ti) : s->kind == SITE_TSDCLEAR ? apply_tsdclear(q, ti) :
                 s->kind == SITE_BLEND ? apply_blend(q, ti) :
                 s->kind == SITE_BLITBUF && inject_match_blitbuf(q, avail) ? (q[2] = 0x00, q[4] = 0x04, 1) : 0;
        if (ok) done[s->kind]++; else bad++;
    }
    VirtualProtect(p, len, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), p, len);
    VirtualProtect(tramps[ti], TRAMP_SPAN, PAGE_EXECUTE_READ, &tmp);
    FlushInstructionCache(GetCurrentProcess(), tramps[ti], TRAMP_SPAN);
    if (bad) LOG("%s: %d injection sites did not match the expected bytes: left alone\n", mac_path, bad);
    VLOG("%s (%s): %d+%d syscall stubs, %d %%gs:-x, %d sidt, %d setspecific, %d tsd cleanup\n", mac_path, from, done[SITE_SYSCALL10],
         done[SITE_SYSCALL7], done[SITE_GSNEG], done[SITE_SIDT], done[SITE_TSD], done[SITE_TSDCLEAR]);
}

// ---- a shared cache ----------------------------------------------------------------------
// The sites of each cache file (in dyld's order), from the cache's index, or found now in
// every image (about 3000) and saved for the next process. images: each image's file and
// header offset. Returns 0, with sites[k] (malloc'd, NULL if none) and counts[k] per file.
int inject_cache_sites(const uint8_t uuid[16], int nfiles, const inject_map *const *fmaps, const int *fnmaps,
                       int nimages, const int *img_file, const uint64_t *img_off, inject_site **sites, int *counts) {
    char path[LD_PATH], hex[40];
    for (int i = 0; i < 16; i++) snprintf(hex + 2 * i, 3, "%02x", uuid[i]);
    const char *lp = strncmp(root_dir, "\\\\", 2) ? "\\\\?\\" : "";   // long paths: roots can be deep
    snprintf(path, sizeof path, "%s%s\\.xnuwin\\inject-cache-%s.idx", lp, root_dir, hex);
    for (int k = 0; k < nfiles; k++) { sites[k] = NULL; counts[k] = 0; }
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER sz;
        GetFileSizeEx(h, &sz);
        uint8_t *b = malloc((size_t)sz.QuadPart + 1);
        DWORD got = 0;
        int ok = b && ReadFile(h, b, (DWORD)sz.QuadPart, &got, NULL) && got == (DWORD)sz.QuadPart;
        CloseHandle(h);
        const inject_cache_header *ch = (const inject_cache_header *)b;
        if (ok && got >= sizeof *ch && !memcmp(ch->magic, INJECT_CACHE_MAGIC, 8) && !memcmp(ch->uuid, uuid, 16) &&
            (int)ch->nfiles == nfiles && sizeof *ch + 4ull * nfiles + (uint64_t)ch->nsites * sizeof(inject_site) <= got) {
            const uint32_t *cnt = (const uint32_t *)(b + sizeof *ch);
            const inject_site *s = (const inject_site *)(cnt + nfiles);
            for (int k = 0; k < nfiles; k++) {
                counts[k] = (int)cnt[k];
                sites[k] = malloc(sizeof(inject_site) * (cnt[k] ? cnt[k] : 1));
                memcpy(sites[k], s, sizeof(inject_site) * cnt[k]);
                s += cnt[k];
            }
            free(b);
            VLOG("shared cache: %u injection sites from %s\n", ch->nsites, path);
            return 0;
        }
        free(b);
    }
    uint64_t t0 = prof_now();
    int cap[64] = { 0 }, total = 0;
    for (int i = 0; i < nimages; i++) {
        int f = img_file[i];
        if (f < 0 || f >= nfiles) continue;
        int want = inject_scan_image(fmaps[f], fnmaps[f], img_off[i], NULL, 0);
        if (want <= 0) continue;
        if (counts[f] + want > cap[f]) {
            cap[f] = (counts[f] + want) * 2;
            sites[f] = realloc(sites[f], sizeof(inject_site) * (size_t)cap[f]);
        }
        counts[f] += inject_scan_image(fmaps[f], fnmaps[f], img_off[i], sites[f] + counts[f], want);
        total += want;
    }
    LARGE_INTEGER fq; QueryPerformanceFrequency(&fq);
    LOG("shared cache: scanned %d images for injection sites: %d found in %llu ms (kept in %s)\n", nimages, total,
        (unsigned long long)((prof_now() - t0) * 1000 / (uint64_t)fq.QuadPart), path);
    // saved for the next process: written aside, then renamed into place
    char dir[LD_PATH], tmp[LD_PATH];
    snprintf(dir, sizeof dir, "%s%s\\.xnuwin", lp, root_dir);
    CreateDirectoryA(dir, NULL);
    snprintf(tmp, sizeof tmp, "%s.%lu.tmp", path, GetCurrentProcessId());
    h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        inject_cache_header ch;
        memcpy(ch.magic, INJECT_CACHE_MAGIC, 8); memcpy(ch.uuid, uuid, 16);
        ch.nfiles = (uint32_t)nfiles; ch.nsites = (uint32_t)total;
        DWORD w;
        WriteFile(h, &ch, sizeof ch, &w, NULL);
        for (int k = 0; k < nfiles; k++) { uint32_t c = (uint32_t)counts[k]; WriteFile(h, &c, 4, &w, NULL); }
        for (int k = 0; k < nfiles; k++) if (counts[k]) WriteFile(h, sites[k], (DWORD)(sizeof(inject_site) * (size_t)counts[k]), &w, NULL);
        CloseHandle(h);
        if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) DeleteFileA(tmp);
    }
    return 0;
}
