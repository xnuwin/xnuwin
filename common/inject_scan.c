// Finding injection sites in a Mach-O file (see inject.h). Portable: no
// Windows calls, nothing is changed. Used by xnuwin-prep for the whole root
// ahead of time, and by the loader for files the index does not cover and for
// the images of a shared cache.
#include "inject.h"
#include <string.h>

#define CLASS_OK(imm) ((imm) >> 24 >= 1 && (imm) >> 24 <= 3)   // Mach, Unix, machdep

static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

// Apple's libsystem_kernel enters the kernel through two 10-byte stub shapes
// (xnu: libsyscall/custom/SYS.h, osfmk/mach/i386/syscall_sw.h) and a 7-byte one:
//   B8 imm32 | 49 89 CA | 0F 05     mov eax,N ; mov r10,rcx ; syscall
//   49 89 CA | B8 imm32 | 0F 05     mov r10,rcx ; mov eax,N ; syscall
//   B8 imm32 | 0F 05                mov eax,N ; syscall
int inject_match_syscall10(const uint8_t *p, uint32_t *imm) {
    if (p[0] == 0xB8 && p[5] == 0x49 && p[6] == 0x89 && p[7] == 0xCA && p[8] == 0x0F && p[9] == 0x05) {
        *imm = rd32(p + 1); return CLASS_OK(*imm);
    }
    if (p[0] == 0x49 && p[1] == 0x89 && p[2] == 0xCA && p[3] == 0xB8 && p[8] == 0x0F && p[9] == 0x05) {
        *imm = rd32(p + 4); return CLASS_OK(*imm);
    }
    return 0;
}
int inject_match_syscall7(const uint8_t *p, uint32_t *imm) {
    if (p[0] != 0xB8 || p[5] != 0x0F || p[6] != 0x05) return 0;
    *imm = rd32(p + 1);
    return CLASS_OK(*imm);
}

// %gs with a small negative displacement: 65 REX.W op ModRM(mod 00, rm 100) SIB 25 disp32
int inject_match_gsneg(const uint8_t *q) {
    if (q[0] != 0x65 || (q[1] & 0xF8) != 0x48) return 0;
    if (q[2] != 0x8B && q[2] != 0x3B && q[2] != 0x39 && q[2] != 0x03 && q[2] != 0x2B) return 0;
    if ((q[3] & 0xC7) != 0x04 || q[4] != 0x25) return 0;
    int32_t d = (int32_t)rd32(q + 5);
    return d < 0 && d >= -0x30 && !(d & 7);
}

// sidt d8(%rbp) / sidt d8(%rsp), followed within 12 bytes by a read of the same slot
int inject_match_sidt(const uint8_t *q, uint64_t avail) {
    if (avail < 6 || q[0] != 0x0F || q[1] != 0x01) return 0;
    int rsp = q[2] == 0x4C && q[3] == 0x24, len = rsp ? 5 : 4;
    if (!rsp && q[2] != 0x4D) return 0;
    uint8_t d = q[len - 1];
    uint64_t end = (uint64_t)len + 12;                        // reads q[k..k+2]: stay inside avail
    if (end > avail - 2) end = avail - 2;
    for (uint64_t k = (uint64_t)len; k < end; k++)
        if (rsp ? (q[k] & 0xC7) == 0x44 && q[k + 1] == 0x24 && q[k + 2] == d : (q[k] & 0xC7) == 0x45 && q[k + 1] == d)
            return len;
    return 0;
}

// SkyLight's layer_blit_entry (the window server's drawing without a GPU) draws as many lines at a time as fit in 16 KB:
//   B8 00 40 00 00   48 29 D0   31 D2   48 F7 F1     mov $0x4000,%eax ; sub %rdx,%rax ; xor %edx,%edx ; div %rcx (a line's bytes)
// For a window made of layers each piece walks its whole layer tree: a video 900 points wide, 4 lines at a time, 128 times a
// picture, 23 ms, and a video is converted whole for each piece. Past 16 KB the function takes its buffer from mmap itself,
// as large as the window needs, so only the number changes: 64 MB, a whole 4K screen and more.
// QuartzCore's software renderer picks the blend function: movzbl 0x1d8(%r11),%eax; cmpq $0x3a,%rax; ... leaq table(%rip),%r8;
// movq (%r8,%rax,8),%rax. 0x3a (the last mode) and the offset tell this version of it from others.
int inject_match_blend(const uint8_t *p, uint64_t avail) {
    if (avail < 80 || memcmp(p, "\x41\x0F\xB6\x83\xD8\x01\x00\x00\x48\x83\xF8\x3A", 12)) return 0;
    for (int i = 12; i < 64; i++) if (!memcmp(p + i, "\x4C\x8D\x05", 3) && !memcmp(p + i + 7, "\x49\x8B\x04\xC0", 4)) return i;
    return 0;
}
int inject_match_blitbuf(const uint8_t *p, uint64_t avail) {
    static const uint8_t pat[13] = { 0xB8, 0x00, 0x40, 0x00, 0x00, 0x48, 0x29, 0xD0, 0x31, 0xD2, 0x48, 0xF7, 0xF1 };
    return avail >= 13 && p[0] == 0xB8 && !memcmp(p, pat, 13) ? 13 : 0;
}

//   _pthread_setspecific:  48 8D 4F F6  lea -0xa(%rdi),%rcx ;  B8 16 00 00 00  mov $EINVAL,%eax
const uint8_t inject_setspecific_prologue[9] = { 0x48, 0x8D, 0x4F, 0xF6, 0xB8, 0x16, 0x00, 0x00, 0x00 };

// _pthread_tsd_cleanup clears each slot with  REX.W C7 84 SIB disp32 imm32=0  (movq $0,disp(base,index,8)),
// then calls the key's destructor; the base must not be %rsp (a call there would move it)
int inject_match_tsdclear(const uint8_t *p) {
    if ((p[0] & 0xF8) != 0x48 || p[1] != 0xC7 || p[2] != 0x84) return 0;
    if ((p[3] & 7) == 4 && !(p[0] & 1)) return 0;          // base %rsp
    return !p[8] && !p[9] && !p[10] && !p[11];
}

#define ADD(o, k, l) do { if (n < max) out[n] = (inject_site){ (o), (k), (l) }; n++; } while (0)

// one __text section: s = its bytes, at file offset foff
static int scan_text(const uint8_t *s, uint64_t size, uint64_t foff, inject_site *out, int max, int n) {
    uint32_t imm;
    for (uint64_t i = 0; i + 10 <= size; i++) {
        const uint8_t *p = s + i;
        int l;
        if (inject_match_syscall10(p, &imm)) { ADD(foff + i, SITE_SYSCALL10, 10); i += 9; }
        else if (i + 7 <= size && inject_match_syscall7(p, &imm)) { ADD(foff + i, SITE_SYSCALL7, 7); i += 6; }
        else if (i + 9 <= size && inject_match_gsneg(p)) { ADD(foff + i, SITE_GSNEG, 9); i += 8; }
        else if ((l = inject_match_blend(p, size - i))) ADD(foff + i + (uint64_t)l, SITE_BLEND, 11);
        else if ((l = inject_match_blitbuf(p, size - i))) { ADD(foff + i, SITE_BLITBUF, (uint32_t)l); i += (uint64_t)l - 1; }
        else if ((l = inject_match_sidt(p, size - i))) { ADD(foff + i, SITE_SIDT, (uint32_t)l); i += (uint64_t)l - 1; }
    }
    return n;
}

// A file's bytes, possibly in pieces (a cache file mapped by its mappings)
typedef struct { const inject_map *m; int n; } fview;
static const uint8_t *at(const fview *v, uint64_t off, uint64_t len) {
    for (int i = 0; i < v->n; i++)
        if (off >= v->m[i].off && off + len <= v->m[i].off + v->m[i].size && off + len >= off) return v->m[i].mem + (off - v->m[i].off);
    return NULL;
}

// _pthread_setspecific by its symbol (libsystem_pthread), if its prologue is the expected one;
// and the slot-clearing stores in __pthread_tsd_cleanup (its first 0x400 bytes)
static int scan_setspecific(const fview *v, const uint8_t *lc0, uint32_t ncmds, const uint8_t *end, uint64_t base,
                            inject_site *out, int max, int n) {
    int found = 0;
    const uint8_t *lc = lc0;
    uint64_t text_vm = 0, text_fo = 0;
    for (uint32_t i = 0; i < ncmds && lc + 8 <= end; i++, lc += rd32(lc + 4)) {
        uint32_t cmd = rd32(lc);
        if (rd32(lc + 4) < 8) return n;
        if (cmd == 0x19 && !strncmp((const char *)lc + 8, "__TEXT", 16)) { text_vm = rd64(lc + 24); text_fo = rd64(lc + 40); }
        if (cmd != 0x2) continue;                                            // LC_SYMTAB
        uint32_t symoff = rd32(lc + 8), nsyms = rd32(lc + 12), stroff = rd32(lc + 16), strsize = rd32(lc + 20);
        const uint8_t *syms = at(v, base + symoff, nsyms * 16ull), *strs = at(v, base + stroff, strsize);
        if (!syms || !strs || !strsize) return n;
        for (uint32_t k = 0; k < nsyms && found < 2; k++) {
            const uint8_t *e = syms + k * 16ull;                             // nlist_64
            uint32_t strx = rd32(e);
            if ((e[4] & 0x0E) != 0x0E || strx >= strsize) continue;
            const char *name = (const char *)strs + strx;
            size_t room = strsize - strx;
            uint64_t fo = base + rd64(e + 8) - text_vm + text_fo;
            if (room >= 21 && !strncmp(name, "_pthread_setspecific", room)) {
                const uint8_t *p = at(v, fo, 9);
                if (p && !memcmp(p, inject_setspecific_prologue, 9)) ADD(fo, SITE_TSD, 9);
                found++;
            } else if (room >= 22 && !strncmp(name, "__pthread_tsd_cleanup", room)) {
                const uint8_t *p = at(v, fo, 0x400);
                for (uint32_t i = 0; p && i + 12 <= 0x400; i++)
                    if (inject_match_tsdclear(p + i)) { ADD(fo + i, SITE_TSDCLEAR, 12); i += 11; }
                found++;
            }
        }
        return n;
    }
    return n;
}

// The Mach-O whose header is at file offset hoff; its own file offsets are relative to base
// (a fat file's slice; 0 for a thin file or an image in a shared cache).
static int scan_macho(const fview *v, uint64_t hoff, uint64_t base, inject_site *out, int max) {
    const uint8_t *h = at(v, hoff, 32);
    if (!h || rd32(h) != 0xFEEDFACF || rd32(h + 4) != 0x01000007) return -1;
    uint32_t ncmds = rd32(h + 16), sizeofcmds = rd32(h + 20);
    const uint8_t *lc = at(v, hoff + 32, sizeofcmds);
    if (!lc) return -1;
    const uint8_t *lc0 = lc, *end = lc + sizeofcmds;
    int n = 0;
    for (uint32_t i = 0; i < ncmds && lc + 8 <= end; i++) {
        uint32_t cmd = rd32(lc), cs = rd32(lc + 4);
        if (cs < 8) break;
        if (cmd == 0x19 && !strncmp((const char *)lc + 8, "__TEXT", 16)) {          // LC_SEGMENT_64
            uint32_t nsects = rd32(lc + 64);
            const uint8_t *s = lc + 72;
            for (uint32_t k = 0; k < nsects && s + 80 <= end; k++, s += 80) {
                if (strncmp((const char *)s, "__text", 16)) continue;
                uint64_t size = rd64(s + 40);
                uint32_t off = rd32(s + 48);
                const uint8_t *t = at(v, base + off, size);
                if (t) n = scan_text(t, size, base + off, out, max, n);
            }
        }
        lc += cs;
    }
    return scan_setspecific(v, lc0, ncmds, end, base, out, max, n);
}

int inject_scan_file(const uint8_t *f, uint64_t fsize, inject_site *out, int max) {
    inject_map whole = { 0, fsize, f };
    fview v = { &whole, 1 };
    if (fsize >= 8 && be32(f) == 0xCAFEBABE) {                                   // fat: the x86_64 slice
        uint32_t n = be32(f + 4);
        for (uint32_t i = 0; i < n && 8 + 20ull * (i + 1) <= fsize; i++) {
            const uint8_t *a = f + 8 + 20 * i;
            uint64_t off = be32(a + 8), size = be32(a + 12);
            if (be32(a) == 0x01000007 && off + size <= fsize) return scan_macho(&v, off, off, out, max);
        }
        return -1;
    }
    return scan_macho(&v, 0, 0, out, max);
}

int inject_scan_image(const inject_map *maps, int nmaps, uint64_t hoff, inject_site *out, int max) {
    fview v = { maps, nmaps };
    return scan_macho(&v, hoff, 0, out, max);
}
