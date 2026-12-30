// Injection sites: the places in Apple's code that xnuwin changes so it runs
// on Windows, found ahead of time (xnuwin-prep) or when a file is mapped.
//
// This is the only part of xnuwin that edits Apple's code. Finding sites
// (inject_scan.c) is portable and changes nothing; applying them
// (loader/inject.c) happens when a Mach-O is mapped executable. When syscalls
// reach xnuwin another way (a kernel driver), the syscall kinds are simply
// not applied (XNUWIN_INJECT), and the images run as Apple shipped them.
#pragma once
#include <stdint.h>

enum {
    SITE_SYSCALL10 = 1,    // mov eax,N; mov r10,rcx; syscall (or mov r10,rcx first) -> mov eax,N; call trampoline
    SITE_SYSCALL7  = 2,    // mov eax,N; syscall -> call thunk; nop2
    SITE_GSNEG     = 3,    // %gs:-0x30..-0x8 -> the TEB's unused tail (disp32 + 0x2000)
    SITE_SIDT      = 4,    // sidt d8(%rbp/%rsp) as a CPU number -> andl $0, d8(...)
    SITE_TSD       = 5,    // _pthread_setspecific's prologue -> hook that also writes the live %gs slot
    SITE_TSDCLEAR  = 6,    // _pthread_tsd_cleanup's movq $0,disp(base,index,8) -> call a thunk that also clears the %gs slot
    SITE_BLITBUF   = 7,    // the window server's software drawing: its buffer of 16 KB -> 64 MB (see inject_match_blitbuf)
    SITE_BLEND     = 8,    // its table of blend functions: vibrantColorMatrix gets one of ours (Finder's sidebar icons; see inject_match_blend)
};
#define SITE_KINDS 9

typedef struct {
    uint64_t off;          // file offset (from the start of the file, not the slice)
    uint32_t kind;
    uint32_t len;          // bytes the site covers
} inject_site;

// Every site in a file's x86_64 Mach-O (thin, or the x86_64 slice of a fat
// file): f is the whole file. Returns the number found (up to max are stored),
// or -1 if it is not a Mach-O with an x86_64 image.
int inject_scan_file(const uint8_t *f, uint64_t fsize, inject_site *out, int max);

// A file present in pieces: bytes [off, off + size) of the file are at mem.
typedef struct { uint64_t off, size; const uint8_t *mem; } inject_map;
// Every site of the image whose Mach-O header is at file offset hoff, in a file present
// as maps (a shared cache file, mapped): file offsets, as inject_scan_file gives them.
int inject_scan_image(const inject_map *maps, int nmaps, uint64_t hoff, inject_site *out, int max);

// Byte patterns, shared with the code that applies the sites (which checks the
// bytes again before it changes them).
int inject_match_syscall10(const uint8_t *p, uint32_t *imm);
int inject_match_syscall7(const uint8_t *p, uint32_t *imm);
int inject_match_gsneg(const uint8_t *p);
int inject_match_sidt(const uint8_t *p, uint64_t avail);     // returns the site's length (4 or 5), or 0
extern const uint8_t inject_setspecific_prologue[9];
int inject_match_tsdclear(const uint8_t *p);                 // movq $0, disp32(base,index,8) (12 bytes)

int inject_match_blitbuf(const uint8_t *p, uint64_t avail);  // returns the site's length (13), or 0
int inject_match_blend(const uint8_t *p, uint64_t avail);    // returns the distance to the table's lea + mov (11 bytes), or 0

// ---- the index file: <root>\.xnuwin\inject.idx, written by xnuwin-prep ----------------
// header, then nfiles entries, then the sites, then the paths (NUL-terminated)
#define INJECT_IDX_MAGIC "XNWINJ02"
typedef struct { char magic[8]; uint32_t nfiles, nsites; uint64_t sites_off, paths_off; } inject_idx_header;
// ---- a shared cache's index: <root>\.xnuwin\inject-cache-<uuid>.idx, written on first use ----
// header, then nfiles u32 counts (sites per cache file, in dyld's order), then the sites
#define INJECT_CACHE_MAGIC "XNWCAC05"
typedef struct { char magic[8]; uint8_t uuid[16]; uint32_t nfiles, nsites; } inject_cache_header;

typedef struct {
    uint64_t path_off;     // the file's macOS path, from paths_off
    uint64_t size, mtime;  // the file as it was scanned (mtime: Windows FILETIME)
    uint32_t first_site, nsites;
} inject_idx_file;
