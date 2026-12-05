// xnuwin-prep: prepares a macOS root for xnuwin, once, ahead of time.
//
// For now one step: find every injection site (common/inject.h) in every
// x86_64 Mach-O under the root, and write them to <root>\.xnuwin\inject.idx.
// The loader then applies sites from the index as files are mapped, instead
// of reading and scanning each file in every process. Files that change after
// this (size or modification time) are scanned again when they are mapped.
//
// Later steps belong here too (the dyld shared cache: rebuilding the cryptex,
// preparing the cache once). Nothing here runs macOS code.
//
//   xnuwin-prep --root <dir> [-v] [folder...]
// With folders (paths in the root, e.g. bin usr), only those are scanned: a full
// macOS system volume has 255,000 files, and Windows Defender scans each newly
// written one as it is first opened. Programs outside the index are scanned when
// they are mapped, as before.
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../common/inject.h"

static int verbose;
static inject_idx_file *files;
static uint32_t nfiles, capfiles;
static inject_site *sites;
static uint32_t nsites, capsites;
static char *paths;
static uint64_t npaths, cappaths;
static uint64_t scanned_bytes, sitecount[SITE_KINDS];
static size_t root_len;                 // characters of "\\?\<root>"

static void *grow(void *p, uint64_t need, uint64_t *cap, size_t elem) {
    if (need <= *cap) return p;
    while (*cap < need) *cap = *cap ? *cap * 2 : 1024;
    p = realloc(p, *cap * elem);
    if (!p) { fprintf(stderr, "xnuwin-prep: out of memory\n"); exit(1); }
    return p;
}

static uint8_t *read_all(const WCHAR *path, uint64_t *size) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    GetFileSizeEx(h, &sz);
    uint8_t *buf = malloc((size_t)sz.QuadPart + 1);
    uint64_t total = 0;
    DWORD got;
    while (buf && total < (uint64_t)sz.QuadPart &&
           ReadFile(h, buf + total, (DWORD)((uint64_t)sz.QuadPart - total > 0x10000000 ? 0x10000000 : (uint64_t)sz.QuadPart - total), &got, NULL) && got)
        total += got;
    CloseHandle(h);
    *size = total;
    return buf;
}

static int macho_magic(const WCHAR *path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    uint8_t m[4] = { 0 };
    DWORD got = 0;
    ReadFile(h, m, 4, &got, NULL);
    CloseHandle(h);
    return got == 4 && ((m[0] == 0xCF && m[1] == 0xFA && m[2] == 0xED && m[3] == 0xFE) ||     // MH_MAGIC_64
                        (m[0] == 0xCA && m[1] == 0xFE && m[2] == 0xBA && m[3] == 0xBE));      // FAT_MAGIC
}

static void add_file(const WCHAR *path, const WIN32_FIND_DATAW *fd) {
    if (!macho_magic(path)) return;
    uint64_t size = 0;
    uint8_t *f = read_all(path, &size);
    if (!f) { fprintf(stderr, "xnuwin-prep: cannot read %ls\n", path); return; }
    int n = inject_scan_file(f, size, NULL, 0);
    if (n < 0) { free(f); return; }                     // no x86_64 image (arm64-only, other types)
    {   uint64_t c = capsites; sites = grow(sites, (uint64_t)nsites + (uint64_t)n, &c, sizeof *sites); capsites = (uint32_t)c; }
    if (n) inject_scan_file(f, size, sites + nsites, n);
    free(f);
    scanned_bytes += size;
    for (int i = 0; i < n; i++) sitecount[sites[nsites + i].kind]++;

    // the macOS path: what follows the root, with '/'
    char mac[2048];
    int k = WideCharToMultiByte(CP_UTF8, 0, path + root_len, -1, mac, sizeof mac, NULL, NULL);
    if (k <= 0) return;
    for (char *c = mac; *c; c++) if (*c == '\\') *c = '/';
    uint64_t l = strlen(mac) + 1;
    paths = grow(paths, npaths + l, &cappaths, 1);
    { uint64_t c = capfiles; files = grow(files, (uint64_t)nfiles + 1, &c, sizeof *files); capfiles = (uint32_t)c; }
    files[nfiles++] = (inject_idx_file){ npaths, (uint64_t)fd->nFileSizeHigh << 32 | fd->nFileSizeLow,
                                         (uint64_t)fd->ftLastWriteTime.dwHighDateTime << 32 | fd->ftLastWriteTime.dwLowDateTime,
                                         nsites, (uint32_t)n };
    memcpy(paths + npaths, mac, l);
    npaths += l;
    nsites += (uint32_t)n;
    if (verbose && n) printf("  %s: %d sites\n", mac, n);
}

static void walk(WCHAR *dir, size_t len) {
    WIN32_FIND_DATAW fd;
    wcscpy(dir + len, L"\\*");
    HANDLE h = FindFirstFileW(dir, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..") || !wcscmp(fd.cFileName, L".xnuwin")) continue;
        size_t nl = wcslen(fd.cFileName);
        if (len + 1 + nl + 3 >= 32768) continue;
        dir[len] = L'\\';
        wcscpy(dir + len + 1, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) walk(dir, len + 1 + nl);
        else if (nl < 12 || wcscmp(fd.cFileName + nl - 12, L".xnuwin-link")) add_file(dir, &fd);   // not a symlink sidecar
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    dir[len] = 0;
}

int main(int argc, char **argv) {
    const char *root = NULL, *only[64];
    int nonly = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--root") && i + 1 < argc) root = argv[++i];
        else if (!strcmp(argv[i], "-v")) verbose = 1;
        else if (argv[i][0] != '-' && nonly < 64) only[nonly++] = argv[i];
        else root = NULL, i = argc;
    }
    if (!root) { fprintf(stderr, "usage: xnuwin-prep --root <dir> [-v] [folder...]\n  writes <dir>\\.xnuwin\\inject.idx\n"); return 2; }
    DWORD t0 = GetTickCount();
    static WCHAR dir[32768];
    WCHAR wroot[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, root, -1, wroot, MAX_PATH);
    wcscpy(dir, L"\\\\?\\");
    if (!GetFullPathNameW(wroot, 32768 - 8, dir + 4, NULL)) { fprintf(stderr, "xnuwin-prep: bad root %s\n", root); return 2; }
    size_t len = wcslen(dir);
    while (len > 4 && dir[len - 1] == L'\\') dir[--len] = 0;
    root_len = len;
    if (!nonly) walk(dir, len);
    for (int k = 0; k < nonly; k++) {                     // only these folders (paths kept relative to the root)
        WCHAR sub[MAX_PATH];
        MultiByteToWideChar(CP_UTF8, 0, only[k], -1, sub, MAX_PATH);
        for (WCHAR *c = sub; *c; c++) if (*c == L'/') *c = L'\\';
        _snwprintf(dir + len, 32768 - len, L"\\%ls", sub);
        size_t sl = wcslen(dir);
        DWORD a = GetFileAttributesW(dir);
        if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) && !(a & FILE_ATTRIBUTE_REPARSE_POINT)) walk(dir, sl);
        dir[len] = 0;
    }

    // the index: header, files, sites, paths
    inject_idx_header hdr;
    memcpy(hdr.magic, INJECT_IDX_MAGIC, 8);
    hdr.nfiles = nfiles; hdr.nsites = nsites;
    hdr.sites_off = sizeof hdr + (uint64_t)nfiles * sizeof *files;
    hdr.paths_off = hdr.sites_off + (uint64_t)nsites * sizeof *sites;
    WCHAR out[MAX_PATH + 64];
    _snwprintf(out, MAX_PATH + 64, L"%ls\\.xnuwin", dir + 4);
    CreateDirectoryW(out, NULL);
    wcscat(out, L"\\inject.idx.tmp");
    HANDLE h = CreateFileW(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { fprintf(stderr, "xnuwin-prep: cannot write %ls\n", out); return 1; }
    DWORD w;
    BOOL ok = WriteFile(h, &hdr, sizeof hdr, &w, NULL) &&
              WriteFile(h, files, (DWORD)(nfiles * sizeof *files), &w, NULL) &&
              WriteFile(h, sites, (DWORD)(nsites * sizeof *sites), &w, NULL) &&
              WriteFile(h, paths, (DWORD)npaths, &w, NULL);
    CloseHandle(h);
    WCHAR fin[MAX_PATH + 64];
    wcscpy(fin, out);
    fin[wcslen(fin) - 4] = 0;                            // drop ".tmp": the index appears complete or not at all
    if (!ok || !MoveFileExW(out, fin, MOVEFILE_REPLACE_EXISTING)) { fprintf(stderr, "xnuwin-prep: writing the index failed\n"); return 1; }
    printf("xnuwin-prep: %u Mach-O files (%.0f MB) scanned in %.1f s: %u sites "
           "(%llu+%llu syscall stubs, %llu %%gs:-x, %llu sidt, %llu setspecific)\n  -> %ls\n",
           nfiles, (double)scanned_bytes / 1048576.0, (GetTickCount() - t0) / 1000.0, nsites,
           (unsigned long long)sitecount[SITE_SYSCALL10], (unsigned long long)sitecount[SITE_SYSCALL7],
           (unsigned long long)sitecount[SITE_GSNEG], (unsigned long long)sitecount[SITE_SIDT],
           (unsigned long long)sitecount[SITE_TSD], fin);
    return 0;
}
