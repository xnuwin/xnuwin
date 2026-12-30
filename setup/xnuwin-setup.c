// xnuwin-setup: the native steps of building a macOS root from Apple's
// installer (tools/install-macos.ps1 drives them). Runs on a plain Windows:
// the decoders are here (setup/inflate.c, setup/xz.c), and tar.exe, which
// Windows ships, reads the installer's xar and zip archives.
//
//   xnuwin-setup dmg <image.dmg> <suffix> <out>      the largest *<suffix> file of the HFS+ volume
//   xnuwin-setup apfs <image> <dir>                  an APFS volume as loose files (decmpfs zlib decoded)
//   xnuwin-setup system <update.zip> <root> <tmp>    the system volume from payloadv2, and the data volume
//   -v: more progress
#include "setup.h"
#include "decode.h"
#include "../server/apfs.h"
#include <stdlib.h>
#include <string.h>

int verbose;

// ---- paths -----------------------------------------------------------------------------------------
WCHAR *wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    WCHAR *w = malloc(sizeof(WCHAR) * (size_t)(n ? n : 1));
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}
WCHAR *wpath(const WCHAR *root, const char *mac) {
    WCHAR *m = wide(mac);
    size_t n = wcslen(root) + wcslen(m) + 8;
    WCHAR *w = malloc(sizeof(WCHAR) * n);
    const WCHAR *lp = wcsncmp(root, L"\\\\", 2) ? L"\\\\?\\" : L"";
    while (*m == L'/') memmove(m, m + 1, wcslen(m) * sizeof(WCHAR));
    _snwprintf(w, n, L"%ls%ls%ls%ls", lp, root, *m ? L"\\" : L"", m);
    for (WCHAR *c = w + 4; *c; c++) if (*c == L'/') *c = L'\\';
    free(m);
    return w;
}
int ntfs_name_ok(const char *mac) {
    if (strpbrk(mac, ":*?\"<>|\\")) return 0;
    for (const char *p = mac; *p;) {
        const char *e = strchr(p, '/');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l && (p[l - 1] == '.' || p[l - 1] == ' ') && !(l == 1 || (l == 2 && p[0] == '.'))) return 0;
        p += l + (e ? 1 : 0);
    }
    return 1;
}
int make_parents(WCHAR *path) {
    for (WCHAR *c = path + 7; *c; c++)
        if (*c == L'\\') { *c = 0; CreateDirectoryW(path, NULL); *c = L'\\'; }
    return 0;
}
HANDLE create_out(const WCHAR *path) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) return h;
    DWORD e = GetLastError();
    if (e == ERROR_PATH_NOT_FOUND) make_parents((WCHAR *)path);
    else if (e == ERROR_ACCESS_DENIED) SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL);
    else return h;
    return CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
}

// ---- symlinks ----------------------------------------------------------------------------------------
typedef struct { char *path, *target; } slink;
static slink *links;
static size_t nlinks, caplinks;

void link_add(const char *path, const char *target) {
    if (nlinks == caplinks) { caplinks = caplinks ? caplinks * 2 : 4096; links = realloc(links, sizeof *links * caplinks); }
    links[nlinks++] = (slink){ _strdup(path), _strdup(target) };
}
void link_add_prefixed(const char *from, const char *to) {
    size_t fl = strlen(from), n = nlinks;
    for (size_t i = 0; i < n; i++) {
        if (strncmp(links[i].path, from, fl)) continue;
        char p[2048];
        snprintf(p, sizeof p, "%s%s", to, links[i].path + fl);
        link_add(p, links[i].target);
    }
}

// xnuwin's own link: "<path>.xnuwin-link", a file holding the target as macOS sees it, which the loader follows
// (loader/bsd.c, symlinks). Made when Windows refuses symlinks (no Developer Mode), or always with XNUWIN_LINKS=shim.
static int shim_link(const WCHAR *lp, const char *target) {
    size_t n = wcslen(lp);
    WCHAR *sp = malloc((n + 16) * sizeof(WCHAR));
    wcscpy(sp, lp); wcscat(sp, L".xnuwin-link");
    HANDLE h = CreateFileW(sp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    free(sp);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD put = 0;
    BOOL ok = WriteFile(h, target, (DWORD)strlen(target), &put, NULL);
    CloseHandle(h);
    return ok && put == strlen(target);
}
static int link_there(const WCHAR *lp) {                 // the link, or something real, is at lp already
    if (GetFileAttributesW(lp) != INVALID_FILE_ATTRIBUTES || GetLastError() == ERROR_ACCESS_DENIED) return 1;
    size_t n = wcslen(lp);
    WCHAR *sp = malloc((n + 16) * sizeof(WCHAR));
    wcscpy(sp, lp); wcscat(sp, L".xnuwin-link");
    int there = GetFileAttributesW(sp) != INVALID_FILE_ATTRIBUTES;
    free(sp);
    return there;
}

// Each link once its target resolves (links through links: several passes); what never resolves
// is made dangling, as on macOS. Relative targets stay relative; absolute ones point under the root.
// A Windows symlink where Windows allows one (Developer Mode), else xnuwin's own link.
int links_make(const WCHAR *root) {
    size_t made = 0, there = 0, dangling = 0, failed = 0, shim = 0;
    const char *mode = getenv("XNUWIN_LINKS");
    int only_shim = mode && !strcmp(mode, "shim"), refused = 0;
    char *done = calloc(nlinks ? nlinks : 1, 1);
    for (int pass = 0; pass < 16; pass++) {
        int last = pass == 15;
        size_t progress = 0;
        for (size_t i = 0; i < nlinks; i++) {
            if (done[i]) continue;
            WCHAR *lp = wpath(root, links[i].path), *t = wide(links[i].target), *tp;
            for (WCHAR *c = t; *c; c++) if (*c == L'/') *c = L'\\';
            if (link_there(lp)) { done[i] = 1; there++; progress++; free(lp); free(t); continue; }
            if (only_shim || refused) {                     // xnuwin's own links: nothing to wait for
                make_parents(lp);
                if (shim_link(lp, links[i].target)) { made++; shim++; }
                else if (failed++ < 10) fprintf(stderr, "xnuwin-setup: link %s -> %s: error %lu\n", links[i].path, links[i].target, GetLastError());
                done[i] = 1; progress++; free(lp); free(t); continue;
            }
            if (t[0] == L'\\') tp = wpath(root, links[i].target);
            else {
                size_t n = wcslen(lp) + wcslen(t) + 2;
                tp = malloc(n * sizeof(WCHAR));
                wcscpy(tp, lp);
                WCHAR *sl = wcsrchr(tp, L'\\');
                if (sl) sl[1] = 0;
                wcscat(tp, t);
            }
            DWORD a = GetFileAttributesW(tp);
            if (a == INVALID_FILE_ATTRIBUTES && !last) { free(lp); free(t); free(tp); continue; }
            make_parents(lp);
            const WCHAR *target = t[0] == L'\\' ? tp + 4 : t;                 // absolute: the Windows path, no \\?\ */
            DWORD flags = 0x2 /* ALLOW_UNPRIVILEGED_CREATE */ | (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0);
            if (CreateSymbolicLinkW(lp, target, flags)) { made++; if (a == INVALID_FILE_ATTRIBUTES) dangling++; }
            else if (GetLastError() == ERROR_PRIVILEGE_NOT_HELD) {   // no Developer Mode: xnuwin's own links from here on
                refused = 1;
                if (shim_link(lp, links[i].target)) { made++; shim++; }
                else if (failed++ < 10) fprintf(stderr, "xnuwin-setup: link %s -> %s: error %lu\n", links[i].path, links[i].target, GetLastError());
            }
            else if (failed++ < 10) fprintf(stderr, "xnuwin-setup: symlink %s -> %s: error %lu\n", links[i].path, links[i].target, GetLastError());
            done[i] = 1; progress++;
            free(lp); free(t); free(tp);
        }
        if (!progress && pass < 14) pass = 14;                                 // only dangling ones left
    }
    free(done);
    if (shim) {                       // the loader then follows them midway in a path too (loader/bsd.c)
        WCHAR *d = wpath(root, "/.xnuwin"), *m = wpath(root, "/.xnuwin/shim-links");
        CreateDirectoryW(d, NULL);
        HANDLE h = CreateFileW(m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        free(d); free(m);
    }
    if (shim) SAY("  %zu links made as xnuwin's own (%zu as Windows symlinks), %zu there already, %zu failed\n", made, made - shim, there, failed);
    else SAY("  %zu symlinks made (%zu dangling, as on macOS), %zu there already, %zu failed\n", made, dangling, there, failed);
    return failed ? -1 : 0;
}

// ---- tar.exe -----------------------------------------------------------------------------------------
static int tar_start(const WCHAR *archive, const char *member, HANDLE out, HANDLE *proc) {
    WCHAR tar[MAX_PATH], cmd[4096];
    GetSystemDirectoryW(tar, MAX_PATH);
    wcscat(tar, L"\\tar.exe");
    // tar wants a plain path: drop \\?\ (the installer's files live at ordinary paths)
    const WCHAR *a = wcsncmp(archive, L"\\\\?\\", 4) ? archive : archive + 4;
    _snwprintf(cmd, 4096, L"\"%ls\" -xOf \"%ls\" \"%hs\"", tar, a, member);
    STARTUPINFOW si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE); si.hStdOutput = out; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    if (!CreateProcessW(tar, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) FAIL("cannot run %ls (%lu)\n", tar, GetLastError());
    CloseHandle(pi.hThread);
    *proc = pi.hProcess;
    return 0;
}
// ---- the system's zip ----------------------------------------------------------------------------------
// Read by its own index: 0 done, 1 not a zip, -1 failed. Not tar.exe: that walks from entry to entry, and the zip may have
// holes (tools that download only what is needed leave the rest out).
static int pread_all(HANDLE f, uint64_t at, void *buf, uint32_t n) {
    OVERLAPPED o = { 0 };
    o.Offset = (DWORD)at; o.OffsetHigh = (DWORD)(at >> 32);
    DWORD got = 0;
    return ReadFile(f, buf, n, &got, &o) && got == n ? 0 : -1;
}
static int write_all(HANDLE out, const uint8_t *p, uint64_t n) {
    while (n) {
        DWORD w = 0;
        if (!WriteFile(out, p, n > 1u << 20 ? 1u << 20 : (DWORD)n, &w, NULL) || !w) return -1;
        p += w; n -= w;
    }
    return 0;
}
static uint32_t rle32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rle64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static uint16_t rle16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
// its index: 0 found, 1 not a zip, -1 failed. Known by its end, as its first bytes may be a hole too
static int zip_index(HANDLE f, uint64_t *doff, uint64_t *dsize) {
    LARGE_INTEGER z;
    uint8_t end[66000], r[56];
    if (!GetFileSizeEx(f, &z)) return -1;
    uint64_t len = (uint64_t)z.QuadPart, back = len < sizeof end ? len : sizeof end;
    if (pread_all(f, len - back, end, (uint32_t)back)) return -1;
    int64_t e = (int64_t)back - 22;
    while (e >= 0 && memcmp(end + e, "PK\5\6", 4)) e--;
    if (e < 0) return 1;
    *dsize = rle32(end + e + 12); *doff = rle32(end + e + 16);
    if (e >= 20 && !memcmp(end + e - 20, "PK\6\7", 4)) {                      // zip64: the real numbers are in another record
        if (pread_all(f, rle64(end + e - 20 + 8), r, 56) || memcmp(r, "PK\6\6", 4)) return -1;
        *dsize = rle64(r + 40); *doff = rle64(r + 48);
    }
    return 0;
}
static int zip_entry(HANDLE f, const char *member, uint32_t *method, uint64_t *csize, uint64_t *size, uint64_t *at) {
    uint64_t doff = 0, dsize = 0;
    int k = zip_index(f, &doff, &dsize);
    if (k) return k;
    uint8_t *dir = dsize < 1u << 30 ? malloc((size_t)dsize) : NULL;
    int r = -1;
    if (dir && !pread_all(f, doff, dir, (uint32_t)dsize)) {
        size_t want = strlen(member);
        for (uint64_t p = 0; p + 46 <= dsize && !memcmp(dir + p, "PK\1\2", 4);) {
            const uint8_t *d = dir + p;
            uint32_t nl = rle16(d + 28), xl = rle16(d + 30);
            if (p + 46 + nl + xl > dsize) break;
            if (nl == want && !memcmp(d + 46, member, want)) {
                *method = rle16(d + 10); *csize = rle32(d + 20); *size = rle32(d + 24); *at = rle32(d + 42);
                for (const uint8_t *x = d + 46 + nl, *xe = x + xl; x + 4 <= xe; x += 4 + rle16(x + 2)) {
                    if (rle16(x) != 1) continue;                            // the 64-bit numbers of those that say 0xffffffff
                    const uint8_t *v = x + 4, *ve = v + rle16(x + 2);
                    if (*size == 0xFFFFFFFF && v + 8 <= ve) { *size = rle64(v); v += 8; }
                    if (*csize == 0xFFFFFFFF && v + 8 <= ve) { *csize = rle64(v); v += 8; }
                    if (*at == 0xFFFFFFFF && v + 8 <= ve) *at = rle64(v);
                }
                uint8_t h[30];
                if (!pread_all(f, *at, h, 30) && !memcmp(h, "PK\3\4", 4)) { *at += 30u + rle16(h + 26) + rle16(h + 28); r = 0; }
                break;
            }
            p += 46 + nl + xl + rle16(d + 32);
        }
    }
    free(dir);
    return r;
}
static int zip_member(const WCHAR *archive, const char *member, HANDLE out) {
    HANDLE f = CreateFileW(archive, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    uint32_t method = 0; uint64_t cs = 0, n = 0, at = 0;
    int r = zip_entry(f, member, &method, &cs, &n, &at);
    if (!r && method == 0) {
        uint8_t *b = malloc(1 << 20);
        for (uint64_t o = 0; b && !r && o < n;) {
            uint32_t k = n - o > 1u << 20 ? 1u << 20 : (uint32_t)(n - o);
            r = pread_all(f, at + o, b, k) || write_all(out, b, k) ? -1 : 0; o += k;
        }
        if (!b) r = -1;
        free(b);
    } else if (!r && method == 8 && cs < 1u << 31 && n < 1u << 31) {
        uint8_t *in = malloc((size_t)cs + 1), *b = malloc((size_t)n + 1);
        size_t got = 0;
        r = in && b && !pread_all(f, at, in, (uint32_t)cs) && !inflate_raw(in, (size_t)cs, b, (size_t)n, &got) && got == n ? write_all(out, b, n) : -1;
        free(in); free(b);
    } else if (!r) r = -1;
    CloseHandle(f);
    return r;
}
typedef struct { WCHAR archive[MAX_PATH * 2]; char member[512]; HANDLE out; } zip_job;
static DWORD WINAPI zip_thread(void *p) {
    zip_job *j = p;
    int r = zip_member(j->archive, j->member, j->out);
    CloseHandle(j->out); free(j);
    return r ? 1 : 0;
}

int tar_wait(HANDLE proc) {                                  // tar.exe, or our thread
    WaitForSingleObject(proc, INFINITE);
    DWORD code = 1;
    if (!GetExitCodeProcess(proc, &code)) GetExitCodeThread(proc, &code);
    CloseHandle(proc);
    return code ? -1 : 0;
}
int tar_member(const WCHAR *archive, const char *member, HANDLE out) {
    int z = zip_member(archive, member, out);
    if (z <= 0) return z;
    HANDLE proc;
    SetHandleInformation(out, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    int r = tar_start(archive, member, out, &proc);
    SetHandleInformation(out, HANDLE_FLAG_INHERIT, 0);
    return r ? -1 : tar_wait(proc);
}
static int is_zip(const WCHAR *archive) {
    uint64_t o, n;
    HANDLE f = CreateFileW(archive, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    int r = zip_index(f, &o, &n) == 0;
    CloseHandle(f);
    return r;
}
HANDLE tar_open(const WCHAR *archive, const char *member, HANDLE *proc) {
    int zip = is_zip(archive);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, !zip };
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 1 << 20)) return NULL;
    if (zip) {
        zip_job *j = calloc(1, sizeof *j);
        if (j) {
            _snwprintf(j->archive, MAX_PATH * 2 - 1, L"%ls", archive); snprintf(j->member, sizeof j->member, "%s", member); j->out = wr;
            *proc = CreateThread(NULL, 0, zip_thread, j, 0, NULL);
            if (*proc) return rd;
            free(j);
        }
        CloseHandle(rd); CloseHandle(wr);
        return NULL;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    int r = tar_start(archive, member, wr, proc);
    CloseHandle(wr);
    if (r) { CloseHandle(rd); return NULL; }
    return rd;
}

// ---- APFS volume -> loose files (the installer's ramdisk) -------------------------------------------
static uint32_t rbe32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

typedef struct { int files, dirs, links, compressed, unsupported, failed; uint64_t bytes; } counts;

// zlib decmpfs block: stored when the first byte's low nibble is 0xF
static int zblock(const uint8_t *src, size_t sl, uint8_t *dst, size_t want) {
    size_t got = 0;
    if (!sl) return want ? -1 : 0;
    if ((src[0] & 0x0F) == 0x0F) { if (sl - 1 < want) return -1; memcpy(dst, src + 1, want); return 0; }
    return inflate_zlib(src, sl, dst, want, &got) || got != want ? -1 : 0;
}

// a compressed file's contents (decmpfs types 1, 3, 4: raw or zlib), malloc'd; NULL if not one of those
static uint8_t *decmpfs(apfs *a, uint64_t ino, uint64_t *size, uint32_t *type) {
    uint8_t *h, *fork = NULL, *out = NULL;
    uint64_t hl, fl;
    if (apfs_xattr(a, ino, "com.apple.decmpfs", &h, &hl)) return NULL;
    if (hl < 16 || memcmp(h, "fpmc", 4)) { free(h); return NULL; }
    *type = rle32(h + 4); *size = rle64(h + 8);
    uint64_t sz = *size;
    out = malloc(sz ? sz : 1);
    if (*type == 1 && hl - 16 >= sz) memcpy(out, h + 16, sz);
    else if (*type == 9 && hl >= 17 && h[16] == 0xCC && hl - 17 >= sz) memcpy(out, h + 17, sz);   // stored, after a 0xCC marker
    else if (*type == 3) { if (sz && zblock(h + 16, hl - 16, out, sz)) goto bad; }
    else if (*type == 4 && !apfs_xattr(a, ino, "com.apple.ResourceFork", &fork, &fl) && fl >= 16) {
        uint64_t nblk = (sz + 65535) / 65536, base = rbe32(fork) + 4;
        if (base + 4 + 8 * nblk > fl || rle32(fork + base) < nblk) goto bad;
        for (uint64_t i = 0; i < nblk; i++) {
            uint32_t off = rle32(fork + base + 4 + 8 * i), len = rle32(fork + base + 8 + 8 * i);
            size_t want = sz - i * 65536 < 65536 ? (size_t)(sz - i * 65536) : 65536;
            if (base + off + len > fl || zblock(fork + base + off, len, out + i * 65536, want)) goto bad;
        }
    } else goto bad;
    free(h); free(fork);
    return out;
bad:
    free(h); free(fork); free(out);
    return NULL;
}

typedef struct { char name[256]; uint64_t id; } dent;
typedef struct { dent *e; int n, cap; } dlist;
static int collect(void *ctx, const char *name, uint64_t id, int dtype) {
    (void)dtype;
    dlist *l = ctx;
    if (l->n == l->cap) { l->cap = l->cap ? l->cap * 2 : 64; l->e = realloc(l->e, sizeof *l->e * (size_t)l->cap); }
    snprintf(l->e[l->n].name, 256, "%s", name);
    l->e[l->n++].id = id;
    return 0;
}

static void walk(apfs *a, uint64_t dir, const char *mac, const WCHAR *root, counts *c) {
    dlist l = { 0 };
    apfs_readdir(a, dir, collect, &l);
    for (int i = 0; i < l.n; i++) {
        char path[2048];
        snprintf(path, sizeof path, "%s/%s", mac, l.e[i].name);
        apfs_inode n;
        if (apfs_inode_get(a, l.e[i].id, &n) || !ntfs_name_ok(path)) { c->failed++; continue; }
        unsigned t = n.mode & 0170000;
        WCHAR *w = wpath(root, path);
        if (t == 0040000) { CreateDirectoryW(w, NULL); c->dirs++; walk(a, n.id, path, root, c); }
        else if (t == 0120000) {
            uint8_t *tg; uint64_t tl;
            if (!apfs_xattr(a, n.id, "com.apple.fs.symlink", &tg, &tl)) {
                char tgt[2048];
                size_t k = tl && !tg[tl - 1] ? tl - 1 : tl;
                if (k >= sizeof tgt) k = sizeof tgt - 1;
                memcpy(tgt, tg, k); tgt[k] = 0; free(tg);
                link_add(path + 1, tgt); c->links++;
            }
        } else if (t == 0100000) {
            uint8_t *data = NULL; uint64_t size = n.size; uint32_t type = 0;
            if (n.bsd_flags & APFS_UF_COMPRESSED) {
                if (!(data = decmpfs(a, n.id, &size, &type))) {
                    if (c->unsupported++ < 10) fprintf(stderr, "xnuwin-setup: %s: decmpfs type %u not decoded here\n", path, type);
                    free(w); continue;
                }
                c->compressed++;
            }
            HANDLE o = create_out(w);
            if (o == INVALID_HANDLE_VALUE) { c->failed++; free(data); free(w); continue; }
            static uint8_t buf[1 << 22];
            for (uint64_t off = 0; off < size;) {
                uint64_t k = size - off < sizeof buf ? size - off : sizeof buf;
                const uint8_t *src = data ? data + off : buf;
                if (!data && apfs_stream_read(a, n.private_id, n.size, off, buf, k) != (int64_t)k) { c->failed++; break; }
                DWORD put;
                WriteFile(o, src, (DWORD)k, &put, NULL);
                off += k;
            }
            CloseHandle(o);
            free(data);
            c->files++; c->bytes += size;
        }
        free(w);
    }
    free(l.e);
}

int apfs_extract(const char *image, const WCHAR *root) {
    char err[256];
    apfs *a = apfs_open(image, NULL, err, sizeof err);
    if (!a) FAIL("%s: %s\n", image, err);
    DWORD t0 = GetTickCount();
    WCHAR *r = wpath(root, "");
    make_parents(r); CreateDirectoryW(r, NULL); free(r);
    counts c = { 0 };
    walk(a, APFS_ROOT_INO, "", root, &c);
    SAY("volume \"%s\": %d files (%.0f MB, %d decompressed), %d directories, %d symlinks in %lu s; %d not decoded, %d failed\n",
        apfs_volume_name(a), c.files, (double)c.bytes / 1048576, c.compressed, c.dirs, c.links, (GetTickCount() - t0) / 1000,
        c.unsupported, c.failed);
    apfs_close(a);
    return links_make(root) || c.failed ? -1 : 0;
}

// ---- main ---------------------------------------------------------------------------------------------
static WCHAR *full(const char *p) {
    WCHAR *w = wide(p), *f = malloc(sizeof(WCHAR) * 32768);
    if (!GetFullPathNameW(w, 32768, f, NULL)) wcscpy(f, w);
    free(w);
    return f;
}

FILE *say_to;

int main(int argc, char **argv) {
    int i = 1;
    say_to = stdout;
    for (; i < argc && argv[i][0] == '-'; i++) if (!strcmp(argv[i], "-v")) verbose = 1;
    const char *cmd = i < argc ? argv[i] : "";
    if (!strcmp(cmd, "dmg") && argc - i == 4 && !strcmp(argv[i + 3], "-")) say_to = stderr;   // stdout is the file
    if (!strcmp(cmd, "dmg") && argc - i == 4) return dmg_extract(full(argv[i + 1]), argv[i + 2], strcmp(argv[i + 3], "-") ? full(argv[i + 3]) : L"-") ? 1 : 0;
    if (!strcmp(cmd, "apfs") && argc - i == 3) return apfs_extract(argv[i + 1], full(argv[i + 2])) ? 1 : 0;
    if (!strcmp(cmd, "unzip") && argc - i >= 4) {              // each into <dir>, by its own name
        for (int k = i + 3; k < argc; k++) {
            WCHAR to[MAX_PATH * 2];
            const char *n = strrchr(argv[k], '/');
            _snwprintf(to, MAX_PATH * 2 - 1, L"%ls\\%hs", full(argv[i + 2]), n ? n + 1 : argv[k]);
            HANDLE o = CreateFileW(to, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            int r = o == INVALID_HANDLE_VALUE ? -1 : tar_member(full(argv[i + 1]), argv[k], o);
            if (o != INVALID_HANDLE_VALUE) CloseHandle(o);
            if (r) { fprintf(stderr, "cannot take %s out of the zip (%lu)\n", argv[k], GetLastError()); return 1; }
        }
        return 0;
    }
    if (!strcmp(cmd, "system") && argc - i == 4) return system_extract(full(argv[i + 1]), full(argv[i + 2]), full(argv[i + 3])) ? 1 : 0;
    fprintf(stderr, "usage: xnuwin-setup [-v] dmg <image.dmg> <suffix> <out, or - for stdout>\n"
                    "       xnuwin-setup [-v] apfs <image> <dir>\n"
                    "       xnuwin-setup [-v] unzip <update.zip> <dir> <member> ...\n"
                    "       xnuwin-setup [-v] system <update.zip> <root> <tmp>\n");
    return 2;
}
