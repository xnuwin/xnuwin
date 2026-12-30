// Mounted file systems: what XNU's VFS layer and decmpfs do for a read-only
// APFS volume, served to loaders over the server pipe.
//
//   - the mount table lives in a named section (xw_mounts) that loaders map:
//     they route paths without asking
//   - lookups walk the volume (server/apfs.c); a symlink comes back as a new
//     path for the loader to look up from the start (it may leave the mount)
//   - a file's contents are produced once (decmpfs decoded) into a pagefile
//     section, kept in a small cache, and duplicated read-only into the caller
//   - decmpfs blocks are decoded by xnuwin-decmpd, a macOS program running
//     under xnuwin that calls Apple's libcompression (see helper/decmpd.c)
#include "vfs.h"
#include "apfs.h"
#include "sysvol.h"
#include "ondemand.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "../common/logline.h"
#define LOG(...) log_line("[xnuwin-server] " __VA_ARGS__)

#define E_PERM 1
#define E_NOENT 2
#define E_IO 5
#define E_NOMEM 12
#define E_BUSY 16
#define E_NOTDIR 20
#define E_INVAL 22
#define E_NFILE 23
#define E_NAMETOOLONG 63
#define E_LOOP 62
#define E_NOTSUP 45
#define E_FTYPE 79                     // EFTYPE: not a file system we know

#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFLNK 0120000

typedef struct {
    int used, id;
    char point[1000];
    apfs *a;                           // an APFS image (the cryptex), or
    sysvol *sv;                        // the system volume (on /)
    SRWLOCK lk;                        // apfs.c is single-threaded (its block cache)
    char image[1024];                  // an APFS image's Windows path, and its size and last write: big files'
    uint64_t image_size, image_time;   // decoded copies are kept next to it (see vfs_file_section)
} mnt;

// the two kinds of volume, one interface
static int fs_inode(mnt *m, uint64_t id, apfs_inode *n) { return m->sv ? sysvol_inode_get(m->sv, id, n) : apfs_inode_get(m->a, id, n); }
static int fs_lookup1(mnt *m, uint64_t dir, const char *name, uint64_t *id) {
    return m->sv ? sysvol_dir_lookup(m->sv, dir, name, id) : apfs_dir_lookup(m->a, dir, name, id);
}
static int fs_readdir(mnt *m, uint64_t dir, int (*cb)(void *, const char *, uint64_t, int), void *ctx) {
    return m->sv ? sysvol_readdir(m->sv, dir, cb, ctx) : apfs_readdir(m->a, dir, cb, ctx);
}
static uint64_t fs_root(mnt *m) { return m->sv ? SYSVOL_ROOT : APFS_ROOT_INO; }

static mnt mnts[XW_MAX_MOUNTS];
static SRWLOCK mnt_lk = SRWLOCK_INIT;  // the table (not the volumes)
static xw_mounts *shared;
const xw_mounts *vfs_mount_table(void) { return shared; }   // iokit.c: an IOMedia per mount
static int next_id = 1;
static char root_dir[MAX_PATH];        // the macOS root, for starting the helper

static void publish(void) {            // under mnt_lk (exclusive)
    if (!shared) return;
    InterlockedIncrement((volatile LONG *)&shared->gen);
    shared->nfirm = 0;
    int n = 0;
    for (int i = 0; i < XW_MAX_MOUNTS; i++) {
        if (!mnts[i].used) continue;
        shared->m[n].id = mnts[i].id; shared->m[n].flags = 1;          // MNT_RDONLY
        snprintf(shared->m[n].fstype, sizeof shared->m[n].fstype, "apfs");
        snprintf(shared->m[n].point, sizeof shared->m[n].point, "%s", mnts[i].point);
        if (mnts[i].sv && !strcmp(mnts[i].point, "/")) {          // the data volume's paths stay on NTFS
            const char *f;
            uint32_t nf = sysvol_firmlinks(mnts[i].sv, &f);
            shared->nfirm = 0;
            for (uint32_t k = 0; k < nf && k < 32; k++, f += strlen(f) + 1)
                snprintf(shared->firm[shared->nfirm++], sizeof shared->firm[0], "%s", f);
        }
        n++;
    }
    shared->count = n;
    InterlockedIncrement((volatile LONG *)&shared->gen);
}

void vfs_init(DWORD session) {
    char name[64];
    snprintf(name, sizeof name, XNUWIN_MOUNTS_FMT, session);
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(xw_mounts), name);
    if (!h) { LOG("cannot create the mount table %s (%lu)\n", name, GetLastError()); return; }
    shared = MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, sizeof(xw_mounts));
    if (shared) { AcquireSRWLockExclusive(&mnt_lk); publish(); ReleaseSRWLockExclusive(&mnt_lk); }   // stale: a server before us
}

int vfs_mounted(void) { return shared && shared->count > 0; }

static mnt *mnt_get(uint64_t id) {     // the mount, locked; or NULL
    mnt *m = NULL;
    AcquireSRWLockShared(&mnt_lk);
    for (int i = 0; i < XW_MAX_MOUNTS; i++) if (mnts[i].used && mnts[i].id == (int)id) { m = &mnts[i]; break; }
    if (m) AcquireSRWLockExclusive(&m->lk);
    ReleaseSRWLockShared(&mnt_lk);
    return m;
}

// ---- the decoder helper -------------------------------------------------------------------
static struct { SRWLOCK lk; HANDLE proc, to, from, job; DWORD pid; int failed; } hp = { SRWLOCK_INIT, 0, 0, 0, 0, 0, 0 };

DWORD vfs_helper_pid(void) { return hp.pid; }

static int helper_start(void) {        // under hp.lk
    if (hp.proc && WaitForSingleObject(hp.proc, 0) == WAIT_TIMEOUT) return 0;
    if (hp.proc) { CloseHandle(hp.proc); CloseHandle(hp.to); CloseHandle(hp.from); hp.proc = NULL; hp.pid = 0; }
    if (hp.failed > 3) return -1;
    char dir[MAX_PATH], cmd[3 * MAX_PATH];
    GetModuleFileNameA(NULL, dir, sizeof dir);
    char *s = strrchr(dir, '\\'); if (s) *s = 0;
    // Apple's libcompression as a loose file: on macOS 13+ the system volume has none (it is in the
    // cache, which is what needs decoding), so the installer's ramdisk, kept as <root>\.bootstrap
    char boot[MAX_PATH + 16];
    snprintf(boot, sizeof boot, "%s\\.bootstrap", root_dir);
    DWORD ba = GetFileAttributesA(boot);
    const char *hroot = ba != INVALID_FILE_ATTRIBUTES && (ba & FILE_ATTRIBUTE_DIRECTORY) ? boot : root_dir;
    snprintf(cmd, sizeof cmd, "\"%s\\xnuwin.exe\" --root \"%s\" \"%s\\xnuwin-decmpd\"", dir, hroot, dir);
    SetEnvironmentVariableA("XNUWIN_NO_MOUNTS", "1");     // inherited: it must not wait on the mounts it decodes for
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE in_r, in_w, out_r, out_w;
    if (!CreatePipe(&in_r, &in_w, &sa, 1 << 20)) return -1;
    if (!CreatePipe(&out_r, &out_w, &sa, 1 << 20)) { CloseHandle(in_r); CloseHandle(in_w); return -1; }
    SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si = { sizeof si };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_r; si.hStdOutput = out_w; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(in_r); CloseHandle(out_w);
    if (!ok) { LOG("cannot start %s (%lu)\n", cmd, GetLastError()); CloseHandle(in_w); CloseHandle(out_r); hp.failed++; return -1; }
    if (!hp.job) {                     // the helper goes when the server goes
        hp.job = CreateJobObjectA(NULL, NULL);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION li = { 0 };
        li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        SetInformationJobObject(hp.job, JobObjectExtendedLimitInformation, &li, sizeof li);
    }
    AssignProcessToJobObject(hp.job, pi.hProcess);
    CloseHandle(pi.hThread);
    hp.proc = pi.hProcess; hp.pid = pi.dwProcessId; hp.to = in_w; hp.from = out_r;
    return 0;
}

static int io_all(HANDLE h, void *p, DWORD n, int wr) {
    uint8_t *b = p;
    while (n) {
        DWORD k = 0;
        if (!(wr ? WriteFile(h, b, n, &k, NULL) : ReadFile(h, b, n, &k, NULL)) || !k) return -1;
        b += k; n -= k;
    }
    return 0;
}

// One block through libcompression: bytes decoded, or -1
static int64_t helper_decode(int alg, const uint8_t *src, uint32_t sl, uint8_t *dst, uint32_t want) {
    AcquireSRWLockExclusive(&hp.lk);
    int64_t got = -1;
    for (int attempt = 0; attempt < 2 && got < 0; attempt++) {
        if (helper_start()) break;
        uint32_t hdr[3] = { (uint32_t)alg, sl, want }, n = 0;
        if (io_all(hp.to, hdr, sizeof hdr, 1) || io_all(hp.to, (void *)src, sl, 1) || io_all(hp.from, &n, 4, 0) ||
            n > want || io_all(hp.from, dst, n, 0)) {
            TerminateProcess(hp.proc, 1); hp.failed++;          // restart it once
            continue;
        }
        got = n;
    }
    ReleaseSRWLockExclusive(&hp.lk);
    return got;
}

// ---- decmpfs -------------------------------------------------------------------------------
// com.apple.decmpfs: "fpmc", u32 type, u64 size, then (inline types) the data.
// Types: 1 raw inline; 3/4 zlib; 7/8 LZVN; 9/10 raw, a marker byte (0xCC) first; 11/12 LZFSE; 13/14 LZBITMAP (odd:
// inline, even: in com.apple.ResourceFork, in 64 KB blocks).
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint32_t rd32be(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static int block_decode(uint32_t type, const uint8_t *src, uint32_t sl, uint8_t *dst, uint32_t want) {
    if (!sl) return want ? -1 : 0;
    if (type == 9 || type == 10) {                           // small files macOS could not make smaller
        if (sl < want) return -1;
        memcpy(dst, src + (sl > want), want);
        return 0;
    }
    int zlib = type == 3 || type == 4, lzvn = type == 7 || type == 8;
    int raw = zlib ? (src[0] & 0x0F) == 0x0F : src[0] == (lzvn ? 0x06 : 0xFF);
    if (raw) { if (sl - 1 < want) return -1; memcpy(dst, src + 1, want); return 0; }
    int alg = zlib ? 0x205 : lzvn ? 0x900 : (type == 11 || type == 12) ? 0x801 : (type == 13 || type == 14) ? 0x702 : 0;
    if (!alg) return -1;
    if (zlib) { if (sl < 2) return -1; src += 2; sl -= 2; }    // zlib header; libcompression wants raw deflate
    return helper_decode(alg, src, sl, dst, want) == want ? 0 : -1;
}

// The decmpfs header of a compressed file (malloc'd), or NULL
static uint8_t *decmpfs_header(apfs *a, uint64_t ino, uint64_t *hl, uint32_t *type, uint64_t *size) {
    uint8_t *h;
    if (apfs_xattr(a, ino, "com.apple.decmpfs", &h, hl)) return NULL;
    if (*hl < 16 || memcmp(h, "fpmc", 4)) { free(h); return NULL; }
    *type = rd32(h + 4); *size = rd64(h + 8);
    return h;
}

// The whole file into dst (size bytes). m->lk is held on entry and released here (decoding is long).
static int file_contents(mnt *m, const apfs_inode *n, uint8_t *dst, uint64_t size) {
    if (!(n->bsd_flags & APFS_UF_COMPRESSED)) {
        int64_t got = apfs_stream_read(m->a, n->private_id, n->size, 0, dst, size);
        ReleaseSRWLockExclusive(&m->lk);
        return got == (int64_t)size ? 0 : -1;
    }
    uint64_t hl, usize; uint32_t type;
    uint8_t *h = decmpfs_header(m->a, n->id, &hl, &type, &usize), *fork = NULL;
    uint64_t fl = 0;
    if (h && !(type & 1) && apfs_xattr(m->a, n->id, "com.apple.ResourceFork", &fork, &fl)) fork = NULL;
    ReleaseSRWLockExclusive(&m->lk);
    int rc = -1;
    if (!h || usize != size) goto out;
    if (type & 1) {                                          // inline
        if (type == 1) { if (hl - 16 >= size) { memcpy(dst, h + 16, size); rc = 0; } }
        else rc = size ? block_decode(type, h + 16, (uint32_t)(hl - 16), dst, (uint32_t)size) : 0;
        goto out;
    }
    if (!fork) goto out;
    uint64_t nblk = (size + 65535) / 65536;
    if (type == 4) {                                         // a classic resource fork: blocks listed at data offset + 4
        if (fl < 16) goto out;
        uint64_t base = rd32be(fork) + 4;
        if (base + 4 + 8 * nblk > fl || rd32(fork + base) < nblk) goto out;
        for (uint64_t i = 0; i < nblk; i++) {
            uint32_t off = rd32(fork + base + 4 + 8 * i), len = rd32(fork + base + 8 + 8 * i);
            uint32_t want = (uint32_t)(size - i * 65536 < 65536 ? size - i * 65536 : 65536);
            if (base + off + len > fl || block_decode(type, fork + base + off, len, dst + i * 65536, want)) goto out;
        }
    } else {                                                 // 8/12/14: a table of u32 block offsets, then the blocks
        if (fl < 4 * (nblk + 1)) goto out;
        for (uint64_t i = 0; i < nblk; i++) {
            uint32_t a0 = rd32(fork + 4 * i), a1 = rd32(fork + 4 * (i + 1));
            uint32_t want = (uint32_t)(size - i * 65536 < 65536 ? size - i * 65536 : 65536);
            if (a1 < a0 || a1 > fl || block_decode(type, fork + a0, a1 - a0, dst + i * 65536, want)) goto out;
        }
    }
    rc = 0;
out:
    if (rc) LOG("file %llu can't be decoded: compression type %u, %llu bytes, header %llu, fork %llu\n",
                    (unsigned long long)n->id, h ? type : 0, (unsigned long long)size, (unsigned long long)(h ? hl : 0), (unsigned long long)fl);
    free(h); free(fork);
    return rc;
}

// ---- stat ---------------------------------------------------------------------------------------
static void vstat_of(mnt *m, const apfs_inode *n, xw_vstat *st) {
    memset(st, 0, sizeof *st);
    st->ino = n->id; st->size = n->size;
    st->atime_ns = n->access_ns; st->mtime_ns = n->mod_ns; st->ctime_ns = n->change_ns; st->btime_ns = n->create_ns;
    st->mode = n->mode; st->uid = n->uid; st->gid = n->gid; st->flags = n->bsd_flags;
    st->nlink = (n->mode & S_IFMT) == S_IFDIR ? n->nlink + 2 : n->nlink;
    st->dev = 0x2000000u + (uint32_t)m->id;
    if (m->sv) return;                                       // sizes as they are: no decmpfs, link sizes known
    if (n->bsd_flags & APFS_UF_COMPRESSED) {
        uint64_t hl, size; uint32_t type;
        uint8_t *h = decmpfs_header(m->a, n->id, &hl, &type, &size);
        if (h) { st->size = size; free(h); }
    } else if ((n->mode & S_IFMT) == S_IFLNK) {
        uint8_t *t; uint64_t tl;
        if (!apfs_xattr(m->a, n->id, "com.apple.fs.symlink", &t, &tl)) { st->size = tl && !t[tl - 1] ? tl - 1 : tl; free(t); }
    }
}

static int link_target(mnt *m, uint64_t ino, char *out, size_t n) {
    if (m->sv) return sysvol_link(m->sv, ino, out, n) ? E_INVAL : 0;
    uint8_t *t; uint64_t tl;
    if (apfs_xattr(m->a, ino, "com.apple.fs.symlink", &t, &tl)) return E_INVAL;
    if (tl && !t[tl - 1]) tl--;
    if (tl >= n) { free(t); return E_NAMETOOLONG; }
    memcpy(out, t, tl); out[tl] = 0;
    free(t);
    return 0;
}

// path: inside the mount, '/'-separated, normalized (no "." or ".."); "" is the root
static int lookup(mnt *m, const char *path, int follow, xw_vstat *st, char *redirect, size_t rn) {
    uint64_t id = fs_root(m);
    apfs_inode n;
    if (fs_inode(m, id, &n)) return E_IO;
    const char *p = path;
    while (*p == '/') p++;
    while (*p) {
        size_t len = strcspn(p, "/");
        char part[256];
        if (len >= sizeof part) return E_NAMETOOLONG;
        memcpy(part, p, len); part[len] = 0;
        const char *rest = p + len;
        while (*rest == '/') rest++;
        if ((n.mode & S_IFMT) != S_IFDIR) return E_NOTDIR;
        uint64_t nid;
        if (fs_lookup1(m, id, part, &nid) || fs_inode(m, nid, &n)) return E_NOENT;
        if ((n.mode & S_IFMT) == S_IFLNK && (*rest || follow)) {
            char t[1024];
            int e = link_target(m, nid, t, sizeof t);
            if (e) return e;
            int k;
            if (t[0] == '/') k = snprintf(redirect, rn, "%s%s%s", t, *rest ? "/" : "", rest);
            else k = snprintf(redirect, rn, "%s/%.*s%s%s%s", strcmp(m->point, "/") ? m->point : "", (int)(p - path), path, t,
                              *rest ? "/" : "", rest);
            return k < 0 || (size_t)k >= rn ? E_NAMETOOLONG : XW_REDIRECT;
        }
        id = nid;
        p = rest;
    }
    vstat_of(m, &n, st);
    return 0;
}

// ---- file contents cache ------------------------------------------------------------------------
typedef struct { int mid; uint64_t ino, size, used; HANDLE sec; } cfile;
static cfile cache[256];
static uint64_t cache_tick, cache_bytes;
static SRWLOCK cache_lk = SRWLOCK_INIT;
#define CACHE_MAX (6ull << 30)         // pagefile-backed; the shared cache alone is ~4.6 GB

static _Thread_local double stg[8]; static _Thread_local LONGLONG stg_t;   // stages of an open, in ms
static void stage(int k) { LARGE_INTEGER q, f; QueryPerformanceCounter(&q); QueryPerformanceFrequency(&f); if (k >= 0) stg[k] += (double)(q.QuadPart - stg_t) * 1000 / (double)f.QuadPart; stg_t = q.QuadPart; }
static HANDLE cache_get(int mid, uint64_t ino, uint64_t *size) {   // a new reference, or NULL
    HANDLE r = NULL;
    AcquireSRWLockExclusive(&cache_lk);
    for (int i = 0; i < 256; i++)
        if (cache[i].sec && cache[i].mid == mid && cache[i].ino == ino) {
            cache[i].used = ++cache_tick; *size = cache[i].size;
            DuplicateHandle(GetCurrentProcess(), cache[i].sec, GetCurrentProcess(), &r, 0, FALSE, DUPLICATE_SAME_ACCESS);
            break;
        }
    ReleaseSRWLockExclusive(&cache_lk);
    return r;
}
static void cache_put(int mid, uint64_t ino, uint64_t size, HANDLE sec) {
    AcquireSRWLockExclusive(&cache_lk);
    for (;;) {                         // room: by count and by bytes (holders keep their own handles)
        int victim = -1, empty = -1;
        for (int i = 0; i < 256; i++) {
            if (!cache[i].sec) { if (empty < 0) empty = i; continue; }
            if (victim < 0 || cache[i].used < cache[victim].used) victim = i;
        }
        if (empty >= 0 && cache_bytes + size <= CACHE_MAX) {
            HANDLE d = NULL;
            DuplicateHandle(GetCurrentProcess(), sec, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS);
            cache[empty] = (cfile){ mid, ino, size, ++cache_tick, d };
            cache_bytes += size;
            break;
        }
        if (victim < 0) break;         // bigger than the whole cache: not kept
        CloseHandle(cache[victim].sec); cache_bytes -= cache[victim].size;
        memset(&cache[victim], 0, sizeof cache[victim]);
    }
    ReleaseSRWLockExclusive(&cache_lk);
}
static void cache_drop_mount(int mid) {
    AcquireSRWLockExclusive(&cache_lk);
    for (int i = 0; i < 256; i++)
        if (cache[i].sec && cache[i].mid == mid) { CloseHandle(cache[i].sec); cache_bytes -= cache[i].size; memset(&cache[i], 0, sizeof cache[i]); }
    ReleaseSRWLockExclusive(&cache_lk);
}

// A big file on the system volume gets a copy of its own, once, in <root>\.system\system.idx.cache: the archive packs files at
// any offset, so a process can't map one where mmap wants it (on a page, with zeros past its end) and the loader
// copied it into private memory, committed in every process (ICU's data alone is 32 MB, in most daemons). A view
// of a copy that starts its own section costs no commit. XNUWIN_FILE_CACHE=0 or XNUWIN_SYSVOL_COPIES=0: none.
#define SYSVOL_COPY_MIN (1u << 20)
static HANDLE sysvol_copy(mnt *m, uint64_t ino, uint64_t size, HANDLE arch, uint64_t off) {
    char fc[8] = "", dir[1100], fn[1200], tmp[1210];
    if (!m->image[0] || (GetEnvironmentVariableA("XNUWIN_FILE_CACHE", fc, sizeof fc) && fc[0] == '0') ||
        (GetEnvironmentVariableA("XNUWIN_SYSVOL_COPIES", fc, sizeof fc) && fc[0] == '0')) return NULL;
    uint64_t cap = (size + 0xFFFF) & ~0xFFFFull;
    snprintf(dir, sizeof dir, "%s.cache", m->image);
    CreateDirectoryA(dir, NULL);
    snprintf(fn, sizeof fn, "%s\\%llu-%llx-%llx-%llx.bin", dir, (unsigned long long)ino, (unsigned long long)size,
             (unsigned long long)m->image_size, (unsigned long long)m->image_time);
    HANDLE f = CreateFileA(fn, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER fs = { 0 };
    if (f == INVALID_HANDLE_VALUE || !GetFileSizeEx(f, &fs) || (uint64_t)fs.QuadPart != cap) {
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        uint64_t base = off & ~0xFFFFull;
        const uint8_t *src = MapViewOfFile(arch, FILE_MAP_READ, (DWORD)(base >> 32), (DWORD)base, (SIZE_T)(off - base + size));
        if (!src) return NULL;
        snprintf(tmp, sizeof tmp, "%s.tmp", fn);
        HANDLE t = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        int ok = t != INVALID_HANDLE_VALUE;
        for (uint64_t done = 0; ok && done < size; ) {
            DWORD want = size - done > (64u << 20) ? (64u << 20) : (DWORD)(size - done), got = 0;
            ok = WriteFile(t, src + (off - base) + done, want, &got, NULL) && got == want;
            done += got;
        }
        LARGE_INTEGER c; c.QuadPart = (LONGLONG)cap;           // zeros to the end of the last 64 KB
        if (ok) ok = SetFilePointerEx(t, c, NULL, FILE_BEGIN) && SetEndOfFile(t);
        if (t != INVALID_HANDLE_VALUE) CloseHandle(t);
        UnmapViewOfFile(src);
        if (!ok || !MoveFileExA(tmp, fn, MOVEFILE_REPLACE_EXISTING)) { DeleteFileA(tmp); LOG("inode %llu: cannot write %s (error %lu)\n", (unsigned long long)ino, fn, GetLastError()); return NULL; }
        f = CreateFileA(fn, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) return NULL;
    }
    HANDLE sec = CreateFileMappingA(f, NULL, PAGE_EXECUTE_WRITECOPY, 0, 0, NULL);
    CloseHandle(f);
    return sec;
}

// launchd's job files: /System/Library/LaunchDaemons and LaunchAgents on the system volume, and its cache of them
// all, /System/Library/xpc/launchd.plist, which is what it reads for Apple's own jobs. Under m->lk.
static uint64_t *jobs, jobcache;    // the job files' inodes, sorted (the system volume's index has no parents)
static int njobs, jobs_found;
static int job_cb(void *ctx, const char *name, uint64_t id, int dtype) {
    (void)ctx; (void)name; (void)dtype;
    uint64_t *n = realloc(jobs, (njobs + 1) * sizeof *jobs);
    if (n) { jobs = n; jobs[njobs++] = id; }
    return 0;
}
static int cmp_u64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
static int is_job_file(mnt *m, uint64_t ino) {
    if (!ondemand_active()) return 0;
    if (!jobs_found) {
        jobs_found = 1;
        uint64_t lib, d;
        if (fs_lookup1(m, fs_root(m), "System", &lib) || fs_lookup1(m, lib, "Library", &lib)) return 0;
        if (!fs_lookup1(m, lib, "LaunchDaemons", &d)) fs_readdir(m, d, job_cb, NULL);
        if (!fs_lookup1(m, lib, "LaunchAgents", &d)) fs_readdir(m, d, job_cb, NULL);
        if (njobs) qsort(jobs, njobs, sizeof *jobs, cmp_u64);
        uint64_t xpc;
        if (fs_lookup1(m, lib, "xpc", &xpc) || fs_lookup1(m, xpc, "launchd.plist", &jobcache)) jobcache = 0;
        LOG("services on demand: %d job files, launchd's cache %s\n", njobs, jobcache ? "found" : "not found");
    }
    if (jobcache && ino == jobcache) return 1;
    return njobs && bsearch(&ino, jobs, njobs, sizeof *jobs, cmp_u64) != NULL;
}
// The edited copy, in a page-file section (a few KB each), or NULL when the file stays as it is. Files left as they
// are are remembered, so they are read once; an edited one is logged once (the file cache may drop and remake it).
static HANDLE job_edit(int mid, uint64_t ino, HANDLE arch, uint64_t off, uint64_t size) {
    static uint64_t same[2048], done[2048];
    static int nsame, ndone;
    static SRWLOCK lk = SRWLOCK_INIT;
    int seen = 0;
    AcquireSRWLockShared(&lk);
    for (int i = 0; i < nsame; i++) if (same[i] == ino) { ReleaseSRWLockShared(&lk); return NULL; }
    for (int i = 0; i < ndone && !seen; i++) seen = done[i] == ino;
    ReleaseSRWLockShared(&lk);
    if (size > (64u << 20)) return NULL;
    uint64_t base = off & ~0xFFFFull, cap = (size + 1 + 0xFFFF) & ~0xFFFFull;   // a NUL past the end
    const uint8_t *src = MapViewOfFile(arch, FILE_MAP_READ, (DWORD)(base >> 32), (DWORD)base, (SIZE_T)(off - base + size));
    if (!src) return NULL;
    stage(3);
    HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, (DWORD)cap, NULL);
    uint8_t *v = sec ? MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    char label[256];
    int n = 0;
    if (v) { memcpy(v, src + (off - base), size); n = ondemand_edit(v, size, label, sizeof label); UnmapViewOfFile(v); }
    stage(4);
    UnmapViewOfFile(src);
    stage(5);
    if (n) {
        if (!seen) {
            AcquireSRWLockExclusive(&lk);
            if (ndone < 2048) done[ndone++] = ino;
            int k = ndone;
            ReleaseSRWLockExclusive(&lk);
            LOG("on demand: %s (%d start settings off; %d files so far)\n", label, n, k);
        }
        return sec;
    }
    if (sec) CloseHandle(sec);
    AcquireSRWLockExclusive(&lk);
    if (nsame < 2048) same[nsame++] = ino;
    ReleaseSRWLockExclusive(&lk);
    (void)mid;
    return NULL;
}

// A file's contents as a section (decoded once, then cached): a new handle, or NULL and *err.
// Executable, so the shared region can map code from it.
HANDLE vfs_file_section(uint64_t mid, uint64_t ino, uint64_t *size, uint64_t *offset, int *err) {
    *offset = 0;
    memset(stg, 0, sizeof stg); stage(-1);
    HANDLE sec = cache_get((int)mid, ino, size);
    stage(0);
    if (sec) return sec;
    mnt *m = mnt_get(mid);
    stage(1);
    if (!m) { *err = E_NOENT; return NULL; }
    if (m->sv) {                                             // the system volume: a range of its archive, no copy
        sec = sysvol_section(m->sv, ino, size, offset);
        int job = sec && is_job_file(m, ino);
        stage(2);
        ReleaseSRWLockExclusive(&m->lk);                     // the archive never changes: copies are made unlocked
        if (job) {                                           // launchd's job file, edited (see ondemand.c)
            HANDLE c = job_edit(m->id, ino, sec, *offset, *size);
            if (c) { CloseHandle(sec); sec = c; *offset = 0; cache_put(m->id, ino, *size, sec); }
            else job = 0;
            stage(6);
        }
        if (sec && !job && *size >= SYSVOL_COPY_MIN) {               // except a big file: a copy of its own (see sysvol_copy)
            HANDLE c = sysvol_copy(m, ino, *size, sec, *offset);
            if (c) { CloseHandle(sec); sec = c; *offset = 0; cache_put(m->id, ino, *size, sec); }
            stage(7);
        }
        if (!sec) *err = E_NOENT;
        return sec;
    }
    apfs_inode n;
    if (apfs_inode_get(m->a, ino, &n)) { ReleaseSRWLockExclusive(&m->lk); *err = E_NOENT; return NULL; }
    xw_vstat st;
    vstat_of(m, &n, &st);
    *size = st.size;
    uint64_t cap = (st.size + 0xFFFF) & ~0xFFFFull;          // whole 64 KB granules: views may end on one
    if (!cap) cap = 0x10000;
    // A big file (the shared cache's: 5.6 GB) is decoded once into a file next to the image, and mapped from there:
    // in a page-file section it was all charged to Windows' commit limit, the moment the server started, every boot.
    // Copy-on-write, so the shared region's data views work on it as on the page-file sections. Small files stay
    // in page-file sections. XNUWIN_FILE_CACHE=0: none on disk.
    char fn[1200] = "";
    char fc[8] = "";
    if (cap >= (16u << 20) && m->image[0] && !(GetEnvironmentVariableA("XNUWIN_FILE_CACHE", fc, sizeof fc) && fc[0] == '0')) {
        char dir[1100];
        snprintf(dir, sizeof dir, "%s.cache", m->image);
        CreateDirectoryA(dir, NULL);
        snprintf(fn, sizeof fn, "%s\\%llu-%llx-%llx-%llx.bin", dir, (unsigned long long)ino, (unsigned long long)st.size,
                 (unsigned long long)m->image_size, (unsigned long long)m->image_time);
        HANDLE f = CreateFileA(fn, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        LARGE_INTEGER fs = { 0 };
        if (f != INVALID_HANDLE_VALUE && GetFileSizeEx(f, &fs) && (uint64_t)fs.QuadPart == cap &&
            (sec = CreateFileMappingA(f, NULL, PAGE_EXECUTE_WRITECOPY, 0, 0, NULL))) {   // decoded at an earlier start
            CloseHandle(f);
            ReleaseSRWLockExclusive(&m->lk);
            cache_put(m->id, ino, st.size, sec);
            return sec;
        }
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    HANDLE file = INVALID_HANDLE_VALUE;
    char tmp[1210] = "";
    if (fn[0]) {                                             // decode into <name>.tmp, then rename: never a half file
        snprintf(tmp, sizeof tmp, "%s.tmp", fn);
        file = CreateFileA(tmp, GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        LARGE_INTEGER c; c.QuadPart = (LONGLONG)cap;
        if (file != INVALID_HANDLE_VALUE && (!SetFilePointerEx(file, c, NULL, FILE_BEGIN) || !SetEndOfFile(file))) {
            CloseHandle(file); file = INVALID_HANDLE_VALUE; DeleteFileA(tmp);
        }
        if (file == INVALID_HANDLE_VALUE) LOG("inode %llu: cannot write %s (error %lu): decoded into memory\n", (unsigned long long)ino, tmp, GetLastError());
    }
    if (file == INVALID_HANDLE_VALUE) {      // in memory: charged to the commit limit (a line at every 256 MB)
        static volatile LONG64 mem_total;
        LONG64 was = InterlockedExchangeAdd64(&mem_total, (LONG64)cap);
        if ((was >> 28) != ((was + (LONG64)cap) >> 28)) LOG("files decoded into memory: %lld MB so far\n", (long long)((was + (LONG64)cap) >> 20));
    }
    sec = file != INVALID_HANDLE_VALUE ? CreateFileMappingA(file, NULL, PAGE_EXECUTE_READWRITE, 0, 0, NULL)
                                       : CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, (DWORD)(cap >> 32), (DWORD)cap, NULL);
    uint8_t *v = sec ? MapViewOfFile(sec, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (!v) { ReleaseSRWLockExclusive(&m->lk); if (sec) CloseHandle(sec); if (file != INVALID_HANDLE_VALUE) { CloseHandle(file); DeleteFileA(tmp); } *err = E_NOMEM; return NULL; }
    int id = m->id;
    DWORD t0 = GetTickCount();
    int rc = file_contents(m, &n, v, st.size);              // releases m->lk
    UnmapViewOfFile(v);
    if (rc) {
        CloseHandle(sec); *err = E_IO; LOG("inode %llu: cannot read or decode its contents\n", (unsigned long long)n.id);
        if (file != INVALID_HANDLE_VALUE) { CloseHandle(file); DeleteFileA(tmp); }
        return NULL;
    }
    if (file != INVALID_HANDLE_VALUE) {                      // the copy on disk, then a copy-on-write section of it
        CloseHandle(sec); CloseHandle(file);
        sec = NULL;
        if (MoveFileExA(tmp, fn, MOVEFILE_REPLACE_EXISTING)) {
            HANDLE f = CreateFileA(fn, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (f != INVALID_HANDLE_VALUE) { sec = CreateFileMappingA(f, NULL, PAGE_EXECUTE_WRITECOPY, 0, 0, NULL); CloseHandle(f); }
        }
        if (!sec) { *err = E_IO; LOG("inode %llu: cannot map %s (error %lu)\n", (unsigned long long)n.id, fn, GetLastError()); return NULL; }
    }
    if (GetTickCount() - t0 > 500) LOG("inode %llu: %llu bytes ready in %lu ms\n", (unsigned long long)n.id, (unsigned long long)st.size, GetTickCount() - t0);
    cache_put(id, ino, st.size, sec);
    return sec;
}

// ---- mounting ---------------------------------------------------------------------------------
// type "apfs": image is an APFS image file; "sysvol" (the server's own): image is <root>\.system
static int do_mount(const char *type, const char *point, const char *image, const char *root) {
    char err[256];
    apfs *a = NULL;
    sysvol *sv = NULL;
    if (!strcmp(type, "apfs")) a = apfs_open(image, NULL, err, sizeof err);
    else if (!strcmp(type, "sysvol")) { WCHAR w[1024]; MultiByteToWideChar(CP_UTF8, 0, image, -1, w, 1024); sv = sysvol_open(w, err, sizeof err); }
    else return E_FTYPE;
    if (!a && !sv) { LOG("mount %s on %s: %s\n", image, point, err); return E_INVAL; }
    AcquireSRWLockExclusive(&mnt_lk);
    int slot = -1;
    for (int i = 0; i < XW_MAX_MOUNTS; i++) {
        if (mnts[i].used && !strcmp(mnts[i].point, point)) { slot = -2; break; }
        if (!mnts[i].used && slot == -1) slot = i;
    }
    if (slot < 0) { ReleaseSRWLockExclusive(&mnt_lk); if (a) apfs_close(a); sysvol_close(sv); return slot == -2 ? E_BUSY : E_NFILE; }
    mnt *m = &mnts[slot];
    memset(m, 0, sizeof *m);
    m->used = 1; m->id = next_id++; m->a = a; m->sv = sv;
    InitializeSRWLock(&m->lk);
    snprintf(m->point, sizeof m->point, "%s", point);
    if (a || sv) {                     // the system volume: its archive's size and time (copies go to <folder>.cache)
        WIN32_FILE_ATTRIBUTE_DATA fa;
        char arch[1100], *dot;
        snprintf(m->image, sizeof m->image, "%s", image);
        snprintf(arch, sizeof arch, "%s", image);           // the system volume: image is its index, system.idx
        if (sv && (dot = strrchr(arch, '.')) && !strcmp(dot, ".idx")) strcpy(dot, ".aar");
        if (GetFileAttributesExA(arch, GetFileExInfoStandard, &fa)) {
            m->image_size = ((uint64_t)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
            m->image_time = ((uint64_t)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
        }
    }
    if (!root_dir[0]) snprintf(root_dir, sizeof root_dir, "%s", root);
    publish();
    ReleaseSRWLockExclusive(&mnt_lk);
    LOG("mounted %s (%s) on %s\n", image, a ? apfs_volume_name(a) : "the system volume", point);
    return 0;
}

// At start, as macOS does at boot: the OS cryptex, from <root>\.cryptex\os.dmg (where
// tools/install-macos.ps1 puts it; or where macOS keeps it, Preboot without the volume's UUID),
// on /System/Cryptexes/OS. Nothing happens if there is none, or with XNUWIN_AUTOMOUNT=0. Only
// the image is opened here; the cache files are decoded when opened.
void vfs_automount(const char *root) {
    char v[8] = "", image[1024], point[1024];
    if (GetEnvironmentVariableA("XNUWIN_AUTOMOUNT", v, sizeof v) && v[0] == '0') return;
    const char *lp = strncmp(root, "\\\\", 2) ? "\\\\?\\" : "";       // deep roots pass MAX_PATH
    // the system volume, on / (tools/install-macos.ps1: <root>\.system)
    int system = 0;
    snprintf(image, sizeof image, "%s%s\\.system\\system.idx", lp, root);
    if (GetFileAttributesA(image) != INVALID_FILE_ATTRIBUTES) {
        snprintf(image, sizeof image, "%s%s\\.system", lp, root);
        int e = do_mount("sysvol", "/", image, root);
        if (e) LOG("mounting the system volume failed (error %d)\n", e);
        else system = 1;
    }
    // the OS cryptex, then the App cryptex (Safari and its frameworks: /Applications/Safari.app links into it), from
    // <root>\.cryptex\app.dmg (tools/install-macos.ps1) or Preboot's cryptex1\current\app.dmg
    // With the system volume they are in the Preboot volume, where its own links /System/Cryptexes/* lead, as on a Mac:
    // Apple's code builds a file's path anew from its volume and its place there (LaunchServices found no Safari)
    static const struct { const char *file, *name, *point, *real; } cx[] = {
        { "os.dmg", "OS", "/System/Cryptexes/OS", "/System/Volumes/Preboot/Cryptexes/OS" },
        { "app.dmg", "App", "/System/Cryptexes/App", "/System/Volumes/Preboot/Cryptexes/App" } };
    if (system) {
        static const char *dirs[] = { "System", "System\\Volumes", "System\\Volumes\\Preboot", "System\\Volumes\\Preboot\\Cryptexes" };
        for (int k = 0; k < 4; k++) { snprintf(point, sizeof point, "%s%s\\%s", lp, root, dirs[k]); CreateDirectoryA(point, NULL); }
    }
    for (int k = 0; k < 2; k++) {
        snprintf(image, sizeof image, "%s%s\\.cryptex\\%s", lp, root, cx[k].file);
        DWORD ia = GetFileAttributesA(image);
        if (ia == INVALID_FILE_ATTRIBUTES) {
            snprintf(image, sizeof image, "%s%s\\System\\Volumes\\Preboot\\cryptex1\\current\\%s", lp, root, cx[k].file);
            ia = GetFileAttributesA(image);
        }
        snprintf(point, sizeof point, "%s%s\\System\\Cryptexes\\%s", lp, root, cx[k].name);
        DWORD pa = GetFileAttributesA(point);
        if (ia == INVALID_FILE_ATTRIBUTES || (ia & FILE_ATTRIBUTE_DIRECTORY)) continue;
        // the mount point: in the system volume when that is mounted (a symlink to Preboot there, as on macOS)
        if (!system && (pa == INVALID_FILE_ATTRIBUTES || !(pa & FILE_ATTRIBUTE_DIRECTORY))) { LOG("automount: no mount point %s\n", point); continue; }
        int e = do_mount("apfs", system ? cx[k].real : cx[k].point, image, root);
        if (e) LOG("automount of the %s cryptex failed (error %d)\n", cx[k].name, e);
    }
}

// ---- requests ----------------------------------------------------------------------------------
typedef struct { uint8_t *buf; uint32_t len, cap; mnt *m; } dirbuf;
static int dir_cb(void *ctx, const char *name, uint64_t id, int dtype) {
    (void)dtype;
    dirbuf *d = ctx;
    apfs_inode n;
    if (fs_inode(d->m, id, &n)) return 0;
    size_t nl = strlen(name);
    uint32_t rec = (uint32_t)((sizeof(xw_vstat) + 2 + nl + 1 + 7) & ~7u);
    if (d->len + rec > d->cap) { d->cap = (d->cap + rec) * 2; d->buf = realloc(d->buf, d->cap); }
    uint8_t *r = d->buf + d->len;
    memset(r, 0, rec);
    vstat_of(d->m, &n, (xw_vstat *)r);
    uint16_t l16 = (uint16_t)nl;
    memcpy(r + sizeof(xw_vstat), &l16, 2);
    memcpy(r + sizeof(xw_vstat) + 2, name, nl);
    d->len += rec;
    return 0;
}

static const char *nth(const uint8_t *p, uint32_t plen, int i) {   // the i-th NUL-terminated string
    const char *s = (const char *)p, *end = (const char *)p + plen;
    for (; i > 0 && s < end; i--) s += strnlen(s, (size_t)(end - s)) + 1;
    return s < end && memchr(s, 0, (size_t)(end - s)) ? s : NULL;
}

// the path of inode id in mount m ("" its root), from the parents up: fsgetpath. 0, or a Darwin errno
typedef struct { uint64_t want; char name[256]; int found; } name_find;
static int name_cb(void *ctx, const char *name, uint64_t id, int dtype) {
    name_find *f = ctx;
    (void)dtype;
    if (id != f->want) return 0;
    snprintf(f->name, sizeof f->name, "%s", name); f->found = 1;
    return 1;
}
static int inode_path(mnt *m, uint64_t id, char *out, size_t n) {
    if (m->sv) return sysvol_path(m->sv, id, out, n) ? E_NOENT : 0;
    char parts[64][256];
    int np = 0;
    while (id != APFS_ROOT_INO) {
        apfs_inode in;
        if (np == 64 || apfs_inode_get(m->a, id, &in)) return E_NOENT;
        name_find f = { id, "", 0 };
        apfs_readdir(m->a, in.parent, name_cb, &f);
        if (!f.found) return E_NOENT;
        memcpy(parts[np++], f.name, sizeof f.name);
        id = in.parent;
    }
    size_t o = 0;
    out[0] = 0;
    while (np--) {
        int w = snprintf(out + o, n - o, "/%s", parts[np]);
        if (w < 0 || (size_t)w >= n - o) return E_NAMETOOLONG;
        o += (size_t)w;
    }
    return 0;
}

void vfs_request(DWORD client_pid, const xw_req *q, const uint8_t *payload, uint32_t plen,
                 xw_resp *r, uint8_t **out, uint32_t *outlen) {
    switch (q->op) {
    case OP_MOUNT: {
        const char *type = nth(payload, plen, 0), *point = nth(payload, plen, 1), *image = nth(payload, plen, 2), *root = nth(payload, plen, 3);
        if (!type || !point || !image || !root) { r->ret = E_INVAL; return; }
        r->ret = do_mount(type, point, image, root);
        return;
    }
    case OP_UNMOUNT: {
        const char *point = nth(payload, plen, 0);
        if (!point) { r->ret = E_INVAL; return; }
        AcquireSRWLockExclusive(&mnt_lk);
        mnt *m = NULL;
        for (int i = 0; i < XW_MAX_MOUNTS; i++) if (mnts[i].used && !strcmp(mnts[i].point, point)) m = &mnts[i];
        if (!m) { ReleaseSRWLockExclusive(&mnt_lk); r->ret = E_INVAL; return; }
        AcquireSRWLockExclusive(&m->lk);   // nobody is in it
        m->used = 0;
        publish();
        ReleaseSRWLockExclusive(&m->lk);
        int id = m->id;
        if (m->a) apfs_close(m->a);
        sysvol_close(m->sv);
        m->a = NULL; m->sv = NULL;
        ReleaseSRWLockExclusive(&mnt_lk);
        cache_drop_mount(id);
        return;
    }
    case OP_VFS_LOOKUP: {
        const char *path = nth(payload, plen, 0);
        mnt *m = path ? mnt_get(q->a[0]) : NULL;
        if (!m) { r->ret = path ? E_NOENT : E_INVAL; return; }
        xw_vstat st;
        char redirect[1024];
        r->ret = lookup(m, path, (int)(q->a[1] & 1), &st, redirect, sizeof redirect);
        ReleaseSRWLockExclusive(&m->lk);
        if (!r->ret) { *out = malloc(sizeof st); memcpy(*out, &st, sizeof st); *outlen = sizeof st; }
        else if (r->ret == XW_REDIRECT) { *outlen = (uint32_t)strlen(redirect) + 1; *out = malloc(*outlen); memcpy(*out, redirect, *outlen); }
        return;
    }
    case OP_VFS_READDIR: {
        mnt *m = mnt_get(q->a[0]);
        if (!m) { r->ret = E_NOENT; return; }
        dirbuf d = { malloc(4096), 0, 4096, m };
        fs_readdir(m, q->a[1], dir_cb, &d);
        ReleaseSRWLockExclusive(&m->lk);
        *out = d.buf; *outlen = d.len;
        return;
    }
    case OP_VFS_READLINK: {
        mnt *m = mnt_get(q->a[0]);
        if (!m) { r->ret = E_NOENT; return; }
        char t[1024];
        r->ret = link_target(m, q->a[1], t, sizeof t);
        ReleaseSRWLockExclusive(&m->lk);
        if (!r->ret) { *outlen = (uint32_t)strlen(t); *out = malloc(*outlen + 1); memcpy(*out, t, *outlen + 1); }
        return;
    }
    case OP_VFS_OPEN: {
        uint64_t size = 0, off = 0;
        int err = 0;
        LARGE_INTEGER c0, c1, c2, c3, fq; QueryPerformanceCounter(&c0);
        HANDLE sec = vfs_file_section(q->a[0], q->a[1], &size, &off, &err);
        QueryPerformanceCounter(&c1);
        if (!sec) { r->ret = err; return; }
        HANDLE cp = OpenProcess(PROCESS_DUP_HANDLE, FALSE, client_pid), theirs = NULL;
        QueryPerformanceCounter(&c2);
        if (!cp || !DuplicateHandle(GetCurrentProcess(), sec, cp, &theirs, SECTION_QUERY | SECTION_MAP_READ | SECTION_MAP_EXECUTE, FALSE, 0)) r->ret = E_PERM;
        if (cp) CloseHandle(cp);
        CloseHandle(sec);
        r->o[0] = (uint64_t)theirs; r->o[1] = size; r->o[2] = off;
        QueryPerformanceCounter(&c3); QueryPerformanceFrequency(&fq);
        if (c3.QuadPart - c0.QuadPart > fq.QuadPart / 50) {   // over 20 ms
            char pt[1024] = ""; mnt *m = mnt_get(q->a[0]); if (m) { inode_path(m, q->a[1], pt, sizeof pt); ReleaseSRWLockExclusive(&m->lk); }
            LOG("slow open: [cache %.0f lock %.0f find %.0f | map %.0f edit %.0f unmap %.0f put %.0f | copy %.0f] section %lld ms, process %lld ms, handle %lld ms: %s (%llu bytes)\n", stg[0], stg[1], stg[2], stg[3], stg[4], stg[5], stg[6], stg[7], (c1.QuadPart - c0.QuadPart) * 1000 / fq.QuadPart,
                (c2.QuadPart - c1.QuadPart) * 1000 / fq.QuadPart, (c3.QuadPart - c2.QuadPart) * 1000 / fq.QuadPart, pt, (unsigned long long)size);
        }
        return;
    }
    case OP_VFS_PATH: {
        mnt *m = mnt_get(q->a[0]);
        if (!m) { r->ret = E_NOENT; return; }
        char p[1024];
        r->ret = inode_path(m, q->a[1], p, sizeof p);
        ReleaseSRWLockExclusive(&m->lk);
        if (!r->ret) { *outlen = (uint32_t)strlen(p) + 1; *out = malloc(*outlen); memcpy(*out, p, *outlen); }
        return;
    }
    case OP_SR_MAP: case OP_SR_GET:
        shreg_request(client_pid, q, payload, plen, r, out, outlen);
        return;
    }
    r->ret = E_NOTSUP;
}
