// Mounted file systems, the loader's side: mount(2), and every path or fd
// syscall that lands in a mount, served by xnuwin-server (server/vfs.c).
//
//   - the mount table is a section the server writes and we map: routing a path
//     is a string compare, no request
//   - a path in a mount is looked up by the server; a symlink comes back as a
//     new path, looked up again from the start (it may leave the mount)
//   - an open file is a read-only section the server made (decmpfs decoded);
//     read and mmap copy out of a view of it. Directories are listed on demand.
//   - everything in a mount is read-only (EROFS)
//
// bsd_syscall calls vfs_syscall first. Paths outside mounts go on to bsd.c,
// rewritten when needed (a symlink out of a mount, or a relative path while
// the current directory is in a mount: Windows cannot have it as its own).
#include "bsd.h"

#define AT_FDCWD (-2)
#define S_IFMT 0170000
#define S_IFDIR 0040000
#define S_IFLNK 0120000
#define S_IFREG 0100000
#define D_ELOOP 62
#define D_EBUSY 16
#define O_NOFOLLOW 0x100
#define O_CREAT 0x200
#define O_TRUNC 0x400
#define O_DIRECTORY 0x100000
#define O_SYMLINK 0x200000

struct vnode {
    volatile LONG refs;
    int mid;
    uint64_t ino;
    xw_vstat st;
    HANDLE sec;                        // files: the contents (the server's section)
    const uint8_t *view;               // the file's first byte
    void *map;                         // the view itself (views start on 64 KB)
    uint64_t secoff;                   // where the file starts in the section
    uint64_t pos;                      // the file offset (shared by dup'd fds, as a file description is)
    uint8_t *dir;                      // directories: the listing (OP_VFS_READDIR), loaded at position 0
    uint32_t dirlen;
};

static xw_mounts *mt;
static char vcwd[LD_PATH];             // the current directory, when it is in a mount

const char *vfs_cwd_at(void) { return vcwd; }   // where it is kept (fdinfo.c reads another process's)
const char *vfs_cwd(void) { return vcwd[0] ? vcwd : NULL; }

void vfs_init(void) {
    // the server's own helpers see the bare root: a helper waiting on a mount it serves would deadlock
    char nm[4];
    if (GetEnvironmentVariableA("XNUWIN_NO_MOUNTS", nm, sizeof nm)) return;
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    char name[64];
    snprintf(name, sizeof name, XNUWIN_MOUNTS_FMT, session);
    // create or open: the server may not be up yet; it clears and fills the same section
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(xw_mounts), name);
    if (h) mt = MapViewOfFile(h, FILE_MAP_READ, 0, 0, sizeof(xw_mounts));
    DWORD k = GetEnvironmentVariableA("XNUWIN_VCWD", vcwd, sizeof vcwd);   // from the parent (fork, exec)
    if (!k || k >= sizeof vcwd) vcwd[0] = 0;
}

static void set_vcwd(const char *p) {
    snprintf(vcwd, sizeof vcwd, "%s", p ? p : "");
    SetEnvironmentVariableA("XNUWIN_VCWD", p);             // children start there too
}

// "/a/./b//../c" -> "/a/c" (lexically, as the mount table is matched)
static void normalize(const char *in, char *out, size_t n) {
    size_t o = 0;
    out[0] = 0;
    for (const char *p = in; *p;) {
        while (*p == '/') p++;
        if (!*p) break;
        size_t l = strcspn(p, "/");
        if (l == 1 && p[0] == '.') { p += l; continue; }
        if (l == 2 && p[0] == '.' && p[1] == '.') {
            while (o > 0 && out[o - 1] != '/') o--;
            if (o > 0) o--;
            out[o] = 0;
            p += l;
            continue;
        }
        if (o + 1 + l + 1 > n) break;
        out[o++] = '/';
        memcpy(out + o, p, l); o += l; out[o] = 0;
        p += l;
    }
    if (!o) snprintf(out, n, "/");
}

// The mount holding an absolute, normalized path: its id, and *rel (inside it); 0 if none
static int find_mount(const char *path, const char **rel) {
    if (!mt || bsd_data_path(path)) return 0;      // the Data volume: NTFS (bsd.h)
    int best = 0;
    size_t best_len = 0;
    for (int tries = 0; tries < 100; tries++) {
        int32_t g = mt->gen;
        if (g & 1) { YieldProcessor(); continue; }
        best = 0; best_len = 0;
        for (int i = 0; i < mt->count && i < XW_MAX_MOUNTS; i++) {
            const char *pt = mt->m[i].point;
            size_t l = strlen(pt);
            int under = !strncmp(path, pt, l) && (path[l] == 0 || path[l] == '/' || (l == 1 && pt[0] == '/'));   // "/": all
            if (under && l >= best_len) { best = mt->m[i].id; best_len = l; }
        }
        if (mt->gen == g) break;
    }
    if (best && best_len == 1) {                       // the system volume on /: not the data volume's paths
        const char *p = path + 1;
        if (p[0] == '.' && p[1] && p[1] != '.') return 0;   // xnuwin's own /.cryptex, /.system, ...
        if (!strncmp(p, "dev", 3) && (p[3] == 0 || p[3] == '/')) return 0;   // devfs (bsd.c: /dev/null, /dev/tty, ...)
        for (int k = 0; k < mt->nfirm && k < 32; k++) {
            size_t l = strlen(mt->firm[k]);
            if (l && !strncmp(p, mt->firm[k], l) && (p[l] == 0 || p[l] == '/')) return 0;
        }
    }
    if (best) { *rel = path + best_len; while (**rel == '/') (*rel)++; }
    return best;
}
static int mount_point(int mid, char *out, size_t n) {
    for (int i = 0; mt && i < mt->count && i < XW_MAX_MOUNTS; i++)
        if (mt->m[i].id == mid) { snprintf(out, n, "%s", mt->m[i].point); return 0; }
    return -1;
}


// fsgetpath for a mounted volume: the path of inode ino on device dev (0x2000000 + mount id), from the server.
// 0, a Darwin errno, or -1: dev is no mount
int vfs_fsgetpath(uint32_t dev, uint64_t ino, char *out, size_t n) {
    if (dev >> 24 != 2) return -1;
    int mid = (int)(dev & 0xffffff);
    char point[LD_PATH];
    if (mount_point(mid, point, sizeof point)) return -1;
    uint64_t args[2] = { (uint64_t)mid, ino }, o[4];
    uint8_t *p = NULL; uint32_t pl = 0;
    int r = (int)server_call(blk(), OP_VFS_PATH, args, 2, NULL, 0, o, &p, &pl);
    if (r || !p || !pl) { free(p); return r ? r : D_ENOENT; }
    const char *in = (const char *)p;
    int w = !strcmp(point, "/") ? snprintf(out, n, "%s", *in ? in : "/") : snprintf(out, n, "%s%s", point, in);
    free(p);
    return w < 0 || (size_t)w >= n ? 63 : 0;              // ENAMETOOLONG
}
static int active(void) { return (mt && mt->count) || vcwd[0]; }

// ---- lookups ------------------------------------------------------------------------------------
typedef struct {
    char path[LD_PATH];                // absolute, normalized; after any symlinks out of the mount
    int mid;                           // 0: not in a mount
    int err;
    xw_vstat st;
    int redirected;
    int root;                          // in the system volume on / (the overlay's lower layer)
} vres;

// ---- the overlay on / -----------------------------------------------------------------------------
// The system volume (read-only, Apple's archive) is the lower layer; the root folder on NTFS is
// the upper one, and every write goes there ("write-through"):
//   - a file or symlink that exists on NTFS hides the archive's; a directory on both sides is the
//     archive's, with the NTFS entries added to its listing
//   - creating, or opening to write, makes the missing parent folders on NTFS; an archive file
//     opened to write without O_TRUNC is copied up first
//   - removing what only the archive has: EPERM (no whiteouts yet), as macOS's sealed volume does
int bsd_known_missing(const char *p);                      // bsd.c: remembered for a second
void bsd_folders_made(void);
static DWORD ntfs_attr(const char *mac) {
    if (bsd_known_missing(mac)) return INVALID_FILE_ATTRIBUTES;      // most of macOS's own files: only in the archive
    char wp[LD_PATH];
    WCHAR w[LD_PATH + 8];
    bsd_win_path(mac, wp, sizeof wp);
    wcscpy(w, L"\\\\?\\");
    MultiByteToWideChar(CP_UTF8, 0, wp, -1, w + 4, LD_PATH);
    return GetFileAttributesW(w);
}
static int ntfs_mkdirs(const char *mac, int self) {     // the folders above mac (and mac itself, if self)
    char p[LD_PATH], wp[LD_PATH];
    WCHAR w[LD_PATH + 8];
    snprintf(p, sizeof p, "%s", mac);
    size_t n = strlen(p);
    for (size_t i = 1; i <= n; i++) {
        if (p[i] != '/' && !(self && i == n)) continue;
        char c = p[i]; p[i] = 0;
        bsd_win_path(p, wp, sizeof wp);
        wcscpy(w, L"\\\\?\\");
        MultiByteToWideChar(CP_UTF8, 0, wp, -1, w + 4, LD_PATH);
        CreateDirectoryW(w, NULL);
        p[i] = c;
    }
    bsd_folders_made();
    return 0;
}
const uint8_t *vfs_slurp(const char *mac, uint64_t *size);
static int copy_up(const char *mac) {                   // the archive's file, as an NTFS file
    uint64_t size = 0;
    const uint8_t *b = vfs_slurp(mac, &size);
    if (!b && size) return 5;
    char wp[LD_PATH];
    WCHAR w[LD_PATH + 8];
    bsd_win_path(mac, wp, sizeof wp);
    wcscpy(w, L"\\\\?\\");
    MultiByteToWideChar(CP_UTF8, 0, wp, -1, w + 4, LD_PATH);
    ntfs_mkdirs(mac, 0);
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_EXISTS ? 0 : D_EACCES;
    DWORD put = 0;
    for (uint64_t off = 0; off < size; off += put) {
        DWORD k = (DWORD)(size - off < (1u << 30) ? size - off : (1u << 30));
        if (!WriteFile(h, b + off, k, &put, NULL) || !put) break;
    }
    CloseHandle(h);
    return 0;
}

// The absolute macOS path of path relative to dirfd (AT_FDCWD: the current directory)
static const char *absolute(int64_t dirfd, const char *path, char *buf, size_t n) {
    if (path[0] == '/') return path;
    if ((int32_t)dirfd != AT_FDCWD) {
        fdent *e = bsd_fd((int32_t)dirfd);
        if (!e || !e->mac_path) return NULL;
        snprintf(buf, n, "%s/%s", e->mac_path, path);
        return buf;
    }
    const char *a = bsd_mac_abs(path, buf, n);
    return a[0] == '/' ? a : NULL;                         // not under the root: Windows-relative
}

// An NTFS symlink on the way that Windows can't follow: one leading into a mount, which only xnuwin sees
// (/Applications/Safari.app -> ../System/Cryptexes/App/System/Applications/Safari.app). Followed here, as macOS
// would: 1 and the path with it replaced in next. Looked for only when Windows finds nothing there while it finds
// the parent folder (a missing file costs one more lookup), or when the path itself is a link to follow.
// In a root of xnuwin's own links instead (made without Windows symlinks: loader/bsd.c, "midway in a path"), the
// path is rewritten once with the links on the way followed, then the path itself followed when it is one; a
// walk over the path's folders, as for Windows symlinks, would look each one up again from the top.
static int link_target_next(const char *pre, const char *tgt, const char *rest, char *next, size_t n) {
    if (tgt[0] == '/') snprintf(next, n, "%s%s", tgt, rest);
    else {
        const char *slash = strrchr(pre, '/');
        snprintf(next, n, "%.*s/%s%s", (int)(slash - pre), pre, tgt, rest);
    }
    return 1;
}
static int ntfs_link_on_way(const char *path, int follow, char *next, size_t n) {
    extern int bsd_ntfs_link(const char *mac, char *out, size_t n);
    extern int bsd_shim_link(const char *mac, char *out, size_t n);
    extern int bsd_shim_links_root(void);
    extern const char *bsd_mid_links(const char *p, char *out, size_t n);
    char pre[LD_PATH], tgt[LD_PATH];
    // xnuwin's own links (setup's, and those made with ln -s): one rewrite, then the path
    const char *q = bsd_mid_links(path, pre, sizeof pre);
    if (q != path) { snprintf(next, n, "%s", q); return 1; }
    if (follow && !bsd_shim_link(path, tgt, sizeof tgt)) return link_target_next(path, tgt, "", next, n);
    if (bsd_shim_links_root()) return 0;   // no Windows symlinks in this root
    DWORD at = ntfs_attr(path);
    if (at != INVALID_FILE_ATTRIBUTES && !(follow && (at & FILE_ATTRIBUTE_REPARSE_POINT))) return 0;
    if (at == INVALID_FILE_ATTRIBUTES) {
        if (bsd_known_missing(path)) return 0;
        const char *slash = strrchr(path, '/');
        if (!slash || slash == path) return 0;
        snprintf(pre, sizeof pre, "%.*s", (int)(slash - path), path);
        DWORD pa = ntfs_attr(pre);
        if (pa != INVALID_FILE_ATTRIBUTES && !(pa & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;   // simply missing
    }
    size_t len = strlen(path);
    for (size_t i = 1; i <= len; i++) {
        if (path[i] != '/' && i != len) continue;
        if (i == len && !follow) break;
        snprintf(pre, sizeof pre, "%.*s", (int)i, path);
        DWORD pa = ntfs_attr(pre);
        if (pa == INVALID_FILE_ATTRIBUTES) break;          // the rest isn't on NTFS
        if (!(pa & FILE_ATTRIBUTE_REPARSE_POINT) || bsd_ntfs_link(pre, tgt, sizeof tgt)) continue;
        if (tgt[0] == '/') snprintf(next, n, "%s%s", tgt, path + i);
        else {
            const char *slash = strrchr(pre, '/');
            snprintf(next, n, "%.*s/%s%s", (int)(slash - pre), pre, tgt, path + i);
        }
        return 1;
    }
    return 0;
}

// The server's answers to lookups, kept: what is in a mount never changes (all are read-only), so one is good until the
// table of mounts does. LaunchServices asks for the same few paths tens of thousands of times while it lists the apps.
#define SEEN_N 1024
typedef struct { uint64_t h; int32_t mid, gen, follow, ret; xw_vstat st; char *to; char rel[]; } seen_t;      // to: where a symlink leads
static seen_t *seen[SEEN_N];
static SRWLOCK seen_lk = SRWLOCK_INIT;
static int64_t lookup(int mid, const char *rel, int follow, xw_vstat *st, char *to, size_t n) {
    uint64_t h = 1469598103934665603ull ^ (uint64_t)mid << 1 ^ (uint64_t)(follow != 0);
    size_t len = strlen(rel);
    for (size_t i = 0; i < len; i++) h = (h ^ (uint8_t)rel[i]) * 1099511628211ull;
    int32_t gen = mt->gen;
    AcquireSRWLockShared(&seen_lk);
    seen_t *e = seen[h % SEEN_N];
    if (e && e->h == h && e->mid == mid && e->gen == gen && e->follow == (follow != 0) && !strcmp(e->rel, rel)) {
        int64_t ret = e->ret;
        *st = e->st;
        if (e->to) snprintf(to, n, "%s", e->to);
        ReleaseSRWLockShared(&seen_lk);
        return ret;
    }
    ReleaseSRWLockShared(&seen_lk);
    uint64_t args[2] = { (uint64_t)mid, (uint64_t)(follow != 0) }, o[4];
    uint8_t *out = NULL; uint32_t outlen = 0;
    int64_t ret = server_call(blk(), OP_VFS_LOOKUP, args, 2, rel, (uint32_t)len + 1, o, &out, &outlen);
    if (ret == XW_REDIRECT) { if (outlen) snprintf(to, n, "%.*s", (int)outlen, (const char *)out); else ret = D_ENOENT; }
    if (!ret && outlen >= sizeof *st) memcpy(st, out, sizeof *st);
    free(out);
    if (!(gen & 1) && gen == mt->gen && (!ret || ret == D_ENOENT || ret == XW_REDIRECT) && (e = malloc(sizeof *e + len + 1))) {
        e->h = h; e->mid = mid; e->gen = gen; e->follow = follow != 0; e->ret = (int32_t)ret; e->st = *st;
        e->to = ret == XW_REDIRECT ? _strdup(to) : NULL;
        memcpy(e->rel, rel, len + 1);
        AcquireSRWLockExclusive(&seen_lk);
        seen_t *old = seen[h % SEEN_N]; seen[h % SEEN_N] = e;
        ReleaseSRWLockExclusive(&seen_lk);
        if (old) { free(old->to); free(old); }
    }
    return ret;
}

static uint32_t sys_dev(void);
static int resolve(int64_t dirfd, const char *path, int follow, vres *r) {
    char tmp[LD_PATH], cur[LD_PATH];
    memset(r, 0, sizeof *r);
    const char *a = absolute(dirfd, path, tmp, sizeof tmp);
    if (!a) { snprintf(r->path, sizeof r->path, "%s", path); return 0; }
    extern int bsd_vol_path(const char *p, char *out, size_t n);
    if (a[0] == '/' && a[1] == '.' && a[2] == 'v' && bsd_vol_path(a, cur, sizeof cur)) r->redirected = 1;   // by its number
    else snprintf(cur, sizeof cur, "%s", a);
    for (int hop = 0; hop < 32; hop++) {
        normalize(cur, r->path, sizeof r->path);
        // /System/Cryptexes/OS and /App are links into Preboot in the system volume: known, so not asked for each time
        if (sys_dev() && !strncmp(r->path, "/System/Cryptexes/", 18)) {
            size_t k = !strncmp(r->path + 18, "OS", 2) ? 20 : !strncmp(r->path + 18, "App", 3) ? 21 : 0;
            if (k && (r->path[k] == '/' || (!r->path[k] && follow))) {
                snprintf(cur, sizeof cur, "/System/Volumes/Preboot%s", r->path + 7);
                snprintf(r->path, sizeof r->path, "%s", cur);
                r->redirected = 1;
            }
        }
        const char *rel;
        if (!(r->mid = find_mount(r->path, &rel))) {      // NTFS's (the data volume's folders)
            if (ntfs_link_on_way(r->path, follow, cur, sizeof cur)) { r->redirected = 1; continue; }
            return 0;
        }
        char point[8] = "";
        r->root = !mount_point(r->mid, point, sizeof point) && !strcmp(point, "/");
        if (r->root) {                                     // the overlay: NTFS's files hide the archive's
            if (ntfs_link_on_way(r->path, follow, cur, sizeof cur)) { r->redirected = 1; continue; }
            DWORD at = ntfs_attr(r->path);
            if (at != INVALID_FILE_ATTRIBUTES && (!(at & FILE_ATTRIBUTE_DIRECTORY) || (at & FILE_ATTRIBUTE_REPARSE_POINT))) {
                r->mid = 0; r->root = 0;
                return 0;
            }
        }
        int64_t ret = lookup(r->mid, rel, follow, &r->st, cur, sizeof cur);
        if (ret == XW_REDIRECT) { r->redirected = 1; continue; }
        r->err = (int)ret;
        if (r->root && r->err == D_ENOENT && ntfs_attr(r->path) != INVALID_FILE_ATTRIBUTES) {   // a folder only on NTFS
            r->mid = 0; r->root = 0;
            return 0;
        }
        return 1;
    }
    r->err = D_ELOOP;
    return 1;
}

static d_timespec ns_ts(uint64_t ns) { return (d_timespec){ (int64_t)(ns / 1000000000ull), (int64_t)(ns % 1000000000ull) }; }
// / and the Data volume are a volume group, as on a Mac: stat gives one device for both, the Data volume's (CarbonCore
// merges the two and takes a folder on any other device for a mount point), and the system volume's file numbers are
// marked, so the two never clash. (statfs tells them apart: f_fsid.)
#define SYS_INO_MARK 0x0fffffff00000000ull
uint32_t vfs_data_dev(void);
static uint32_t sys_dev(void) {                          // the system volume's own: 0x2000000 + mount id; 0: none
    static uint32_t dev;
    for (int i = 0; !dev && mt && i < mt->count; i++) if (!strcmp(mt->m[i].point, "/")) dev = 0x2000000u + (uint32_t)mt->m[i].id;
    return dev;
}
uint32_t vfs_group_dev(void) { return vfs_data_dev(); }
// The cryptexes (Safari, the OS's own) are grafts in the Preboot volume on a Mac: files on its device, no mounts of
// their own. LaunchServices registers no app of theirs otherwise. Their numbers are marked by mount
#define PREBOOT_DEV 0x1000003u
#define GRAFT_INO_MARK 0x0eff000000000000ull
static int is_graft(uint32_t dev) {
    if (dev >> 24 == 2) for (int i = 0; mt && i < mt->count; i++)
        if ((uint32_t)mt->m[i].id == (dev & 0xffffff)) return !strncmp(mt->m[i].point, "/System/Volumes/Preboot/Cryptexes/", 34);
    return 0;
}
static uint32_t shown_dev(uint32_t dev) { return dev && dev == sys_dev() ? vfs_group_dev() : is_graft(dev) ? PREBOOT_DEV : dev; }
static uint64_t shown_ino(uint32_t dev, uint64_t ino) {
    if (ino >> 32) return ino;
    return dev && dev == sys_dev() ? (ino > 2 ? ino | SYS_INO_MARK : ino) : is_graft(dev) ? ino | GRAFT_INO_MARK | (uint64_t)(dev & 0xffff) << 32 : ino;
}
// The path of a file by its number, on any of these devices. 0, or an errno
int vfs_path_by_id(uint32_t dev, uint64_t id, char *out, size_t n) {
    extern int bsd_data_path_from_id(uint64_t ino, char *out, size_t n);
    if (dev == PREBOOT_DEV) {
        if (id == 2) { snprintf(out, n, "/System/Volumes/Preboot"); return 0; }
        if (id >> 48 != GRAFT_INO_MARK >> 48) return bsd_data_path_from_id(id, out, n);
        return vfs_fsgetpath(0x2000000u + (uint32_t)(id >> 32 & 0xffff), id & 0xffffffffu, out, n) ? D_ENOENT : 0;
    }
    if (dev != vfs_group_dev() && dev != sys_dev()) { int r = vfs_fsgetpath(dev, id, out, n); return r < 0 ? D_ENOENT : r; }
    if (id == 2) { snprintf(out, n, "/"); return 0; }
    if ((id & SYS_INO_MARK) == SYS_INO_MARK) return vfs_fsgetpath(sys_dev(), id & 0xffffffffu, out, n) ? D_ENOENT : 0;
    return bsd_data_path_from_id(id, out, n);
}
static void to_stat(const xw_vstat *v, d_stat64 *st) {
    memset(st, 0, sizeof *st);
    st->st_dev = (int32_t)shown_dev(v->dev); st->st_mode = (uint16_t)v->mode; st->st_nlink = (uint16_t)v->nlink; st->st_ino = shown_ino(v->dev, v->ino);
    st->st_uid = v->uid; st->st_gid = v->gid;
    st->st_atimespec = ns_ts(v->atime_ns); st->st_mtimespec = ns_ts(v->mtime_ns);
    st->st_ctimespec = ns_ts(v->ctime_ns); st->st_birthtimespec = ns_ts(v->btime_ns);
    st->st_size = (int64_t)v->size; st->st_blocks = (int64_t)((v->size + 511) / 512); st->st_blksize = 4096;
    st->st_flags = v->flags;
}

// ---- open files -------------------------------------------------------------------------------
void vfs_retain(vnode *vn) { InterlockedIncrement(&vn->refs); }
void vfs_release(vnode *vn) {
    if (InterlockedDecrement(&vn->refs)) return;
    if (vn->map) UnmapViewOfFile(vn->map);
    if (vn->sec) CloseHandle(vn->sec);
    free(vn->dir);
    free(vn);
}

// a view of [off, off + size) of the section: views start on 64 KB, so from below it
static vnode *vn_new(int mid, const xw_vstat *st, HANDLE sec, uint64_t off) {
    vnode *vn = calloc(1, sizeof *vn);
    vn->refs = 1; vn->mid = mid; vn->ino = st->ino; vn->st = *st; vn->sec = sec; vn->secoff = off;
    if (sec && st->size) {
        uint64_t base = off & ~0xFFFFull;
        vn->map = MapViewOfFile(sec, FILE_MAP_READ, (DWORD)(base >> 32), (DWORD)base, (SIZE_T)(off - base + st->size));
        if (vn->map) vn->view = (const uint8_t *)vn->map + (off - base);
    }
    return vn;
}

// the file at a resolved path, opened through the server: a vnode, or NULL and *err
static vnode *vn_open(const vres *r, int *err) {
    xw_vstat st = r->st;
    uint64_t args[2] = { (uint64_t)r->mid, st.ino }, o[4];
    int64_t ret = server_call(blk(), OP_VFS_OPEN, args, 2, NULL, 0, o, NULL, NULL);
    if (ret) { *err = (int)ret; return NULL; }
    st.size = o[1];
    vnode *vn = vn_new(r->mid, &st, (HANDLE)o[0], o[2]);
    if (st.size && !vn->view) { vfs_release(vn); *err = D_ENOMEM; return NULL; }
    return vn;
}

// fork and execve hand over a mounted file by its path: it is opened again (where a file lies in
// its section is the server's to say)
vnode *vfs_adopt(HANDLE sec, const char *mac_path) {
    vres r;
    int err = 0;
    if (sec) CloseHandle(sec);
    if (!mac_path || !resolve(AT_FDCWD, mac_path, 1, &r) || r.err) return NULL;
    return vn_open(&r, &err);
}

// The whole of a file in a mounted file system (exec: the executable and dyld), mapped; NULL if the
// path is not in one. The mapping stays.
const uint8_t *vfs_slurp(const char *mac, uint64_t *size) {
    vres r;
    int err = 0;
    if (!mac || mac[0] != '/' || !resolve(AT_FDCWD, mac, 1, &r) || r.err || (r.st.mode & S_IFMT) == S_IFDIR) return NULL;
    vnode *vn = vn_open(&r, &err);
    if (!vn) return NULL;
    *size = vn->st.size;
    return vn->view;                                   // kept: the vnode is never released
}
int vfs_exists(const char *mac) {
    vres r;
    return mac && mac[0] == '/' && resolve(AT_FDCWD, mac, 1, &r) && !r.err;
}
// path (relative to the current directory) as an absolute, normalized path with the mounts'
// symlinks followed (/etc/hosts: /private/etc/hosts); NULL if it is not under the root
const char *vfs_realpath(const char *path, char *out, size_t n) {
    vres r;
    resolve(AT_FDCWD, path, 1, &r);
    if (r.path[0] != '/' || r.err) return NULL;
    snprintf(out, n, "%s", r.path);
    return out;
}

int vfs_pread(vnode *vn, void *buf, uint64_t len, uint64_t off, uint64_t *got) {
    *got = 0;
    if (off >= vn->st.size || !vn->view) return 0;
    uint64_t n = vn->st.size - off < len ? vn->st.size - off : len;
    memcpy(buf, vn->view + off, n);
    *got = n;
    return 0;
}
uint64_t vfs_pos(vnode *vn) { return vn->pos; }
HANDLE vfs_handle(vnode *vn) { return vn->sec; }
uint64_t vfs_secoff(vnode *vn) { return vn->secoff; }
void vfs_seek(vnode *vn, uint64_t pos) { vn->pos = pos; }
const uint8_t *vfs_bytes(vnode *vn, uint64_t *size) { *size = vn->view ? vn->st.size : 0; return vn->view; }

static int64_t do_open(int64_t dirfd, const char *path, int flags, char *buf, size_t bufn, int64_t *a_path, int *err, int *handled) {
    vres r;
    *handled = resolve(dirfd, path, !(flags & (O_NOFOLLOW | O_SYMLINK)), &r);
    if (!*handled) {                                       // not ours: bsd.c, perhaps with the path rewritten
        if (r.redirected || (vcwd[0] && path[0] != '/')) { snprintf(buf, bufn, "%s", r.path); *a_path = (int64_t)buf; }
        return 0;
    }
    int writes = (flags & 3) || (flags & O_TRUNC);
    if (r.root && ((r.err == D_ENOENT && (flags & O_CREAT)) || (!r.err && writes && (r.st.mode & S_IFMT) == S_IFREG))) {
        ntfs_mkdirs(r.path, 0);                            // write-through: on NTFS, copied up if it must keep its bytes
        if (!r.err && !(flags & O_TRUNC)) { int e = copy_up(r.path); if (e) { *err = e; return -1; } }
        snprintf(buf, bufn, "%s", r.path); *a_path = (int64_t)buf;
        *handled = 0;
        return 0;
    }
    if (r.err == D_ENOENT && (flags & O_CREAT)) { *err = D_EROFS; return -1; }
    if (r.err) { *err = r.err; return -1; }
    if (writes) { *err = r.root ? D_EISDIR : D_EROFS; return -1; }
    int type = (int)(r.st.mode & S_IFMT);
    if (type == S_IFLNK && !(flags & O_SYMLINK)) { *err = D_ELOOP; return -1; }   // O_NOFOLLOW on a link
    if ((flags & O_DIRECTORY) && type != S_IFDIR) { *err = D_ENOTDIR; return -1; }
    vnode *vn = type == S_IFDIR || type == S_IFLNK ? vn_new(r.mid, &r.st, NULL, 0) : vn_open(&r, err);
    if (!vn) return -1;
    int fd = bsd_fd_install(vn, vn->sec, r.path, flags);
    if (fd < 0) { vfs_release(vn); *err = D_EMFILE; return -1; }
    return fd;
}

// ---- directories --------------------------------------------------------------------------------
static const uint8_t *dir_entry(vnode *vn, uint64_t i, const char **name);
static int dir_load(vnode *vn, const char *mac) {
    free(vn->dir); vn->dir = NULL; vn->dirlen = 0;
    uint64_t args[2] = { (uint64_t)vn->mid, vn->ino }, o[4];
    int r = (int)server_call(blk(), OP_VFS_READDIR, args, 2, NULL, 0, o, &vn->dir, &vn->dirlen);
    char point[8] = "";
    if (r || !mac || mount_point(vn->mid, point, sizeof point) || strcmp(point, "/")) return r;
    // the overlay: what the NTFS folder has besides
    char wp[LD_PATH];
    WCHAR w[LD_PATH + 16];
    bsd_win_path(mac, wp, sizeof wp);
    wcscpy(w, L"\\\\?\\");
    MultiByteToWideChar(CP_UTF8, 0, wp, -1, w + 4, LD_PATH);
    wcscat(w, L"\\*");
    WIN32_FIND_DATAW fd;
    HANDLE f = bsd_known_missing(mac) ? INVALID_HANDLE_VALUE : FindFirstFileW(w, &fd);
    if (f == INVALID_HANDLE_VALUE) return 0;
    uint32_t base = vn->dirlen;
    do {
        char name[512];
        int nl = WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, sizeof name, NULL, NULL) - 1;
        if (nl <= 0 || !strcmp(name, ".") || !strcmp(name, "..") || (mac[1] == 0 && name[0] == '.')) continue;
        int dup = 0;
        const char *en;
        for (uint64_t k = 0; dir_entry(vn, k, &en) && !dup; k++) if (!_stricmp(en, name)) dup = 1;
        if (dup) continue;
        uint32_t rec = (uint32_t)((sizeof(xw_vstat) + 2 + (size_t)nl + 1 + 7) & ~7u);
        vn->dir = realloc(vn->dir, vn->dirlen + rec);
        uint8_t *p = vn->dir + vn->dirlen;
        memset(p, 0, rec);
        xw_vstat *v = (xw_vstat *)p;
        int lnk = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK;
        v->mode = lnk ? 0120755 : (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 040755 : 0100644;
        v->size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
        uint64_t ft = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32 | fd.ftLastWriteTime.dwLowDateTime);
        v->mtime_ns = v->atime_ns = v->ctime_ns = v->btime_ns = ft > 116444736000000000ull ? (ft - 116444736000000000ull) * 100 : 0;
        v->uid = 501; v->gid = 20; v->nlink = 1;
        v->ino = 0x100000000ull + vn->dirlen;
        uint16_t l16 = (uint16_t)nl;
        memcpy(p + sizeof(xw_vstat), &l16, 2);
        memcpy(p + sizeof(xw_vstat) + 2, name, (size_t)nl);
        vn->dirlen += rec;
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    (void)base;
    return 0;
}
// The i-th entry of the listing (i from 0), or NULL at the end
static const uint8_t *dir_entry(vnode *vn, uint64_t i, const char **name) {
    uint32_t off = 0;
    for (; off + sizeof(xw_vstat) + 2 <= vn->dirlen; i--) {
        const uint8_t *r = vn->dir + off;
        uint16_t nl; memcpy(&nl, r + sizeof(xw_vstat), 2);
        if (!i) { *name = (const char *)r + sizeof(xw_vstat) + 2; return r; }
        off += (uint32_t)((sizeof(xw_vstat) + 2 + nl + 1 + 7) & ~7u);
    }
    return NULL;
}
static int dtype_of(uint32_t mode) {
    switch (mode & S_IFMT) { case S_IFDIR: return 4; case S_IFLNK: return 10; case 0100000: return 8; default: return 0; }
}

// struct direntry: u64 d_ino, u64 d_seekoff, u16 d_reclen, u16 d_namlen, u8 d_type, name; "." and ".." first
static int64_t getdirentries(fdent *e, uint8_t *buf, uint64_t n, int64_t *basep) {
    vnode *vn = e->vn;
    if (!e->dir_pos || !vn->dir) dir_load(vn, e->mac_path);
    uint64_t used = 0;
    for (;;) {
        const char *name; uint64_t ino; int dt;
        if (e->dir_pos < 2) { name = e->dir_pos ? ".." : "."; ino = e->dir_pos ? 1 : vn->ino; dt = 4; }
        else {
            const uint8_t *r = dir_entry(vn, e->dir_pos - 2, &name);
            if (!r) break;
            const xw_vstat *v = (const xw_vstat *)r;
            ino = shown_ino(0x2000000u + (uint32_t)vn->mid, v->ino); dt = dtype_of(v->mode);
        }
        size_t nl = strlen(name);
        uint16_t reclen = (uint16_t)((8 + 8 + 2 + 2 + 1 + nl + 1 + 7) & ~7);
        if (used + reclen > n) break;
        uint8_t *d = buf + used;
        memset(d, 0, reclen);
        memcpy(d, &ino, 8);
        uint64_t seek = e->dir_pos + 1; memcpy(d + 8, &seek, 8);
        memcpy(d + 16, &reclen, 2);
        uint16_t nl16 = (uint16_t)nl; memcpy(d + 18, &nl16, 2);
        d[20] = (uint8_t)dt;
        memcpy(d + 21, name, nl + 1);
        used += reclen;
        e->dir_pos++;
    }
    if (basep) *basep = (int64_t)e->dir_pos;
    return (int64_t)used;
}

static int64_t getattrlistbulk(fdent *e, const uint32_t *al, uint8_t *buf, uint64_t n, uint64_t opts, int *err) {
    if (!bsd_attrs_supported(al, opts)) { *err = D_EINVAL; return -1; }
    vnode *vn = e->vn;
    if (!e->dir_pos || !vn->dir) dir_load(vn, e->mac_path);
    uint64_t used = 0;
    int64_t count = 0;
    bsd_attr_parent(shown_ino(vn->st.dev, vn->st.ino));                           // ATTR_CMN_PARENTID: this folder
    for (;;) {
        const char *name;
        const uint8_t *r = dir_entry(vn, e->dir_pos, &name);
        if (!r) break;
        d_stat64 st;
        to_stat((const xw_vstat *)r, &st);
        uint8_t ent[1400];
        uint32_t o = bsd_attr_entry(al, name, &st, ent, sizeof ent, opts);
        if (o && used + o > n) break;
        if (o) { memcpy(buf + used, ent, o); used += o; count++; }
        e->dir_pos++;
    }
    bsd_attr_parent(0);
    return count;
}

// ---- statfs -------------------------------------------------------------------------------------
// Darwin struct statfs (64-bit inodes), 2168 bytes
static void fill_statfs(uint8_t *s, const char *fstype, const char *on, const char *from, uint32_t flags, uint32_t fsid) {
    memset(s, 0, 2168);
    *(uint32_t *)(s + 0) = 4096;                           // f_bsize
    *(int32_t *)(s + 4) = 1 << 20;                         // f_iosize
    extern void bsd_volume_space(uint64_t *, uint64_t *, uint64_t *);
    uint64_t total, freeb, avail;                          // the root folder's drive, shared as an APFS container's
    bsd_volume_space(&total, &freeb, &avail);              // space is (0 made Finder's volumes look empty)
    *(uint64_t *)(s + 8) = total / 4096;                   // f_blocks
    *(uint64_t *)(s + 16) = freeb / 4096;                  // f_bfree
    *(uint64_t *)(s + 24) = avail / 4096;                  // f_bavail
    *(uint64_t *)(s + 32) = 1u << 30;                      // f_files
    *(uint64_t *)(s + 40) = 1u << 29;                      // f_ffree
    *(uint32_t *)(s + 48) = fsid;                          // f_fsid
    *(uint32_t *)(s + 56) = 501;                           // f_owner
    *(uint32_t *)(s + 60) = 0x1a;                          // f_type
    *(uint32_t *)(s + 64) = flags;                         // f_flags
    snprintf((char *)s + 72, 16, "%s", fstype);
    snprintf((char *)s + 88, 1024, "%s", on);
    snprintf((char *)s + 88 + 1024, 1024, "%s", from);
}

// The device of / : the system volume mounted there (its files say 0x2000000 + mount id), and the root
// folder's own files say the same (bsd.c), so a stat of anything under / that is not a mount of its own
// agrees with statfs and getfsstat. (CarbonCore aborts when one volume turns up under two device ids.)
uint32_t vfs_root_dev(void) {
    for (int i = 0; mt && i < mt->count; i++) if (!strcmp(mt->m[i].point, "/")) return 0x2000000u + (uint32_t)mt->m[i].id;
    return 0x1000001;
}
// / as macOS reports its root: APFS, local, the root file system; writable (MNT_LOCAL | MNT_ROOTFS)
// A volume's device, as BSD names it from its device number: disk<major>s<minor> (xnuwin-server's registry has
// an IOMedia of that BSD name, major and minor for each: CarbonCore finds a volume's disk by them)
static void dev_name(uint32_t dev, char *out, size_t n) { snprintf(out, n, "/dev/disk%us%u", dev >> 24, dev & 0xffffff); }
static void fill_root_statfs(uint8_t *s) { char d[32]; dev_name(vfs_root_dev(), d, sizeof d); fill_statfs(s, "apfs", "/", d, 0x5000, vfs_root_dev()); }
static void fill_preboot_statfs(uint8_t *s);
static void fill_mount_statfs(uint8_t *s, const char *point, int mid) {
    if (!strncmp(point, "/System/Volumes/Preboot/Cryptexes/", 34)) { fill_preboot_statfs(s); return; }
    char d[32]; dev_name(0x2000000u + (uint32_t)mid, d, sizeof d);
    fill_statfs(s, "apfs", point, d, 0x1001, 0x2000000u + (uint32_t)mid);
}
// The root folder's own files (NTFS, writable) are what a Mac keeps on its Data volume, mounted at
// /System/Volumes/Data and firmlinked into / (/private, /Library, /Users...): their own device, that
// mount in getfsstat, statfs of their paths, and a stat of /System/Volumes/Data. CarbonCore looks the
// Data volume up by that path; as a folder of the system volume it was / a second time (an abort).
// The Preboot volume is a volume of its own on a Mac too, mounted at /System/Volumes/Preboot: CarbonCore
// registers the boot volume, then Preboot by statfs of that path, and aborts when both say one device. Here it
// is the system volume's empty folder, reported as an empty volume of its own (the registry's disk1s3).
#define DATA_DEV 0x1000002u
uint32_t vfs_data_dev(void) { return DATA_DEV; }
void vfs_fill_data_statfs(uint8_t *s) { fill_statfs(s, "apfs", "/System/Volumes/Data", "/dev/disk1s2", 0x101000, DATA_DEV); }   // MNT_LOCAL | MNT_DONTBROWSE
static void fill_preboot_statfs(uint8_t *s) { fill_statfs(s, "apfs", "/System/Volumes/Preboot", "/dev/disk1s3", 0x101000, PREBOOT_DEV); }
// DATA_DEV or PREBOOT_DEV when the path is that volume's mount point, else 0
static uint32_t firm_volume(int64_t dirfd, const char *path) {
    char tmp[LD_PATH], norm[LD_PATH];
    const char *p = absolute(dirfd, path, tmp, sizeof tmp);
    if (!p) return 0;
    normalize(p, norm, sizeof norm);
    return !strcmp(norm, "/System/Volumes/Data") ? DATA_DEV : !strcmp(norm, "/System/Volumes/Preboot") ? PREBOOT_DEV : 0;
}

// ---- mount ------------------------------------------------------------------------------------
static int do_mount(const char *type, const char *dir, int64_t flags, const void *data) {
    char tmp[LD_PATH], point[LD_PATH], wp[LD_PATH], image[LD_PATH], itmp[LD_PATH];
    const char *a = absolute(AT_FDCWD, dir, tmp, sizeof tmp);
    if (!a) return D_ENOENT;
    normalize(a, point, sizeof point);
    bsd_win_path(point, wp, sizeof wp);
    DWORD at = GetFileAttributesA(wp);
    if (at == INVALID_FILE_ATTRIBUTES) return D_ENOENT;
    if (!(at & FILE_ATTRIBUTE_DIRECTORY)) return D_ENOTDIR;
    // MNT_UPDATE (0x10000) of what is mounted already, such as launchd's `mount -uw /` at boot: / is
    // writable already (write-through), and the other mounts keep their options
    if (flags & 0x10000) { VLOG("mount: update of %s: nothing to change\n", point); return 0; }
    if (strcmp(type, "apfs")) { LOG("mount: file system type %s not supported\n", type); return D_ENOTSUP; }
    // apfs_mount_args: the first field is the device (or disk image) path
    const char *fspec = data ? *(const char *const *)data : NULL;
    VLOG("mount(%s, %s, 0x%llx): source %s\n", type, point, (long long)flags, fspec ? fspec : "?");
    if (!fspec) return D_EINVAL;
    const char *ia = absolute(AT_FDCWD, fspec, itmp, sizeof itmp);
    if (!ia) return D_ENOENT;
    char in[LD_PATH];
    normalize(ia, in, sizeof in);
    bsd_win_path(in, image, sizeof image);
    char payload[4 * LD_PATH];
    int k = 0;
    k += snprintf(payload + k, sizeof payload - k, "%s", type) + 1;
    k += snprintf(payload + k, sizeof payload - k, "%s", point) + 1;
    k += snprintf(payload + k, sizeof payload - k, "%s", image) + 1;
    k += snprintf(payload + k, sizeof payload - k, "%s", bsd_root()) + 1;
    uint64_t args[1] = { (uint64_t)flags }, o[4];
    return (int)server_call(blk(), OP_MOUNT, args, 1, payload, (uint32_t)k, o, NULL, NULL);
}

// The mounted file behind an fd: 0 and its mount and inode, or -1 (the shared region's files)
static fdent *vfd(int64_t fd);
int vfs_fd_file(int64_t fd, int *mid, uint64_t *ino) {
    fdent *e = vfd(fd);
    if (!e || !e->vn->sec) return -1;
    *mid = e->vn->mid; *ino = e->vn->ino;
    return 0;
}

// ---- dispatch -----------------------------------------------------------------------------------
static fdent *vfd(int64_t fd) { fdent *e = bsd_fd(fd); return e && e->kind == FD_VFS ? e : NULL; }

// With the shared region off (XNUWIN_SHARED_CACHE=0), dyld must not find the cache in a
// mounted cryptex: found but not mapped, it warns in every process ("dyld cache not loaded")
// before loading dylibs one by one. Its probe looks the files up relative to the dyld
// directory's fd; paths (ls, stat, cat) still see them.
static int dyld_cache_probe(int64_t dirfd, const char *path) {
    static int allow = -1;
    if (allow < 0) allow = shreg_enabled();
    if (allow || (int32_t)dirfd == AT_FDCWD || strncmp(path, "dyld_shared_cache_", 18)) return 0;
    fdent *e = vfd(dirfd);
    size_t l = e && e->mac_path ? strlen(e->mac_path) : 0;
    return l >= 20 && !strcmp(e->mac_path + l - 20, "/System/Library/dyld");
}

// a[] may be rewritten (a path into buf); returns 1 if handled here
int vfs_syscall(uint32_t n, int64_t *a, char *buf, size_t bufn, int64_t *val, int *err) {
    fdent *e;
    vres r;
    switch (n) {
    case 167: {                                            // mount(type, dir, flags, data)
        *err = do_mount((const char *)a[0], (const char *)a[1], a[2], (const void *)a[3]);
        return 1;
    }
    case 159: {                                            // unmount(dir, flags)
        char tmp[LD_PATH], point[LD_PATH];
        const char *p = absolute(AT_FDCWD, (const char *)a[0], tmp, sizeof tmp);
        if (!p) { *err = D_EINVAL; return 1; }
        normalize(p, point, sizeof point);
        uint64_t o[4];
        *err = (int)server_call(blk(), OP_UNMOUNT, NULL, 0, point, (uint32_t)strlen(point) + 1, o, NULL, NULL);
        return 1;
    }
    case 347: {                                            // getfsstat64(buf, size, flags): / and the mounts
        // / once: the system volume with the root folder over it (writable: writes go through to NTFS)
        uint8_t *s = (uint8_t *)a[0];
        int fit = s ? (int)(a[1] / 2168) : 1 << 30, count = 0;
        if (count < fit) { if (s) fill_root_statfs(s); count++; }
        if (count < fit) { if (s) vfs_fill_data_statfs(s + 2168 * count); count++; }
        if (count < fit) { if (s) fill_preboot_statfs(s + 2168 * count); count++; }
        for (int i = 0; mt && i < mt->count; i++) {
            if (!strcmp(mt->m[i].point, "/") || !strncmp(mt->m[i].point, "/System/Volumes/Preboot/Cryptexes/", 34)) continue;
            if (count < fit && s) fill_mount_statfs(s + 2168 * count, mt->m[i].point, mt->m[i].id);
            if (count < fit) count++;
        }
        *val = count;
        return 1;
    }
    }
    if (!active()) return 0;

    switch (n) {
    // ---- fds -------------------------------------------------------------------------------
    case 3: case 396: case 153: case 414: {                // read, pread
        if (!(e = vfd(a[0]))) return 0;
        if (!e->vn->sec) { *err = D_EISDIR; return 1; }
        int pr = n == 153 || n == 414;
        uint64_t got;
        vfs_pread(e->vn, (void *)a[1], (uint64_t)a[2], pr ? (uint64_t)a[3] : e->vn->pos, &got);
        if (!pr) e->vn->pos += got;
        *val = (int64_t)got;
        return 1;
    }
    case 4: case 397: case 154: case 415:                  // write
        if (!vfd(a[0])) return 0;
        *err = D_EBADF;
        return 1;
    case 199: {                                            // lseek(fd, off, whence)
        if (!(e = vfd(a[0]))) return 0;
        if (!e->vn->sec) { e->dir_pos = (uint64_t)a[1]; *val = a[1]; return 1; }   // rewinddir, seekdir
        int64_t base = a[2] == 0 ? 0 : a[2] == 1 ? (int64_t)e->vn->pos : (int64_t)e->vn->st.size;
        if (a[2] > 2 || base + a[1] < 0) { *err = D_EINVAL; return 1; }
        e->vn->pos = (uint64_t)(base + a[1]);
        *val = (int64_t)e->vn->pos;
        return 1;
    }
    case 339: case 343:                                    // fstat64, fstat64_extended(fd, buf, xsec, xsec_size)
        if (!(e = vfd(a[0]))) return 0;
        if (n == 343 && a[3]) *(uint64_t *)a[3] = 0;       // no ACL
        to_stat(&e->vn->st, (d_stat64 *)a[1]);
        return 1;
    case 344:                                              // getdirentries64(fd, buf, n, *basep)
        if (!(e = vfd(a[0]))) return 0;
        if (e->vn->sec) { *err = D_ENOTDIR; return 1; }
        *val = getdirentries(e, (uint8_t *)a[1], (uint64_t)a[2], (int64_t *)a[3]);
        return 1;
    case 461: {                                            // getattrlistbulk(dirfd, alist, buf, size, options)
        if (!(e = vfd(a[0]))) return 0;
        if (e->vn->sec) { *err = D_ENOTDIR; return 1; }
        int64_t c = getattrlistbulk(e, (const uint32_t *)a[1], (uint8_t *)a[2], (uint64_t)a[3], (uint64_t)a[4], err);
        if (c >= 0) *val = c;
        return 1;
    }
    case 13:                                               // fchdir
        if (!(e = vfd(a[0]))) { set_vcwd(NULL); return 0; }
        if (e->vn->sec) { *err = D_ENOTDIR; return 1; }
        // Windows' own current folder goes along, as chdir's: a folder it stays in can't be removed (rm -rf /tmp/x from /)
        { char point[LD_PATH], wp[LD_PATH];
          if (!mount_point(e->vn->mid, point, sizeof point)) { bsd_win_path(point, wp, sizeof wp); SetCurrentDirectoryA(wp); } }
        set_vcwd(e->mac_path);
        return 1;
    case 54:                                               // ioctl: FIONREAD
        if (!(e = vfd(a[0])) || (uint32_t)a[1] != 0x4004667f) return 0;
        *(int32_t *)a[2] = (int32_t)(e->vn->sec && e->vn->st.size > e->vn->pos ? e->vn->st.size - e->vn->pos : 0);
        return 1;
    case 346: {                                            // fstatfs64
        if (!(e = vfd(a[0]))) return 0;
        char point[LD_PATH] = "?";
        mount_point(e->vn->mid, point, sizeof point);
        if (!strcmp(point, "/")) fill_root_statfs((uint8_t *)a[1]);
        else fill_mount_statfs((uint8_t *)a[1], point, e->vn->mid);
        return 1;
    }

    // ---- paths -----------------------------------------------------------------------------
    case 5: case 398: case 463: case 464: {                // open / openat
        int at = n >= 463;
        if (at && dyld_cache_probe(a[0], (const char *)a[1])) { *err = D_ENOENT; return 1; }
        int h;
        int64_t fd = do_open(at ? a[0] : AT_FDCWD, (const char *)a[at], (int)a[at + 1], buf, bufn, &a[at], err, &h);
        if (!h) { if (at && a[at] == (int64_t)buf) a[0] = AT_FDCWD; return 0; }
        if (fd >= 0) *val = fd;
        return 1;
    }
    case 57: case 474: {                                   // symlink(target, path) / symlinkat(target, fd, path)
        // the new link's path: through the mounts (a symlink on the way, such as /var), and written
        // through to NTFS when it lands in the system volume
        int ix = n == 474 ? 2 : 1;
        const char *path = (const char *)a[ix];
        if (!path) return 0;
        int64_t dirfd = n == 474 ? a[1] : AT_FDCWD;
        if (!resolve(dirfd, path, 0, &r)) {
            if (r.redirected || (vcwd[0] && path[0] != '/')) {
                snprintf(buf, bufn, "%s", r.path);
                a[ix] = (int64_t)buf;
                if (n == 474) a[1] = AT_FDCWD;
            }
            return 0;
        }
        if (!r.err) { *err = D_EEXIST; return 1; }
        if (r.root && r.err == D_ENOENT) {
            ntfs_mkdirs(r.path, 0);
            snprintf(buf, bufn, "%s", r.path);
            a[ix] = (int64_t)buf;
            if (n == 474) a[1] = AT_FDCWD;
            return 0;
        }
        *err = r.err == D_ENOENT ? D_ENOENT : D_EROFS;
        return 1;
    }
    case 33: case 466: case 338: case 340: case 341: case 342: case 470: case 58: case 473: case 12: case 345:
    case 136: case 475: case 10: case 137: case 472: case 200:
    case 15: case 16: case 34: case 138: case 221: case 282: case 364: case 467: case 468: case 524: case 277: case 292: {
        int at = n == 466 || n == 470 || n == 473 || n == 475 || n == 472 || n == 467 || n == 468 || n == 524;
        int64_t dirfd = at ? a[0] : AT_FDCWD;
        const char *path = (const char *)a[at];
        if (!path) return 0;
        if (at && dyld_cache_probe(dirfd, path)) { *err = D_ENOENT; return 1; }
        int follow = !(n == 340 || n == 342 || n == 58 || n == 473 || (n == 470 && (a[3] & 0x20)) ||
                       n == 10 || n == 137 || n == 472 || n == 364 || (n == 221 && (a[4] & 1)) || (n == 524 && (a[5] & 1)) ||
                       (n == 467 && (a[3] & 0x20)) || (n == 468 && (a[4] & 0x20)));
        if (!resolve(dirfd, path, follow, &r)) {
            if (n == 12) set_vcwd(NULL);                   // chdir out of the mounts
            if (r.redirected || (vcwd[0] && path[0] != '/') || (n == 12 && path[0] != '/')) {
                snprintf(buf, bufn, "%s", r.path);
                a[at] = (int64_t)buf;
                if (at) a[0] = AT_FDCWD;
            }
            return 0;
        }
        switch (n) {
        case 277: return 0;
        case 292:
        case 136: case 475:                                // mkdir: EEXIST before EROFS, as XNU does
            if (!r.err) { *err = D_EEXIST; return 1; }
            if (r.root && r.err == D_ENOENT) {             // write-through: the folder on NTFS
                ntfs_mkdirs(r.path, 0);
                snprintf(buf, bufn, "%s", r.path); a[at] = (int64_t)buf; if (at) a[0] = AT_FDCWD;
                return 0;
            }
            *err = D_EROFS;
            return 1;
        case 200:                                          // truncate: copied up, then on NTFS
            if (r.root && !r.err && (r.st.mode & S_IFMT) == S_IFREG) {
                int e = copy_up(r.path);
                if (e) { *err = e; return 1; }
                snprintf(buf, bufn, "%s", r.path); a[at] = (int64_t)buf;
                return 0;
            }
            *err = r.err ? r.err : D_EROFS;
            return 1;
        case 10: case 137: case 472:                       // unlink, rmdir: only the upper layer's
            *err = r.err ? r.err : r.root ? D_EPERM : D_EROFS;
            return 1;
        }
        if (r.err) { *err = r.err; return 1; }
        switch (n) {
        case 33: case 466:                                 // access: W_OK is EROFS
            if ((n == 33 ? a[1] : a[2]) & 2) *err = D_EROFS;
            return 1;
        case 338: case 340: case 470: {
            d_stat64 *st = (d_stat64 *)(n == 470 ? a[2] : a[1]);
            to_stat(&r.st, st);
            uint32_t fv = firm_volume(dirfd, path);
            if (fv) { st->st_dev = (int32_t)(fv == DATA_DEV ? vfs_group_dev() : fv); st->st_ino = 2; }  // the Data or Preboot volume's root, as APFS
            return 1;
        }
        case 341: case 342:                                // stat64_extended(path, buf, xsec, xsec_size)
            if (a[3]) *(uint64_t *)a[3] = 0;
            to_stat(&r.st, (d_stat64 *)a[1]);
            return 1;
        case 58: case 473: {                               // readlink(path, buf, n)
            if ((r.st.mode & S_IFMT) != S_IFLNK) { *err = D_EINVAL; return 1; }
            uint64_t args[2] = { (uint64_t)r.mid, r.st.ino }, o[4];
            uint8_t *out = NULL; uint32_t outlen = 0;
            int64_t ret = server_call(blk(), OP_VFS_READLINK, args, 2, NULL, 0, o, &out, &outlen);
            if (ret) { free(out); *err = (int)ret; return 1; }
            uint64_t cap = (uint64_t)(n == 58 ? a[2] : a[3]);
            uint64_t len = outlen < cap ? outlen : cap;
            memcpy((void *)(n == 58 ? a[1] : a[2]), out, len);
            free(out);
            *val = (int64_t)len;
            return 1;
        }
        case 12: {                                         // chdir into a mount
            if ((r.st.mode & S_IFMT) != S_IFDIR) { *err = D_ENOTDIR; return 1; }
            char point[LD_PATH], wp[LD_PATH];
            if (!mount_point(r.mid, point, sizeof point)) { bsd_win_path(point, wp, sizeof wp); SetCurrentDirectoryA(wp); }
            set_vcwd(r.path);
            return 1;
        }
        case 345: {                                        // statfs64
            char point[LD_PATH] = "?";
            mount_point(r.mid, point, sizeof point);
            uint32_t fv = firm_volume(dirfd, path);
            if (fv == DATA_DEV) vfs_fill_data_statfs((uint8_t *)a[1]);
            else if (fv) fill_preboot_statfs((uint8_t *)a[1]);
            else if (!strcmp(point, "/")) fill_root_statfs((uint8_t *)a[1]);
            else fill_mount_statfs((uint8_t *)a[1], point, r.mid);
            return 1;
        }
        }
        return 1;
    }
    }
    return 0;
}
