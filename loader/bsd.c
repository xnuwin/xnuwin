// BSD file and process syscalls for Apple's libSystem.
//
//   - a Darwin fd table over Windows handles (0/1/2 = the console or whatever
//     stdio is redirected to)
//   - paths: "/..." lives under the xnuwin root, "/dev/null" is NUL,
//     "/dev/tty" the console, relative paths follow the current directory,
//     and a Windows path ("C:\...") is used as is
//   - Darwin struct stat64, open flags, errno values, ioctl/fcntl subsets
//   - identity, limits, sysctl basics, entropy
//
// Grows syscall by syscall, driven by XNUWIN_STRACE.

#include "bsd.h"
#include "mem.h"
#include <bcrypt.h>
#include <tlhelp32.h>
#include <psapi.h>

static void exec_wait_and_exit(HANDLE child) __attribute__((noreturn));   // execve's end (see "after execve")

// ---- files and paths ------------------------------------------------------------
// "C:\a\..\b" -> L"\\?\C:\b": normalized, absolute, no MAX_PATH limit
static WCHAR *long_path(const char *path) {
    int n = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    WCHAR *w = malloc((size_t)n * sizeof(WCHAR));
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, n);
    for (WCHAR *p = w; *p; p++) if (*p == L'/') *p = L'\\';
    DWORD m = GetFullPathNameW(w, 0, NULL, NULL);
    WCHAR *full = malloc((m + 8) * sizeof(WCHAR));
    wcscpy(full, L"\\\\?\\");
    GetFullPathNameW(w, m, full + 4, NULL);
    free(w);
    if (!wcsncmp(full + 4, L"\\\\", 2)) {                  // UNC: \\server\share -> \\?\UNC\server\share
        WCHAR *u = malloc((m + 16) * sizeof(WCHAR));
        wcscpy(u, L"\\\\?\\UNC");
        wcscat(u, full + 5);
        free(full);
        return u;
    }
    return full;
}

static HANDLE ld_open_file(const char *path) {
    WCHAR *w = long_path(path);
    HANDLE h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(w);
    return h;
}

static int ld_path_exists(const char *path) {
    WCHAR *w = long_path(path);
    DWORD a = GetFileAttributesW(w);
    free(w);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// ---- Darwin constants ------------------------------------------------------------
#define O_ACCMODE 3
#define O_NONBLOCK 0x4
#define O_APPEND 0x8
#define O_CREAT 0x200
#define O_TRUNC 0x400
#define O_EXCL 0x800
#define O_DIRECTORY 0x100000
#define O_SYMLINK 0x200000
#define O_CLOEXEC 0x1000000
#define AT_FDCWD (-2)

#define S_IFCHR 0020000
#define S_IFDIR 0040000
#define S_IFREG 0100000
#define S_IFIFO 0010000

// the process's identity: the Windows user is uid 501 (gid 20, staff); launchd-lite's daemons run as
// root (XNUWIN_UID=0, inherited by their children). Files appear to belong to it.
static int proc_uid_v = -1;            // setuid/seteuid change it (a daemon dropping to a user)
static int proc_ruid_v = -1;           // the real uid, when setreuid/setuid made it differ (-1: the same)
static uint32_t proc_uid(void) { if (proc_uid_v < 0) { char v[16]; proc_uid_v = GetEnvironmentVariableA("XNUWIN_UID", v, sizeof v) ? atoi(v) : 501; } return (uint32_t)proc_uid_v; }
#define UID proc_uid()

// the process's audit user and session (getaudit_addr, the audit tokens): XNUWIN_AUDIT "auid:asid", which children
// inherit; without it AU_DEFAUDITID and 100000 (see setaudit_addr below). launchd and its daemons: session 0
static int audit_loaded;
static uint32_t audit_auid_v = 0xffffffffu, audit_asid_v = 100000;
static void audit_load(void) {
    if (audit_loaded) return;
    audit_loaded = 1;
    char v[32]; unsigned u, s;
    if (GetEnvironmentVariableA("XNUWIN_AUDIT", v, sizeof v) && sscanf(v, "%u:%u", &u, &s) == 2) { audit_auid_v = u; audit_asid_v = s; }
}
static uint32_t audit_auid(void) { audit_load(); return audit_auid_v; }
static uint32_t audit_asid(void) { audit_load(); return audit_asid_v; }
void bsd_audit_set(uint32_t auid, uint32_t asid) {         // and for the children
    audit_loaded = 1; audit_auid_v = auid; audit_asid_v = asid;
    char v[32]; snprintf(v, sizeof v, "%u:%u", auid, asid);
    SetEnvironmentVariableA("XNUWIN_AUDIT", v);
}
// A session's flags. Every session here is the Windows user's desktop: AU_SESSION_FLAG_HAS_GRAPHIC_ACCESS |
// HAS_TTY | HAS_CONSOLE_ACCESS | HAS_AUTHENTICATED. IS_INITIAL (SessionGetInfo's sessionIsRoot) is the system's
// own session alone, one no user logged in to, as on a Mac: iconservicesagent, told it ran in the root session,
// refused every user's program, and Finder asked again without end (four processors busy, blank icons)
static uint64_t audit_flags(uint32_t auid) {
    return (auid == 0xffffffffu || auid == 0 ? 0x1 : 0) | 0x10 | 0x20 | 0x2000 | 0x4000;
}
// setaudit_addr / setauid: xnuwin-server keeps it for the audit tokens, and makes the session (asid -1: a new one)
static void audit_change(uint32_t auid, uint32_t asid) {
    uint64_t a[3] = { 0, auid, asid }, o[4] = { 0 };
    if (server_call(blk(), OP_AUDIT, a, 3, NULL, 0, o, NULL, NULL)) return;
    bsd_audit_set(auid, (uint32_t)o[0]);
}
#define SHM_MAX (1u << 20)             // a shared memory object's section (shm_open): 1 MB
static int shm_name(const char *name, char *sec, size_t n) {   // its Windows name; 0 for an empty one
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    int k = snprintf(sec, n, "Local\\xnuwin-shm-%lu-", session);
    for (const char *c = name; *c && k < (int)n - 1; c++) sec[k++] = *c == '\\' ? '_' : *c;
    sec[k] = 0;
    return *name != 0;
}
static swapblk *blk(void);
static void shm_keep(const char *sec, int keep) {   // xnuwin-server holds it from here on, or lets it go
    uint64_t a[1] = { (uint64_t)keep }, o[4];
    server_call(blk(), OP_SHM_KEEP, a, 1, sec, (uint32_t)strlen(sec) + 1, o, NULL, NULL);
}
#define GID (UID ? 20u : 0u)

// ---- fd table ------------------------------------------------------------------------
// (bsd.h: MAX_FDS)
static fdent fds[MAX_FDS];
static SRWLOCK fd_lock = SRWLOCK_INIT;
static char root[LD_PATH];

static int kind_of(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE) return FD_FREE;
    switch (GetFileType(h)) {
    case FILE_TYPE_CHAR: { DWORD m; return GetConsoleMode(h, &m) ? FD_CONSOLE : FD_NULL; }
    case FILE_TYPE_PIPE: return FD_PIPE;
    case FILE_TYPE_DISK: return FD_FILE;
    default: return FD_FILE;
    }
}

static void tty_init(void);

void bsd_init(const char *root_dir) {
    if (!GetFullPathNameA(root_dir, sizeof root, root, NULL)) snprintf(root, sizeof root, "%s", root_dir);
    size_t rl = strlen(root);
    while (rl > 3 && (root[rl - 1] == '\\' || root[rl - 1] == '/')) root[--rl] = 0;
    DWORD std[3] = { STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE };
    for (int i = 0; i < 3; i++) {
        HANDLE h = GetStdHandle(std[i]);
        fds[i].kind = kind_of(h);
        fds[i].h = h;
        fds[i].flags = i == 0 ? 0 : 1;
        if (fds[i].kind == FD_CONSOLE && i > 0) {            // let ANSI/VT sequences through
            DWORD m;
            if (GetConsoleMode(h, &m)) SetConsoleMode(h, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
    tty_init();
    vfs_init();
}

static fdent *fd_get(int64_t fd) {
    fd = (int32_t)fd;                  // an int: a caller may leave anything in the register's upper half (Rust's close did, and its pipes never ended)
    if (fd < 0 || fd >= MAX_FDS || fds[fd].kind == FD_FREE) return NULL;
    return &fds[fd];
}
// *at() calls: a relative path is relative to the directory fd (AT_FDCWD: the cwd).
// Returns the path to use, or NULL (EBADF) when fd is not an open file.
static const char *at_path(int64_t fd, const char *path, char *buf, size_t n) {
    if (!path || path[0] == '/' || (int32_t)fd == AT_FDCWD) return path;
    fdent *e = fd_get((int32_t)fd);
    if (!e || !e->mac_path) return NULL;
    snprintf(buf, n, "%s/%s", e->mac_path, path);
    return buf;
}
static int fd_alloc(int from) {
    for (int i = from; i < MAX_FDS; i++) if (fds[i].kind == FD_FREE) return i;
    return -1;
}
// a free fd, taken (kind FD_NULL, no handle) before the lock is let go: another thread opening
// at the same time gets a different one. The caller fills it in, or gives it back with fd_unreserve.
static int fd_reserve(int from) {
    AcquireSRWLockExclusive(&fd_lock);
    int fd = fd_alloc(from);
    if (fd >= 0) { memset(&fds[fd], 0, sizeof fds[fd]); fds[fd].kind = FD_NULL; }
    ReleaseSRWLockExclusive(&fd_lock);
    return fd;
}
static void fd_unreserve(fdent *e) { free(e->mac_path); memset(e, 0, sizeof *e); }
fdent *bsd_fd(int64_t fd) { return fd_get(fd); }
static void fd_close(fdent *e);
int bsd_fd_new(int kind, HANDLE h, int flags) {
    int fd = fd_reserve(0);
    if (fd >= 0) { fds[fd].kind = kind; fds[fd].h = h; fds[fd].flags = flags; }
    return fd;
}
static void fd_set_path(fdent *e);
// An fd another process handed over (a fileport, SCM_RIGHTS), with what bsd_fd_give gave: its position and macOS path.
// Without the path an openat, fchdir or F_GETPATH on it went to the wrong place (log(1): "archive is corrupt")
uint32_t bsd_fd_give(const fdent *e, uint8_t *buf, uint32_t n) {
    uint64_t pos = e->kind == FD_VFS ? vfs_pos(e->vn) : e->dir_pos;
    if (e->kind != FD_FILE && e->kind != FD_DIR && e->kind != FD_VFS) return 0;
    if (!e->mac_path || strlen(e->mac_path) + 9 > n) return 0;
    memcpy(buf, &pos, 8);
    strcpy((char *)buf + 8, e->mac_path);
    return (uint32_t)strlen(e->mac_path) + 9;
}
int bsd_fd_take(int kind, HANDLE h, int flags, const uint8_t *got, uint32_t n) {
    if (kind == FD_VFS && n < 10) return -1;
    int fd = bsd_fd_new(kind == FD_VFS ? FD_NULL : kind, h, flags);
    if (fd < 0 || n < 10 || got[n - 1]) return fd;
    fdent *e = &fds[fd];
    uint64_t pos;
    memcpy(&pos, got, 8);
    e->mac_path = _strdup((const char *)got + 8);
    if (kind != FD_VFS) { e->dir_pos = kind == FD_DIR ? pos : 0; fd_set_path(e); return fd; }
    if (!(e->vn = vfs_adopt(h, e->mac_path))) { e->h = NULL; bsd_fd_free(fd); return -1; }
    e->h = vfs_handle(e->vn); vfs_seek(e->vn, pos); e->dir_pos = pos;
    e->kind = FD_VFS;
    return fd;
}
void bsd_exiting(void) {                                   // the terminals this process has open, as their master hears of it
    for (int i = 0; i < MAX_FDS; i++) if (fds[i].kind == FD_PTS && fds[i].h) fd_close(&fds[i]);
}
void bsd_fd_free(int fd) { fdent *e = fd_get(fd); if (e) fd_close(e); }
const char *bsd_fd_mac_path(int64_t fd) { fdent *e = fd_get(fd); return e ? e->mac_path : NULL; }
int bsd_fd_install(vnode *vn, HANDLE h, const char *mac_path, int flags) {
    AcquireSRWLockExclusive(&fd_lock);
    int fd = fd_alloc(0);
    if (fd >= 0) fds[fd] = (fdent){ FD_VFS, h, flags, (flags & 0x1000000) != 0, NULL, _strdup(mac_path), 0, vn };
    ReleaseSRWLockExclusive(&fd_lock);
    return fd;
}
// dst becomes another fd for src's open file
static uint64_t ofd_of(fdent *e);
static void fd_copy(fdent *dst, const fdent *src) {
    ofd_of((fdent *)src);                                  // a dup shares the description's locks: one id for both
    *dst = *src;
    if (src->kind == FD_VFS) vfs_retain(src->vn);          // the section handle belongs to the vnode
    else {
        extern void bsd_kq_retain(struct kqueue_s *);
        if (src->kind == FD_KQUEUE) bsd_kq_retain(src->kq);   // one queue for both
        if (src->kind == FD_FSESTREAM) fse_retain(src->priv);   // one stream for both
        else dst->priv = NULL;                             // (a dup'd NECP fd starts with no clients)
        dst->vgen = 0;                                     // a watch is on one fd: a dup's close doesn't end it
        DuplicateHandle(GetCurrentProcess(), src->h, GetCurrentProcess(), &dst->h, 0, FALSE, DUPLICATE_SAME_ACCESS);
    }
    dst->path = src->path ? _strdup(src->path) : NULL;
    dst->mac_path = src->mac_path ? _strdup(src->mac_path) : NULL;
}

// ---- paths ---------------------------------------------------------------------------------
// macOS path -> Windows path. Returns 0 for special files handled by the caller.
// A relative macOS path made absolute against the current directory (when that
// is inside the root; otherwise it stays relative). fds keep absolute paths, so
// fchdir and *at() calls do not depend on where the process is later.
static const char *mac_abs(const char *p, char *out, size_t n) {
    if (!p || p[0] == '/') return p;
    const char *vc = vfs_cwd();                        // inside a mounted file system
    if (vc) {
        if (!strcmp(p, ".")) snprintf(out, n, "%s", vc);
        else snprintf(out, n, "%s/%s", vc, p);
        return out;
    }
    char cwd[LD_PATH];
    DWORD k = GetCurrentDirectoryA(sizeof cwd, cwd);
    size_t rl = strlen(root);
    if (!k || k >= sizeof cwd || _strnicmp(cwd, root, rl) || (cwd[rl] && cwd[rl] != '\\')) return p;
    const char *rest = cwd + rl;                       // "" or "\a\b"
    if (!strcmp(p, ".")) snprintf(out, n, "%s", *rest ? rest : "/");
    else snprintf(out, n, "%s/%s", rest, p);
    for (char *c = out; *c; c++) if (*c == '\\') *c = '/';
    return out;
}

// ---- xnuwin's own links midway in a path ---------------------------------------------------------
// A root made without Windows symlinks (no Developer Mode: setup/xnuwin-setup.c) holds macOS's symlinks as
// xnuwin's own links, "<path>.xnuwin-link" files holding the target (symlinks, below). Windows follows a Windows
// symlink anywhere in a path by itself, but not these: a path through one (/etc/hosts, /etc being a link to
// private/etc) is rewritten here, before Windows sees it, only when the path's folder isn't there as it stands. The last component is left alone (lstat, unlink and
// readlink work on the link itself; stat and open follow it themselves).
// (Every root has such links, not only one marked so: ln -s makes them. The mark says there are no Windows symlinks.)
static int mid_links_on = -1;
// Folders found missing on NTFS with no link of ours there (most of the system volume's: they are only in its
// archive): nothing below one is on NTFS either, so a path under it needs no more lookups. Kept for a second, and
// forgotten when this process makes a folder, a link or a rename (another process's new link is seen within a second).
#define NOLINK_N 512
#define NOLINK_MS 1000
static struct { uint64_t h; uint32_t len; ULONGLONG at; } nolink[NOLINK_N];
static SRWLOCK nolink_lk = SRWLOCK_INIT;
static uint64_t nolink_hash(const char *p, size_t len) {
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < len; i++) h = (h ^ (uint8_t)p[i]) * 1099511628211ull;
    return h;
}
static int nolink_has(const char *p, size_t len) {
    uint64_t h = nolink_hash(p, len);
    AcquireSRWLockShared(&nolink_lk);
    int hit = nolink[h % NOLINK_N].h == h && nolink[h % NOLINK_N].len == len && GetTickCount64() - nolink[h % NOLINK_N].at < NOLINK_MS;
    ReleaseSRWLockShared(&nolink_lk);
    return hit;
}
static void nolink_add(const char *p, size_t len) {
    uint64_t h = nolink_hash(p, len);
    AcquireSRWLockExclusive(&nolink_lk);
    nolink[h % NOLINK_N].h = h; nolink[h % NOLINK_N].len = (uint32_t)len; nolink[h % NOLINK_N].at = GetTickCount64();
    ReleaseSRWLockExclusive(&nolink_lk);
}
static void nolink_forget(void) {
    AcquireSRWLockExclusive(&nolink_lk);
    memset(nolink, 0, sizeof nolink);
    ReleaseSRWLockExclusive(&nolink_lk);
}
static int nolink_under(const char *p, size_t upto) {     // some folder of p[0..upto) is a known missing one
    for (size_t i = 1; i <= upto; i++)
        if ((p[i] == '/' || i == upto) && nolink_has(p, i)) return 1;
    return 0;
}
static DWORD win_attr(const char *wp) { WCHAR *w = long_path(wp); DWORD a = GetFileAttributesW(w); free(w); return a; }
static void win_of(const char *mac, size_t len, char *out, size_t n) {    // <root>\<mac[0..len)>, backslashes
    snprintf(out, n, "%s%.*s", root, (int)len, mac);
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
}
static int sidecar_read(const char *wp_link, char *t, size_t n) {          // the target in <path>.xnuwin-link
    HANDLE h = ld_open_file(wp_link);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD got = 0;
    ReadFile(h, t, (DWORD)n - 1, &got, NULL);
    CloseHandle(h);
    while (got && (t[got - 1] == '\n' || t[got - 1] == '\r')) got--;
    t[got] = 0;
    return got ? 0 : -1;
}
static void mac_normalize(char *p) {                     // "/a/./b/../c//d" -> "/a/c/d"
    char out[LD_PATH]; size_t o = 0;
    const char *s = p;
    while (*s) {
        while (*s == '/') s++;
        if (!*s) break;
        const char *e = strchr(s, '/'); size_t l = e ? (size_t)(e - s) : strlen(s);
        if (l == 1 && s[0] == '.') { s += l; continue; }
        if (l == 2 && s[0] == '.' && s[1] == '.') {        // back to the slash before the last name
            while (o && out[o - 1] != '/') o--;
            if (o) o--;
            s += l; continue;
        }
        if (o + l + 2 >= sizeof out) break;
        out[o++] = '/'; memcpy(out + o, s, l); o += l; s += l;
    }
    out[o] = 0;
    snprintf(p, LD_PATH, "%s", o ? out : "/");
}
static int shim_links_root(void) {      // this root holds macOS's symlinks as xnuwin's own links (setup marks it so)
    if (mid_links_on < 0) { char e[LD_PATH]; win_of("/.xnuwin/shim-links", 19, e, sizeof e); mid_links_on = win_attr(e) != INVALID_FILE_ATTRIBUTES; }
    return mid_links_on;
}
static const char *mid_links(const char *p, char *out, size_t n) {
    if (p[0] != '/') return p;
    char cur[LD_PATH], wp[LD_PATH + 16], t[1024];
    snprintf(cur, sizeof cur, "%s", p);
    int changed = 0;
    for (int hop = 0; hop < 16; hop++) {
        const char *last = strrchr(cur, '/');
        if (last == cur) break;                            // "/x": nothing on the way
        if (nolink_under(cur, (size_t)(last - cur))) break;   // a folder on the way is known missing, with no link
        win_of(cur, (size_t)(last - cur), wp, LD_PATH);
        if (win_attr(wp) != INVALID_FILE_ATTRIBUTES) break;   // its folder is there: nothing to follow
        int followed = 0;
        for (const char *s = strchr(cur + 1, '/'); s && s <= last; s = strchr(s + 1, '/')) {
            win_of(cur, (size_t)(s - cur), wp, LD_PATH);
            if (win_attr(wp) != INVALID_FILE_ATTRIBUTES) continue;
            strcat(wp, ".xnuwin-link");
            if (sidecar_read(wp, t, sizeof t)) {           // the first missing one is no link: simply missing
                nolink_add(cur, (size_t)(s - cur));
                break;
            }
            char next[LD_PATH];
            if (t[0] == '/') snprintf(next, sizeof next, "%s%s", t, s);
            else {
                const char *dir = s - 1;                    // the link's folder: up to the slash before its name
                while (dir > cur && *dir != '/') dir--;
                snprintf(next, sizeof next, "%.*s/%s%s", (int)(dir - cur), cur, t, s);
            }
            mac_normalize(next);
            snprintf(cur, sizeof cur, "%s", next);
            changed = followed = 1;
            break;
        }
        if (!followed) break;
    }
    if (!changed) return p;
    snprintf(out, n, "%s", cur);
    return out;
}
int bsd_shim_links_root(void) { return shim_links_root(); }
const char *bsd_mid_links(const char *p, char *out, size_t n) { return mid_links(p, out, n); }
// vfs.c: the target of xnuwin's own link at a macOS path (nothing real there), NUL-terminated (0), or -1
int bsd_shim_link(const char *mac, char *out, size_t n) {
    char wp[LD_PATH + 16], m[LD_PATH];
    const char *q = mid_links(mac, m, sizeof m);
    if (q[0] != '/') return -1;
    const char *sl = strrchr(q, '/');
    if (sl > q && nolink_under(q, (size_t)(sl - q))) return -1;   // its folder isn't on NTFS: no link file there
    win_of(q, strlen(q), wp, LD_PATH);
    if (win_attr(wp) != INVALID_FILE_ATTRIBUTES) return -1;
    strcat(wp, ".xnuwin-link");
    return sidecar_read(wp, out, n);
}

// /dev is an empty folder in the root (and fd in it), made when first asked for: open, stat and cd work on it as on any.
// What is in it is added to its listing (dev_entry).
static void dev_folder(void) {
    static volatile LONG made;
    char d[LD_PATH + 16];
    if (InterlockedExchange(&made, 1)) return;
    snprintf(d, sizeof d, "%s\\dev", root); CreateDirectoryA(d, NULL);
    strcat(d, "\\fd"); CreateDirectoryA(d, NULL);
}
static void win_path(const char *p, char *out, size_t n) {
    char m[LD_PATH];
    if (p[0] == '/' && bsd_data_path(p)) {                 // /System/Volumes/Data/x: /x (and the volume itself: the root)
        p += 20;
        if (!*p) { snprintf(out, n, "%s", root); return; }
    } else if (!strncmp(p, "/.fseventsd", 11) && (!p[11] || p[11] == '/')) {
        // The Data volume's own (no firmlink leads to it): / has none. fseventsd finds one on another device than /'s, and
        // starts no log for / at all: nobody heard of a change, and FSEventStreamStart waited 10 s and failed. Without it,
        // it keeps /'s in /private/var/db/fseventsd, as on a Mac.
        snprintf(out, n, "%s\\.not-in-root%s", root, p);
        for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
        return;
    }
    if (!strncmp(p, "/dev", 4) && (!p[4] || !strcmp(p + 4, "/") || !strcmp(p + 4, "/fd"))) dev_folder();
    if (p[0] == '/') p = mid_links(p, m, sizeof m);
    if (p[0] == '/') snprintf(out, n, "%s%s", root, p);
    else snprintf(out, n, "%s", p);                       // relative, or already a Windows path
    for (char *c = out; *c; c++) if (*c == '/') *c = '\\';
}

const char *bsd_mac_abs(const char *p, char *out, size_t n) { return mac_abs(p, out, n); }
void bsd_win_path(const char *mac, char *out, size_t n) { win_path(mac, out, n); }
const char *bsd_root(void) { return root; }

// ---- code signatures: a process's entitlements (csops, below) ----------------------------------
// The program's file: its NTFS copy under the root (an overlay's copy is at the path with the symlinks followed),
// else the system volume's. Reads [off, off+len) into a new buffer.
typedef struct { HANDLE h; const uint8_t *map; uint64_t size; } csfile;
static uint8_t *cs_read(csfile *f, uint64_t off, uint64_t len) {
    if (off > f->size || len > f->size - off || len > (64u << 20)) return NULL;
    uint8_t *b = malloc(len ? len : 1);
    if (!b) return NULL;
    if (f->map) { memcpy(b, f->map + off, len); return b; }
    OVERLAPPED o = { 0 }; o.Offset = (DWORD)off; o.OffsetHigh = (DWORD)(off >> 32);
    DWORD got = 0;
    if (!ReadFile(f->h, b, (DWORD)len, &got, &o) || got != len) { free(b); return NULL; }
    return b;
}
static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

// pid's program's embedded code signature (the superblob), malloc'd; NULL if it has none.
static uint8_t *cs_superblob(uint32_t pid, uint32_t *len) {
    uint64_t pa[1] = { pid }, po[4] = { 0 };
    uint8_t *path = NULL; uint32_t pathlen = 0;
    if (server_call(blk(), OP_PROC_INFO, pa, 1, NULL, 0, po, &path, &pathlen) || !path) { free(path); return NULL; }
    char mac[LD_PATH], win[LD_PATH], rp[LD_PATH];
    snprintf(mac, sizeof mac, "%.*s", (int)pathlen, (const char *)path);
    free(path);
    if (mac[0] != '/') return NULL;
    extern const char *vfs_realpath(const char *, char *, size_t);
    extern const uint8_t *vfs_slurp(const char *, uint64_t *);
    csfile f = { INVALID_HANDLE_VALUE, NULL, 0 };
    win_path(vfs_realpath(mac, rp, sizeof rp) ? rp : mac, win, sizeof win);
    f.h = CreateFileA(win, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f.h != INVALID_HANDLE_VALUE) { LARGE_INTEGER s; GetFileSizeEx(f.h, &s); f.size = (uint64_t)s.QuadPart; }
    else if (!(f.map = vfs_slurp(mac, &f.size))) return NULL;
    uint64_t hn = f.size < 4096 ? f.size : 4096, base = 0;
    uint8_t *out = NULL, *hd = hn >= 32 ? cs_read(&f, 0, hn) : NULL, *lcs = NULL, *sb = NULL;
    if (!hd) goto done;
    if (be32(hd) == 0xcafebabe || be32(hd) == 0xcafebabf) {       // universal: the x86_64 slice (CPU_TYPE_X86_64)
        int fat64 = be32(hd) == 0xcafebabf;
        uint32_t n = be32(hd + 4), es = fat64 ? 32 : 20;
        for (uint32_t i = 0; i < n && 8 + (i + 1) * es <= hn; i++) {
            const uint8_t *e = hd + 8 + i * es;
            if (be32(e) != 0x01000007) continue;
            base = fat64 ? (uint64_t)be32(e + 8) << 32 | be32(e + 12) : be32(e + 8);
        }
        if (!base) goto done;
        free(hd);
        if (!(hd = cs_read(&f, base, 32))) goto done;
    }
    if (*(const uint32_t *)hd != 0xfeedfacf) goto done;           // MH_MAGIC_64
    uint32_t ncmds = *(const uint32_t *)(hd + 16), sizeofcmds = *(const uint32_t *)(hd + 20);
    if (!(lcs = cs_read(&f, base + 32, sizeofcmds))) goto done;
    uint32_t cs_off = 0, cs_size = 0;
    for (uint32_t i = 0, o = 0; i < ncmds && o + 8 <= sizeofcmds; i++) {
        uint32_t cmd = *(const uint32_t *)(lcs + o), sz = *(const uint32_t *)(lcs + o + 4);
        if (cmd == 0x1d && o + 16 <= sizeofcmds) { cs_off = *(const uint32_t *)(lcs + o + 8); cs_size = *(const uint32_t *)(lcs + o + 12); }   // LC_CODE_SIGNATURE
        if (sz < 8) break;
        o += sz;
    }
    if (!cs_size || !(sb = cs_read(&f, base + cs_off, cs_size)) || cs_size < 12 || be32(sb) != 0xfade0cc0) goto done;   // CSMAGIC_EMBEDDED_SIGNATURE
    uint32_t l = be32(sb + 4);
    if (l >= 12 && l <= cs_size) { out = sb; sb = NULL; *len = l; }
done:
    free(hd); free(lcs); free(sb);
    if (f.h != INVALID_HANDLE_VALUE) CloseHandle(f.h);
    return out;
}

// The blob in slot `slot` of a superblob, or NULL; its length in *len.
static const uint8_t *cs_slot(const uint8_t *sb, uint32_t sblen, uint32_t slot, uint32_t *len) {
    uint32_t count = be32(sb + 8);
    for (uint32_t i = 0; i < count && 12 + (i + 1) * 8 <= sblen; i++) {
        uint32_t type = be32(sb + 12 + i * 8), off = be32(sb + 16 + i * 8);
        if (type != slot || off > sblen - 8) continue;
        uint32_t l = be32(sb + off + 4);
        if (l < 8 || l > sblen - off) return NULL;
        *len = l;
        return sb + off;
    }
    return NULL;
}

// The blob in slot `slot` (5 XML entitlements, 7 DER) of pid's program's code signature, malloc'd; NULL if none.
static uint8_t *cs_entitlements(uint32_t pid, uint32_t slot, uint32_t *len) {
    uint32_t sl = 0, bl = 0;
    uint8_t *sb = cs_superblob(pid, &sl), *out = NULL;
    const uint8_t *b = sb ? cs_slot(sb, sl, slot, &bl) : NULL;
    if (b && (out = malloc(bl))) { memcpy(out, b, bl); *len = bl; }
    free(sb);
    return out;
}

// What XNU knows of a signed program, from its code signature: the code directory it ranks best (the main one or an
// alternate, by hash type: SHA-384 over SHA-256 over truncated SHA-256 over SHA-1), its cdhash (that directory's hash,
// cut to 20 bytes), identifier, team, and flags. Nothing is verified: a page that doesn't match its hash isn't caught.
typedef struct { uint32_t flags; uint8_t cdhash[20]; char ident[256], team[64]; } csinfo;
static int cs_info(uint32_t pid, csinfo *ci, uint8_t **blob, uint32_t *bloblen) {
    uint32_t sl = 0;
    uint8_t *sb = cs_superblob(pid, &sl);
    if (!sb) return 0;
    static const uint8_t rank[5] = { 0, 1, 3, 2, 4 };      // by CS_HASHTYPE_ (1 SHA-1, 2 SHA-256, 3 truncated, 4 SHA-384)
    const uint8_t *cd = NULL; uint32_t cdl = 0;
    static const uint32_t slots[] = { 0, 0x1000, 0x1001, 0x1002, 0x1003, 0x1004 };
    for (int i = 0; i < 6; i++) {
        uint32_t l = 0;
        const uint8_t *c = cs_slot(sb, sl, slots[i], &l);
        if (!c || l < 44 || be32(c) != 0xfade0c02 || c[37] < 1 || c[37] > 4) continue;   // CSMAGIC_CODEDIRECTORY
        if (!cd || rank[c[37]] > rank[cd[37]]) { cd = c; cdl = l; }
    }
    if (!cd) { free(sb); return 0; }
    memset(ci, 0, sizeof *ci);
    uint32_t version = be32(cd + 8), cdflags = be32(cd + 12), ident = be32(cd + 20);
    // CS_VALID, CS_SIGNED, and the directory's own flags that XNU carries over: ad hoc, hard, kill, linker-signed
    ci->flags = 0x1 | 0x20000000 | (cdflags & (0x2 | 0x100 | 0x200 | 0x20000));
    if (cd[38]) ci->flags |= 0x4000000;                     // a platform binary: CS_PLATFORM_BINARY
    if (ident && ident < cdl) snprintf(ci->ident, sizeof ci->ident, "%.*s", (int)(cdl - ident), (const char *)cd + ident);
    uint32_t team = version >= 0x20200 && cdl >= 52 ? be32(cd + 48) : 0;
    if (team && team < cdl) snprintf(ci->team, sizeof ci->team, "%.*s", (int)(cdl - team), (const char *)cd + team);
    // BCryptHash (Windows 10): SHA-1, SHA-256 or SHA-384 of the directory
    extern NTSTATUS WINAPI BCryptHash(void *, unsigned char *, ULONG, unsigned char *, ULONG, unsigned char *, ULONG);
    static void *algs[5];
    static const wchar_t *names[5] = { NULL, L"SHA1", L"SHA256", L"SHA256", L"SHA384" };
    if (!algs[cd[37]]) {
        extern NTSTATUS WINAPI BCryptOpenAlgorithmProvider(void **, const wchar_t *, const wchar_t *, ULONG);
        void *a = NULL;
        if (!BCryptOpenAlgorithmProvider(&a, names[cd[37]], NULL, 0)) algs[cd[37]] = a;
    }
    uint8_t h[48];
    if (algs[cd[37]] && !BCryptHash(algs[cd[37]], NULL, 0, (unsigned char *)cd, cdl, h, cd[37] == 1 ? 20 : cd[37] == 4 ? 48 : 32))
        memcpy(ci->cdhash, h, 20);
    if (blob) { *blob = sb; *bloblen = sl; } else free(sb);
    return 1;
}

// csops' answer for the blob-like ops (identity, team, the signature): a header of { 0, big-endian length } and the
// data, as XNU fakes it; too small a buffer gets the header alone and ERANGE.
static void cs_blob_out(void *u, uint64_t usize, const void *data, uint32_t n, int fake, int *err) {
    uint32_t total = n + (fake ? 8 : 0);
    if (usize < total) {
        if (usize >= 8) { memset(u, 0, 8); uint32_t be = _byteswap_ulong(total); memcpy((uint8_t *)u + 4, &be, 4); }
        *err = 34;                                          // ERANGE
        return;
    }
    if (fake) { memset(u, 0, 4); uint32_t be = _byteswap_ulong(total); memcpy((uint8_t *)u + 4, &be, 4); }
    memcpy((uint8_t *)u + (fake ? 8 : 0), data, n);
}

// SIP's configuration (csrctl, below): the root's /Library/Xnuwin/csr-active-config, a hex number; read once
static uint32_t csr_config(void) {
    static volatile LONG done;
    static uint32_t cfg;
    if (done) return cfg;
    char p[LD_PATH], b[32] = "";
    snprintf(p, sizeof p, "%s\\Library\\Xnuwin\\csr-active-config", root);
    HANDLE h = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD got = 0;
        if (ReadFile(h, b, sizeof b - 1, &got, NULL)) b[got] = 0;
        CloseHandle(h);
        cfg = (uint32_t)strtoul(b, NULL, 16);
    }
    done = 1;
    return cfg;
}

static WCHAR *wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    WCHAR *w = malloc((size_t)n * sizeof(WCHAR) + 16);
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

// long-path aware: \\?\ + full path
static WCHAR *wide_long(const char *wp) {
    WCHAR *w = wide(wp);
    DWORD m = GetFullPathNameW(w, 0, NULL, NULL);
    WCHAR *full = malloc((m + 8) * sizeof(WCHAR));
    wcscpy(full, L"\\\\?\\");
    GetFullPathNameW(w, m, full + 4, NULL);
    free(w);
    return full;
}

static int errno_from_win(DWORD e) {
    switch (e) {
    case ERROR_FILE_NOT_FOUND: case ERROR_PATH_NOT_FOUND: case ERROR_INVALID_NAME: case ERROR_BAD_NETPATH: return D_ENOENT;
    case ERROR_ACCESS_DENIED: case ERROR_SHARING_VIOLATION: return D_EACCES;
    case ERROR_FILE_EXISTS: case ERROR_ALREADY_EXISTS: return D_EEXIST;
    case ERROR_DIRECTORY: return D_ENOTDIR;
    case ERROR_DIR_NOT_EMPTY: return 66;               // ENOTEMPTY
    case ERROR_INVALID_HANDLE: return D_EBADF;
    case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY: return D_ENOMEM;
    case ERROR_FILENAME_EXCED_RANGE: return D_ENAMETOOLONG;
    default: return D_EINVAL;
    }
}

// /dev/fd/N, /dev/stdin, /dev/stdout, /dev/stderr: the fd they name, if it is open; else -1
static int dev_fd(const char *p) {
    int fd = -1;
    if (strncmp(p, "/dev/", 5)) return -1;
    if (!strcmp(p + 5, "stdin")) fd = 0;
    else if (!strcmp(p + 5, "stdout")) fd = 1;
    else if (!strcmp(p + 5, "stderr")) fd = 2;
    else if (!strncmp(p + 5, "fd/", 3) && p[8] >= '0' && p[8] <= '9') fd = atoi(p + 8);
    return fd >= 0 && fd_get(fd) ? fd : -1;
}
static int is_special(const char *p, int *kind) {
    if (strncmp(p, "/dev/", 5)) return 0;
    if (!strcmp(p, "/dev/null")) { *kind = FD_NULL; return 1; }
    if (!strcmp(p, "/dev/zero")) { *kind = FD_ZERO; return 1; }
    if (!strcmp(p, "/dev/random") || !strcmp(p, "/dev/urandom")) { *kind = FD_RANDOM; return 1; }
    if (!strcmp(p, "/dev/fsevents")) { *kind = FD_FSEVENTS; return 1; }   // the file-system event device (see ioctl)
    if (!strcmp(p, "/dev/tty") || !strcmp(p, "/dev/stdin") || !strcmp(p, "/dev/stdout") || !strcmp(p, "/dev/stderr") ||
        !strcmp(p, "/dev/console")) { *kind = FD_CONSOLE; return 1; }
    return 0;
}

// ---- stat ---------------------------------------------------------------------------------
static d_timespec ft_to_ts(FILETIME ft) {
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime);
    if (t < 116444736000000000ull) return (d_timespec){ 0, 0 };
    t -= 116444736000000000ull;
    return (d_timespec){ (int64_t)(t / 10000000), (int64_t)(t % 10000000) * 100 };
}

static int looks_executable(const char *wp) {
    // macOS binaries have no .exe: treat Mach-O / scripts as executable
    HANDLE h = ld_open_file(wp);
    if (h == INVALID_HANDLE_VALUE) return 0;
    unsigned char m[4] = { 0 }; DWORD got = 0;
    ReadFile(h, m, 4, &got, NULL);
    CloseHandle(h);
    uint32_t v = (uint32_t)m[0] | m[1] << 8 | m[2] << 16 | (uint32_t)m[3] << 24;
    return v == 0xFEEDFACF || v == 0xBEBAFECA || v == 0xBFBAFECA || (m[0] == '#' && m[1] == '!');
}

static int path_present(const char *wp);
// BSD file flags (chflags) on NTFS: kept in the stream "<file>:xnuwin.flags" (a u32). FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
// marks the files that have one, so stat reads the stream only for those. dirhelper's rootless_mkdir_nounlink sets
// SF_NOUNLINK on /var/folders/zz and its user folders, reopens them and fails unless the flag is there.
// The same stream holds the permissions a file was given (chmod, open's and mkdir's mode) when they aren't what stat
// would show without it (a folder 755; a program or script 755; any other file 644): its second u32, with bit 31 set.
#define FLAGS_MARK FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
#define MODE_SET 0x80000000u
#define MODE_FIFO 0x40000000u          // in the same u32: an empty file that stands for a FIFO (mkfifo)
typedef struct { uint32_t flags, mode; } ntfs_meta;
static WCHAR *meta_stream(const WCHAR *w) {
    size_t l = wcslen(w);
    WCHAR *s = malloc((l + 16) * sizeof *s);
    wcscpy(s, w); wcscat(s, L":xnuwin.flags");
    return s;
}
static ntfs_meta ntfs_meta_get(const char *wp) {
    WCHAR *w = wide_long(wp), *s = meta_stream(w);
    free(w);
    HANDLE h = CreateFileW(s, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    free(s);
    ntfs_meta m = { 0, 0 }; DWORD got = 0;
    if (h != INVALID_HANDLE_VALUE) { if (!ReadFile(h, &m, sizeof m, &got, NULL) || got < 4) m.flags = 0; if (got < 8) m.mode = 0; CloseHandle(h); }
    return m;
}
static int ntfs_meta_set(const char *wp, ntfs_meta m) {    // 0 or a Windows error
    WCHAR *w = wide_long(wp);
    DWORD a = GetFileAttributesW(w);
    if (a == INVALID_FILE_ATTRIBUTES) { DWORD e = GetLastError(); free(w); return (int)e; }
    WCHAR *s = meta_stream(w);
    DWORD e = 0;
    if (m.flags || m.mode) {
        HANDLE h = CreateFileW(s, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS, 0, NULL);
        DWORD put = 0;
        if (h == INVALID_HANDLE_VALUE) e = GetLastError();
        else {
            FILETIME keep = { 0xFFFFFFFF, 0xFFFFFFFF };    // the file's dates stay as they are
            SetFileTime(h, NULL, &keep, &keep);
            if (!WriteFile(h, &m, sizeof m, &put, NULL)) e = GetLastError();
            CloseHandle(h);
        }
        if (!e && !(a & FLAGS_MARK)) SetFileAttributesW(w, (a & ~(DWORD)FILE_ATTRIBUTE_NORMAL) | FLAGS_MARK);
    } else if (a & FLAGS_MARK) {
        DeleteFileW(s);
        a &= ~(DWORD)FLAGS_MARK;
        SetFileAttributesW(w, a ? a : FILE_ATTRIBUTE_NORMAL);
    }
    free(s); free(w);
    return (int)e;
}
static ntfs_meta ntfs_meta_of(const char *wp) {            // read only where the mark is
    WCHAR *w = wide_long(wp);
    DWORD a = GetFileAttributesW(w);
    free(w);
    return a != INVALID_FILE_ATTRIBUTES && (a & FLAGS_MARK) ? ntfs_meta_get(wp) : (ntfs_meta){ 0, 0 };
}
// ---- access control lists (chmod +a, ls -le, cp -p) ----
// A file's ACL is kept in a stream of its own, ":xnuwin.acl", as macOS hands it over: {u32 entries, u32 flags, then 24
// bytes each}. It is kept, shown and copied, not enforced: like the permissions here, it doesn't stop anybody (Windows'
// own rights decide). A new file doesn't inherit its folder's either.
// struct kauth_filesec: u32 magic, owner's and group's UUIDs (16 each), then that list.
#define FILESEC_MAGIC 0x012cc16du
#define FILESEC_SIZE(n) (44u + 24u * (n))
#define ACL_MAX 128u
static HANDLE acl_open(const char *wp, DWORD access, DWORD how) {
    WCHAR *w = wide_long(wp), *s = malloc((wcslen(w) + 16) * sizeof *s);
    wcscpy(s, w); wcscat(s, L":xnuwin.acl");
    HANDLE h = access ? CreateFileW(s, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, how, 0, NULL) : NULL;
    if (!access && !DeleteFileW(s)) h = INVALID_HANDLE_VALUE;
    free(s); free(w);
    return h;
}
static int acl_set(const char *wp, const uint8_t *fs) {    // an errno. fs: a kauth_filesec, or 1: remove the ACL
    uint32_t n = 0;
    if ((uintptr_t)fs != 1) {
        memcpy(&n, fs + 36, 4);
        if (*(const uint32_t *)fs != FILESEC_MAGIC) return D_EINVAL;
        if (n == 0xFFFFFFFFu) return 0;                    // KAUTH_FILESEC_NOACL: nothing about an ACL
        if (n > ACL_MAX) return D_EINVAL;
    }
    if (!n) {
        if (acl_open(wp, 0, 0) != INVALID_HANDLE_VALUE) return 0;
        DWORD e = GetLastError();
        return e == ERROR_FILE_NOT_FOUND ? 0 : errno_from_win(e);
    }
    HANDLE h = acl_open(wp, GENERIC_WRITE, CREATE_ALWAYS);
    if (h == INVALID_HANDLE_VALUE) return errno_from_win(GetLastError());
    FILETIME keep = { 0xFFFFFFFF, 0xFFFFFFFF };            // the file's dates stay as they are
    SetFileTime(h, NULL, &keep, &keep);
    DWORD put = 0, want = 8 + 24 * n;
    int r = WriteFile(h, fs + 36, want, &put, NULL) && put == want ? 0 : 5;
    CloseHandle(h);
    if (r) acl_open(wp, 0, 0);
    return r;
}
// stat64_extended's: the size it takes into *size, and the kauth_filesec itself if there is room for it
static void acl_get(const char *wp, uint8_t *out, uint64_t *size) {
    if (!size) return;
    uint64_t room = *size;
    *size = 0;
    HANDLE h = wp ? acl_open(wp, GENERIC_READ, OPEN_EXISTING) : INVALID_HANDLE_VALUE;
    if (h == INVALID_HANDLE_VALUE) return;
    uint8_t b[8 + 24 * ACL_MAX]; DWORD got = 0; uint32_t n;
    BOOL ok = ReadFile(h, b, sizeof b, &got, NULL);
    CloseHandle(h);
    memcpy(&n, b, 4);
    if (!ok || got < 8 || !n || n > ACL_MAX || got != 8 + 24 * n) return;
    *size = FILESEC_SIZE(n);
    if (!out || room < *size) return;
    memset(out, 0, 36);
    *(uint32_t *)out = FILESEC_MAGIC;
    memcpy(out + 36, b, got);
}
static int ntfs_flags_set(const char *wp, uint32_t f) {    // 0 or a Windows error
    ntfs_meta m = ntfs_meta_of(wp);
    if (m.flags == f) return path_present(wp) ? 0 : ERROR_FILE_NOT_FOUND;
    m.flags = f;
    return ntfs_meta_set(wp, m);
}
static int ntfs_mode_set(const char *wp, uint32_t mode) {
    ntfs_meta m = ntfs_meta_of(wp);
    uint32_t v = MODE_SET | (m.mode & MODE_FIFO) | (mode & 07777);
    if (m.mode == v) return 0;
    m.mode = v;
    return ntfs_meta_set(wp, m);
}
static int umask_v = 022;
int bsd_umask_get(void) { return umask_v; }
void bsd_umask_set(int m) { umask_v = m & 0777; }
// A new file's or folder's permissions; kept only where stat would show others.
static void new_mode(const char *wp, int64_t mode, int dir) {
    uint32_t m = (uint32_t)mode & 07777 & ~(uint32_t)umask_v;
    if (m != (dir ? 0755u : 0644u)) ntfs_mode_set(wp, m);
}
// A file this open made without x permission: one that has become a script or program would show as 755, so its
// permissions are written down when it is closed (git compares them; a checked-out .py with "#!" is often 644).
static void made_done(fdent *e) {
    if (!e->made || !e->path) return;
    e->made = 0;
    if (looks_executable(e->path) && !(ntfs_meta_of(e->path).mode & MODE_SET)) ntfs_mode_set(e->path, 0644);
}
void bsd_made_done_all(void) { for (int i = 0; i < MAX_FDS; i++) if (fds[i].made) made_done(&fds[i]); }

static FILETIME ts_to_ft(int64_t sec, int64_t nsec) {
    uint64_t t = (uint64_t)(sec * 10000000 + nsec / 100) + 116444736000000000ull;
    return (FILETIME){ (DWORD)t, (DWORD)(t >> 32) };
}
// Sets a file's dates (NULL: that one stays). Through the fd's own handle when there is one that can: with another,
// Windows would put the date of the last write back when the fd closes.
static int set_dates(HANDLE h, const char *wp, const FILETIME *born, const FILETIME *acc, const FILETIME *mod) {   // errno
    if (h && SetFileTime(h, born, acc, mod)) return 0;
    WCHAR *w = wide_long(wp);
    HANDLE o = CreateFileW(w, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (o == INVALID_HANDLE_VALUE) return errno_from_win(GetLastError());
    BOOL ok = SetFileTime(o, born, acc, mod);
    DWORD e = GetLastError();
    CloseHandle(o);
    return ok ? 0 : errno_from_win(e);
}

// Extended attributes on NTFS: each one a stream "<file>:xattr.<name>", the name's characters a stream name can't
// hold (: / \, control characters) and % written %XX. containermanagerd keeps its containers' metadata in them
// (without them its schema update fails, secinitd can't set up a sandboxed app, and the app exits at start).
#define XA_PREFIX L":xattr."
static WCHAR *xa_stream(const char *wp, const char *name) {   // "<file>:xattr.<escaped name>", or NULL
    if (!name || !*name || strlen(name) > 127) return NULL;
    WCHAR *w = wide_long(wp);
    size_t l = wcslen(w);
    WCHAR *s = malloc((l + 8 + 3 * 128 + 1) * sizeof *s);
    wcscpy(s, w); wcscat(s, XA_PREFIX);
    free(w);
    WCHAR *o = s + wcslen(s);
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p < 32 || *p == ':' || *p == '/' || *p == '\\' || *p == '%' || *p >= 127) { swprintf(o, 4, L"%%%02X", *p); o += 3; }
        else *o++ = *p;
    }
    *o = 0;
    return s;
}
static int xa_get(const char *wp, const char *name, void *buf, uint64_t size, uint64_t pos, int64_t *val) {   // errno
    WCHAR *s = xa_stream(wp, name);
    if (!s) return 22;
    HANDLE h = CreateFileW(s, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(s);
    if (h == INVALID_HANDLE_VALUE) return 93;                   // ENOATTR
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    uint64_t len = (uint64_t)sz.QuadPart > pos ? (uint64_t)sz.QuadPart - pos : 0;
    int r = 0;
    if (!buf) *val = (int64_t)len;                             // the size only
    else if (size < len) r = 34;                               // ERANGE
    else {
        DWORD got = 0; LARGE_INTEGER o; o.QuadPart = (LONGLONG)pos;
        SetFilePointerEx(h, o, NULL, FILE_BEGIN);
        if (len && !ReadFile(h, buf, (DWORD)len, &got, NULL)) r = 5;
        else *val = got;
    }
    CloseHandle(h);
    return r;
}
static int xa_set(const char *wp, const char *name, const void *buf, uint64_t size, int options) {   // errno
    WCHAR *s = xa_stream(wp, name);
    if (!s) return 22;
    DWORD a = GetFileAttributesW(s);                           // the stream's: is it there?
    int r = 0;
    if ((options & 2) && a != INVALID_FILE_ATTRIBUTES) r = 17;            // XATTR_CREATE: EEXIST
    else if ((options & 4) && a == INVALID_FILE_ATTRIBUTES) r = 93;       // XATTR_REPLACE: ENOATTR
    else {
        HANDLE h = CreateFileW(s, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS,
                               FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h == INVALID_HANDLE_VALUE) r = GetLastError() == ERROR_ACCESS_DENIED ? 1 : 5;
        else {
            DWORD put = 0;
            FILETIME keep = { 0xFFFFFFFF, 0xFFFFFFFF };        // the file's dates stay as they are
            SetFileTime(h, NULL, &keep, &keep);                // (emptied only then: CREATE_ALWAYS changed the date)
            SetEndOfFile(h);
            if (size && !WriteFile(h, buf, (DWORD)size, &put, NULL)) r = 5;
            CloseHandle(h);
        }
    }
    free(s);
    return r;
}
static int xa_remove(const char *wp, const char *name) {        // errno
    WCHAR *s = xa_stream(wp, name);
    if (!s) return 22;
    int r = DeleteFileW(s) ? 0 : GetLastError() == ERROR_ACCESS_DENIED ? 1 : 93;
    free(s);
    if (!r) {                                                  // Windows tells nobody of it: file watches hear of this
        WCHAR *w = wide_long(wp);                              // when the date it has is set again
        HANDLE h = CreateFileW(w, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        FILETIME ft;
        if (h != INVALID_HANDLE_VALUE) { if (GetFileTime(h, NULL, NULL, &ft)) SetFileTime(h, NULL, NULL, &ft); CloseHandle(h); }
        free(w);
    }
    return r;
}
static int xa_list(const char *wp, char *buf, uint64_t size, int64_t *val) {   // errno; names, each with its NUL
    WCHAR *w = wide_long(wp);
    WIN32_FIND_STREAM_DATA d;
    HANDLE f = FindFirstStreamW(w, FindStreamInfoStandard, &d, 0);
    free(w);
    uint64_t total = 0;
    int r = 0;
    if (f != INVALID_HANDLE_VALUE) {
        do {                                                   // ":xattr.<name>:$DATA"
            size_t pl = wcslen(XA_PREFIX);
            if (wcsncmp(d.cStreamName, XA_PREFIX, pl)) continue;
            char nm[400]; size_t k = 0;
            for (const WCHAR *p = d.cStreamName + pl; *p && *p != ':' && k < sizeof nm - 1; p++) {
                if (*p == '%' && p[1] && p[2]) { unsigned v = 0; swscanf(p + 1, L"%2x", &v); nm[k++] = (char)v; p += 2; }
                else nm[k++] = (char)*p;
            }
            nm[k++] = 0;
            if (buf && total + k > size) { r = 34; break; }
            if (buf) memcpy(buf + total, nm, k);
            total += k;
        } while (FindNextStreamW(f, &d));
        FindClose(f);
    }
    if (!r) *val = (int64_t)total;
    return r;
}

static void fill_stat(d_stat64 *st, BY_HANDLE_FILE_INFORMATION *fi, const char *wp, int kind) {
    memset(st, 0, sizeof *st);
    st->st_uid = UID; st->st_gid = GID; st->st_blksize = 4096; st->st_nlink = 1;
    if (kind == FD_CONSOLE || kind == FD_NULL || kind == FD_FSEVENTS || kind == FD_ZERO || kind == FD_RANDOM) {
        st->st_mode = S_IFCHR | 0666; st->st_rdev = kind == FD_ZERO ? 0x3000003 : kind == FD_RANDOM ? 0x11000000 : kind == FD_NULL ? 0x3000002 : kind == FD_FSEVENTS ? 0x12000000 : 0x4000000; return;
    }
    if (kind == FD_PIPE || kind == FD_FSESTREAM) { st->st_mode = S_IFIFO | 0600; return; }
    if (kind == FD_SOCKET) { st->st_mode = 0140000 | 0666; return; }   // S_IFSOCK
    int dir = fi->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY;
    ntfs_meta meta = wp && (fi->dwFileAttributes & FLAGS_MARK) ? ntfs_meta_get(wp) : (ntfs_meta){ 0, 0 };
    if (meta.mode & MODE_SET) st->st_mode = (uint16_t)((dir ? S_IFDIR : meta.mode & MODE_FIFO ? S_IFIFO : S_IFREG) | (meta.mode & 07777));
    else st->st_mode = dir ? (S_IFDIR | 0755) : (S_IFREG | ((wp && looks_executable(wp)) ? 0755 : 0644));
    if ((fi->dwFileAttributes & FILE_ATTRIBUTE_READONLY) && !dir) st->st_mode &= ~0222;
    extern uint32_t vfs_group_dev(void);               // inside the root: the volume group's device (vfs.c)
    size_t rl = strlen(root);
    st->st_dev = wp && !_strnicmp(wp, root, rl) && (!wp[rl] || wp[rl] == '\\' || wp[rl] == '/') ? (int32_t)vfs_group_dev()
                                                                                                  : (int32_t)fi->dwVolumeSerialNumber;
    if (wp && !_strnicmp(wp, root, rl) && !_stricmp(wp + rl, "\\System\\Volumes\\Preboot\\Cryptexes")) st->st_dev = 0x1000003;   // Preboot's (vfs.c)
    st->st_ino = ((uint64_t)fi->nFileIndexHigh << 32) | fi->nFileIndexLow;
    // the root folder is the Data volume's root (/System/Volumes/Data): 2, as an APFS volume's root. CoreServices
    // builds its file-id tree up the parent ids to 2, so a volume root with another id breaks file reference URLs
    // and DesktopServices' nodes (Finder: "The home folder for this user isn't located in the usual place").
    if (wp && !_strnicmp(wp, root, rl) && (!wp[rl] || ((wp[rl] == '\\' || wp[rl] == '/') && !wp[rl + 1]))) st->st_ino = 2;
    st->st_nlink = (uint16_t)fi->nNumberOfLinks;
    st->st_size = (int64_t)(((uint64_t)fi->nFileSizeHigh << 32) | fi->nFileSizeLow);
    st->st_blocks = (st->st_size + 511) / 512;
    st->st_atimespec = ft_to_ts(fi->ftLastAccessTime);
    st->st_mtimespec = ft_to_ts(fi->ftLastWriteTime);
    st->st_ctimespec = st->st_mtimespec;
    st->st_birthtimespec = ft_to_ts(fi->ftCreationTime);
    st->st_flags = meta.flags;
}

// ---- symlinks (sidecars) ------------------------------------------------------------------
// The root lives on NTFS without macOS symlinks; a link is a sidecar file
// "<path>.xnuwin-link" holding the target (tools/dev/make-root.sh, symlink()).
// stat/open/chdir follow a link in the last path component; lstat and
// directory listings show the link itself under its own name.
#define LINK_SUFFIX ".xnuwin-link"
#define S_IFLNK 0120000
static int path_present(const char *wp) {              // file or directory
    WCHAR *w = wide_long(wp);
    DWORD a = GetFileAttributesW(w);
    free(w);
    return a != INVALID_FILE_ATTRIBUTES;
}
static int is_link(const char *mac) {                  // sidecar there, nothing real at the path
    char wp[LD_PATH + 16];
    win_path(mac, wp, LD_PATH);
    if (path_present(wp)) return 0;
    strcat(wp, LINK_SUFFIX);
    return ld_path_exists(wp);
}
static int read_link(const char *mac, char *buf, size_t n, int64_t *len);
static const char *follow_links(const char *mac, char *out, size_t n) {
    char cur[LD_PATH];
    snprintf(cur, sizeof cur, "%s", mac);
    for (int hop = 0; hop < 8 && is_link(cur); hop++) {
        char t[1024]; int64_t len = 0;
        if (read_link(cur, t, sizeof t - 1, &len)) break;
        t[len] = 0;
        const char *sl = strrchr(cur, '/');
        if (t[0] == '/' || !sl) snprintf(out, n, "%s", t);
        else snprintf(out, n, "%.*s/%s", (int)(sl - cur), cur, t);
        snprintf(cur, sizeof cur, "%s", out);
    }
    snprintf(out, n, "%s", cur);
    return out;
}
// A path whose folder is reached through a system volume symlink (/tmp/x is /private/tmp/x): the folder's real path,
// for calls that work on NTFS paths directly (rename). The last component is left alone (not followed).
static const char *real_parent(const char *p, char *out, size_t n) {
    extern const char *vfs_realpath(const char *, char *, size_t);
    const char *sl = strrchr(p, '/');
    if (p[0] != '/' || !sl || sl == p) return p;
    char dir[LD_PATH], rd[LD_PATH], wp[LD_PATH];
    snprintf(dir, sizeof dir, "%.*s", (int)(sl - p), p);
    win_path(dir, wp, sizeof wp);
    if (ld_path_exists(wp) || !vfs_realpath(dir, rd, sizeof rd) || !strcmp(rd, dir)) return p;
    snprintf(out, n, "%s%s", rd, sl);
    return out;
}
const char *bsd_real_parent(const char *p, char *out, size_t n) { return real_parent(p, out, n); }
// A program to run, written over the system volume at a path with a symlink in it: the overlay's copy is on NTFS at
// the path with the system volume's symlinks followed (Metadata.framework/Support/mds: .../Versions/A/Support/mds)
static const char *overlay_program(const char *real, char *out, size_t n) {
    extern const char *vfs_realpath(const char *, char *, size_t);
    char wp[LD_PATH], rp[LD_PATH];
    win_path(real, wp, sizeof wp);
    if (ld_path_exists(wp) || !vfs_realpath(real, rp, sizeof rp) || !strcmp(rp, real)) return real;
    win_path(rp, wp, sizeof wp);
    if (!ld_path_exists(wp)) return real;
    snprintf(out, n, "%s", rp);
    return out;
}
// NTFS symlinks (a root made by xnuwin-setup holds the volume's symlinks as those):
// Windows follows them anywhere in a path, so open/stat/chdir need nothing; lstat,
// readlink and directory listings show them as links. The target as macOS sees it:
// relative stays relative, an absolute one inside the root becomes a macOS path.
// 0 and the target, or -1 if wp is not one.
static int ntfs_readlink(const char *wp, char *buf, size_t n, int64_t *len) {
    WCHAR *w = wide_long(wp);
    DWORD a = GetFileAttributesW(w);
    if (a == INVALID_FILE_ATTRIBUTES || !(a & FILE_ATTRIBUTE_REPARSE_POINT)) { free(w); return -1; }
    HANDLE h = CreateFileW(w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (h == INVALID_HANDLE_VALUE) return -1;
    static _Thread_local uint8_t rb[16384];
    DWORD got = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, rb, sizeof rb, &got, NULL);
    CloseHandle(h);
    uint32_t tag; memcpy(&tag, rb, 4);
    if (!ok || got < 20 || tag != IO_REPARSE_TAG_SYMLINK) return -1;
    // REPARSE_DATA_BUFFER: tag, u16 length, u16 reserved, substitute name offset/length, print name offset/length, u32 flags, names
    uint16_t so, sl, po, pl; uint32_t flags;
    memcpy(&so, rb + 8, 2); memcpy(&sl, rb + 10, 2); memcpy(&po, rb + 12, 2); memcpy(&pl, rb + 14, 2); memcpy(&flags, rb + 16, 4);
    const WCHAR *name = (const WCHAR *)(rb + 20 + (pl ? po : so));
    int wl = (pl ? pl : sl) / 2;
    char t[2048];
    int k = WideCharToMultiByte(CP_UTF8, 0, name, wl, t, sizeof t - 1, NULL, NULL);
    t[k > 0 ? k : 0] = 0;
    const char *out = t;
    if (!strncmp(t, "\\??\\", 4)) out += 4;
    if (!(flags & 1)) {                                          // absolute: under the root, a macOS path
        size_t rl = strlen(root);
        if (!_strnicmp(out, root, rl) && (out[rl] == '\\' || !out[rl])) out += rl;
    }
    char m[2048];
    snprintf(m, sizeof m, "%s", *out ? out : "/");
    for (char *c = m; *c; c++) if (*c == '\\') *c = '/';
    *len = (int64_t)strlen(m);
    if ((size_t)*len > n) *len = (int64_t)n;
    memcpy(buf, m, (size_t)*len);                                // readlink does not NUL-terminate
    return 0;
}

// vfs.c: the target of an NTFS symlink at a macOS path, NUL-terminated (0), or -1 if it is not one
int bsd_ntfs_link(const char *mac, char *out, size_t n) {
    char wp[LD_PATH];
    int64_t len = 0;
    win_path(mac, wp, sizeof wp);
    if (n < 2 || ntfs_readlink(wp, out, n - 1, &len)) return -1;
    out[len] = 0;
    return 0;
}

// The link itself, opened (its sidecar, or the NTFS symlink): its target's length, and its Windows path in wp
static HANDLE open_link(const char *mac, char *wp, size_t n, int64_t *len) {   // INVALID_HANDLE_VALUE: mac is not a link
    char t[1024];
    win_path(mac, wp, n - sizeof LINK_SUFFIX);
    if (ntfs_readlink(wp, t, sizeof t, len)) {
        if (!is_link(mac)) return INVALID_HANDLE_VALUE;
        read_link(mac, t, sizeof t, len);
        strcat(wp, LINK_SUFFIX);
    }
    WCHAR *w = wide_long(wp);
    HANDLE h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    return h;
}
// The time of the last change of any kind (its attributes, mode, name, links), not only of its contents: NTFS keeps it.
// Spotlight sees by it that a file got a tag or was opened (an extended attribute); it was the contents' time.
static void change_time(HANDLE h, d_stat64 *st) {
    FILE_BASIC_INFO b;
    if (GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b) && b.ChangeTime.QuadPart > 0)
        st->st_ctimespec = ft_to_ts((FILETIME){ b.ChangeTime.LowPart, (DWORD)b.ChangeTime.HighPart });
}
static void link_stat(HANDLE h, int64_t len, d_stat64 *st) {   // lstat's answer, and fstat's of a link opened with O_SYMLINK
    extern uint32_t vfs_data_dev(void);
    BY_HANDLE_FILE_INFORMATION fi;
    memset(&fi, 0, sizeof fi);
    GetFileInformationByHandle(h, &fi);
    fi.dwFileAttributes = 0;
    fill_stat(st, &fi, NULL, FD_FILE);
    st->st_mode = S_IFLNK | 0755; st->st_nlink = 1; st->st_dev = (int32_t)vfs_group_dev();
    st->st_size = len; st->st_blocks = 0;
}
static int lstat_link(const char *mac, d_stat64 *st) {  // 1 = mac is a link (sidecar or NTFS), *st filled
    char wp[LD_PATH + 16]; int64_t len = 0;
    HANDLE h = open_link(mac, wp, sizeof wp, &len);
    if (h == INVALID_HANDLE_VALUE) return 0;
    link_stat(h, len, st);
    CloseHandle(h);
    return 1;
}

static int stat_path_nofollow(const char *mac, d_stat64 *st);
int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
static int stat_path(const char *mac, d_stat64 *st) {
    char fl[LD_PATH];
    return stat_path_nofollow(follow_links(mac, fl, sizeof fl), st);
}
static int lstat_path(const char *mac, d_stat64 *st) {
    if (lstat_link(mac, st)) return 0;
    return stat_path_nofollow(mac, st);
}
static int stat_path_nofollow(const char *mac, d_stat64 *st) {
    int kind, rdev;
    int pk = pty_path(mac, &rdev);                         // /dev/ptmx, /dev/ttysNNN (ptsname stats it)
    if (pk < 0) return D_ENOENT;
    if (pk) { fill_stat(st, NULL, NULL, FD_CONSOLE); st->st_mode = 020620; st->st_rdev = rdev; return 0; }
    if ((kind = dev_fd(mac)) >= 0) { int64_t v = 0; int de = 0; bsd_syscall(339, kind, (int64_t)st, 0, 0, 0, 0, &v, &de); return de; }
    if (is_special(mac, &kind)) { fill_stat(st, NULL, NULL, kind); return 0; }
    char wp[LD_PATH];
    win_path(mac, wp, sizeof wp);
    WCHAR *w = wide_long(wp);
    HANDLE h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    // a Unix socket's file: a reparse point of its own kind (IO_REPARSE_TAG_AF_UNIX), which Windows opens only as itself
    int sock = 0;
    if (GetFileAttributesW(w) & FILE_ATTRIBUTE_REPARSE_POINT) {      // (all ones, when there is none: no harm)
        WIN32_FIND_DATAW fd;
        HANDLE f = FindFirstFileW(w, &fd);
        if (f != INVALID_HANDLE_VALUE) { FindClose(f); sock = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && fd.dwReserved0 == 0x80000023; }
        if (sock && h == INVALID_HANDLE_VALUE)
            h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        else if (h == INVALID_HANDLE_VALUE) SetLastError(ERROR_FILE_NOT_FOUND);
    }
    free(w);
    if (h == INVALID_HANDLE_VALUE) return errno_from_win(GetLastError());
    BY_HANDLE_FILE_INFORMATION fi;
    GetFileInformationByHandle(h, &fi);
    // by the full path, as an open file's (do_open): a relative one doesn't say it is under the root, and the file had
    // another device by its path than by its fd. copyfile compares them after its open (cp -Rp: "Bad file descriptor").
    char full[LD_PATH];
    DWORD fn = GetFullPathNameA(wp, sizeof full, full, NULL);
    fill_stat(st, &fi, fn && fn < sizeof full ? full : wp, FD_FILE);
    change_time(h, st);
    CloseHandle(h);
    if (sock) st->st_mode = (uint16_t)(0140000 | 0755);            // S_IFSOCK
    return 0;
}

// rename(2) as NTFS does it for POSIX: the target may be open (its openers keep the old file) or read-only. Windows 10
// 1607 and later; 0 where the volume or Windows can't, and MoveFileEx decides.
static int posix_rename(const WCHAR *from, const WCHAR *to, int replace) {
    HANDLE h = CreateFileW(from, DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    size_t nl = wcslen(to) * sizeof(WCHAR);
    struct { DWORD flags; HANDLE dir; DWORD len; WCHAR name[1]; } *ri = calloc(1, sizeof *ri + nl);   // FILE_RENAME_INFO
    ri->flags = (replace ? 1u : 0) | 2u | 0x40u;           // REPLACE_IF_EXISTS, POSIX_SEMANTICS, IGNORE_READONLY_ATTRIBUTE
    ri->len = (DWORD)nl;
    memcpy(ri->name, to, nl);
    BOOL ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)22 /* FileRenameInfoEx */, ri, (DWORD)(sizeof *ri + nl));
    free(ri);
    CloseHandle(h);
    return ok;
}
static HANDLE open_emptied(const WCHAR *w, DWORD access) {
    size_t n = wcslen(w) + 32;
    WCHAR *t = malloc(n * sizeof *t);
    if (!t) return INVALID_HANDLE_VALUE;
    _snwprintf(t, n, L"%ls.%lu-%lu.cut", w, GetCurrentProcessId(), GetCurrentThreadId());
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE h = INVALID_HANDLE_VALUE;
    if (CopyFileW(w, t, FALSE)) {
        h = CreateFileW(t, access, share, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h != INVALID_HANDLE_VALUE && (!SetEndOfFile(h) || !posix_rename(t, w, 1))) { CloseHandle(h); h = INVALID_HANDLE_VALUE; }
        if (h == INVALID_HANDLE_VALUE) DeleteFileW(t);
    }
    free(t);
    return h;
}

// ---- open ---------------------------------------------------------------------------------
// ---- pipes and FIFOs ----
// FD_PIPE: h is one end of a Windows pipe; a FIFO's (server/fifo.c) also has its number, in dir_pos, and the server
// says whether the other end is open: its handles keep Windows from noticing. O_NONBLOCK is kept here. Such a read
// looks before it reads, and so does a FIFO's; the write end is made one that never waits (PIPE_NOWAIT: a write goes
// in whole or not at all), which, as O_NONBLOCK, holds for all who share it.
static int fifo_peer(const fdent *e, int side, uint64_t seen) {
    uint64_t a[3] = { e->dir_pos, (uint64_t)side, seen }, o[4];
    return server_call(blk(), OP_FIFO_PEER, a, 3, NULL, 0, o, NULL, NULL) != 0;
}
static int fifo_no_writer(const fdent *e) { return e->dir_pos && (e->flags & O_ACCMODE) != 2 && !fifo_peer(e, 1, ~0ull); }
#define PIPE_STEP(k) ((k) < 50 ? 1 : 10)               // ms between looks: soon at first, then as select
static int64_t pipe_read(fdent *e, uint8_t *buf, DWORD n, int *err) {
    swapblk *b = blk();
    DWORD got = 0, avail = 0;
    if ((e->flags & O_NONBLOCK) || e->dir_pos) {
        for (int k = 0;; k++) {
            if (!n) return 0;
            if (!PeekNamedPipe(e->h, NULL, 0, NULL, &avail, NULL)) {
                DWORD le = GetLastError();
                if (le == ERROR_BROKEN_PIPE) return 0;
                if (le == ERROR_ACCESS_DENIED) { *err = D_EBADF; return -1; }   // the write end
                break;                                 // not a pipe that can be looked at: just read
            }
            if (avail) { if (n > avail) n = avail; break; }
            // (looked at again after the last writer: it may have written and closed since)
            if (fifo_no_writer(e)) { if (PeekNamedPipe(e->h, NULL, 0, NULL, &avail, NULL) && avail) continue; return 0; }
            if (e->flags & O_NONBLOCK) { *err = 35; return -1; }   // EAGAIN
            if (sig_wait(b, 0, NULL, PIPE_STEP(k)) == -2) { *err = D_EINTR; return -1; }
        }
    }
    BOOL ok;
    if (sig_read(b, e->h, buf, n, &got, &ok)) { *err = D_EINTR; return -1; }
    if (ok) return got;
    DWORD le = GetLastError();
    if (le == ERROR_BROKEN_PIPE || le == ERROR_HANDLE_EOF) return 0;
    *err = errno_from_win(le);
    return -1;
}
static int64_t pipe_write(fdent *e, const uint8_t *buf, DWORD n, int *err) {
    DWORD done = 0, put, mode = PIPE_NOWAIT;
    if ((e->flags & O_NONBLOCK) && !e->dir_pos) SetNamedPipeHandleState(e->h, &mode, NULL, NULL);
    for (int k = 0;;) {
        if (e->dir_pos && (e->flags & O_ACCMODE) != 2 && !fifo_peer(e, 0, ~0ull)) goto broken;
        // the largest part that fits; up to 512 bytes (PIPE_BUF) stay together
        for (DWORD part = n - done;; part = part > 65536 ? 65536 : part / 2 > 512 ? part / 2 : 512) {
            put = 0;
            if (e->dir_pos && (e->flags & O_ACCMODE) == 2) {   // a FIFO opened for both: the server has its write end
                uint64_t a[1] = { e->dir_pos }, o[4] = { 0 };
                if (part > 65536) continue;
                if (server_call(blk(), OP_FIFO_WRITE, a, 1, buf + done, part, o, NULL, NULL)) { *err = 5; return -1; }
                put = (DWORD)o[0];
            } else if (!WriteFile(e->h, buf + done, part, &put, NULL)) {
                DWORD le = GetLastError();
                if (le == ERROR_NO_DATA || le == ERROR_BROKEN_PIPE) goto broken;
                *err = errno_from_win(le);
                return done ? done : -1;
            }
            if (put || part <= 512) break;
        }
        done += put;
        if (put) k = 0;
        if (done >= n) return done;
        if (put) continue;
        if (e->flags & O_NONBLOCK) { if (done) return done; *err = 35; return -1; }   // EAGAIN
        if (sig_wait(blk(), 0, NULL, PIPE_STEP(k)) == -2) { if (done) return done; *err = D_EINTR; return -1; }
        k++;
    }
broken:
    if (done) return done;
    *err = 32; sig_raise(D_SIGPIPE);                   // EPIPE, and SIGPIPE
    return -1;
}
// open() of a FIFO: waits for the other end, as macOS does, unless O_NONBLOCK or O_RDWR
static int fifo_open(fdent *e, const char *wp, int *err) {
    WCHAR *w = wide_long(wp);
    HANDLE f = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    BY_HANDLE_FILE_INFORMATION fi;
    if (f == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(f, &fi)) { *err = errno_from_win(GetLastError()); if (f != INVALID_HANDLE_VALUE) CloseHandle(f); return 0; }
    CloseHandle(f);
    int acc = e->flags & O_ACCMODE;
    uint64_t a[4] = { fi.dwVolumeSerialNumber, (uint64_t)fi.nFileIndexHigh << 32 | fi.nFileIndexLow, (uint64_t)acc, (e->flags & O_NONBLOCK) != 0 }, o[4] = { 0 };
    int64_t r = server_call(blk(), OP_FIFO_OPEN, a, 4, NULL, 0, o, NULL, NULL);
    if (r) { *err = (int)r; return 0; }
    e->h = (HANDLE)(uintptr_t)o[0]; e->dir_pos = o[1];
    for (int k = 0; acc != 2 && !(e->flags & O_NONBLOCK) && !fifo_peer(e, !acc, o[2]); k++)
        if (sig_wait(blk(), 0, NULL, PIPE_STEP(k)) == -2) { CloseHandle(e->h); *err = D_EINTR; return 0; }
    e->kind = FD_PIPE;
    return 1;
}

static int64_t do_open(const char *mac, int flags, int64_t mode, int *err) {
    int kind, fd;
    char fl[LD_PATH], am[LD_PATH];
    mac = mac_abs(mac, am, sizeof am);
    char ts[LD_PATH];
    size_t ml = strlen(mac);
    if (ml > 1 && ml < sizeof ts && mac[ml - 1] == '/') {  // "/Applications/": the folder, whose listing came out empty
        memcpy(ts, mac, ml + 1);
        while (ml > 1 && ts[ml - 1] == '/') ts[--ml] = 0;
        mac = ts; flags &= ~O_SYMLINK;
    }
    if (flags & O_SYMLINK) {                               // a link itself, not what it names (copyfile, lutimes): its stat,
        char lp[LD_PATH + 16]; int64_t len = 0;            // xattrs and dates by fd; there is nothing in it to read
        HANDLE h = open_link(mac, lp, sizeof lp, &len);
        if (h != INVALID_HANDLE_VALUE) {
            if ((fd = fd_reserve(0)) < 0) { CloseHandle(h); *err = D_EMFILE; return -1; }
            fdent *l = &fds[fd];
            l->h = h; l->flags = flags; l->cloexec = (flags & O_CLOEXEC) != 0; l->linklen = len + 1;
            l->mac_path = _strdup(mac); l->path = _strdup(lp);
            l->kind = FD_FILE;
            return fd;
        }
    }
    mac = follow_links(mac, fl, sizeof fl);
    int df = dev_fd(mac);                                  // /dev/fd/N, /dev/stdin...: another fd for N's file
    if (df >= 0) {
        if ((fd = fd_reserve(0)) < 0) { *err = D_EMFILE; return -1; }
        fd_copy(&fds[fd], &fds[df]);
        fds[fd].cloexec = (flags & O_CLOEXEC) != 0;
        return fd;
    }
    fd = fd_reserve(0);
    if (fd < 0) { *err = D_EMFILE; return -1; }
    fdent *e = &fds[fd];
    e->flags = flags; e->cloexec = (flags & O_CLOEXEC) != 0;
    e->mac_path = _strdup(mac);
    if (pty_open(mac, flags, e, err)) {                    // /dev/ptmx, /dev/ttysNNN, /dev/tty of a pty session
        if (*err) { fd_unreserve(e); return -1; }
        e->cloexec = (flags & O_CLOEXEC) != 0;
        return fd;
    }
    if (is_special(mac, &kind)) {
        if (kind != FD_CONSOLE) e->h = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
        else e->h = CreateFileA((flags & O_ACCMODE) ? "CONOUT$" : "CONIN$", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
        e->kind = kind;
        return fd;
    }
    char wp[LD_PATH];
    win_path(mac, wp, sizeof wp);
    WCHAR *w = wide_long(wp);
    DWORD attrs = GetFileAttributesW(w);
    int is_dir = attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
    if ((flags & O_DIRECTORY) && !is_dir) { free(w); fd_unreserve(e); *err = attrs == INVALID_FILE_ATTRIBUTES ? D_ENOENT : D_ENOTDIR; return -1; }
    if (attrs != INVALID_FILE_ATTRIBUTES && !is_dir && (attrs & FLAGS_MARK) && (ntfs_meta_get(wp).mode & MODE_FIFO)) {
        free(w);
        if ((flags & O_CREAT) && (flags & O_EXCL)) *err = D_EEXIST;
        else if (fifo_open(e, wp, err)) return fd;
        fd_unreserve(e);
        return -1;
    }
    DWORD access = is_dir ? GENERIC_READ : ((flags & O_ACCMODE) == 0 ? GENERIC_READ : (flags & O_ACCMODE) == 1 ? GENERIC_WRITE : GENERIC_READ | GENERIC_WRITE);
    if ((flags & O_ACCMODE) && is_dir) { free(w); fd_unreserve(e); *err = D_EISDIR; return -1; }
    // O_TRUNC empties the file after opening it: CREATE_ALWAYS would drop its streams (its permissions, xattrs) too
    DWORD disp = (flags & O_CREAT) ? ((flags & O_EXCL) ? CREATE_NEW : OPEN_ALWAYS) : OPEN_EXISTING;
    if ((flags & O_TRUNC) && !is_dir && !(access & GENERIC_WRITE)) access |= GENERIC_WRITE;
    e->h = CreateFileW(w, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, disp,
                       FILE_FLAG_BACKUP_SEMANTICS, NULL);
    int made = e->h != INVALID_HANDLE_VALUE && (flags & O_CREAT) && (disp == CREATE_NEW || GetLastError() != ERROR_ALREADY_EXISTS);
    if (e->h != INVALID_HANDLE_VALUE && (flags & O_TRUNC) && !is_dir && !made && !SetEndOfFile(e->h)) {
        // Windows cuts no file while it is mapped somewhere (its old end stayed, silently, after what was written): an
        // empty file with the same permissions and attributes takes its name, and the mapping keeps the old one
        DWORD we = GetLastError();
        CloseHandle(e->h); e->h = INVALID_HANDLE_VALUE;
        if (we == ERROR_USER_MAPPED_FILE) e->h = open_emptied(w, access);
        if (e->h == INVALID_HANDLE_VALUE) SetLastError(we);
    }
    DWORD oe = e->h == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    free(w);
    if (oe) { fd_unreserve(e); *err = errno_from_win(oe); return -1; }
    e->kind = is_dir ? FD_DIR : FD_FILE;
    // the full path: a relative one (open(".") with the current folder outside the root) would mean another folder
    // after the next chdir, and fchdir back to it went nowhere (rm -rf then couldn't remove the folder it was in)
    char full[LD_PATH];
    DWORD fn = GetFullPathNameA(wp, sizeof full, full, NULL);
    e->path = _strdup(fn && fn < sizeof full ? full : wp);
    if (made) {
        new_mode(e->path, mode, 0);
        e->made = !(mode & ~(int64_t)umask_v & 0111);
    }
    return fd;
}

// ---- advisory locks: fcntl F_GETLK/F_SETLK(W), F_OFD_*, flock (the table is xnuwin-server's, OP_LOCK) ----
// A lock names its file by NTFS identity (volume serial, file index), so every path and every process agree.
// Owners: a process's POSIX locks, 1 << 63 | its macOS pid (released by any close of the file in it); an open file
// description's OFD and flock locks, its id (released when its last fd here closes). A file with no NTFS identity
// (the read-only system volume, pipes) takes every lock: nobody can write it anyway.
static uint64_t ofd_of(fdent *e) {
    static volatile LONG seq;
    if (!e->ofd) e->ofd = ((uint64_t)GetCurrentProcessId() << 24 | (uint32_t)InterlockedIncrement(&seq)) & ~(1ull << 63);
    return e->ofd;
}
static int lock_file_id(fdent *e, uint64_t *vol, uint64_t *idx) {
    BY_HANDLE_FILE_INFORMATION fi;
    if ((e->kind != FD_FILE && e->kind != FD_DIR) || !e->h || e->h == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(e->h, &fi)) return 0;
    *vol = fi.dwVolumeSerialNumber; *idx = (uint64_t)fi.nFileIndexHigh << 32 | fi.nFileIndexLow;
    return 1;
}
static int64_t lock_call(fdent *e, int flock_ns, uint64_t owner, int64_t start, int64_t end, int type, int what, uint32_t ms, uint64_t *o) {
    uint64_t vol, idx;
    if (!lock_file_id(e, &vol, &idx)) { if (o && what == 2) o[0] = 2; return 0; }
    uint64_t a[6] = { vol, idx | (flock_ns ? 1ull << 63 : 0), owner, (uint64_t)start, (uint64_t)end,
                      (uint64_t)type | (uint64_t)what << 8 | (uint64_t)ms << 16 }, ob[4] = { 0 };
    int64_t r = server_call(blk(), OP_LOCK, a, 6, NULL, 0, ob, NULL, NULL);
    if (o) memcpy(o, ob, sizeof ob);
    return r;
}
static void locks_on_close(fdent *e) {
    if (!e->locks) return;
    if (e->locks & 1) lock_call(e, 0, 1ull << 63 | (uint32_t)xnuwin_pid, 0, 0, 2, 3, 0, NULL);   // POSIX: any close drops them
    if (e->locks & 6) {                    // OFD / flock: only with the description's last fd here
        for (int i = 0; i < MAX_FDS; i++) if (&fds[i] != e && fds[i].kind != FD_FREE && fds[i].ofd == e->ofd) return;
        if (e->locks & 2) lock_call(e, 0, e->ofd, 0, 0, 2, 3, 0, NULL);
        if (e->locks & 4) lock_call(e, 1, e->ofd, 0, 0, 2, 3, 0, NULL);
    }
}
// struct flock { off_t l_start; off_t l_len; pid_t l_pid; short l_type; short l_whence; }: its range as [start, end)
static int flock_range(fdent *e, const uint8_t *fl, int64_t *start, int64_t *end) {
    int64_t s = *(const int64_t *)fl, len = *(const int64_t *)(fl + 8);
    int whence = *(const int16_t *)(fl + 22);
    LARGE_INTEGER x = { 0 };
    if (whence == 1 && SetFilePointerEx(e->h, x, &x, FILE_CURRENT)) s += x.QuadPart;
    else if (whence == 2 && GetFileSizeEx(e->h, &x)) s += x.QuadPart;
    else if (whence != 0) return 0;
    if (len < 0) { s += len; len = -len; }
    if (s < 0) return 0;
    *start = s; *end = len ? s + len : INT64_MAX;
    return 1;
}
// fcntl F_GETLK 7, F_SETLK 8, F_SETLKW 9, F_OFD_SETLK 90, F_OFD_SETLKW 91, F_OFD_GETLK 92, F_OFD_SETLKWTIMEOUT 93
static int fcntl_lock(fdent *e, int cmd, uint8_t *fl, int *err) {
    int64_t start, end;
    if (!fl || !flock_range(e, fl, &start, &end)) { *err = D_EINVAL; return 1; }
    int type = *(int16_t *)(fl + 20), ofd = cmd >= 90;
    if (type < 1 || type > 3) { *err = D_EINVAL; return 1; }
    if (type == 1 && (e->flags & O_ACCMODE) == 1) { *err = D_EBADF; return 1; }   // a read lock needs read access
    if (type == 3 && (e->flags & O_ACCMODE) == 0) { *err = D_EBADF; return 1; }   // a write lock, write access
    uint64_t owner = ofd ? ofd_of(e) : 1ull << 63 | (uint32_t)xnuwin_pid;
    if (cmd == 7 || cmd == 92) {
        uint64_t o[4];
        int64_t r = lock_call(e, 0, owner, start, end, type, 2, 0, o);
        if (r) { *err = (int)r; return 1; }
        *(int16_t *)(fl + 20) = (int16_t)o[0];
        if (o[0] != 2) {
            *(int64_t *)fl = (int64_t)o[1];
            *(int64_t *)(fl + 8) = (int64_t)o[2] == INT64_MAX ? 0 : (int64_t)(o[2] - o[1]);
            *(int16_t *)(fl + 22) = 0;
            *(int32_t *)(fl + 16) = ofd ? -1 : (int32_t)o[3];   // an OFD lock has no single owning process
        }
        return 1;
    }
    uint32_t ms = 0;
    if (cmd == 93) {                       // struct flocktimeout { struct flock fl; struct timespec timeout; }
        int64_t sec = *(int64_t *)(fl + 24), ns = *(int64_t *)(fl + 32);
        int64_t t = sec * 1000 + ns / 1000000;
        ms = t <= 0 ? 1 : t > 0x7fffffff ? 0x7fffffff : (uint32_t)t;
    }
    int64_t r = lock_call(e, 0, owner, start, end, type, cmd == 9 || cmd == 91 || cmd == 93, ms, NULL);
    if (r) { *err = (int)r; return 1; }
    if (type != 2) e->locks |= ofd ? 2 : 1;
    return 1;
}

static void fd_close(fdent *e) {
    if (e->made) made_done(e);
    if (e->vgen) vnw_fd_closed(e->vgen);
    locks_on_close(e);
    if (e->kind == FD_VFS) { vfs_release(e->vn); e->h = NULL; }
    if (e->kind == FD_SOCKET && e - fds > 2) sock_close(e);
    if (e->kind == FD_NECP) { necp_free(e->priv); e->priv = NULL; }
    if (e->kind == FD_FSESTREAM) { fse_close(e->priv); e->priv = NULL; }
    if (e->kind == FD_KQUEUE) { extern void bsd_kq_release(struct kqueue_s *); bsd_kq_release(e->kq); e->kq = NULL; }
    if (e->h && e->h != INVALID_HANDLE_VALUE && (e - fds > 2 || e->kind == FD_PTS)) CloseHandle(e->h);
    if (e->kind == FD_PTS) { extern void pty_slave_closed(const char *); pty_slave_closed(e->mac_path); }
    free(e->path); free(e->mac_path);
    memset(e, 0, sizeof *e);
}

// ---- /dev's entries: the devices is_special knows, and the ptys there are now ----
static int is_dev_dir(fdent *e) {
    const char *p = e->mac_path;
    return p && !strncmp(p, "/dev", 4) && (!p[4] || !strcmp(p + 4, "/") || !strcmp(p + 4, "/."));
}
static const char *dev_entry(int *k, char *out, size_t n) {   // the next one from *k on, or NULL
    static const char *const dev[] = { "console", "fsevents", "null", "ptmx", "random", "stderr", "stdin", "stdout", "tty", "urandom", "zero" };
    enum { NDEV = sizeof dev / sizeof *dev };
    if (*k < NDEV) { snprintf(out, n, "%s", dev[(*k)++]); return out; }
    for (; *k < NDEV + 128; (*k)++) {
        char p[32]; int rdev;
        snprintf(p, sizeof p, "/dev/ttys%03d", *k - NDEV);
        if (pty_path(p, &rdev) > 0) { snprintf(out, n, "%s", p + 5); (*k)++; return out; }
    }
    return NULL;
}
#define DEV_POS 0x100000               // dir_pos of the first of them
// A rename of this process's: its fds of the file (or of what is in the folder) go by the new path, as fchmod, fstat's
// permissions, fgetxattr and F_GETPATH use it. (A file saved under another name first, then renamed over the old one,
// had the usual permissions by its fd.) The old strings are left: another thread may be reading them.
static char *moved_path(const char *p, const char *from, const char *to, char sep) {
    size_t n = strlen(from);
    if (!p || _strnicmp(p, from, n) || (p[n] && p[n] != sep)) return NULL;
    char *r = malloc(strlen(to) + strlen(p + n) + 1);
    strcpy(r, to); strcat(r, p + n);
    return r;
}
static void fds_renamed(const char *w1, const char *w2, const char *m1, const char *m2) {
    char a[LD_PATH], b[LD_PATH], *s;
    DWORD x = GetFullPathNameA(w1, sizeof a, a, NULL), y = GetFullPathNameA(w2, sizeof b, b, NULL);
    if (!x || x >= sizeof a || !y || y >= sizeof b) return;
    AcquireSRWLockExclusive(&fd_lock);
    for (int i = 0; i < MAX_FDS; i++) {
        fdent *e = &fds[i];
        if ((e->kind != FD_FILE && e->kind != FD_DIR) || !(s = moved_path(e->path, a, b, '\\'))) continue;
        BY_HANDLE_FILE_INFORMATION f, g;                   // the same file still, not one that had the name before it
        WCHAR *w = wide_long(s);
        HANDLE h = CreateFileW(w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                               FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
        free(w);
        int same = h != INVALID_HANDLE_VALUE && GetFileInformationByHandle(h, &f) && GetFileInformationByHandle(e->h, &g) &&
                   f.nFileIndexHigh == g.nFileIndexHigh && f.nFileIndexLow == g.nFileIndexLow;
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (!same) { free(s); continue; }
        e->path = s;
        if ((s = moved_path(e->mac_path, m1, m2, '/'))) e->mac_path = s;
    }
    ReleaseSRWLockExclusive(&fd_lock);
}

// ---- getdirentries64 ---------------------------------------------------------------------
// struct direntry (64-bit inodes): u64 d_ino, u64 d_seekoff, u16 d_reclen, u16 d_namlen, u8 d_type, char d_name[]
#define DT_DIR 4
#define DT_REG 8
static int dir_fifo(const fdent *e, const WIN32_FIND_DATAW *fd, const char *name) {   // an entry of folder e that is a FIFO
    char wp[LD_PATH + 1024];
    if (!(fd->dwFileAttributes & FLAGS_MARK) || fd->nFileSizeLow || fd->nFileSizeHigh) return 0;
    snprintf(wp, sizeof wp, "%s\\%s", e->path, name);
    return (ntfs_meta_get(wp).mode & MODE_FIFO) != 0;
}
// A folder's entries, with what FindFirstFile leaves out: each one's file id and change time. The ids were made up
// (3, 4, 5...), and Finder, which finds a file again by its id, got others than stat's.
typedef struct { HANDLE h; int more; uint8_t *buf, *at; uint64_t id; LARGE_INTEGER change; } dirit;
static int dirit_next(dirit *d, WIN32_FIND_DATAW *fd) {
    if (!d->at) {
        if (!GetFileInformationByHandleEx(d->h, d->more ? FileIdBothDirectoryInfo : FileIdBothDirectoryRestartInfo, d->buf, 65536)) return 0;
        d->more = 1; d->at = d->buf;
    }
    const FILE_ID_BOTH_DIR_INFO *i = (const FILE_ID_BOTH_DIR_INFO *)d->at;
    size_t l = i->FileNameLength / 2 < MAX_PATH - 1 ? i->FileNameLength / 2 : MAX_PATH - 1;
    memcpy(fd->cFileName, i->FileName, l * 2); fd->cFileName[l] = 0;
    fd->dwFileAttributes = i->FileAttributes;
    fd->dwReserved0 = i->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT ? i->EaSize : 0;     // (the tag is there)
    fd->nFileSizeLow = i->EndOfFile.LowPart; fd->nFileSizeHigh = (DWORD)i->EndOfFile.HighPart;
    memcpy(&fd->ftCreationTime, &i->CreationTime, 8); memcpy(&fd->ftLastAccessTime, &i->LastAccessTime, 8); memcpy(&fd->ftLastWriteTime, &i->LastWriteTime, 8);
    d->id = (uint64_t)i->FileId.QuadPart; d->change = i->ChangeTime;
    d->at = i->NextEntryOffset ? d->at + i->NextEntryOffset : NULL;
    return 1;
}
static void dirit_close(dirit *d) { CloseHandle(d->h); free(d->buf); }
static int dirit_open(dirit *d, const char *path, WIN32_FIND_DATAW *fd) {      // 1: *fd is the first entry
    WCHAR *w = wide_long(path);
    memset(d, 0, sizeof *d);
    d->h = CreateFileW(w, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (d->h == INVALID_HANDLE_VALUE) return 0;
    d->buf = malloc(65536);
    if (dirit_next(d, fd)) return 1;
    dirit_close(d);
    return 0;
}
static int64_t getdirentries64(fdent *e, uint8_t *buf, uint64_t n, int64_t *basep) {
    WIN32_FIND_DATAW fd;
    dirit f;
    if (!dirit_open(&f, e->path, &fd)) return 0;
    uint64_t idx = 0, used = 0;
    int full = 0;
    do {
        if (idx++ < e->dir_pos) continue;
        char name[1024];
        int nl = WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, sizeof name, NULL, NULL) - 1;
        int lnk = nl > 12 && !strcmp(name + nl - 12, LINK_SUFFIX);
        if (lnk) { nl -= 12; name[nl] = 0; }
        else lnk = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK;
        uint16_t reclen = (uint16_t)((8 + 8 + 2 + 2 + 1 + nl + 1 + 7) & ~7);
        if (used + reclen > n) { idx--; full = 1; break; }
        uint8_t *r = buf + used;
        memset(r, 0, reclen);
        *(uint64_t *)r = idx == 1 && !_stricmp(e->path, root) ? 2 : f.id;   // as stat's (/ itself: 2)
        *(uint64_t *)(r + 8) = idx;
        *(uint16_t *)(r + 16) = reclen;
        *(uint16_t *)(r + 18) = (uint16_t)nl;
        r[20] = lnk ? 10 /* DT_LNK */ : (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? DT_DIR : dir_fifo(e, &fd, name) ? 1 /* DT_FIFO */ : DT_REG;
        memcpy(r + 21, name, (size_t)nl + 1);
        used += reclen;
        e->dir_pos = idx;
    } while (dirit_next(&f, &fd));
    dirit_close(&f);
    int k = e->dir_pos >= DEV_POS ? (int)(e->dir_pos - DEV_POS) : 0;
    for (char name[32]; !full && is_dev_dir(e) && dev_entry(&k, name, sizeof name); ) {
        uint16_t nl = (uint16_t)strlen(name), reclen = (uint16_t)((21 + nl + 1 + 7) & ~7);
        if (used + reclen > n) break;
        uint8_t *r = buf + used;
        memset(r, 0, reclen);
        *(uint64_t *)r = DEV_POS + (uint64_t)k;
        *(uint64_t *)(r + 8) = DEV_POS + (uint64_t)k;
        *(uint16_t *)(r + 16) = reclen; *(uint16_t *)(r + 18) = nl;
        r[20] = 2;                                           // DT_CHR
        memcpy(r + 21, name, nl + 1u);
        used += reclen;
        e->dir_pos = DEV_POS + (uint64_t)k;
    }
    if (basep) *basep = (int64_t)e->dir_pos;
    return (int64_t)used;
}

// ---- getattrlistbulk ------------------------------------------------------------------------
// XNU emulates it for every filesystem, so libc's fts relies on it (a failure
// leaks errno into fts_read's result). We support the attributes fts asks for;
// each entry: u32 length, [returned attribute_set_t], attributes in bit order
// (common, dir, file), then the name. Values come from fill_stat, as for stat().
#define A_CMN_NAME 0x1u
#define A_CMN_DEVID 0x2u
#define A_CMN_FSID 0x4u
#define A_CMN_OBJTYPE 0x8u
#define A_CMN_OBJID 0x20u
#define A_CMN_OBJPERMANENTID 0x40u
#define A_CMN_CRTIME 0x200u
#define A_CMN_MODTIME 0x400u
#define A_CMN_CHGTIME 0x800u
#define A_CMN_ACCTIME 0x1000u
#define A_CMN_OWNERID 0x8000u
#define A_CMN_GRPID 0x10000u
#define A_CMN_ACCESSMASK 0x20000u
#define A_CMN_FLAGS 0x40000u
#define A_CMN_FILEID 0x2000000u
#define A_CMN_PARENTID 0x4000000u      // the parent folder's file id (DesktopServices builds Finder's node tree on it)
#define A_CMN_FNDRINFO 0x4000u         // 32 bytes of Finder info: none here (zeros)
#define A_CMN_USERACCESS 0x200000u     // R_OK|W_OK|X_OK the caller has
#define A_CMN_FULLPATH 0x8000000u      // getattrlist only: libc's realpath, SIP's rootless checks
#define A_CMN_ERROR 0x20000000u
#define A_CMN_RETURNED 0x80000000u
#define A_FILE_LINKCOUNT 0x1u
#define A_FILE_TOTALSIZE 0x2u
#define A_FILE_ALLOCSIZE 0x4u
#define A_FILE_IOBLOCKSIZE 0x8u
#define A_FILE_DEVTYPE 0x20u
#define A_FILE_DATALENGTH 0x200u
#define A_FILE_DATAALLOCSIZE 0x400u
#define A_FILE_RSRCLENGTH 0x1000u      // resource forks: none here (0)
#define A_FILE_RSRCALLOCSIZE 0x2000u
#define A_CMN_GEN_COUNT 0x80000u
#define A_CMN_DOCUMENT_ID 0x100000u
#define A_CMN_ADDEDTIME 0x10000000u
#define A_CMN_DATA_PROTECT_FLAGS 0x40000000u
// An ACL and the owner's and group's UUIDs: a file without them just doesn't return them (XNU's attr_pack_common), and
// an ACL kept here (acl_set) isn't told this way yet. Refusing the whole call lost files: NSFileManager's replaceItemAtURL,
// how apps and LaunchServices save, asks for them, and on the error removes the old file and never moves the new one in.
#define A_CMN_EXTENDED_SECURITY 0x00400000u
#define A_CMN_UUID 0x00800000u
#define A_CMN_GRPUUID 0x01000000u
#define A_CMN_ABSENT (A_CMN_EXTENDED_SECURITY | A_CMN_UUID | A_CMN_GRPUUID)
#define A_CMN_KNOWN (A_CMN_ABSENT | A_CMN_NAME | A_CMN_DEVID | A_CMN_FSID | A_CMN_OBJTYPE | A_CMN_OBJID | A_CMN_OBJPERMANENTID | \
                     A_CMN_CRTIME | A_CMN_MODTIME | A_CMN_CHGTIME | \
                     A_CMN_ACCTIME | A_CMN_OWNERID | A_CMN_GRPID | A_CMN_ACCESSMASK | A_CMN_FLAGS | A_CMN_FILEID | \
                     A_CMN_GEN_COUNT | A_CMN_DOCUMENT_ID | A_CMN_ADDEDTIME | A_CMN_DATA_PROTECT_FLAGS | \
                     A_CMN_PARENTID | A_CMN_FNDRINFO | A_CMN_USERACCESS | A_CMN_ERROR | A_CMN_RETURNED)
#define A_FILE_KNOWN (A_FILE_LINKCOUNT | A_FILE_TOTALSIZE | A_FILE_ALLOCSIZE | A_FILE_IOBLOCKSIZE | A_FILE_DEVTYPE | \
                      A_FILE_DATALENGTH | A_FILE_DATAALLOCSIZE | A_FILE_RSRCLENGTH | A_FILE_RSRCALLOCSIZE)
#define A_DIR_LINKCOUNT 0x1u
#define A_DIR_ENTRYCOUNT 0x2u
#define A_DIR_MOUNTSTATUS 0x4u
#define A_DIR_KNOWN (A_DIR_LINKCOUNT | A_DIR_ENTRYCOUNT | A_DIR_MOUNTSTATUS)
// the fork group's bits are "extended common" attributes with FSOPT_ATTR_CMN_EXTENDED
#define FSOPT_PACK_INVAL_ATTRS 0x8u
#define FSOPT_ATTR_CMN_EXTENDED 0x20u
#define A_CMNEXT_LINKID 0x10u          // the object's link id: its file id here (no hard links of directories)
#define A_CMNEXT_NOFIRMLINKPATH 0x20u  // getattrlist only: the full path without firmlinks (no_firmlink)
#define A_CMNEXT_REALDEVID 0x40u
#define A_CMNEXT_CLONEID 0x100u        // the clone family: none, so the file's own id
#define A_CMNEXT_EXT_FLAGS 0x200u
#define A_CMNEXT_KNOWN (A_CMNEXT_LINKID | A_CMNEXT_REALDEVID | A_CMNEXT_CLONEID | A_CMNEXT_EXT_FLAGS)
// volume attributes (with ATTR_VOL_INFO): Foundation's file URLs ask for these of every file's volume
#define A_VOL_FSTYPE 0x1u
#define A_VOL_MOUNTPOINT 0x1000u
#define A_VOL_MOUNTFLAGS 0x4000u
#define A_VOL_MOUNTEDDEVICE 0x8000u
#define A_VOL_MOUNTEXTFLAGS 0x80000u
#define A_VOL_FSTYPENAME 0x100000u
#define A_VOL_FSSUBTYPE 0x200000u
#define A_VOL_OWNER 0x400000u
#define A_VOL_CAPABILITIES 0x20000u
#define A_VOL_UUID 0x40000u
#define A_VOL_ATTRIBUTES 0x40000000u
#define A_VOL_INFO 0x80000000u
// the volume's name and its sizes and counts (a Mac's Foundation asks for them all at once for a volume's
// resource values: without them the whole call failed, and Finder's sidebar showed "?" for each volume)
#define A_VOL_SIGNATURE 0x2u
#define A_VOL_SIZE 0x4u
#define A_VOL_SPACEFREE 0x8u
#define A_VOL_SPACEAVAIL 0x10u
#define A_VOL_MINALLOCATION 0x20u
#define A_VOL_ALLOCATIONCLUMP 0x40u
#define A_VOL_IOBLOCKSIZE 0x80u
#define A_VOL_OBJCOUNT 0x100u
#define A_VOL_FILECOUNT 0x200u
#define A_VOL_DIRCOUNT 0x400u
#define A_VOL_MAXOBJCOUNT 0x800u
#define A_VOL_NAME 0x2000u
#define A_VOL_ENCODINGSUSED 0x10000u
#define A_VOL_SPACEUSED 0x800000u
#define A_VOL_QUOTA_SIZE 0x10000000u
#define A_VOL_RESERVED_SIZE 0x20000000u
#define A_VOL_KNOWN (A_VOL_FSTYPE | A_VOL_MOUNTPOINT | A_VOL_MOUNTFLAGS | A_VOL_MOUNTEDDEVICE | A_VOL_CAPABILITIES | A_VOL_UUID | \
                     A_VOL_MOUNTEXTFLAGS | A_VOL_FSTYPENAME | A_VOL_FSSUBTYPE | A_VOL_OWNER | A_VOL_ATTRIBUTES | A_VOL_INFO | \
                     A_VOL_SIGNATURE | A_VOL_SIZE | A_VOL_SPACEFREE | A_VOL_SPACEAVAIL | A_VOL_MINALLOCATION | \
                     A_VOL_ALLOCATIONCLUMP | A_VOL_IOBLOCKSIZE | A_VOL_OBJCOUNT | A_VOL_FILECOUNT | A_VOL_DIRCOUNT | \
                     A_VOL_MAXOBJCOUNT | A_VOL_NAME | A_VOL_ENCODINGSUSED | A_VOL_SPACEUSED | A_VOL_QUOTA_SIZE | A_VOL_RESERVED_SIZE)
#define A_VOL_CMN_KNOWN (A_CMN_NAME | A_CMN_DEVID | A_CMN_FSID | A_CMN_OBJTYPE | A_CMN_RETURNED)

// ATTR_CMN_PARENTID: the parent folder's file id, set by the caller before packing (0: the object's own, as for "/")
static _Thread_local uint64_t attr_parent;   // per thread: getattrlist and getattrlistbulk run on many
static _Thread_local uint32_t attr_align = 8;         // an entry's length is rounded to this: 8 in getattrlistbulk, 4 in getattrlist (as XNU;
                                         // callers size their buffer to the exact struct and read a longer length as truncated)
void bsd_attr_parent(uint64_t ino) { attr_parent = ino; }
int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
// fsgetpath on the Data volume: the macOS path of NTFS file id ino under the root folder. Its own folders show
// as the firmlinks to them (/Users/x, as XNU's build_path gives), the rest under /System/Volumes/Data. 0, or errno
int bsd_data_path_from_id(uint64_t ino, char *out, size_t n) {
    if (ino == 2) { snprintf(out, n, "/System/Volumes/Data"); return 0; }
    WCHAR *rw = wide_long(root);
    HANDLE rh = CreateFileW(rw, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(rw);
    if (rh == INVALID_HANDLE_VALUE) return D_ENOENT;
    FILE_ID_DESCRIPTOR d = { sizeof d, FileIdType, { 0 } };
    d.FileId.QuadPart = (LONGLONG)ino;
    HANDLE h = OpenFileById(rh, &d, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                            FILE_FLAG_BACKUP_SEMANTICS);
    WCHAR rp[LD_PATH], fp[LD_PATH];
    DWORD rl = GetFinalPathNameByHandleW(rh, rp, LD_PATH, FILE_NAME_NORMALIZED);
    DWORD fl = h != INVALID_HANDLE_VALUE ? GetFinalPathNameByHandleW(h, fp, LD_PATH, FILE_NAME_NORMALIZED) : 0;
    CloseHandle(rh);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (!rl || rl >= LD_PATH || !fl || fl >= LD_PATH || fl < rl || _wcsnicmp(fp, rp, rl) || (fp[rl] && fp[rl] != L'\\'))
        return D_ENOENT;                                   // gone, or not under the root
    char rel[LD_PATH];
    if (!WideCharToMultiByte(CP_UTF8, 0, fp + rl, -1, rel, sizeof rel, NULL, NULL)) return 63;
    for (char *c = rel; *c; c++) if (*c == '\\') *c = '/';
    if (!rel[0]) { snprintf(out, n, "/System/Volumes/Data"); return 0; }
    snprintf(out, n, "%s", rel);                           // "/Users/x": the firmlinked path, when it is this file
    d_stat64 st; int64_t v = 0; int e = 0;
    bsd_syscall(340, (int64_t)out, (int64_t)&st, 0, 0, 0, 0, &v, &e);
    if (e || st.st_ino != ino) snprintf(out, n, "/System/Volumes/Data%s", rel);
    return 0;
}

// "/.vol/<device>/<file id>[/rest]" (Carbon's FSRefs are opened so): the path it means. 1: it was one
int bsd_vol_path(const char *p, char *out, size_t n) {
    extern int vfs_path_by_id(uint32_t, uint64_t, char *, size_t);
    char *e, *f, d[LD_PATH];
    if (strncmp(p, "/.vol/", 6)) return 0;
    uint32_t dev = (uint32_t)strtoul(p + 6, &e, 10);
    if (*e != '/') return 0;
    uint64_t id = !strncmp(e + 1, "@", 1) ? 2 : strtoull(e + 1, &f, 10);   // "@": the volume's root
    if (e[1] == '@') f = e + 2;
    if (f == e + 1 || (*f && *f != '/')) return 0;
    if (vfs_path_by_id(dev, id, d, sizeof d)) return 0;
    snprintf(out, n, "%s%s", d, f);
    return 1;
}

// the file id of a macOS path's parent folder (stat64 of its dirname), or 0
static uint64_t parent_ino(const char *macpath) {
    char p[LD_PATH];
    if (!macpath || macpath[0] != '/') return 0;
    snprintf(p, sizeof p, "%s", macpath);
    size_t n = strlen(p);
    while (n > 1 && p[n - 1] == '/') p[--n] = 0;
    char *s = strrchr(p, '/');
    if (!s) return 0;
    if (s == p) s[1] = 0; else *s = 0;
    d_stat64 st; int64_t v = 0; int e = 0;
    bsd_syscall(338, (int64_t)p, (int64_t)&st, 0, 0, 0, 0, &v, &e);
    return e ? 0 : st.st_ino;
}

// fullpath: the object's full path when the caller has one (getattrlist), else NULL; opts: FSOPT_*
static int attrs_supported_opts(const uint32_t *al, const char *fullpath, uint64_t opts) {
    uint32_t cmn = al[1], vol = al[2], dirb = al[3], file = al[4], fork = al[5];
    if (fullpath) { cmn &= ~A_CMN_FULLPATH; fork &= ~A_CMNEXT_NOFIRMLINKPATH; }
    int ok = vol ? !(vol & ~A_VOL_KNOWN) && !(cmn & ~A_VOL_CMN_KNOWN) && !dirb && !file && !fork
                 : !(cmn & ~A_CMN_KNOWN) && !(dirb & ~A_DIR_KNOWN) && !(file & ~A_FILE_KNOWN) &&
                   (!fork || ((opts & FSOPT_ATTR_CMN_EXTENDED) && !(fork & ~A_CMNEXT_KNOWN)));
    if (!ok) VLOG("getattrlist: attributes common %08x vol %08x dir %08x file %08x fork %08x (options 0x%llx) not supported yet\n",
                  cmn, vol, dirb, file, fork, (unsigned long long)opts);
    return ok;
}
// For getattrlistbulk: no volume attributes there. (A folder's own, ATTR_DIR_ENTRYCOUNT and such, were refused too:
// NSFileManager then found no files in the folder, runningboardd had none of its attribute domains, and no app started
// by `open` or the Dock: "Could not find plist for domain attribute".)
int bsd_attrs_supported(const uint32_t *al, uint64_t opts) {
    int ok = attrs_supported_opts(al, NULL, opts) && !al[2];
    if (!ok) LOG("getattrlistbulk: attributes common %08x vol %08x dir %08x file %08x fork %08x (options 0x%llx) not supported yet\n",
                 al[1], al[2], al[3], al[4], al[5], (unsigned long long)opts);
    return ok;
}

// getattrlist of volume attributes: the common ones asked for (of the volume), then the volume's in bit order
// getattrlist of volume attributes: the common ones asked for (of the volume), then the volume's in bit
// order; strings (attrreference_t) after the fixed part, in the order they were packed. sf: the volume's
// struct statfs (2168 bytes: f_owner 56, f_type 60, f_flags 64, f_fssubtype 68, f_fstypename 72,
// f_mntonname 88, f_mntfromname 1112), or NULL.
// The space of a volume here: the Windows drive that holds the root folder, for every volume (as an APFS
// container's volumes share its space). total, free, available, in bytes.
void bsd_volume_space(uint64_t *total, uint64_t *freeb, uint64_t *avail) {
    ULARGE_INTEGER a = { 0 }, t = { 0 }, f = { 0 };
    char vol[LD_PATH];
    const char *r = bsd_root();
    if (r && GetVolumePathNameA(r, vol, sizeof vol)) GetDiskFreeSpaceExA(vol, &a, &t, &f);
    *total = t.QuadPart; *freeb = f.QuadPart; *avail = a.QuadPart;
}
// A volume's name as a Mac shows it: "Macintosh HD" for /, else its mount point's last part ("Data", "Preboot")
static const char *volume_name(const char *mountpoint) {
    if (!mountpoint || !strcmp(mountpoint, "/") || !*mountpoint) return "Macintosh HD";
    const char *s = strrchr(mountpoint, '/');
    return s && s[1] ? s + 1 : mountpoint;
}
static uint32_t attr_vol_entry(const uint32_t *al, const d_stat64 *st, const uint8_t *sf, uint8_t *ent, uint32_t cap) {
    uint32_t cmn = al[1], vol = al[2], o = 4, *ret = NULL;
    if (cap < 1024) return 0;
    struct { uint32_t at; const char *s; } refs[8];
    int nref = 0;
    const char *mp = sf ? (const char *)sf + 88 : "/", *vname = volume_name(mp);
    uint64_t total = 0, freeb = 0, avail = 0;
    if (vol & (A_VOL_SIZE | A_VOL_SPACEFREE | A_VOL_SPACEAVAIL | A_VOL_SPACEUSED)) bsd_volume_space(&total, &freeb, &avail);
#define PUT4(v) do { uint32_t v_ = (uint32_t)(v); memcpy(ent + o, &v_, 4); o += 4; } while (0)
#define PUT8(v) do { uint64_t v_ = (uint64_t)(v); memcpy(ent + o, &v_, 8); o += 8; } while (0)
#define REF(str) do { refs[nref].at = o; refs[nref++].s = (str); o += 8; } while (0)
    if (cmn & A_CMN_RETURNED) { ret = (uint32_t *)(ent + o); memset(ent + o, 0, 20); o += 20; }
    if (cmn & A_CMN_NAME) REF(vname);
    uint32_t vdev = sf ? *(const uint32_t *)(sf + 48) : (uint32_t)st->st_dev;   // the volume's own, not the pair's
    if (cmn & A_CMN_DEVID) PUT4(st->st_dev);
    if (cmn & A_CMN_FSID) { PUT4(vdev); PUT4(0); }
    if (cmn & A_CMN_OBJTYPE) PUT4(2);                     // the root: VDIR
    if (vol & A_VOL_FSTYPE) PUT4(sf ? *(const uint32_t *)(sf + 60) : 0x1a);
    if (vol & A_VOL_SIGNATURE) PUT4(0x4244);              // 'BD', as APFS reports
    if (vol & A_VOL_SIZE) PUT8(total);
    if (vol & A_VOL_SPACEFREE) PUT8(freeb);
    if (vol & A_VOL_SPACEAVAIL) PUT8(avail);
    if (vol & A_VOL_MINALLOCATION) PUT8(4096);
    if (vol & A_VOL_ALLOCATIONCLUMP) PUT8(4096);
    if (vol & A_VOL_IOBLOCKSIZE) PUT4(1 << 20);
    if (vol & A_VOL_OBJCOUNT) PUT4(1u << 20);
    if (vol & A_VOL_FILECOUNT) PUT4(1u << 20);
    if (vol & A_VOL_DIRCOUNT) PUT4(1u << 16);
    if (vol & A_VOL_MAXOBJCOUNT) PUT4(0xffffffffu);
    if (vol & A_VOL_MOUNTPOINT) REF(mp);
    if (vol & A_VOL_NAME) REF(vname);
    if (vol & A_VOL_MOUNTFLAGS) PUT4(sf ? *(const uint32_t *)(sf + 64) : 0x1000);
    if (vol & A_VOL_MOUNTEDDEVICE) REF(sf ? (const char *)sf + 88 + 1024 : "/dev/disk1s1");
    if (vol & A_VOL_ENCODINGSUSED) PUT8(1);               // MacRoman, as a Mac's volumes say
    if (vol & A_VOL_CAPABILITIES) {                        // vol_capabilities_attr_t: capabilities[4], valid[4]
        // format: persistent object ids, symlinks, hard links, case preserving (not sensitive), fast statfs,
        // hidden files, path from id (fsgetpath), 64-bit object ids. Without path-from-id CoreServicesInternal
        // takes file ids from CarbonCore's FileIDTree, which made up ids of its own: file reference URLs and
        // DesktopServices nodes broke (Finder found no home folder);
        // 2 TB files; interfaces: attribute lists, advisory locks, flock
        // / and the Data volume are a pair, as a Mac's (VOL_GROUPS, SHARED_SPACE; / SEALED): CarbonCore then takes a
        // path on Data as one under /. Without it, it cut the Data volume's mount point off "/Users/x" and read past
        // the end (FSPathMakeRef: osascript FILE, folders in /Library, apps LaunchServices looks up).
        extern uint32_t vfs_group_dev(void);
        int slash = sf && !strcmp((const char *)sf + 88, "/"), pair = slash || (uint32_t)st->st_dev == vfs_group_dev();
        PUT4(0x1 | 0x2 | 0x4 | 0x200 | 0x400 | 0x800 | 0x2000 | 0x4000 | 0x20000 | (pair ? 0x1800000 : 0) | (slash ? 0x2000000 : 0)); PUT4(0x2 | 0x100 | 0x200); PUT4(0); PUT4(0);
        PUT4(0x3ffffff); PUT4(0xfffff); PUT4(0); PUT4(0);
    }
    if (vol & A_VOL_UUID) {                                // one per volume (device), stable
        uint8_t u[16];
        uint64_t h = 0xcbf29ce484222325ull ^ (uint64_t)vdev;
        for (int i = 0; i < 16; i++) { h *= 0x100000001b3ull; u[i] = (uint8_t)(h >> 56); }
        u[6] = (uint8_t)((u[6] & 0x0f) | 0x40); u[8] = (uint8_t)((u[8] & 0x3f) | 0x80);
        memcpy(ent + o, u, 16); o += 16;
    }
    if (vol & A_VOL_MOUNTEXTFLAGS) PUT4(0);
    if (vol & A_VOL_FSTYPENAME) REF(sf ? (const char *)sf + 72 : "apfs");
    if (vol & A_VOL_FSSUBTYPE) PUT4(sf ? *(const uint32_t *)(sf + 68) : 0);
    if (vol & A_VOL_OWNER) PUT4(sf ? *(const uint32_t *)(sf + 56) : 0);
    if (vol & A_VOL_SPACEUSED) PUT8(total - freeb);
    if (vol & A_VOL_QUOTA_SIZE) PUT8(total);
    if (vol & A_VOL_RESERVED_SIZE) PUT8(0);
    if (vol & A_VOL_ATTRIBUTES) {                          // vol_attributes_attr_t: valid, then native (attribute_set_t each)
        for (int k = 0; k < 2; k++) {
            PUT4(A_CMN_KNOWN | A_CMN_FULLPATH); PUT4(A_VOL_KNOWN); PUT4(A_DIR_KNOWN); PUT4(A_FILE_KNOWN); PUT4(A_CMNEXT_KNOWN);
        }
    }
#undef PUT4
#undef PUT8
#undef REF
    for (int i = 0; i < nref; i++) {                       // the strings, each with its NUL
        uint32_t l = (uint32_t)strnlen(refs[i].s, 1023) + 1;
        if (o + l + 8 > cap) return 0;
        int32_t rel = (int32_t)(o - refs[i].at);
        memcpy(ent + refs[i].at, &rel, 4); memcpy(ent + refs[i].at + 4, &l, 4);
        memcpy(ent + o, refs[i].s, l - 1); ent[o + l - 1] = 0;
        o += l;
    }
    o = (o + attr_align - 1) & ~(attr_align - 1);
    if (ret) { ret[0] = cmn; ret[1] = vol; }
    memcpy(ent, &o, 4);
    return o;
}
// A path as XNU names it without firmlinks: what is on the Data volume begins with /System/Volumes/Data. FSEvents' clients
// announce the folder they watch so, and changes are told so (fsevents.c): without it no change ever matched.
static const char *no_firmlink(const char *path, const d_stat64 *st, char *out, size_t n) {
    extern uint32_t vfs_group_dev(void);
    if (!path || path[0] != '/' || (st->st_ino >> 32) == 0x0fffffff || (uint32_t)st->st_dev != vfs_group_dev() || !path[1] ||
        !strncmp(path, "/System/Volumes/", 16) || !strcmp(path, "/dev") || !strncmp(path, "/dev/", 5)) return path;
    snprintf(out, n, "/System/Volumes/Data%s", path);
    return out;
}
static uint32_t attr_entry_opts(const uint32_t *al, const char *name, const char *fullpath, const d_stat64 *st, uint8_t *ent,
                                uint32_t cap, uint64_t opts, int mountpoint) {
    uint32_t cmn = al[1], dirb = al[3], file = al[4], ext = (opts & FSOPT_ATTR_CMN_EXTENDED) ? al[5] : 0;
    int inval = (opts & FSOPT_PACK_INVAL_ATTRS) != 0;
    if (!fullpath) cmn &= ~A_CMN_FULLPATH;
    uint32_t nl = (uint32_t)strlen(name) + 1;             // with the NUL
    if (!fullpath) ext &= ~A_CMNEXT_NOFIRMLINKPATH;
    uint32_t pl = (cmn & A_CMN_FULLPATH) || (ext & A_CMNEXT_NOFIRMLINKPATH) ? (uint32_t)strlen(fullpath) + 1 : 0;
    char nfb[LD_PATH + 24];
    const char *nofirm = pl ? no_firmlink(fullpath, st, nfb, sizeof nfb) : NULL;
    uint32_t npl = nofirm ? (uint32_t)strlen(nofirm) + 1 : 0;
    int is_dir = (st->st_mode & 0170000) == S_IFDIR, lnk = (st->st_mode & 0170000) == S_IFLNK;
    if (cap < 256 + nl + pl + npl) return 0;
    uint32_t o = 4;                                       // after the length
    uint32_t *ret = NULL;
#define PUT4(v) do { uint32_t v_ = (uint32_t)(v); memcpy(ent + o, &v_, 4); o += 4; } while (0)
#define PUT8(v) do { uint64_t v_ = (uint64_t)(v); memcpy(ent + o, &v_, 8); o += 8; } while (0)
#define PUTTS(t) do { memcpy(ent + o, &(t), 16); o += 16; } while (0)
    if (cmn & A_CMN_RETURNED) { ret = (uint32_t *)(ent + o); memset(ent + o, 0, 20); o += 20; }
    uint32_t name_ref = 0;
    if (cmn & A_CMN_NAME) { name_ref = o; o += 8; }
    if (cmn & A_CMN_DEVID) PUT4(st->st_dev);
    if (cmn & A_CMN_FSID) { PUT4(st->st_dev); PUT4(0); }  // fsid_t
    if (cmn & A_CMN_OBJTYPE) PUT4(lnk ? 5 : is_dir ? 2 : (st->st_mode & 0170000) == S_IFCHR ? 4 : (st->st_mode & 0170000) == S_IFIFO ? 7 : 1);   // VLNK / VDIR / VCHR / VFIFO / VREG
    if (cmn & A_CMN_OBJID) { PUT4(st->st_ino); PUT4(0); }        // fsobj_id_t: object number, generation
    if (cmn & A_CMN_OBJPERMANENTID) { PUT4(st->st_ino); PUT4(0); }
    if (cmn & A_CMN_CRTIME) PUTTS(st->st_birthtimespec);
    if (cmn & A_CMN_MODTIME) PUTTS(st->st_mtimespec);
    if (cmn & A_CMN_CHGTIME) PUTTS(st->st_ctimespec);
    if (cmn & A_CMN_ACCTIME) PUTTS(st->st_atimespec);
    if (cmn & A_CMN_FNDRINFO) { memset(ent + o, 0, 32); o += 32; }
    if (cmn & A_CMN_OWNERID) PUT4(st->st_uid);
    if (cmn & A_CMN_GRPID) PUT4(st->st_gid);
    if (cmn & A_CMN_ACCESSMASK) PUT4(st->st_mode);
    if (cmn & A_CMN_FLAGS) PUT4(st->st_flags);
    if (cmn & A_CMN_GEN_COUNT) PUT4(1);                   // changes counted from 1 (0: not supported)
    if (cmn & A_CMN_DOCUMENT_ID) PUT4(0);                 // none assigned
    if (cmn & A_CMN_USERACCESS) {                         // as access(2) would answer: root all, else owner or other bits
        uint32_t m = st->st_mode;
        PUT4(UID == 0 ? 7u : st->st_uid == UID ? (m >> 6) & 7 : m & 7);
    }
    if (inval) {                                          // packed all the same, not marked returned
        if (cmn & A_CMN_EXTENDED_SECURITY) PUT8(8);       // an empty attrreference_t, just after itself
        if (cmn & A_CMN_UUID) { memset(ent + o, 0, 16); o += 16; }
        if (cmn & A_CMN_GRPUUID) { memset(ent + o, 0, 16); o += 16; }
    }
    if (cmn & A_CMN_FILEID) PUT8(st->st_ino);
    if (cmn & A_CMN_PARENTID) PUT8(st->st_ino == 2 ? 1 : attr_parent ? attr_parent : st->st_ino);   // a volume root: 1, as APFS
    uint32_t path_ref = 0;
    if (cmn & A_CMN_FULLPATH) { path_ref = o; o += 8; }   // attrreference_t, the string after the fixed part
    if (cmn & A_CMN_ADDEDTIME) PUTTS(st->st_birthtimespec);   // added to its folder: when it was made
    // no error: not marked returned, so nothing packed for it either. (With the four bytes there, DesktopServices read all
    // behind them wrongly: a folder's link count as its mount status, so every plain folder was a volume to Finder.)
    if ((cmn & A_CMN_ERROR) && (inval || !ret)) PUT4(0);
    if (cmn & A_CMN_DATA_PROTECT_FLAGS) PUT4(0);
    // directory attributes for a directory, file attributes for anything else; both always with
    // FSOPT_PACK_INVAL_ATTRS (the invalid ones not marked returned)
    if (is_dir || inval) {
        if (dirb & A_DIR_LINKCOUNT) PUT4(is_dir ? st->st_nlink : 0);
        if (dirb & A_DIR_ENTRYCOUNT) PUT4(is_dir && st->st_nlink > 2 ? st->st_nlink - 2 : 0);
        if (dirb & A_DIR_MOUNTSTATUS) PUT4(is_dir && mountpoint ? 1 : 0);   // DIR_MNTSTATUS_MNTPOINT
    }
    if (!is_dir || inval) {
        if (file & A_FILE_LINKCOUNT) PUT4(st->st_nlink);
        if (file & A_FILE_TOTALSIZE) PUT8(st->st_size);
        if (file & A_FILE_ALLOCSIZE) PUT8(st->st_blocks * 512);
        if (file & A_FILE_IOBLOCKSIZE) PUT4(st->st_blksize);
        if (file & A_FILE_DEVTYPE) PUT4(0);
        if (file & A_FILE_DATALENGTH) PUT8(st->st_size);
        if (file & A_FILE_DATAALLOCSIZE) PUT8(st->st_blocks * 512);
        if (file & A_FILE_RSRCLENGTH) PUT8(0);
        if (file & A_FILE_RSRCALLOCSIZE) PUT8(0);
    }
    if (ext & A_CMNEXT_LINKID) PUT8(st->st_ino);
    uint32_t nofirm_ref = 0;
    if (ext & A_CMNEXT_NOFIRMLINKPATH) { nofirm_ref = o; o += 8; }
    if (ext & A_CMNEXT_REALDEVID) {
        extern uint32_t vfs_root_dev(void);
        // the system volume's files, whose st_dev is the pair's, and / itself. (With the pair's for /, everything was on the
        // system volume to DesktopServices, so protected: Finder could make, rename, copy and delete nothing.)
        PUT4((st->st_ino >> 32) == 0x0fffffff || !strcmp(name, "/") ? vfs_root_dev() : (uint32_t)st->st_dev);
    }
    if (ext & A_CMNEXT_CLONEID) PUT8(st->st_ino);
    if (ext & A_CMNEXT_EXT_FLAGS) PUT8(0);
#undef PUT4
#undef PUT8
#undef PUTTS
    if (cmn & A_CMN_NAME) {
        int32_t rel = (int32_t)(o - name_ref);
        memcpy(ent + name_ref, &rel, 4); memcpy(ent + name_ref + 4, &nl, 4);
        memcpy(ent + o, name, nl); o += nl;
    }
    if (cmn & A_CMN_FULLPATH) {
        o = (o + 3) & ~3u;
        int32_t rel = (int32_t)(o - path_ref);
        memcpy(ent + path_ref, &rel, 4); memcpy(ent + path_ref + 4, &pl, 4);
        memcpy(ent + o, fullpath, pl); o += pl;
    }
    if (ext & A_CMNEXT_NOFIRMLINKPATH) {
        o = (o + 3) & ~3u;
        int32_t rel = (int32_t)(o - nofirm_ref);
        memcpy(ent + nofirm_ref, &rel, 4); memcpy(ent + nofirm_ref + 4, &npl, 4);
        memcpy(ent + o, nofirm, npl); o += npl;
    }
    o = (o + attr_align - 1) & ~(attr_align - 1);
    if (ret) {
        ret[0] = cmn & ~(A_CMN_ERROR | A_CMN_ABSENT);
        ret[2] = is_dir ? dirb : 0;
        ret[3] = is_dir ? 0 : file;
        ret[4] = ext;
    }
    memcpy(ent, &o, 4);
    return o;
}
uint32_t bsd_attr_entry(const uint32_t *al, const char *name, const d_stat64 *st, uint8_t *ent, uint32_t cap, uint64_t opts) {
    return attr_entry_opts(al, name, NULL, st, ent, cap, opts, 0);
}

static int64_t getattrlistbulk(fdent *e, const uint32_t *al, uint8_t *buf, uint64_t n, uint64_t opts, int *err) {
    if (!bsd_attrs_supported(al, opts)) { *err = D_EINVAL; return -1; }
    WIN32_FIND_DATAW fd;
    dirit f;
    if (!dirit_open(&f, e->path, &fd)) return 0;
    uint64_t idx = 0, used = 0;
    int full = 0;
    int64_t count = 0;
    if (al[1] & A_CMN_PARENTID) {                         // every entry's parent: this folder
        d_stat64 ds; int64_t v = 0; int de = 0;
        if (e->mac_path) bsd_syscall(338, (int64_t)e->mac_path, (int64_t)&ds, 0, 0, 0, 0, &v, &de);
        attr_parent = e->mac_path && !de ? ds.st_ino : 0;
    }
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (idx++ < e->dir_pos) continue;
        char name[1024], wp[LD_PATH];
        int nl = WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, sizeof name, NULL, NULL);   // with NUL
        snprintf(wp, sizeof wp, "%s\\%s", e->path, name);
        BY_HANDLE_FILE_INFORMATION fi;
        memset(&fi, 0, sizeof fi);
        fi.dwFileAttributes = fd.dwFileAttributes;
        fi.ftCreationTime = fd.ftCreationTime; fi.ftLastAccessTime = fd.ftLastAccessTime; fi.ftLastWriteTime = fd.ftLastWriteTime;
        fi.nFileSizeHigh = fd.nFileSizeHigh; fi.nFileSizeLow = fd.nFileSizeLow;
        fi.nNumberOfLinks = 1;
        fi.nFileIndexLow = (DWORD)f.id; fi.nFileIndexHigh = (DWORD)(f.id >> 32);
        d_stat64 st;
        int lnk = nl > 13 && !strcmp(name + nl - 13, LINK_SUFFIX);   // nl counts the NUL
        fill_stat(&st, &fi, lnk ? NULL : wp, FD_FILE);
        if (lnk) { extern uint32_t vfs_group_dev(void); st.st_dev = (int32_t)vfs_group_dev(); }
        if (f.change.QuadPart > 0) st.st_ctimespec = ft_to_ts((FILETIME){ f.change.LowPart, (DWORD)f.change.HighPart });
        if (lnk) {
            nl -= 12; name[nl - 1] = 0;
            st.st_mode = S_IFLNK | 0755;
            st.st_size = (int64_t)(((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow);   // the target's length
        } else if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK) {
            char t[1024]; int64_t tl = 0;
            st.st_mode = S_IFLNK | 0755;
            st.st_size = ntfs_readlink(wp, t, sizeof t, &tl) ? 0 : tl;
        }
        uint8_t ent[1400];
        uint32_t o = bsd_attr_entry(al, name, &st, ent, sizeof ent, opts);
        if (!o) continue;                                 // name too long for our scratch entry
        if (used + o > n) { idx--; full = 1; break; }
        memcpy(buf + used, ent, o);
        used += o;
        count++;
        e->dir_pos = idx;
    } while (dirit_next(&f, &fd));
    dirit_close(&f);
    int k = e->dir_pos >= DEV_POS ? (int)(e->dir_pos - DEV_POS) : 0;
    for (char name[32]; !full && is_dev_dir(e) && dev_entry(&k, name, sizeof name); ) {
        char p[48]; d_stat64 st; uint8_t ent[1400];
        snprintf(p, sizeof p, "/dev/%s", name);
        if (stat_path_nofollow(p, &st)) continue;
        uint32_t o = bsd_attr_entry(al, name, &st, ent, sizeof ent, opts);
        if (!o) continue;
        if (used + o > n) break;
        memcpy(buf + used, ent, o);
        used += o; count++;
        e->dir_pos = DEV_POS + (uint64_t)k;
    }
    attr_parent = 0;
    return count;
}

// ---- the terminal ----------------------------------------------------------------------------
// The console is the tty. Like a tty, its state is shared by every process on
// it: the termios and the foreground process group live in a named section per
// console (tty_shared). The console itself stays in raw VT-input mode, and
// reads do what the tty line discipline does: in canonical mode (ICANON) a line
// is edited here (echo, erase, ^U, ^W, ^V, ^R), handed out on Enter, and ^D at
// the start of a line is end of file; otherwise bytes are handed out as typed
// (arrow keys as escape sequences, as readline expects). Waiting for keys is
// interruptible, so signals end a read in either mode. ISIG keeps the console's
// own Ctrl-C handling (ENABLE_PROCESSED_INPUT): it reaches every process on the
// console, and signal.c passes it on only in the foreground process group.
#define TIOCGETA   0x40487413
#define TIOCSETA   0x80487414
#define TIOCSETAW  0x80487415
#define TIOCSETAF  0x80487416
#define TIOCGWINSZ 0x40087468
#define TIOCSWINSZ 0x80087467
#define TIOCGPGRP  0x40047477
#define TIOCSPGRP  0x80047476
#define TIOCSCTTY  0x20007461
#define TIOCNOTTY  0x20007471
#define TIOCOUTQ   0x40047473
#define TIOCFLUSH  0x80047410
#define TIOCDRAIN  0x2000745e
#undef FIONREAD                        // winsock's (same values)
#undef FIONBIO
#define FIONREAD   0x4004667f
#define FIONBIO    0x8004667e
#define FIOCLEX    0x20006601
#define FIONCLEX   0x20006602
// c_iflag
#define T_INLCR  0x40
#define T_IGNCR  0x80
#define T_ICRNL  0x100
// c_lflag
#define T_ECHOKE 0x1
#define T_ECHOE  0x2
#define T_ECHOK  0x4
#define T_ECHO   0x8
#define T_ECHONL 0x10
#define T_ECHOCTL 0x40
#define T_ISIG   0x80
#define T_ICANON 0x100
#define T_IEXTEN 0x400
#define T_NOFLSH 0x80000000u
// c_cc
#define T_VEOF 0
#define T_VEOL 1
#define T_VEOL2 2
#define T_VERASE 3
#define T_VWERASE 4
#define T_VKILL 5
#define T_VREPRINT 6
#define T_VINTR 8
#define T_VQUIT 9
#define T_VSUSP 10
#define T_VLNEXT 14

typedef struct { uint64_t iflag, oflag, cflag, lflag; uint8_t cc[20]; uint32_t pad; uint64_t ispeed, ospeed; } d_termios;   // 72 bytes
static const d_termios tio_default = {
    0x2B02,                            // BRKINT ICRNL IXON IXANY IMAXBEL
    0x3,                               // OPOST ONLCR
    0x4B00,                            // CREAD CS8 HUPCL
    0x5CF,                             // ECHOKE ECHOE ECHOK ECHO ECHOCTL ISIG ICANON IEXTEN
    // VEOF VEOL VEOL2 VERASE VWERASE VKILL VREPRINT - VINTR VQUIT VSUSP VDSUSP VSTART VSTOP VLNEXT VDISCARD VMIN VTIME VSTATUS
    { 4, 0xff, 0xff, 0x7f, 0x17, 0x15, 0x12, 0, 3, 0x1c, 0x1a, 0x19, 0x11, 0x13, 0x16, 0x0f, 1, 0, 0x14, 0 },
    0, 38400, 38400 };
typedef struct {
    d_termios t;
    volatile LONG fg_pgrp;             // tcsetpgrp; 0: none set (every group is in the foreground)
} tty_shared;
static tty_shared tty_local = { tio_default, 0 };   // no console: this process only
static tty_shared *tsh = &tty_local;
#define TIO (&tsh->t)

static HANDLE con_in = INVALID_HANDLE_VALUE, con_out = INVALID_HANDLE_VALUE;
static DWORD con_in_mode0, con_out_mode0;
static UINT con_cp0, con_out_cp0;
// the line being edited (canonical mode), and what is ready to hand out
static uint8_t con_line[4096];
static DWORD con_line_len;
static int con_lnext;                  // ^V: the next byte is literal
static uint8_t con_buf[4096];          // ready to hand out (a line, in canonical mode)
static DWORD con_buf_pos, con_buf_len;
static uint8_t con_rq[1024];           // read from the console, not processed yet
static DWORD con_rq_pos, con_rq_len;
static volatile LONG con_intr;         // a signal key came: the pending input goes (unless NOFLSH)

static void con_flush(void) {
    con_buf_pos = con_buf_len = 0; con_line_len = 0; con_lnext = 0; con_rq_pos = con_rq_len = 0;
    if (con_in != INVALID_HANDLE_VALUE) FlushConsoleInputBuffer(con_in);
}

static void tty_apply(void) {          // the console mode for the current termios
    DWORD m;
    if (con_in == INVALID_HANDLE_VALUE || !GetConsoleMode(con_in, &m)) return;
    m &= ~(DWORD)(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_WINDOW_INPUT | ENABLE_MOUSE_INPUT);
    m |= ENABLE_VIRTUAL_TERMINAL_INPUT;
    if (TIO->lflag & T_ISIG) m |= ENABLE_PROCESSED_INPUT;
    SetConsoleMode(con_in, m);
}

static void tty_init(void) {
    con_in = CreateFileA("CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    con_out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (con_in != INVALID_HANDLE_VALUE && !GetConsoleMode(con_in, &con_in_mode0)) { CloseHandle(con_in); con_in = INVALID_HANDLE_VALUE; }
    if (con_out != INVALID_HANDLE_VALUE && !GetConsoleMode(con_out, &con_out_mode0)) { CloseHandle(con_out); con_out = INVALID_HANDLE_VALUE; }
    if (con_in == INVALID_HANDLE_VALUE && con_out == INVALID_HANDLE_VALUE) return;
    con_cp0 = GetConsoleCP(); con_out_cp0 = GetConsoleOutputCP();
    SetConsoleCP(CP_UTF8); SetConsoleOutputCP(CP_UTF8);    // macOS programs speak UTF-8
    if (con_out != INVALID_HANDLE_VALUE) SetConsoleMode(con_out, con_out_mode0 | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    HWND w = GetConsoleWindow();       // one per console (pseudoconsoles too)
    if (w) {
        char name[64];
        snprintf(name, sizeof name, "Local\\xnuwin-tty-%llx", (unsigned long long)(uintptr_t)w);
        HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(tty_shared), name);
        int fresh = m && GetLastError() != ERROR_ALREADY_EXISTS;
        tty_shared *s = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(tty_shared)) : NULL;
        if (s) { if (fresh) *s = tty_local; tsh = s; }     // the first process on the console sets it up
    }
    tty_apply();
}

// The process Windows started puts the console back as it found it.
void bsd_at_exit(void) {
    extern int xnuwin_from_windows(void);
    if (!xnuwin_from_windows()) return;    // children leave it to the shell
    if (con_in != INVALID_HANDLE_VALUE) SetConsoleMode(con_in, con_in_mode0);
    if (con_out != INVALID_HANDLE_VALUE) SetConsoleMode(con_out, con_out_mode0);
    if (con_cp0) { SetConsoleCP(con_cp0); SetConsoleOutputCP(con_out_cp0); }
}

// The terminal's foreground process group: the one tcsetpgrp named, while its
// leader lives (a group whose leader is gone, or none set: every group).
static int32_t tty_fg(void) {
    int32_t fg = tsh->fg_pgrp;
    extern int sig_pid_alive(int32_t pid);
    return fg && sig_pid_alive(fg) ? fg : 0;
}
int bsd_tty_foreground(void) { int32_t fg = tty_fg(); return !fg || fg == xnuwin_pgid; }
void bsd_tty_intr(void) { if (!(TIO->lflag & T_NOFLSH)) con_intr = 1; }   // Ctrl-C (signal.c)

static void tty_winsize(uint16_t *ws) {
    CONSOLE_SCREEN_BUFFER_INFO ci;
    if (con_out != INVALID_HANDLE_VALUE && GetConsoleScreenBufferInfo(con_out, &ci)) {
        ws[0] = (uint16_t)(ci.srWindow.Bottom - ci.srWindow.Top + 1);
        ws[1] = (uint16_t)(ci.srWindow.Right - ci.srWindow.Left + 1);
    } else { ws[0] = 24; ws[1] = 80; }
    ws[2] = ws[3] = 0;
}

// Wait until a key that makes characters is queued (or a signal comes) without
// a blocked ReadFile: a cancelled console read stays queued in the console host
// and would swallow the next key. Records that make no characters (key
// releases, Shift alone, focus, mouse) are dropped.
static int console_key_ready(HANDLE h, swapblk *b) {
    for (;;) {
        INPUT_RECORD r[64]; DWORD k = 0, junk = 0;
        if (PeekConsoleInputW(h, r, 64, &k) && k) {
            for (; junk < k; junk++) {
                KEY_EVENT_RECORD *ke = &r[junk].Event.KeyEvent;
                if (r[junk].EventType != KEY_EVENT || !ke->bKeyDown) continue;
                WORD vk = ke->wVirtualKeyCode;
                if (ke->uChar.UnicodeChar || (vk >= VK_PRIOR && vk <= VK_DOWN) || vk == VK_INSERT || vk == VK_DELETE ||
                    (vk >= VK_F1 && vk <= VK_F12)) break;
            }
            if (junk == 0) return 0;
            ReadConsoleInputW(h, r, junk, &k);          // drop what makes no characters
            continue;
        }
        if (sig_wait(b, 1, &h, INFINITE) == -2) return D_EINTR;
    }
}

static void con_echo(const void *s, DWORD n) {
    DWORD w;
    if (n && con_out != INVALID_HANDLE_VALUE) WriteFile(con_out, s, n, &w, NULL);
}
static void con_echo_char(uint8_t c) {
    uint64_t l = TIO->lflag;
    if (c == '\n') { if (l & (T_ECHO | T_ECHONL)) con_echo("\r\n", 2); return; }
    if (!(l & T_ECHO)) return;
    if (c < 0x20 && c != '\t' && (l & T_ECHOCTL)) { uint8_t s[2] = { '^', (uint8_t)(c + 64) }; con_echo(s, 2); }
    else if (c == 0x7f && (l & T_ECHOCTL)) con_echo("^?", 2);
    else con_echo(&c, 1);
}
static int echo_width(uint8_t c) { return (c < 0x20 && c != '\t') || c == 0x7f ? 2 : 1; }
static void con_rubout(int n) {        // erase n cells before the cursor
    for (int i = 0; i < n; i++) con_echo((TIO->lflag & T_ECHOE) ? "\b \b" : "\b", (TIO->lflag & T_ECHOE) ? 3 : 1);
}
static void con_erase_char(void) {     // one character (UTF-8 aware) off the line
    if (!con_line_len) return;
    DWORD i = con_line_len - 1;
    while (i > 0 && (con_line[i] & 0xC0) == 0x80) i--;
    int w = (con_line[i] & 0x80) ? 1 : echo_width(con_line[i]);
    con_line_len = i;
    if (TIO->lflag & T_ECHO) con_rubout(w);
}

// One byte of input in canonical mode; 1 when a line (or end of file) is complete.
static int con_canon_byte(uint8_t c, int *eof) {
    const d_termios *t = TIO;
    if (con_lnext) { con_lnext = 0; goto add; }
    if ((t->lflag & T_IEXTEN) && c == t->cc[T_VLNEXT]) { con_lnext = 1; if (t->lflag & T_ECHO) con_echo("^\b", 2); return 0; }
    if (c == t->cc[T_VERASE] || c == 0x08) { con_erase_char(); return 0; }
    if (c == t->cc[T_VKILL]) {
        if ((t->lflag & T_ECHOKE) || !(t->lflag & T_ECHOK)) while (con_line_len) con_erase_char();
        else { con_line_len = 0; con_echo("\r\n", 2); }
        return 0;
    }
    if ((t->lflag & T_IEXTEN) && c == t->cc[T_VWERASE]) {
        while (con_line_len && (con_line[con_line_len - 1] == ' ' || con_line[con_line_len - 1] == '\t')) con_erase_char();
        while (con_line_len && con_line[con_line_len - 1] != ' ' && con_line[con_line_len - 1] != '\t') con_erase_char();
        return 0;
    }
    if ((t->lflag & T_IEXTEN) && c == t->cc[T_VREPRINT]) {
        con_echo_char(c); con_echo("\r\n", 2);
        for (DWORD i = 0; i < con_line_len; i++) con_echo_char(con_line[i]);
        return 0;
    }
    if (c == t->cc[T_VEOF]) { if (!con_line_len) *eof = 1; return 1; }   // the line so far, without a newline
    if ((t->lflag & T_ISIG) && (c == t->cc[T_VQUIT] || c == t->cc[T_VINTR])) {     // (^C itself comes as a console event)
        con_echo_char(c);
        if (!(t->lflag & T_NOFLSH)) con_line_len = 0;
        sig_raise(c == t->cc[T_VQUIT] ? 3 : D_SIGINT);
        return 0;
    }
    if ((t->lflag & T_ISIG) && c == t->cc[T_VSUSP]) {      // (seen here only while a program reads the console)
        extern int sig_kill(int32_t pid, int sig);
        con_echo_char(c);
        if (!(t->lflag & T_NOFLSH)) con_line_len = 0;
        sig_kill(0, 18);                                   // SIGTSTP
        return 0;
    }
add:
    if (con_line_len < sizeof con_line - 1 || c == '\n') {
        con_line[con_line_len++] = c;
        con_echo_char(c);
    }
    return c == '\n' || (c == t->cc[T_VEOL] && c != 0xff) || (c == t->cc[T_VEOL2] && c != 0xff);
}

// read(2) from the console, as the tty line discipline would hand it out
static int64_t console_read(fdent *e, uint8_t *buf, DWORD n, int *err) {
    swapblk *b = blk();
    if (!n) return 0;
    for (;;) {
        if (con_intr) { con_intr = 0; con_buf_pos = con_buf_len = 0; con_line_len = 0; con_rq_pos = con_rq_len = 0; }
        if (con_buf_pos < con_buf_len) {
            DWORD k = con_buf_len - con_buf_pos < n ? con_buf_len - con_buf_pos : n;
            memcpy(buf, con_buf + con_buf_pos, k);
            con_buf_pos += k;
            return k;
        }
        if (con_rq_pos >= con_rq_len) {    // nothing typed yet: wait for keys, then take what is there
            if (console_key_ready(e->h, b)) { *err = D_EINTR; return -1; }
            DWORD got = 0;
            if (!ReadFile(e->h, con_rq, sizeof con_rq, &got, NULL)) {
                DWORD le = GetLastError();
                if (le != ERROR_OPERATION_ABORTED) { *err = errno_from_win(le); return -1; }
                got = 0;
            }
            con_rq_pos = 0; con_rq_len = got;
        }
        // Bytes are processed as they are read, in the mode of that moment (what a
        // raw-mode reader left typed ahead gets line editing if the mode changes).
        const d_termios *t = TIO;
        int canon = (t->lflag & T_ICANON) != 0;
        DWORD o = 0;
        while (con_rq_pos < con_rq_len) {
            uint8_t c = con_rq[con_rq_pos++];
            if (c == '\r') { if (t->iflag & T_IGNCR) continue; if (t->iflag & T_ICRNL) c = '\n'; }
            else if (c == '\n' && (t->iflag & T_INLCR)) c = '\r';
            if (!canon) {
                buf[o++] = c;
                if (t->lflag & T_ECHO) con_echo_char(c);
                if (o == n) break;
                continue;
            }
            int eof = 0;
            if (con_canon_byte(c, &eof)) {     // a line: hand it out; what was typed after it waits in con_rq
                if (eof) return 0;
                memcpy(con_buf, con_line, con_line_len);
                con_buf_pos = 0; con_buf_len = con_line_len;
                con_line_len = 0;
                break;
            }
        }
        if (!canon && o) return o;
    }
}

static int console_pending(void) {     // FIONREAD: characters ready to read
    return (int)(con_buf_len - con_buf_pos) + ((TIO->lflag & T_ICANON) ? 0 : (int)(con_rq_len - con_rq_pos));
}

// ---- sysctl ---------------------------------------------------------------------------------
#define CTL_KERN 1
#define CTL_HW 6
static int sysctl_str(void *old, size_t *oldlenp, const char *s) {
    size_t n = strlen(s) + 1;
    if (old) { if (*oldlenp < n) return D_ENOMEM; memcpy(old, s, n); }
    *oldlenp = n;
    return 0;
}
static int sysctl_int(void *old, size_t *oldlenp, int64_t v, size_t size) {
    if (old) { if (*oldlenp < size) return D_ENOMEM; memcpy(old, &v, size); }
    *oldlenp = size;
    return 0;
}

// When Windows booted, in microseconds since 1970: Windows records it (SystemTimeOfDayInformation),
// so every process reads the same value
static uint64_t boot_time_us(void) {
    static uint64_t us;
    if (!us) {
        typedef LONG (WINAPI *nqsi_t)(ULONG, PVOID, ULONG, PULONG);
        nqsi_t q = (nqsi_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
        uint64_t tod[6] = { 0 };                           // BootTime, CurrentTime, TimeZoneBias, ... (FILETIME units)
        if (q && q(3, tod, sizeof tod, NULL) >= 0 && tod[0] > 116444736000000000ull) us = (tod[0] - 116444736000000000ull) / 10;
        else {
            FILETIME ft; GetSystemTimeAsFileTime(&ft);
            us = ((((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ull) / 10 - GetTickCount64() * 1000;
        }
    }
    return us;
}

// The installed system's version and build, from its SystemVersion.plist. (They were a fixed 15.7 and 24G0: on 15.8.3
// LaunchServices held every app of the system for one too new for this Mac: "no entry" signs over the Dock's icons,
// and `open` found no program for anything.)
static const char *system_version(int build) {
    static char v[2][32];
    static volatile LONG done;
    if (!done) {
        uint64_t n = 0;
        const uint8_t *f = vfs_slurp("/System/Library/CoreServices/SystemVersion.plist", &n);
        char t[2048] = "";
        if (f) memcpy(t, f, n < sizeof t - 1 ? (size_t)n : sizeof t - 1);
        static const char *key[2] = { "<key>ProductVersion</key>", "<key>ProductBuildVersion</key>" }, *dflt[2] = { "15.7", "24G0" };
        for (int i = 0; i < 2; i++) {
            const char *k = strstr(t, key[i]), *a = k ? strstr(k, "<string>") : NULL, *b = a ? strstr(a, "</string>") : NULL;
            if (b && b - a > 8 && b - a < 8 + 32) snprintf(v[i], sizeof v[i], "%.*s", (int)(b - a - 8), a + 8);
            else strcpy(v[i], dflt[i]);
        }
        InterlockedExchange(&done, 1);
    }
    return v[build];
}
// hw.cputype and the rest that build tools, Homebrew and language runtimes ask about the processor. 1: answered
static int sysctl_cpu(const char *name, void *old, size_t *oldlenp, int *r) {
    static const struct { const char *n; int64_t v; int size; } fixed[] = {
        { "hw.cputype", 0x01000007, 4 }, { "hw.cpusubtype", 8, 4 }, { "hw.cpu64bit_capable", 1, 4 }, { "hw.byteorder", 1234, 4 },
        { "hw.cpufamily", 0x1cf8a03e, 4 },                     // Comet Lake, the iMac20,1's (hw.model)
        { "hw.cpusubfamily", 0, 4 }, { "hw.packages", 1, 4 }, { "hw.nperflevels", 1, 4 }, { "hw.tbfrequency", 1000000000, 8 },
        { "hw.optional.x86_64", 1, 4 }, { "hw.optional.floatingpoint", 1, 4 }, { "hw.optional.arm64", 0, 4 },
        { "machdep.cpu.address_bits.virtual", 48, 4 }, { "sysctl.proc_native", 1, 4 },
    };
    // (hw.optional.avx1_0 stays unanswered: told of AVX, the window server also reads machdep.cpu.leaf7_features and
    // more of a real display driver, and ended at its start in CoreDisplay, CGXOnlineEnabledHardwareDisplayDevices)
    static const struct { const char *n; int leaf, reg, bit; } feat[] = {
        { "mmx", 1, 3, 23 }, { "sse", 1, 3, 25 }, { "sse2", 1, 3, 26 }, { "sse3", 1, 2, 0 }, { "supplementalsse3", 1, 2, 9 },
        { "sse4_1", 1, 2, 19 }, { "sse4_2", 1, 2, 20 }, { "aes", 1, 2, 25 }, { "rdrand", 1, 2, 30 },
        { "f16c", 1, 2, 29 }, { "fma", 1, 2, 12 }, { "bmi1", 7, 1, 3 }, { "avx2_0", 7, 1, 5 }, { "bmi2", 7, 1, 8 }, { "adx", 7, 1, 19 },
        { "enfstrg", 7, 1, 9 }, { "avx512f", 7, 1, 16 },
    };
    for (size_t i = 0; i < sizeof fixed / sizeof *fixed; i++)
        if (!strcmp(name, fixed[i].n)) { *r = sysctl_int(old, oldlenp, fixed[i].v, (size_t)fixed[i].size); return 1; }
    int c[4];
    if (!strncmp(name, "hw.optional.", 12))
        for (size_t i = 0; i < sizeof feat / sizeof *feat; i++)
            if (!strcmp(name + 12, feat[i].n)) {
                __asm__("cpuid" : "=a"(c[0]), "=b"(c[1]), "=c"(c[2]), "=d"(c[3]) : "a"(feat[i].leaf), "c"(0));
                *r = sysctl_int(old, oldlenp, (c[feat[i].reg] >> feat[i].bit) & 1, 4);
                return 1;
            }
    if (!strcmp(name, "machdep.cpu.brand_string") || !strcmp(name, "machdep.cpu.vendor")) {
        char t[52] = "";
        if (name[12] == 'v') {
            __asm__("cpuid" : "=a"(c[0]), "=b"(c[1]), "=c"(c[2]), "=d"(c[3]) : "a"(0), "c"(0));
            memcpy(t, &c[1], 4); memcpy(t + 4, &c[3], 4); memcpy(t + 8, &c[2], 4);
        } else for (int i = 0; i < 3; i++) {
            __asm__("cpuid" : "=a"(c[0]), "=b"(c[1]), "=c"(c[2]), "=d"(c[3]) : "a"(0x80000002 + i), "c"(0));
            memcpy(t + 16 * i, c, 16);
        }
        *r = sysctl_str(old, oldlenp, t);
        return 1;
    }
    if (!strcmp(name, "machdep.cpu.core_count") || !strcmp(name, "machdep.cpu.thread_count")) {
        SYSTEM_INFO si; GetSystemInfo(&si);
        *r = sysctl_int(old, oldlenp, si.dwNumberOfProcessors, 4);
        return 1;
    }
    return 0;
}

// the new value of the call in progress (kern.devname reads its dev_t); shared by threads, set and read within one call
static const void *volatile sysctl_new;
static volatile size_t sysctl_newlen;
static int sysctl_by_name_quiet(const char *name, void *old, size_t *oldlenp) {
    if (!strcmp(name, "kern.devname")) {                   // devname_r(dev, S_IFCHR): ttyname() of a pty
        if (!sysctl_new || sysctl_newlen < 4) return old ? D_EINVAL : sysctl_str(old, oldlenp, "ttys000");
        uint32_t dev = *(const uint32_t *)sysctl_new;
        char nm[32];
        if (dev >> 24 == 16) snprintf(nm, sizeof nm, "ttys%03u", dev & 0xffffff);
        else if (dev >> 24 == 15) snprintf(nm, sizeof nm, "ptmx");
        else if (dev == 0x4000000) snprintf(nm, sizeof nm, "console");
        else return D_ENOENT;
        return sysctl_str(old, oldlenp, nm);
    }
    SYSTEM_INFO si; GetSystemInfo(&si);
    MEMORYSTATUSEX ms; ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms);
    if (!strcmp(name, "kern.ostype")) return sysctl_str(old, oldlenp, "Darwin");
    if (!strcmp(name, "kern.osrelease")) return sysctl_str(old, oldlenp, "24.6.0");
    if (!strcmp(name, "kern.osversion")) return sysctl_str(old, oldlenp, system_version(1));
    if (!strcmp(name, "kern.osproductversion")) return sysctl_str(old, oldlenp, system_version(0));
    if (!strcmp(name, "kern.version")) return sysctl_str(old, oldlenp, "Darwin Kernel Version 24.6.0: xnuwin");
    if (!strcmp(name, "kern.hostname")) return sysctl_str(old, oldlenp, "xnuwin");
    // launchd (pid 1) insists on boot-args; XNUWIN_BOOTARGS sets them ("-s": single-user, a shell on the console)
    if (!strcmp(name, "kern.bootargs")) { char ba[256] = ""; GetEnvironmentVariableA("XNUWIN_BOOTARGS", ba, sizeof ba); return sysctl_str(old, oldlenp, ba); }
    if (!strcmp(name, "hw.osenvironment") || !strcmp(name, "hw.target")) return sysctl_str(old, oldlenp, "");
    if (!strcmp(name, "kern.boottime")) {                  // struct timeval: when Windows booted
        uint64_t us = boot_time_us();
        int64_t tv[2] = { (int64_t)(us / 1000000), (int64_t)(us % 1000000) };
        if (old) { if (*oldlenp < 16) return D_ENOMEM; memcpy(old, tv, 16); }
        *oldlenp = 16;
        return 0;
    }
    if (!strcmp(name, "kern.bootsessionuuid")) {           // one per boot (libtrace names log files by it): from the boot time
        uint64_t us = boot_time_us(), h = 0xcbf29ce484222325ull, h2;
        for (int i = 0; i < 8; i++) { h ^= (us >> (8 * i)) & 0xff; h *= 0x100000001b3ull; }
        h2 = h * 0x9e3779b97f4a7c15ull ^ us;
        char u[40];
        snprintf(u, sizeof u, "%08X-%04X-4%03X-%04X-%012llX", (unsigned)(h >> 32), (unsigned)(h >> 16) & 0xffff, (unsigned)h & 0xfff,
                 0x8000u | ((unsigned)(h2 >> 48) & 0x3fff), (unsigned long long)(h2 & 0xffffffffffffull));
        return sysctl_str(old, oldlenp, u);
    }
    // the Sandbox kext's sentinel, ".sb-" and 8 hex digits, one per boot. Security's keychains (System.keychain:
    // systemkeychain -C) ask it as they create one, and remove the new file without it
    if (!strcmp(name, "security.mac.sandbox.sentinel")) {
        uint64_t us = boot_time_us();
        char s[16];
        snprintf(s, sizeof s, ".sb-%08x", (unsigned)((us * 0x9e3779b97f4a7c15ull) >> 32));
        return sysctl_str(old, oldlenp, s);
    }
    if (!strcmp(name, "kern.osproductversioncompat")) return sysctl_str(old, oldlenp, "10.16");   // what old apps are told
    if (!strcmp(name, "kern.netboot")) return sysctl_int(old, oldlenp, 0, 4);
    if (!strcmp(name, "kern.maxproc") || !strcmp(name, "kern.maxprocperuid")) return sysctl_int(old, oldlenp, 4000, 4);
    if (!strcmp(name, "kern.maxfiles") || !strcmp(name, "kern.maxfilesperproc")) return sysctl_int(old, oldlenp, 65536, 4);
    // the workqueue's limits, XNU's values. Daemons size their own pools by them: opendirectoryd lets
    // wq_max_threads / 2 requests work at once, and without an answer it took whatever its stack held.
    if (!strcmp(name, "kern.wq_max_threads")) return sysctl_int(old, oldlenp, 512, 4);
    if (!strcmp(name, "kern.wq_max_constrained_threads")) return sysctl_int(old, oldlenp, 64, 4);
    // what kind of system this is: launchd works it out at boot and sets it, everybody else reads it (with nothing there,
    // each works it out for itself, and os_variant_copy_description ended coreaudiod: "os_variant had unexpected status")
    if (!strcmp(name, "kern.osvariant_status")) {
        uint64_t a[2] = { xnuwin_pid == 1 && sysctl_new && sysctl_newlen >= 8, 0 }, o[4] = { 0 };
        if (a[0]) memcpy(&a[1], sysctl_new, 8);
        server_call(blk(), OP_OSVARIANT, a, 2, NULL, 0, o, NULL, NULL);
        return sysctl_int(old, oldlenp, (int64_t)o[0], 8);
    }
    if (!strcmp(name, "kern.minimalboot") || !strcmp(name, "kern.serverperfmode") || !strcmp(name, "hw.ephemeral_storage") ||
        !strcmp(name, "kern.initproc_spawned"))
        return sysctl_int(old, oldlenp, 0, 4);
    // not shutting down: XNU's answer until launchd starts a shutdown. sharedfilelistd asks it before each list
    // request it serves (not what kept Finder's sidebar empty: that was csops)
    if (!strcmp(name, "kern.willshutdown")) return sysctl_int(old, oldlenp, 0, 4);
    if (!strcmp(name, "hw.machine")) return sysctl_str(old, oldlenp, "x86_64");
    // a real Intel Mac that macOS 15 supports (the registry's platform device says the same, server/iokit.c): what is
    // known per model (its icon, Finder's "Locations" computer item; LaunchServices' model code) was "?" for xnuwin1,1
    if (!strcmp(name, "hw.model")) return sysctl_str(old, oldlenp, "iMac20,1");
    if (!strcmp(name, "hw.ncpu") || !strcmp(name, "hw.activecpu") || !strcmp(name, "hw.logicalcpu") ||
        !strcmp(name, "hw.physicalcpu") || !strcmp(name, "hw.logicalcpu_max") || !strcmp(name, "hw.physicalcpu_max"))
        return sysctl_int(old, oldlenp, si.dwNumberOfProcessors, 4);
    if (!strcmp(name, "hw.pagesize") || !strcmp(name, "vm.pagesize")) return sysctl_int(old, oldlenp, 4096, *oldlenp >= 8 ? 8 : 4);
    if (!strcmp(name, "hw.memsize")) return sysctl_int(old, oldlenp, (int64_t)ms.ullTotalPhys, 8);
    if (!strcmp(name, "kern.argmax")) return sysctl_int(old, oldlenp, 1048576, 4);
    if (!strcmp(name, "hw.cachelinesize")) return sysctl_int(old, oldlenp, 64, *oldlenp >= 8 ? 8 : 4);
    if (!strcmp(name, "sysctl.proc_cputype")) return sysctl_int(old, oldlenp, 0x01000007, 4);   // of a pid behind it: all are x86_64
    if (!strcmp(name, "vm.loadavg")) {                     // struct loadavg: three numbers, and what 1.0 is
        int32_t v[6] = { 0 };
        if (old) {
            uint64_t o[4] = { 0 }; uint8_t *out = NULL; uint32_t outlen = 0;
            if (*oldlenp < sizeof v) return D_ENOMEM;
            if (server_call(blk(), OP_LOADAVG, NULL, 0, NULL, 0, o, &out, &outlen)) { free(out); return D_ENOENT; }
            free(out);
            for (int i = 0; i < 3; i++) v[i] = (int32_t)o[i];
            v[4] = 2048;
            memcpy(old, v, sizeof v);
        }
        *oldlenp = sizeof v;
        return 0;
    }
    if (!strcmp(name, "vm.swapusage")) {                   // struct xsw_usage: total, free, used, page size: Windows's page files
        uint64_t v[4] = { 0, 0, 0, 4096 };
        if (old) {
            typedef LONG (NTAPI *query_t)(ULONG, PVOID, ULONG, PULONG);
            query_t query = (query_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
            _Alignas(8) uint8_t pf[8192]; ULONG got = 0;
            if (*oldlenp < sizeof v) return D_ENOMEM;
            if (query && query(18 /* SystemPageFileInformation */, pf, sizeof pf, &got) >= 0 && got)
                for (const uint32_t *f = (const uint32_t *)pf;; f = (const uint32_t *)((const uint8_t *)f + f[0])) {
                    v[0] += (uint64_t)f[1] << 12; v[2] += (uint64_t)f[2] << 12;
                    if (!f[0]) break;
                }
            v[1] = v[0] - v[2];
            memcpy(old, v, sizeof v);
        }
        *oldlenp = sizeof v;
        return 0;
    }
    if (!strcmp(name, "sysctl.proc_translated")) return sysctl_int(old, oldlenp, 0, 4);
    if (!strcmp(name, "kern.secure_kernel") || !strcmp(name, "security.mac.amfi.developer_mode_status") ||
        !strcmp(name, "security.mac.lockdown_mode_state"))
        return sysctl_int(old, oldlenp, 0, 4);
    // booted from a read-only system volume with a Data volume firmlinked in, as xnuwin lays / out (DesktopServices'
    // TCFURLInfo::BootedROSP decides how it walks paths by it)
    if (!strcmp(name, "vfs.generic.apfs.rosp")) return sysctl_int(old, oldlenp, 1, 4);
    int r;
    if (sysctl_cpu(name, old, oldlenp, &r)) { VLOG("sysctl %s: asked\n", name); return r; }
    return D_ENOENT;
}
static int sysctl_by_name(const char *name, void *old, size_t *oldlenp) {
    int r = sysctl_by_name_quiet(name, old, oldlenp);
    if (r == D_ENOENT) VLOG("sysctlbyname(\"%s\") not supported yet\n", name);
    else if (verbose > 1) LOG("sysctlbyname(\"%s\")\n", name);
    return r;
}

// The macOS main thread runs on a stack the loader allocated (xnuwin_stack_*).
extern uint64_t xnuwin_stack_lo, xnuwin_stack_hi;
static void main_stack(uint64_t *top, uint64_t *size) {
    if (xnuwin_stack_hi) { *top = xnuwin_stack_hi; *size = xnuwin_stack_hi - xnuwin_stack_lo; return; }
    uint64_t *t = teb64();
    *top = t[1];                                       // NT_TIB.StackBase
    uint64_t dealloc = *(uint64_t *)((uint8_t *)t + 0x1478);   // TEB.DeallocationStack
    *size = *top - dealloc;
}

// sysctlbyname() in libc first asks {0, 3} (name2mib) for a MIB, then calls
// sysctl() with it. Names we answer get a private MIB {CTL_XNUWIN, index}.
#define CTL_XNUWIN 0x7fff
static char known_names[64][64];
static int nknown;
static int sysctl_name2mib(const char *name, int *out, size_t *outlen) {
    size_t probe = 0;
    if (sysctl_by_name_quiet(name, NULL, &probe)) {
        VLOG("sysctl name \"%s\" not supported yet\n", name);
        return D_ENOENT;
    }
    int k;
    for (k = 0; k < nknown; k++) if (!strcmp(known_names[k], name)) break;
    if (k == nknown) {
        if (nknown == 64 || strlen(name) >= 64) return D_ENOENT;
        strcpy(known_names[nknown++], name);
    }
    if (!out || *outlen < 2 * sizeof(int)) { *outlen = 2 * sizeof(int); return out ? D_ENOMEM : 0; }
    out[0] = CTL_XNUWIN; out[1] = k;
    *outlen = 2 * sizeof(int);
    return 0;
}

static int sysctl_mib(const int *mib, unsigned n, void *old, size_t *oldlenp) {
    if (n == 2 && mib[0] == CTL_XNUWIN && mib[1] >= 0 && mib[1] < nknown)
        return sysctl_by_name(known_names[mib[1]], old, oldlenp);
    if (n == 3 && mib[0] == CTL_XNUWIN && mib[1] >= 0 && mib[1] < nknown && !strcmp(known_names[mib[1]], "sysctl.proc_cputype"))
        return sysctl_by_name(known_names[mib[1]], old, oldlenp);
    if (n == 2 && mib[0] == 2 && (mib[1] == 2 || mib[1] == 5))         // CTL_VM: VM_LOADAVG (getloadavg), VM_SWAPUSAGE
        return sysctl_by_name(mib[1] == 2 ? "vm.loadavg" : "vm.swapusage", old, oldlenp);
    if (n >= 2 && mib[0] == CTL_KERN) {
        int pr;
        if (procs_sysctl(mib, n, old, oldlenp, &pr)) return pr;      // KERN_PROC, KERN_PROCARGS2 (procs.c)
        switch (mib[1]) {
        case 59: case 35: {            // KERN_USRSTACK64 / KERN_USRSTACK32: top of the main thread's stack
            uint64_t top, size;
            main_stack(&top, &size);
            return sysctl_int(old, oldlenp, (int64_t)top, mib[1] == 59 ? 8 : 4);
        }
        case 1: return sysctl_by_name("kern.ostype", old, oldlenp);
        case 2: return sysctl_by_name("kern.osrelease", old, oldlenp);
        case 4: return sysctl_by_name("kern.version", old, oldlenp);
        case 8: return sysctl_by_name("kern.argmax", old, oldlenp);
        case 10: return sysctl_by_name("kern.hostname", old, oldlenp);
        case 21: return sysctl_by_name("kern.boottime", old, oldlenp);   // KERN_BOOTTIME (libtrace, logd)
        case 65: return sysctl_by_name("kern.osversion", old, oldlenp);
        case 18: return sysctl_int(old, oldlenp, 16, 4);       // KERN_NGROUPS
        }
    }
    if (n == 4 && mib[0] == 0 && mib[1] == 1 && mib[2] == CTL_XNUWIN && mib[3] >= 0 && mib[3] < nknown) {   // sysctl.name
        size_t need = strlen(known_names[mib[3]]) + 1;
        if (old) { if (*oldlenp < need) return D_ENOMEM; memcpy(old, known_names[mib[3]], need); }
        *oldlenp = need;
        return 0;
    }
    if (n >= 3 && mib[0] == 0 && mib[1] == 4) {                // sysctl.oidfmt: the kind and format of a MIB
        const char *name = n == 4 && mib[2] == CTL_XNUWIN && mib[3] >= 0 && mib[3] < nknown ? known_names[mib[3]] : NULL;
        size_t probe = 0;
        if (!name || sysctl_by_name_quiet(name, NULL, &probe)) return D_ENOENT;
        char v[256];
        size_t vl = sizeof v;
        int isstr = !sysctl_by_name_quiet(name, v, &vl) && vl && vl != 4 && vl != 8;
        const char *tv = !strcmp(name, "kern.boottime") ? "S,timeval" : !strcmp(name, "vm.loadavg") ? "S,loadavg" :
                         !strcmp(name, "vm.swapusage") ? "S,xsw_usage" : NULL;   // structs sysctl(8) knows how to print
        uint32_t kind = tv ? 5 : isstr ? 3 : probe == 8 ? 4 : 2;   // CTLTYPE_OPAQUE (a struct), _STRING, _QUAD, _INT
        const char *fmt = tv ? tv : isstr ? "A" : probe == 8 ? "Q" : "I";
        size_t need = 4 + strlen(fmt) + 1;
        if (old) {
            if (*oldlenp < need) return D_ENOMEM;
            memcpy(old, &kind, 4); memcpy((char *)old + 4, fmt, strlen(fmt) + 1);
        }
        *oldlenp = need;
        return 0;
    }
    if (n >= 2 && mib[0] == CTL_HW) {
        switch (mib[1]) {
        case 1: return sysctl_by_name("hw.machine", old, oldlenp);
        case 2: return sysctl_by_name("hw.model", old, oldlenp);
        case 3: case 25: return sysctl_by_name("hw.ncpu", old, oldlenp);
        case 7: return sysctl_by_name("hw.pagesize", old, oldlenp);
        case 24: return sysctl_by_name("hw.memsize", old, oldlenp);
        case 5: case 6: {                                      // HW_PHYSMEM / HW_USERMEM: 32-bit, capped
            MEMORYSTATUSEX ms; ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms);
            return sysctl_int(old, oldlenp, ms.ullTotalPhys > 0x7FFFFFFF ? 0x7FFFFFFF : (int64_t)ms.ullTotalPhys, 4);
        }
        }
    }
    VLOG("sysctl MIB {%d, %d%s} not supported yet\n", n > 0 ? mib[0] : -1, n > 1 ? mib[1] : -1, n > 2 ? ", ..." : "");
    return D_ENOENT;
}

// ---- symlinks ---------------------------------------------------------------------------------
// The root lives on NTFS without macOS symlinks; a link is a sidecar file
// "<path>.xnuwin-link" holding the target (written by tools/dev/make-root.sh).
static int read_link(const char *mac, char *buf, size_t n, int64_t *len) {
    char wp[LD_PATH + 16];
    win_path(mac, wp, LD_PATH);
    if (!ntfs_readlink(wp, buf, n, len)) return 0;
    strcat(wp, ".xnuwin-link");
    HANDLE h = ld_open_file(wp);
    if (h == INVALID_HANDLE_VALUE) {
        win_path(mac, wp, LD_PATH);
        return ld_path_exists(wp) ? D_EINVAL : D_ENOENT;   // exists but is not a link
    }
    char target[1024]; DWORD got = 0;
    ReadFile(h, target, sizeof target - 1, &got, NULL);
    CloseHandle(h);
    while (got && (target[got - 1] == '\n' || target[got - 1] == '\r')) got--;
    *len = (int64_t)(got < n ? got : n);
    memcpy(buf, target, (size_t)*len);                     // readlink does not NUL-terminate
    return 0;
}

// ---- execve -----------------------------------------------------------------------------------
// A new xnuwin.exe runs the target; this process waits and exits with its status
// (the parent keeps a process to wait for, as with Cygwin's exec). The new image
// keeps our macOS pid, parent, process group, signal mask and ignored signals
// (--sig), and takes over our signal mailbox; we stop taking signals.
extern void xnuwin_child_cmdline(char *out, size_t n);

// The new process's command line, built from its arguments. Windows takes 32767 characters and reads them in its own
// code page; more, or anything not ASCII, goes through a file (--args-from), which main() reads.
typedef struct { char *p; size_t n, cap; } arglist;
static void quote_arg(char *out, size_t n, const char *a);
static void arg_add(arglist *l, const char *a) {
    size_t k = strlen(a) + 1;
    if (l->n + k > l->cap) { l->cap = (l->n + k) * 2 + 4096; l->p = realloc(l->p, l->cap); }
    memcpy(l->p + l->n, a, k); l->n += k;
}
static void arg_opt(arglist *l, const char *opt, const char *a) { arg_add(l, opt); arg_add(l, a); }
static char *arg_cmdline(arglist *l, char *argfile) {      // argfile: MAX_PATH, "" when none was made
    size_t cap = 2 * l->n + 65536;
    char *cmd = malloc(cap);
    int ascii = 1;
    argfile[0] = 0;
    for (size_t i = 0; i < l->n; i++) if ((unsigned char)l->p[i] >= 128) { ascii = 0; break; }
    xnuwin_child_cmdline(cmd, cap);
    size_t base = strlen(cmd), o = base;
    if (ascii && l->n < 30000)
        for (char *a = l->p; a < l->p + l->n; a += strlen(a) + 1) { quote_arg(cmd + o, cap - o, a); o += strlen(cmd + o); }
    if (!ascii || l->n >= 30000 || o > 32000) {
        char tmp[MAX_PATH]; DWORD w;
        GetTempPathA(MAX_PATH, tmp);
        GetTempFileNameA(tmp, "xna", 0, argfile);
        HANDLE f = CreateFileA(argfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
        WriteFile(f, l->p, (DWORD)l->n, &w, NULL);
        CloseHandle(f);
        strcpy(cmd + base, " --args-from");
        quote_arg(cmd, cap, argfile);
    }
    free(l->p);
    return cmd;
}
// fd i of the new image: our fd src, described (bsd_exec_fd). For fds above 2 a handle of its own, which it inherits.
static int fd_spec_needed(int i, const fdent *e) {         // stdio: Windows hands it over, and kind_of tells these
    return i > 2 || !(e->kind == FD_FILE || e->kind == FD_PIPE || e->kind == FD_NULL || e->kind == FD_CONSOLE) || (e->flags & (O_APPEND | O_NONBLOCK)) ||
           (e->kind == FD_PIPE && e->dir_pos);             // a FIFO's number
}
static void fd_spec(arglist *l, int i, fdent *e, HANDLE h) {
    char spec[LD_PATH + 160];
    snprintf(spec, sizeof spec, "%d:%d:%d:%d:%d:%d:%llu:%llu:%llu:%s", i, e->kind, e->flags & ~O_CLOEXEC, e->sfam, e->stype, e->connected,
             (unsigned long long)(e->kind == FD_VFS ? vfs_pos(e->vn) : e->dir_pos), (unsigned long long)e->ofd, (unsigned long long)h, e->mac_path ? e->mac_path : "");
    arg_opt(l, "--fd", spec);
}
static int fd_passes(const fdent *e) {                     // kqueues, NECP clients and file change streams are the old image's own
    return e->kind != FD_FREE && e->kind != FD_KQUEUE && e->kind != FD_NECP && e->kind != FD_FSESTREAM && e->h && e->h != INVALID_HANDLE_VALUE;
}

static void quote_arg(char *out, size_t n, const char *a) {   // Windows command-line quoting
    size_t o = strlen(out);
    if (o + 4 >= n) return;
    out[o++] = ' '; out[o++] = '"';
    for (const char *p = a; *p && o + 4 < n; p++) {
        size_t bs = 0;
        while (*p == '\\') { bs++; p++; }
        if (!*p) { while (bs-- && o + 2 < n) { out[o++] = '\\'; out[o++] = '\\'; } break; }
        if (*p == '"') { while (bs-- && o + 2 < n) { out[o++] = '\\'; out[o++] = '\\'; } out[o++] = '\\'; out[o++] = '"'; }
        else { while (bs-- && o + 1 < n) out[o++] = '\\'; out[o++] = *p; }
    }
    out[o++] = '"'; out[o] = 0;
}

// a program held by xnuwin-server for crashing in a loop (server.c, "crash loops"): its exec fails with EBADARCH,
// and launchd gives its job up
static int exec_held(const char *real) {
    uint64_t o[4];
    if (server_call(blk(), OP_PROGRAM_HELD, NULL, 0, real, (uint32_t)strlen(real), o, NULL, NULL) != 1) return 0;
    VLOG("exec: %s is held for crashing in a loop (EBADARCH)\n", real);
    return 86;
}

// EBADARCH (86) for a Mach-O with no x86_64 code (arm64e only), as on an Intel Mac; 0 otherwise
// (x86_64, a fat file with an x86_64 slice, or not a Mach-O at all: a #! script)
static int exec_arch(const char *real, const char *wp) {
    uint8_t h[4096];
    DWORD got = 0;
    HANDLE f = ld_path_exists(wp) ? ld_open_file(wp) : INVALID_HANDLE_VALUE;
    if (f != INVALID_HANDLE_VALUE) { ReadFile(f, h, sizeof h, &got, NULL); CloseHandle(f); }
    else {
        uint64_t size = 0;
        const uint8_t *b = vfs_slurp(real, &size);
        if (!b) return 0;
        got = (DWORD)(size < sizeof h ? size : sizeof h);
        memcpy(h, b, got);
    }
    if (got < 8) return 0;
    uint32_t magic; memcpy(&magic, h, 4);
    if (magic == 0xFEEDFACF) { uint32_t cpu; memcpy(&cpu, h + 4, 4); return cpu == 0x01000007 ? 0 : 86; }
    if (magic == 0xBEBAFECA) {          // fat (big-endian): an x86_64 slice?
        uint32_t n = (uint32_t)h[4] << 24 | h[5] << 16 | h[6] << 8 | h[7];
        for (uint32_t i = 0; i < n && 8 + 20 * (i + 1) <= got; i++) {
            const uint8_t *a = h + 8 + 20 * i;
            if (((uint32_t)a[0] << 24 | a[1] << 16 | a[2] << 8 | a[3]) == 0x01000007) return 0;
        }
        return 86;
    }
    return 0;
}

// A new Windows process inherits every inheritable handle. An fd's handle must not ride along unless
// it is one of the new image's stdio (described to it by kind): otherwise a close-on-exec pipe stays
// open in the new image, and in the old process that waits for it, and its reader never sees end of
// file (Terminal's fork/exec handshake). Each process creation clears the fds' inherit flags and
// sets them on its stdio only, under spawn_lock (threads spawning at once).
static SRWLOCK spawn_lock = SRWLOCK_INIT;
static void fds_noinherit(void) {
    AcquireSRWLockShared(&fd_lock);
    for (int i = 0; i < MAX_FDS; i++)
        if (fds[i].kind != FD_FREE && fds[i].h && fds[i].h != INVALID_HANDLE_VALUE) SetHandleInformation(fds[i].h, HANDLE_FLAG_INHERIT, 0);
    ReleaseSRWLockShared(&fd_lock);
}
// execve: the old image's open files go with it (the new one has its own stdio handles)
static void fds_close_all(void) {
    AcquireSRWLockExclusive(&fd_lock);
    for (int i = 0; i < MAX_FDS; i++) {
        if (fds[i].kind == FD_FREE) continue;
        if (i <= 2 && fds[i].kind != FD_VFS && fds[i].h && fds[i].h != INVALID_HANDLE_VALUE) { CloseHandle(fds[i].h); fds[i].h = NULL; }
        fd_close(&fds[i]);
    }
    ReleaseSRWLockExclusive(&fd_lock);
}

static int do_execve(const char *path, char *const *argv, char *const *envp) {
    char wp[LD_PATH], am[LD_PATH], fl[LD_PATH], ov[LD_PATH];
    // a symlink (vi -> vim) runs its target; the new image still sees the path it was run by
    const char *real = overlay_program(follow_links(mac_abs(path, am, sizeof am), fl, sizeof fl), ov, sizeof ov);
    win_path(real, wp, sizeof wp);
    if (!ld_path_exists(wp) && !vfs_exists(real)) return D_ENOENT;
    int arch = exec_arch(real, wp);
    if (!arch) arch = exec_held(real);
    if (arch) return arch;
    char tmpdir[MAX_PATH], envfile[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "xnw", 0, envfile);
    HANDLE ef = CreateFileA(envfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    for (int i = 0; envp && envp[i]; i++) { DWORD w; WriteFile(ef, envp[i], (DWORD)strlen(envp[i]) + 1, &w, NULL); }
    CloseHandle(ef);
    arglist al = { 0 };
    arg_opt(&al, "--envfile", envfile);
    arg_opt(&al, "--exec-path", path);
    arg_opt(&al, "--argv0", argv && argv[0] ? argv[0] : path);
    char ss[96], argfile[MAX_PATH];
    sig_exec_state(ss, sizeof ss);
    arg_opt(&al, "--sig", ss);
    AcquireSRWLockExclusive(&spawn_lock);
    fds_noinherit();
    for (int i = 0; i < MAX_FDS; i++) {
        fdent *e = &fds[i];
        if (!fd_passes(e) || e->cloexec || !fd_spec_needed(i, e)) continue;
        if (i > 2) SetHandleInformation(e->h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        fd_spec(&al, i, e, e->h);
    }
    arg_add(&al, wp);
    for (int i = 1; argv && argv[i]; i++) arg_add(&al, argv[i]);
    char *cmd = arg_cmdline(&al, argfile);
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    HANDLE *std[3] = { &si.hStdInput, &si.hStdOutput, &si.hStdError };
    for (int i = 0; i < 3; i++) {
        HANDLE h = fds[i].kind != FD_FREE && !fds[i].cloexec ? fds[i].h : NULL;
        if (h) SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        *std[i] = h;
    }
    fflush(stdout); fflush(stderr);
    sig_exec_handoff();
    tmark("exec: starting the new image");
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    ReleaseSRWLockExclusive(&spawn_lock);
    free(cmd);
    if (!ok) { DeleteFileA(envfile); if (argfile[0]) DeleteFileA(argfile); return D_ENOENT; }
    CloseHandle(pi.hThread);
    fds_close_all();
    exec_wait_and_exit(pi.hProcess);
}

// ---- after execve: waiting for the new image --------------------------------------------------
// The new image is another Windows process; this one only waits to pass on its exit status.
// What it held for the old image goes first, as XNU's exec drops the old address space: the other
// threads are stopped (XNU ends them), then its memory and shared-region views are freed, on a
// stack of its own (the macOS stack is among them). Without this every daemon xpcproxy starts
// would cost twice. Exit with TerminateProcess: a stopped thread may hold a CRT or loader lock.
static void exec_wait_finish(void *arg) {
    HANDLE child = arg;
    DWORD me = GetCurrentThreadId(), self = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te; te.dwSize = sizeof te;
    if (snap != INVALID_HANDLE_VALUE && Thread32First(snap, &te)) do {
        if (te.th32OwnerProcessID != self || te.th32ThreadID == me) continue;
        HANDLE th = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
        if (th) { SuspendThread(th); CloseHandle(th); }
    } while (Thread32Next(snap, &te));
    if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
    extern void shreg_release(void);
    mem_release_all();
    shreg_release();
    WaitForSingleObject(child, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(child, &code);
    bsd_at_exit();
    TerminateProcess(GetCurrentProcess(), code);
}
static void exec_wait_and_exit(HANDLE child) {
    const SIZE_T sz = 256 * 1024;
    uint8_t *stk = VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!stk) {                        // keep the old image, then
        WaitForSingleObject(child, INFINITE);
        DWORD code = 0; GetExitCodeProcess(child, &code);
        xnuwin_at_exit();
        ExitProcess(code);
    }
    uint64_t *t = teb64();             // fiber-style: the TEB describes the stack we run on (no Windows calls between)
    t[TEB_STACK_BASE] = (uint64_t)stk + sz;
    t[TEB_STACK_LIMIT] = (uint64_t)stk;
    xnuwin_call_on_stack((uint64_t)stk + sz - 64, exec_wait_finish, child);
}

// ---- posix_spawn ------------------------------------------------------------------------------
// A new xnuwin.exe for the program, as execve starts one, but this process goes on: the child is
// ours (wait4, SIGCHLD). What posix_spawn describes (XNU's struct _posix_spawn_args_desc):
//   - attributes: signal mask and defaults, process group, new session, SETEXEC (an execve)
//   - file actions: open / close / dup2 / inherit / chdir, applied to what the child gets; it gets
//     every fd without close-on-exec (as with execve)
//   - port actions: its special ports (launchd gives each job its bootstrap port) and registered
//     ports, set up by xnuwin-server before the child runs (OP_TASK_INHERIT)
//   - credentials (posix_cred_info): the child's uid
#define PSA_SETPGROUP 0x02
#define PSA_SETSIGDEF 0x04
#define PSA_SETSIGMASK 0x08
#define PSA_SETEXEC 0x40
static int folder_at(const char *p, char mac[LD_PATH], char win[LD_PATH], int *vc);
#define PSA_SETSID 0x400
#define PSA_CLOEXEC_DEFAULT 0x4000
int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);

// Boot steps launchd runs that xnuwin does itself: mounting a Mac's APFS volumes by role
// (`mount -P 1`, `mount -P 2`: the system volume and the cryptex are xnuwin-server's mounts,
// made before any process runs). They succeed without running: /usr/bin/true runs instead.
static int done_by_xnuwin(const char *path, char *const *argv) {
    return !strcmp(path, "/sbin/mount") && argv && argv[1] && !strcmp(argv[1], "-P") && argv[2] && !argv[3];
}

static int do_posix_spawn(int32_t *pidp, const char *path, const uint8_t *ad, char *const *argv, char *const *envp) {
    char wp[LD_PATH], am[LD_PATH], fl[LD_PATH], ov[LD_PATH];
    static char *const true_argv[] = { "true", NULL };
    if (done_by_xnuwin(path, argv)) {
        VLOG("posix_spawn: %s %s %s: done by xnuwin at start (runs /usr/bin/true)\n", path, argv[1], argv[2]);
        path = "/usr/bin/true"; argv = true_argv;
    }
    const char *real = overlay_program(follow_links(mac_abs(path, am, sizeof am), fl, sizeof fl), ov, sizeof ov);
    win_path(real, wp, sizeof wp);
    if (!ld_path_exists(wp) && !vfs_exists(real)) return D_ENOENT;
    int arch = exec_arch(real, wp);
    if (!arch && (arch = exec_held(real))) return arch;
    if (arch) { VLOG("posix_spawn: %s has no x86_64 code (EBADARCH)\n", path); return arch; }
    const uint8_t *attr = ad ? *(const uint8_t *const *)(ad + 8) : NULL;
    const uint8_t *fa = ad && *(const uint64_t *)(ad + 16) ? *(const uint8_t *const *)(ad + 24) : NULL;
    uint64_t fa_size = ad ? *(const uint64_t *)(ad + 16) : 0;
    const uint8_t *pa = ad && *(const uint64_t *)(ad + 32) ? *(const uint8_t *const *)(ad + 40) : NULL;
    uint64_t pa_size = ad ? *(const uint64_t *)(ad + 32) : 0;
    const uint8_t *cred = ad && *(const uint64_t *)(ad + 96) ? *(const uint8_t *const *)(ad + 104) : NULL;
    uint16_t flags = attr ? *(const uint16_t *)attr : 0;

    // the child's fds as the file actions leave them (a Windows handle each; NULL: closed)
    int map[MAX_FDS];                  // our fd that becomes the child's fd i, or -1
    int temp[16], ntemp = 0;           // fds we open here for it, closed once it runs
    for (int i = 0; i < MAX_FDS; i++)
        map[i] = fds[i].kind != FD_FREE && !fds[i].cloexec && !(flags & PSA_CLOEXEC_DEFAULT) ? i : -1;
    char cwd[LD_PATH] = "", vcwd[LD_PATH] = "";   // where it starts, if not where we are: Windows' folder, and the one in a mount
    int vc = 0;
    if (blk()->tcwd) { int e2 = folder_at(".", vcwd, cwd, &vc); if (e2) return e2; }
    if (fa && fa_size >= 8) {
        int cnt = *(const int32_t *)(fa + 4);
        uint64_t asz = cnt > 0 ? (fa_size - 8) / (uint64_t)cnt : 0;
        for (int k = 0; k < cnt && asz >= 16; k++) {
            const uint8_t *a = fa + 8 + asz * (uint64_t)k;
            int type = *(const int32_t *)a, fd = *(const int32_t *)(a + 4);
            switch (type) {
            case 0: {                  // PSFA_OPEN {fd, oflag, mode, path}
                int64_t v = 0; int e2 = 0;
                bsd_syscall(5, (int64_t)(a + 14), *(const int32_t *)(a + 8), *(const uint16_t *)(a + 12), 0, 0, 0, &v, &e2);
                if (e2) return e2;
                if (ntemp < 16) temp[ntemp++] = (int)v;
                if (fd >= 0 && fd < MAX_FDS) map[fd] = (int)v;
                break;
            }
            case 1: if (fd >= 0 && fd < MAX_FDS) map[fd] = -1; break;   // PSFA_CLOSE
            case 2: {                  // PSFA_DUP2 {fd, newfd}
                int nfd = *(const int32_t *)(a + 8);
                if (fd >= 0 && fd < MAX_FDS && nfd >= 0 && nfd < MAX_FDS) map[nfd] = map[fd] >= 0 ? map[fd] : fds[fd].kind != FD_FREE ? fd : -1;
                break;
            }
            case 3: if (fd >= 0 && fd < MAX_FDS && fds[fd].kind != FD_FREE) map[fd] = fd; break;   // PSFA_INHERIT
            case 5: case 6: {          // PSFA_CHDIR {fd unused, path}, PSFA_FCHDIR {fd}
                fdent *fe = type == 6 ? fd_get(fd) : NULL;
                if (type == 6 && (!fe || !fe->mac_path)) return D_EBADF;
                int e2 = folder_at(fe ? fe->mac_path : (const char *)(a + 8), vcwd, cwd, &vc);
                if (e2) return e2;
                break;
            }
            }
        }
    }

    // its environment, command line and signal state, as execve passes them
    char tmpdir[MAX_PATH], envfile[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "xnw", 0, envfile);
    HANDLE ef = CreateFileA(envfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    for (int i = 0; envp && envp[i]; i++) { DWORD w; WriteFile(ef, envp[i], (DWORD)strlen(envp[i]) + 1, &w, NULL); }
    CloseHandle(ef);
    char ss[96], argfile[MAX_PATH];
    unsigned ign = 0, mask = 0; long cpid = 0, pgid = 0; unsigned long ppid = 0;
    sig_exec_state(ss, sizeof ss);
    sscanf(ss, "%u,%u,%ld,%ld,%lu", &ign, &mask, &cpid, &pgid, &ppid);
    if (attr && (flags & PSA_SETSIGDEF)) ign &= ~*(const uint32_t *)(attr + 4);
    if (attr && (flags & PSA_SETSIGMASK)) mask = *(const uint32_t *)(attr + 8);
    if (flags & PSA_SETSID) pgid = 0;                                      // its own
    else if (attr && (flags & PSA_SETPGROUP)) pgid = *(const int32_t *)(attr + 12);   // 0: its own
    // a new process: a pid of its own (0), its parent us. SETEXEC is an execve: our pid and parent
    // (xpcproxy becomes the daemon, and launchd knows the daemon by the pid it spawned)
    if (flags & PSA_SETEXEC) snprintf(ss, sizeof ss, "%u,%u,%ld,%ld,%lu,%d", ign, mask, cpid, pgid, ppid, umask_v);
    else snprintf(ss, sizeof ss, "%u,%u,0,%ld,%lu,%d", ign, mask, pgid, (unsigned long)xnuwin_pid, umask_v);
    // its uid and login name (posix_cred_info: u32 flags, uid, gid, ngroups, groups[16], gmuid, login[256] at 84;
    // POSIX_SPAWN_POSIX_CRED_UID 0x10000, _LOGIN 0x80000, which posix_spawnattr_set_uid_np / _set_login_np set),
    // in its Windows environment. (Bit 1 was taken for the uid before; still accepted.)
    char *wenv = NULL;
    // a session port given (PSPA_AU_SESSION: launchd starting an app in the user's login): the child is in that session,
    // which xnuwin-server keeps for it, not in ours. With our XNUWIN_AUDIT it moved itself back to the daemons' session,
    // and WindowServer made that one a login of its own, user 88's, and showed it: an empty screen, and every app that
    // asks who the session's user is (WindowManagement's clients) stopped
    int set_audit = 0;
    if (pa && pa_size >= 8) {
        int cnt = *(const int32_t *)(pa + 4);
        uint64_t asz = cnt > 0 ? (pa_size - 8) / (uint64_t)cnt : 0;
        for (int k = 0; k < cnt && asz >= 24; k++)
            if (*(const int32_t *)(pa + 8 + asz * (uint64_t)k) == 2 && *(const uint32_t *)(pa + 16 + asz * (uint64_t)k)) set_audit = 1;
    }
    uint32_t cflags = cred ? *(const uint32_t *)cred : 0;
    int set_uid = (cflags & 0x10000) || (cflags & 1), set_login = (cflags & 0x80000) && cred[84];
    if (set_uid || set_login || set_audit || cwd[0]) {
        char *blk = GetEnvironmentStringsA();
        size_t len = 0;
        for (char *e = blk; *e; e += strlen(e) + 1) len += strlen(e) + 1;
        wenv = malloc(len + 420 + sizeof vcwd);
        size_t o = 0;
        for (char *e = blk; *e; e += strlen(e) + 1)
            if (!(cwd[0] && !_strnicmp(e, "XNUWIN_VCWD=", 12)) && !(set_uid && !_strnicmp(e, "XNUWIN_UID=", 11)) && !(set_audit && !_strnicmp(e, "XNUWIN_AUDIT=", 13)) && !(set_login && !_strnicmp(e, "XNUWIN_LOGIN=", 13))) { strcpy(wenv + o, e); o += strlen(e) + 1; }
        if (cwd[0] && vc) o += (size_t)sprintf(wenv + o, "XNUWIN_VCWD=%s", vcwd) + 1;
        if (set_uid) o += (size_t)sprintf(wenv + o, "XNUWIN_UID=%u", *(const uint32_t *)(cred + 4)) + 1;
        if (set_login) o += (size_t)snprintf(wenv + o, 300, "XNUWIN_LOGIN=%.255s", (const char *)(cred + 84)) + 1;
        wenv[o] = 0;
        FreeEnvironmentStringsA(blk);
    }

    if (verbose) {
        LOG("posix_spawn: %s", path);
        for (int i = 1; argv && argv[i]; i++) fprintf(stderr, " %s", argv[i]);
        fprintf(stderr, "\n");
    }
    // debugging: XNUWIN_SPAWN_STDERR=1, its stderr is ours; =<folder>, a file there per child
    HANDLE spawn_log = NULL;
    const char *sl = getenv("XNUWIN_SPAWN_STDERR");
    HANDLE err_h = NULL;
    if (sl && !strcmp(sl, "1")) err_h = GetStdHandle(STD_ERROR_HANDLE);
    else if (sl && *sl) {
        static volatile LONG nspawn;
        const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
        char fn[MAX_PATH + 128];
        snprintf(fn, sizeof fn, "%s\\%03ld-%lu-%s%s%s.log", sl, (long)InterlockedIncrement(&nspawn), (unsigned long)GetCurrentProcessId(),
                 base, argv && argv[1] ? "-" : "", argv && argv[1] ? (strrchr(argv[1], '/') ? strrchr(argv[1], '/') + 1 : argv[1]) : "");
        SECURITY_ATTRIBUTES lsa = { sizeof lsa, NULL, TRUE };
        spawn_log = CreateFileA(fn, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, &lsa, CREATE_ALWAYS, 0, NULL);
        if (spawn_log != INVALID_HANDLE_VALUE) err_h = spawn_log; else spawn_log = NULL;
    }
    AcquireSRWLockExclusive(&spawn_lock);
    fds_noinherit();
    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    HANDLE *std[3] = { &si.hStdInput, &si.hStdOutput, &si.hStdError };
    arglist al = { 0 };
    arg_opt(&al, "--envfile", envfile);
    arg_opt(&al, "--exec-path", path);
    arg_opt(&al, "--argv0", argv && argv[0] ? argv[0] : path);
    arg_opt(&al, "--sig", ss);
    static HANDLE dups[MAX_FDS];       // (under spawn_lock) the child's own handles for its fds above 2: two of them may be one of ours
    int ndups = 0;
    for (int i = 0; i < MAX_FDS; i++) {
        fdent *e = map[i] >= 0 ? &fds[map[i]] : NULL;
        if (i == 2 && err_h) { SetHandleInformation(err_h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); *std[2] = err_h; continue; }
        if (!e || !fd_passes(e)) continue;
        HANDLE h = e->h;
        if (i <= 2) { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT); *std[i] = h; }
        else if (DuplicateHandle(GetCurrentProcess(), e->h, GetCurrentProcess(), &h, 0, TRUE, DUPLICATE_SAME_ACCESS)) dups[ndups++] = h;
        else continue;
        if (fd_spec_needed(i, e)) fd_spec(&al, i, e, h);
    }
    arg_add(&al, wp);
    for (int i = 1; argv && argv[i]; i++) arg_add(&al, argv[i]);
    char *cmd = arg_cmdline(&al, argfile);
    fflush(stdout); fflush(stderr);
    if (flags & PSA_SETEXEC) sig_exec_handoff();
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED, wenv, cwd[0] ? cwd : NULL, &si, &pi);
    for (int i = 0; i < ndups; i++) CloseHandle(dups[i]);
    ReleaseSRWLockExclusive(&spawn_lock);
    free(cmd); free(wenv);
    if (spawn_log) CloseHandle(spawn_log);
    for (int i = 0; i < ntemp; i++) fd_close(&fds[temp[i]]);
    if (!ok) { DeleteFileA(envfile); if (argfile[0]) DeleteFileA(argfile); return D_ENOENT; }

    // its Mach ports, before it runs: port actions {type, mask, new_port, behavior, flavor, which} (24 bytes)
    uint32_t pairs[64]; int np = 0;
    if (pa && pa_size >= 8) {
        int cnt = *(const int32_t *)(pa + 4);
        uint64_t asz = cnt > 0 ? (pa_size - 8) / (uint64_t)cnt : 0;
        for (int k = 0; k < cnt && asz >= 24 && np < 31; k++) {
            const uint8_t *a = pa + 8 + asz * (uint64_t)k;
            int type = *(const int32_t *)a, which = *(const int32_t *)(a + 20);
            uint32_t port = *(const uint32_t *)(a + 8);
            if (verbose) {
                LOG("posix_spawn: port action %d of %d (%llu bytes each):", k, cnt, (unsigned long long)asz);
                for (uint64_t b = 0; b < asz && b < 32; b += 4) fprintf(stderr, " %08x", *(const uint32_t *)(a + b));
                fprintf(stderr, "\n");
            }
            if (type == 0) { pairs[2 * np] = (uint32_t)which; pairs[2 * np + 1] = port; np++; }           // PSPA_SPECIAL
            else if (type == 4) { pairs[2 * np] = 100u + (uint32_t)which; pairs[2 * np + 1] = port; np++; }   // PSPA_REGISTERED_PORTS
            else if (type == 2) { pairs[2 * np] = 200u; pairs[2 * np + 1] = port; np++; }                     // PSPA_AU_SESSION
        }
    }
    uint64_t args[2] = { pi.dwProcessId, (flags & PSA_SETSID) != 0 }, o[4];
    server_call(blk(), OP_TASK_INHERIT, args, 2, pairs, (uint32_t)(np * 8), o, NULL, NULL);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    if (flags & PSA_SETEXEC) { fds_close_all(); exec_wait_and_exit(pi.hProcess); }   // an execve with these actions
    extern void xnuwin_add_child(DWORD pid, HANDLE h);
    xnuwin_add_child(pi.dwProcessId, pi.hProcess);
    if (pidp) *pidp = (int32_t)(pi.dwProcessId / 4);       // its macOS pid (fork.c)
    return 0;
}

// ---- select / poll ----------------------------------------------------------------------------
// Readiness by kind: a pty or pipe with bytes (or a pipe whose writer is gone: end of file), the
// console with keys or a line ready, and files, which never wait. Writes never wait long here.
// The wait itself polls every 10 ms, interruptible by signals (a pty's queue event ends it sooner).
static int fd_readable(fdent *e) {
    switch (e->kind) {
    case FD_PTM: case FD_PTS: return pty_readable(e);
    case FD_PIPE: {
        DWORD avail = 0;
        if (!PeekNamedPipe(e->h, NULL, 0, NULL, &avail, NULL)) return 1;   // broken: read gives end of file
        return avail > 0 || fifo_no_writer(e);
    }
    case FD_CONSOLE: {
        if (console_pending() > 0) return 1;
        DWORD k = 0;
        return GetNumberOfConsoleInputEvents(e->h, &k) && k > 0;
    }
    case FD_FSEVENTS: return 0;
    case FD_FSESTREAM: return fse_pending(e->priv) > 0;
    case FD_SOCKET: return sock_ready(e) & 1;
    case FD_NECP: return necp_readable(e);
    default: return 1;
    }
}
static int fd_writable(fdent *e) { return e->kind != FD_SOCKET || (sock_ready(e) & 2); }   // only sockets wait to write

// one pass over the fds; -1: a bad fd
static int sel_pass(int nfds, const uint32_t *in[3], uint32_t *out[3]) {
    int count = 0;
    for (int fd = 0; fd < nfds; fd++) {
        int w = fd / 32; uint32_t bit = 1u << (fd % 32);
        int want[3] = { in[0] && (in[0][w] & bit), in[1] && (in[1][w] & bit), in[2] && (in[2][w] & bit) };
        if (!want[0] && !want[1] && !want[2]) continue;
        fdent *e = fd_get(fd);
        if (!e) return -1;
        if (want[0] && fd_readable(e)) { out[0][w] |= bit; count++; }
        if (want[1] && fd_writable(e)) { out[1][w] |= bit; count++; }
    }
    return count;
}


static HANDLE sel_event(int fd) { fdent *e = fd_get(fd); return e && IS_PTY(e) ? pty_read_event(e) : NULL; }

// select/pselect: ms < 0 waits for ever
static int64_t do_select(int nfds, uint32_t *rs, uint32_t *ws, uint32_t *es, int64_t ms, int *err) {
    if (nfds < 0) { *err = D_EINVAL; return -1; }
    if (nfds > MAX_FDS) {                                  // FD_SETSIZE (1024) is common: no fd is open above ours
        int all = (nfds + 31) / 32;
        if (rs) memset(rs + MAX_FDS / 32, 0, (all - MAX_FDS / 32) * 4);
        if (ws) memset(ws + MAX_FDS / 32, 0, (all - MAX_FDS / 32) * 4);
        if (es) memset(es + MAX_FDS / 32, 0, (all - MAX_FDS / 32) * 4);
        nfds = MAX_FDS;
    }
    int words = (nfds + 31) / 32;
    uint32_t inr[MAX_FDS / 32], inw[MAX_FDS / 32], ine[MAX_FDS / 32], o0[MAX_FDS / 32], o1[MAX_FDS / 32], o2[MAX_FDS / 32];
    if (rs) memcpy(inr, rs, words * 4);
    if (ws) memcpy(inw, ws, words * 4);
    if (es) memcpy(ine, es, words * 4);
    const uint32_t *in[3] = { rs ? inr : NULL, ws ? inw : NULL, es ? ine : NULL };
    uint32_t *out[3] = { o0, o1, o2 };
    HANDLE evs[8]; int nev = 0;                            // ptys being read: their queue events end a wait early
    for (int fd = 0; rs && fd < nfds && nev < 8; fd++) if ((inr[fd / 32] >> (fd % 32)) & 1) { HANDLE h = sel_event(fd); if (h) evs[nev++] = h; }
    ULONGLONG start = GetTickCount64();
    nap np; np.n = np.early = 0;
    for (;;) {
        memset(o0, 0, sizeof o0); memset(o1, 0, sizeof o1); memset(o2, 0, sizeof o2);
        int c = sel_pass(nfds, in, out);
        if (c < 0) { *err = D_EBADF; return -1; }
        int64_t left = ms < 0 ? 10 : ms - (int64_t)(GetTickCount64() - start);
        if (c || left <= 0) {
            if (rs) memcpy(rs, o0, words * 4);
            if (ws) memcpy(ws, o1, words * 4);
            if (es) memcpy(es, o2, words * 4);
            return c;
        }
        for (int fd = 0; fd < nfds; fd++) {
            int want = (rs && (inr[fd / 32] >> (fd % 32) & 1)) | (ws && (inw[fd / 32] >> (fd % 32) & 1)) << 1;
            fdent *e = want ? fd_get(fd) : NULL;
            if (e && e->kind == FD_SOCKET) nap_add(&np, e, want);
        }
        if (nap_take(&np, nev, evs, left < 10 ? (DWORD)left : 10) == -2) { *err = D_EINTR; return -1; }
    }
}

typedef struct { int32_t fd; int16_t events, revents; } d_pollfd;
static int64_t do_poll(d_pollfd *p, uint32_t n, int64_t ms, int *err) {
    HANDLE evs[8]; int nev = 0;
    for (uint32_t i = 0; i < n && nev < 8; i++) if (p[i].fd >= 0 && (p[i].events & 0x41)) { HANDLE h = sel_event(p[i].fd); if (h) evs[nev++] = h; }
    ULONGLONG start = GetTickCount64();
    nap np; np.n = np.early = 0;
    for (;;) {
        int c = 0;
        for (uint32_t i = 0; i < n; i++) {
            p[i].revents = 0;
            if (p[i].fd < 0) continue;
            fdent *e = fd_get(p[i].fd);
            if (!e) { p[i].revents = 0x20; c++; continue; }                          // POLLNVAL
            if (e->kind == FD_SOCKET) {                                              // one look at it for all three
                int r = sock_ready(e);
                if ((p[i].events & 0x43) && (r & 1)) p[i].revents |= p[i].events & 0x43;
                if ((p[i].events & 0x104) && (r & 2)) p[i].revents |= p[i].events & 0x104;
                if (r & 4) p[i].revents |= 0x8;                                      // POLLERR: a failed connect
                if (p[i].revents) c++;
                else nap_add(&np, e, ((p[i].events & 0x43) != 0) | ((p[i].events & 0x104) != 0) << 1);
                continue;
            }
            if ((p[i].events & 0x43) && fd_readable(e)) p[i].revents |= p[i].events & 0x43;   // POLLIN POLLPRI POLLRDNORM
            if (p[i].events & 0x104) p[i].revents |= p[i].events & 0x104;             // POLLOUT POLLWRNORM/WRBAND
            if (p[i].revents) c++;
        }
        int64_t left = ms < 0 ? 10 : ms - (int64_t)(GetTickCount64() - start);
        if (c || left <= 0) return c;
        if (nap_take(&np, nev, evs, left < 10 ? (DWORD)left : 10) == -2) { *err = D_EINTR; return -1; }
    }
}

// ---- kqueue ----------------------------------------------------------------------------------
// A kqueue fd's knotes, checked as select's fds are: on each kevent wait, every 10 ms (a signal ends the wait).
// Filters that fire: EVFILT_READ and EVFILT_WRITE on sockets, pipes, ptys, the console and files, EVFILT_TIMER, and
// EVFILT_VNODE on files and folders (vnwatch.c; libuv's fs.watch), and EVFILT_USER, which ends a wait at once: with it a
// thread wakes another (all of Rust's tokio, by mio; without it it slept until its next timer). EVFILT_SIGNAL counts
// the signals sent to the process, ignored ones too. EVFILT_PROC is kept and never fires, as before, and so do vnode watches of anything else (securityd's audit pipe monitor). EV_CLEAR fires on a
// change (not ready -> ready, or a new amount of data); EV_ONESHOT and EV_DISPATCH as XNU. libdispatch's own
// kevents (kevent_qos on the workq) are workq.c's.
#define EVFILT_READ_  (-1)
#define EVFILT_WRITE_ (-2)
#define EVFILT_TIMER_ (-7)
#define EVFILT_VNODE_ (-4)
#define EV_ADD 0x1
#define EV_DELETE 0x2
#define EV_ENABLE 0x4
#define EV_DISABLE 0x8
#define EV_ONESHOT 0x10
#define EV_CLEAR 0x20
#define EV_RECEIPT 0x40
#define EV_DISPATCH 0x80
#define EV_ERROR 0x4000
#define EV_EOF 0x8000
typedef struct {
    uint64_t ident; int16_t filter; uint16_t flags; uint32_t fflags; int64_t data; uint64_t udata; uint64_t ext[2];
    LONG sigs;                               // EVFILT_SIGNAL: how many had been sent when it was last told
    int off, armed; int64_t last;            // disabled; EV_CLEAR: fired since it was last not ready, and with what
    int hit; uint32_t uff;                   // EVFILT_USER: triggered, and its flags
    LONG moves;                              // ...and how often the fd had been read by then (fd_moves)
    ULONGLONG due, period;                   // EVFILT_TIMER, in ms
    vnw *vw; uint32_t notes;                 // EVFILT_VNODE: its watch (NULL: nothing can happen), what happened of what was asked
} knote_t;
struct kqueue_s { SRWLOCK l; LONG refs; int n, cap; knote_t *k; uintptr_t waker; };   // waker: once it has an EVFILT_USER knote
#define EVFILT_USER_ (-10)
#define EVFILT_SIGNAL_ (-6)
extern volatile LONG sig_sent[];             // signal.c
// NOTE_TRIGGER and the flags' and, or, copy (as filt_usertouch in XNU)
static void kn_touch(kqueue_t *q, knote_t *k, uint32_t f) {
    uint32_t ff = f & 0xFFFFFFu;
    switch (f >> 30) { case 1: k->uff &= ff; break; case 2: k->uff |= ff; break; case 3: k->uff = ff; break; }
    if (f & 0x01000000u) { k->hit = 1; waker_send(q->waker); }
}
static kqueue_t *kq_get(fdent *e) {
    if (!e->kq) { e->kq = calloc(1, sizeof(kqueue_t)); e->kq->refs = 1; e->kq->waker = ~(uintptr_t)0; InitializeSRWLock(&e->kq->l); }
    return e->kq;
}
void bsd_kq_retain(kqueue_t *q) { if (q) InterlockedIncrement(&q->refs); }
void bsd_kq_release(kqueue_t *q) {
    if (q && InterlockedDecrement(&q->refs) == 0) {
        for (int i = 0; i < q->n; i++) vnw_free(q->k[i].vw);
        waker_free(q->waker);
        free(q->k); free(q);
    }
}

// How often an fd was read (or a connection taken from it), and how often a write found it full. EV_CLEAR tells of a change,
// and the scans only look now and then: when a program read all there was and as much came again in between, it looks the same,
// and the program waited for ever for news of it (tokio's TLS records; a second connection to a listener).
static volatile LONG moved[MAX_FDS][2];
LONG fd_moves(int64_t fd, int filter) { return (uint64_t)fd < MAX_FDS ? moved[fd][filter == EVFILT_WRITE_] : 0; }
static void fd_moved(uint32_t n, int32_t fd, int64_t want, int64_t did, int err) {
    if (fd < 0 || fd >= MAX_FDS) return;
    switch (n) {
    case 3: case 396: case 120: case 411: case 29: case 403: case 27: case 401: case 480: case 30: case 404:   // read, readv, recvfrom, recvmsg, _x, accept
        InterlockedIncrement(&moved[fd][0]); break;
    case 4: case 397: case 133: case 413:                  // write, sendto: not all of it went
        if (err == 35 || (!err && did < want)) InterlockedIncrement(&moved[fd][1]);
        break;
    case 121: case 412: case 28: case 402: case 481:       // writev, sendmsg, _x: (how much was to go isn't known here)
        InterlockedIncrement(&moved[fd][1]); break;
    }
}

// Is the knote's fd ready (1), and its data and EOF
int bsd_fd_event(int64_t fd, int filter, int64_t *data, int *eof);
static int kn_ready(knote_t *k, int64_t *data, int *eof) {
    *data = 0; *eof = 0;
    if (k->filter == EVFILT_TIMER_) {
        ULONGLONG now = GetTickCount64();
        if (now < k->due) return 0;
        uint64_t n = 1 + (k->period ? (now - k->due) / k->period : 0);
        k->due += n * (k->period ? k->period : 1);
        *data = (int64_t)n;
        return 1;
    }
    int r = bsd_fd_event((int64_t)k->ident, k->filter, data, eof);
    return r > 0;
}

// EVFILT_READ / EVFILT_WRITE on an fd, for kqueue fds and the workqueue's kevents (workq.c): 1 ready (with its
// data and EOF), 0 not, -1 no such fd
int bsd_fd_event(int64_t fd, int filter, int64_t *data, int *eof) {
    *data = 0; *eof = 0;
    fdent *t = fd_get(fd);
    if (!t) return -1;
    if (filter == EVFILT_WRITE_) { *data = 65536; return fd_writable(t); }
    if (filter != EVFILT_READ_) return 0;
    switch (t->kind) {
    case FD_SOCKET: return sock_read_state(t, data, eof);
    case FD_PIPE: {
        DWORD avail = 0;
        if (!PeekNamedPipe(t->h, NULL, 0, NULL, &avail, NULL)) { *eof = 1; return 1; }
        *data = avail;
        if (!avail && fifo_no_writer(t)) { *eof = 1; return 1; }
        return avail > 0;
    }
    case FD_FILE: {                                        // bytes from the offset to the end
        LARGE_INTEGER sz, pos, z = { 0 };
        if (!GetFileSizeEx(t->h, &sz) || !SetFilePointerEx(t->h, z, &pos, FILE_CURRENT)) return 0;
        *data = sz.QuadPart - pos.QuadPart;
        return *data > 0;
    }
    case FD_PTM: case FD_PTS: case FD_CONSOLE: case FD_NECP: if (fd_readable(t)) { *data = 1; return 1; } return 0;
    case FD_FSESTREAM: return (*data = fse_pending(t->priv)) > 0;
    default: return 0;
    }
}

static void kn_drop(kqueue_t *q, int i) { vnw_free(q->k[i].vw); q->k[i] = q->k[--q->n]; }
// EVFILT_VNODE: gathers what happened; 0 if the fd was closed (the knote goes, as XNU)
static int kn_vnode(knote_t *k) {
    int closed = 0;
    if (k->vw) k->notes |= vnw_take(k->vw, &closed) & k->fflags;
    return !closed;
}

static int kq_change(kqueue_t *q, const uint8_t *c) {   // 0, or an errno
    knote_t in; memset(&in, 0, sizeof in);
    in.ident = *(const uint64_t *)c; in.filter = *(const int16_t *)(c + 8); in.flags = *(const uint16_t *)(c + 10);
    in.fflags = *(const uint32_t *)(c + 12); in.data = *(const int64_t *)(c + 16); in.udata = *(const uint64_t *)(c + 24);
    int i;
    for (i = 0; i < q->n; i++) if (q->k[i].ident == in.ident && q->k[i].filter == in.filter) break;
    if (i < q->n && in.filter == EVFILT_VNODE_ && !kn_vnode(&q->k[i])) { kn_drop(q, i); i = q->n; }   // an earlier fd's
    if (in.flags & EV_DELETE) {
        if (i == q->n) return D_ENOENT;
        kn_drop(q, i);
        return 0;
    }
    if ((in.filter == EVFILT_READ_ || in.filter == EVFILT_WRITE_) && !fd_get((int64_t)in.ident)) return D_EBADF;
    int had = i < q->n;
    if (!had) {
        if (!(in.flags & EV_ADD)) return D_ENOENT;
        if (in.filter == EVFILT_VNODE_) {
            int ve = 0;
            in.vw = vnw_add((int64_t)in.ident, &ve);
            if (ve) return ve;
        }
        if (q->n == q->cap) { q->cap = q->cap ? q->cap * 2 : 8; q->k = realloc(q->k, q->cap * sizeof *q->k); }
        q->n++;
    } else if (!(in.flags & EV_ADD) || in.filter == EVFILT_USER_) {   // EV_ENABLE / EV_DISABLE of one that is there, or a trigger
        if (in.flags & EV_ENABLE) q->k[i].off = 0;
        if (in.flags & EV_DISABLE) q->k[i].off = 1;
        if (in.filter == EVFILT_USER_) { q->k[i].udata = in.udata; q->k[i].data = in.data; kn_touch(q, &q->k[i], in.fflags); }
        return 0;
    }
    knote_t *k = &q->k[i];
    in.sigs = had ? k->sigs : in.filter == EVFILT_SIGNAL_ && in.ident < 32 ? sig_sent[in.ident] : 0;
    if (had) { in.vw = k->vw; in.notes = k->notes & in.fflags; }   // changed: its watch goes on
    *k = in;
    k->armed = 1; k->last = -1;
    k->off = (in.flags & EV_DISABLE) != 0;
    if (in.filter == EVFILT_USER_) {
        if (q->waker == ~(uintptr_t)0) q->waker = waker_new();
        k->uff = in.fflags & 0xFFFFFFu;
        kn_touch(q, k, in.fflags & 0x01000000u);
    }
    if (in.filter == EVFILT_TIMER_) {                      // data in ms, or NOTE_SECONDS 1 / USECONDS 2 / NSECONDS 4
        uint64_t v = (uint64_t)(in.data < 0 ? 0 : in.data);
        uint64_t ms = in.fflags & 1 ? v * 1000 : in.fflags & 2 ? v / 1000 : in.fflags & 4 ? v / 1000000 : v;
        if (in.fflags & 8) ms = 0;                         // NOTE_ABSOLUTE: (a deadline) at once
        k->period = ms ? ms : 1;
        k->due = GetTickCount64() + ms;
    }
    return 0;
}

// One pass: the knotes that fire, into ev (stride bytes each); how many
static int kq_scan(kqueue_t *q, uint8_t *ev, int nev, int stride) {
    int c = 0;
    for (int i = 0; i < q->n && c < nev; i++) {
        knote_t *k = &q->k[i];
        int64_t data = 0; int eof = 0;
        uint32_t fflags = k->fflags;
        if (k->filter == EVFILT_VNODE_) {
            if (!kn_vnode(k)) { kn_drop(q, i--); continue; }
            if (k->off || !k->notes) continue;
            fflags = k->notes;
            if (k->flags & EV_CLEAR) k->notes = 0;         // without it, it stays: the same again next time, as XNU
        } else if (k->filter == EVFILT_USER_) {
            if (k->off || !k->hit) continue;
            fflags = k->uff; data = k->data;
            if (k->flags & EV_CLEAR) { k->hit = 0; k->uff = 0; }
        } else if (k->filter == EVFILT_SIGNAL_) {
            LONG now = k->ident < 32 ? sig_sent[k->ident] : k->sigs;
            if (k->off || now == k->sigs) continue;
            data = now - k->sigs; k->sigs = now;           // (EV_CLEAR always, as XNU)
        } else {
            if (k->off) continue;
            if (k->filter != EVFILT_TIMER_ && k->filter != EVFILT_READ_ && k->filter != EVFILT_WRITE_) continue;
            if (k->filter != EVFILT_TIMER_ && !fd_get((int64_t)k->ident)) { q->k[i--] = q->k[--q->n]; continue; }   // closed: gone, as XNU
            LONG moves = k->filter == EVFILT_TIMER_ ? 0 : fd_moves((int64_t)k->ident, k->filter);   // (before the look)
            if (!kn_ready(k, &data, &eof)) { k->armed = 1; continue; }
            if ((k->flags & EV_CLEAR) && k->filter != EVFILT_TIMER_ && !k->armed && moves == k->moves && (eof ? ~data : data) == k->last) continue;
            k->armed = 0; k->last = eof ? ~data : data; k->moves = moves;
        }
        uint8_t *o = ev + (size_t)c * stride;
        memset(o, 0, stride);
        *(uint64_t *)o = k->ident; *(int16_t *)(o + 8) = k->filter;
        *(uint16_t *)(o + 10) = (uint16_t)((k->flags & ~(EV_ADD | EV_ENABLE | EV_RECEIPT)) | (eof ? EV_EOF : 0));
        *(uint32_t *)(o + 12) = fflags; *(int64_t *)(o + 16) = data; *(uint64_t *)(o + 24) = k->udata;
        if (stride == 48) { *(uint64_t *)(o + 32) = k->ext[0]; *(uint64_t *)(o + 40) = k->ext[1]; }
        c++;
        if (k->flags & EV_ONESHOT) kn_drop(q, i--);
        else if (k->flags & EV_DISPATCH) k->off = 1;
    }
    return c;
}

static int64_t do_kevent(fdent *e, const uint8_t *ch, int nch, uint8_t *ev, int nev, int64_t ms, int stride, int *err) {
    kqueue_t *q = kq_get(e);
    int c = 0;
    AcquireSRWLockExclusive(&q->l);
    for (int i = 0; i < nch; i++) {
        const uint8_t *x = ch + (size_t)i * stride;
        int r = kq_change(q, x);
        uint16_t fl = *(const uint16_t *)(x + 10);
        if (r || (fl & EV_RECEIPT)) {                      // reported as an event with EV_ERROR, if there is room
            if (c >= nev) { if (r) { ReleaseSRWLockExclusive(&q->l); *err = r; return -1; } continue; }
            uint8_t *o = ev + (size_t)c++ * stride;
            memcpy(o, x, stride);
            *(uint16_t *)(o + 10) = EV_ERROR; *(int64_t *)(o + 16) = r;
        }
    }
    ReleaseSRWLockExclusive(&q->l);
    if (c || nev <= 0) return c;
    ULONGLONG start = GetTickCount64();
    nap np; np.n = np.early = 0;
    for (;;) {
        AcquireSRWLockExclusive(&q->l);
        waker_drain(q->waker);                             // (before the look: a trigger after it wakes the nap)
        c = kq_scan(q, ev, nev, stride);
        if (!c) nap_add_waker(&np, q->waker);
        for (int i = 0; !c && i < q->n; i++) {             // (armed: it wasn't ready just now)
            const knote_t *k = &q->k[i];
            fdent *t = !k->off && k->armed && (k->filter == EVFILT_READ_ || k->filter == EVFILT_WRITE_) ? fd_get((int64_t)k->ident) : NULL;
            if (t && t->kind == FD_SOCKET) nap_add(&np, t, k->filter == EVFILT_READ_ ? 1 : 2);
        }
        ULONGLONG next = ~0ull;                            // the next timer due
        for (int i = 0; i < q->n; i++) if (q->k[i].filter == EVFILT_TIMER_ && !q->k[i].off && q->k[i].due < next) next = q->k[i].due;
        ReleaseSRWLockExclusive(&q->l);
        if (c) return c;
        ULONGLONG now = GetTickCount64();
        int64_t left = ms < 0 ? 10 : ms - (int64_t)(now - start);
        if (left <= 0) return 0;
        DWORD step = left < 10 ? (DWORD)left : 10;
        if (next != ~0ull && next > now && next - now < step) step = (DWORD)(next - now);
        if (nap_take(&np, 0, NULL, step) == -2) { *err = D_EINTR; return -1; }
    }
}

// The LC_UUID of the program at a macOS path, 0s if it can't be read: logd names a process by it (without it the log has
// neither names nor the texts that are in the program itself). Remembered by path.
int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
static void exe_uuid(const char *path, uint32_t len, uint8_t out[16]) {
    static struct { uint64_t key; uint8_t uuid[16]; } seen[64];
    static SRWLOCK lk = SRWLOCK_INIT;
    char p[1024];
    if (!len || path[0] != '/' || len >= sizeof p) return;
    memcpy(p, path, len); p[len] = 0;
    uint64_t key = 14695981039346656037ull;
    for (const char *c = p; *c; c++) key = (key ^ (uint8_t)*c) * 1099511628211ull;
    AcquireSRWLockShared(&lk);
    int hit = seen[key & 63].key == key;
    if (hit) memcpy(out, seen[key & 63].uuid, 16);
    ReleaseSRWLockShared(&lk);
    if (hit) return;
    int64_t fd = -1, got = 0; int e = 0;
    bsd_syscall(5, (int64_t)(uintptr_t)p, 0x1000000, 0, 0, 0, 0, &fd, &e);      // open, O_CLOEXEC
    if (e || fd < 0) return;
    enum { N = 32768 };
    uint8_t *b = malloc(N);
    uint64_t at = 0;
    bsd_syscall(153, fd, (int64_t)(uintptr_t)b, N, 0, 0, 0, &got, &e);          // pread
    if (!e && got >= 4096 && _byteswap_ulong(*(uint32_t *)b) == 0xcafebabe) {   // a fat file: its x86_64 part
        uint32_t nf = _byteswap_ulong(((uint32_t *)b)[1]);
        for (uint32_t i = 0; i < nf && i < 16; i++) {
            uint32_t *a = (uint32_t *)(b + 8 + 20 * i);
            if (_byteswap_ulong(a[0]) == 0x01000007) { at = _byteswap_ulong(a[2]); break; }
        }
        got = 0;
        if (at) bsd_syscall(153, fd, (int64_t)(uintptr_t)b, N, (int64_t)at, 0, 0, &got, &e);
    }
    if (!e && got >= 4096 && *(uint32_t *)b == 0xfeedfacf) {
        uint32_t ncmds = ((uint32_t *)b)[4], o = 32;
        for (uint32_t i = 0; i < ncmds && o + 24 <= (uint32_t)got; i++) {
            uint32_t *c = (uint32_t *)(b + o);
            if (c[0] == 0x1b) {                            // LC_UUID
                memcpy(out, c + 2, 16);
                AcquireSRWLockExclusive(&lk);
                seen[key & 63].key = key; memcpy(seen[key & 63].uuid, out, 16);
                ReleaseSRWLockExclusive(&lk);
                break;
            }
            if (c[1] < 8) break;
            o += c[1];
        }
    }
    free(b);
    int64_t v = 0;
    bsd_syscall(6, fd, 0, 0, 0, 0, 0, &v, &e);             // close
}
// ---- dispatch ---------------------------------------------------------------------------------
// Returns 1 if handled; *val/*err as for a Darwin syscall.
static int bsd_call(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
// ---- a thread's own current directory: __pthread_chdir(path) 348, __pthread_fchdir(fd) 349 (-1: the process's again) ----------
// NSTask sets one around its posix_spawn when its program is to start in a folder, and starts nothing when it can't:
// Chess had no engine. The thread's relative paths are made absolute before anything else sees them.
static const char *thread_abs(const char *cwd, const char *p, char *out, size_t n) {
    if (!p || p[0] == '/' || !p[0]) return p;
    snprintf(out, n, "%s%s%s", cwd, strcmp(p, ".") && cwd[1] ? "/" : "", strcmp(p, ".") ? p : "");
    return out;
}
// The folder at p for a chdir: its macOS path, what Windows' own current directory is there, and whether it is in a mount (vc)
static int folder_at(const char *p, char mac[LD_PATH], char win[LD_PATH], int *vc) {
    char ab[LD_PATH], tb[LD_PATH], fl[LD_PATH];
    const char *own = blk()->tcwd;
    if (!p || !p[0]) return D_ENOENT;
    int r = vfs_folder(mac_abs(own ? thread_abs(own, p, tb, sizeof tb) : p, ab, sizeof ab), mac, LD_PATH);
    if (r < 0) return -r;
    *vc = r;
    if (r) { win_path("/", win, LD_PATH); return 0; }
    win_path(follow_links(mac, fl, sizeof fl), win, LD_PATH);
    DWORD at = GetFileAttributesA(win);
    if (at == INVALID_FILE_ATTRIBUTES) return errno_from_win(GetLastError());
    return at & FILE_ATTRIBUTE_DIRECTORY ? 0 : D_ENOTDIR;
}
static int thread_chdir(const char *p) {
    char mac[LD_PATH], win[LD_PATH];
    int vc, e = folder_at(p, mac, win, &vc);
    if (e) return e;
    free(blk()->tcwd);
    blk()->tcwd = strdup(mac);
    return 0;
}
// Where a call's paths are (-1: none); returns 1 when each comes after its folder's fd.
static int path_args(uint32_t n, int *first, int *second) {
    int p = -1, q = -1, at = 0;
    switch (n) {
    case 5: case 10: case 12: case 14: case 15: case 16: case 33: case 34: case 56: case 58: case 59: case 132: case 136: case 137: case 138:
    case 157: case 188: case 190: case 191: case 200: case 220: case 221: case 234: case 236: case 238: case 240: case 277: case 279:
    case 280: case 282: case 292: case 338: case 340: case 341: case 342: case 345: case 364: case 398: p = 0; break;
    case 57: case 244: p = 1; break;
    case 9: case 128: case 223: p = 0; q = 1; break;
    case 463: case 464: case 466: case 467: case 468: case 469: case 470: case 472: case 473: case 475: case 476: case 480: case 524: p = 1; at = 1; break;
    case 474: case 517: p = 2; at = 1; break;
    case 462: case 465: case 471: case 488: p = 1; q = 3; at = 1; break;
    }
    *first = p; *second = q;
    return at;
}
// "/.nofollow/<path>": the path, with no symlink followed anywhere on the way (ELOOP). Finder's copying helper names
// what it copies so; as a folder that isn't there, every copy, duplicate and paste ended with "item not found" (-43).
#define NOFOLLOW_LEN 10
static int is_nofollow(const char *p) { return (uint64_t)p >= 0x1000 && p[0] == '/' && p[1] == '.' && !strncmp(p, "/.nofollow/", NOFOLLOW_LEN + 1); }
static int nofollow_check(const char *p) {                 // the folders on the way: 0, or ELOOP at a symlink
    char b[LD_PATH];
    if (strlen(p) >= sizeof b) return 63;                  // ENAMETOOLONG
    for (const char *s = p; (s = strchr(s + 1, '/')); ) {
        d_stat64 st; int64_t v = 0; int e = 0;
        memcpy(b, p, (size_t)(s - p)); b[s - p] = 0;
        bsd_syscall(340, (int64_t)b, (int64_t)&st, 0, 0, 0, 0, &v, &e);
        if (e) return 0;                                   // the call itself says what is wrong
        if ((st.st_mode & 0170000) == S_IFLNK) return 62;    // ELOOP
    }
    return 0;
}
static __attribute__((noinline)) int in_thread_cwd(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err) {
    const char *cwd = blk()->tcwd;
    int64_t a[6] = { a1, a2, a3, a4, a5, a6 };
    int p, q, at = path_args(n, &p, &q);
    char pb[LD_PATH], qb[LD_PATH];
    if (p >= 0 && (!at || (int32_t)a[p - 1] == AT_FDCWD)) a[p] = (int64_t)thread_abs(cwd, (const char *)a[p], pb, sizeof pb);
    if (q >= 0 && (!at || (int32_t)a[q - 1] == AT_FDCWD)) a[q] = (int64_t)thread_abs(cwd, (const char *)a[q], qb, sizeof qb);
    return bsd_call(n, a[0], a[1], a[2], a[3], a[4], a[5], val, err);
}

int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err) {
    int p, q;
    path_args(n, &p, &q);
    if (p >= 0) {
        int64_t *a[6] = { &a1, &a2, &a3, &a4, &a5, &a6 };
        for (int i = 0; i < 2; i++) {
            int k = i ? q : p;
            if (k < 0 || !is_nofollow((const char *)*a[k])) continue;
            *a[k] += NOFOLLOW_LEN;
            int e = nofollow_check((const char *)*a[k]);
            if (e) { *val = -1; *err = e; return 1; }
        }
    }
    int r = blk()->tcwd ? in_thread_cwd(n, a1, a2, a3, a4, a5, a6, val, err) : bsd_call(n, a1, a2, a3, a4, a5, a6, val, err);
    fd_moved(n, (int32_t)a1, a3, *val, *err);
    return r;
}
// Is the call's path a null pointer (or in the page at 0)? The kernel copies the path in first: EFAULT.
static int no_path(uint32_t n, const int64_t *a) {
    int at = 0, two = -1;                                  // where the path is, and a second one
    switch (n) {
    case 9: case 57: case 128: case 488: two = n == 488 ? 3 : 1; at = n == 488 ? 1 : 0; break;     // link, symlink, rename, renameatx_np
    case 5: case 398: case 10: case 12: case 14: case 15: case 16: case 33: case 34: case 56: case 58: case 59: case 61:
    case 132: case 136: case 137: case 138: case 157: case 191: case 200: case 220: case 221: case 226: case 234:
    case 236: case 238: case 240: case 266: case 268: case 277: case 279: case 280: case 282: case 338: case 340:
    case 341: case 342: case 345: case 348: case 364: break;
    case 244: case 463: case 464: case 466: case 467: case 468: case 469: case 470: case 472: case 473: case 475:
    case 476: case 524: at = 1; break;                     // posix_spawn, and the ...at calls
    case 465: case 471: at = 1; two = 3; break;            // renameat, linkat
    case 474: two = 2; break;                              // symlinkat
    default: return 0;
    }
    return (uint64_t)a[at] < 0x1000 || (two >= 0 && (uint64_t)a[two] < 0x1000);
}
static int bsd_call(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err) {
    *val = 0; *err = 0;
    fdent *e;
    char vbuf[LD_PATH];                                    // mounted file systems first: they may rewrite a path argument
    int64_t av[6] = { a1, a2, a3, a4, a5, a6 };
    if (no_path(n, av)) { *err = D_EFAULT; return 1; }
    if (shreg_syscall(n, av, val, err) || vfs_syscall(n, av, vbuf, sizeof vbuf, val, err)) return 1;
    if (sock_syscall(n, a1, a2, a3, a4, a5, a6, val, err) || necp_syscall(n, a1, a2, a3, a4, a5, a6, val, err)) return 1;
    a1 = av[0]; a2 = av[1]; a3 = av[2]; a4 = av[3]; a5 = av[4]; a6 = av[5];
    (void)a6;
    switch (n) {
    case 93: case 407: case 394: case 395: {               // select(nfds, r, w, e, timeval) / pselect(..., timespec, mask)
        int64_t ms = -1;
        if (a5) {
            const int64_t *t = (const int64_t *)a5;            // timeval {i64 sec, i32 usec} / timespec {i64 sec, i64 nsec}
            ms = t[0] * 1000 + (n >= 394 && n <= 395 ? t[1] / 1000000 : *(const int32_t *)(t + 1) / 1000);
        }
        int64_t r = do_select((int)a1, (uint32_t *)a2, (uint32_t *)a3, (uint32_t *)a4, ms, err);
        if (r >= 0) *val = r;
        return 1;
    }
    case 362: {                                            // kqueue(): its knotes are kept with the fd (see "kqueue")
        int fd = fd_reserve(0);
        if (fd < 0) { *err = 24; return 1; }                // EMFILE
        fds[fd].kind = FD_KQUEUE;
        fds[fd].h = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
        kq_get(&fds[fd]);                                  // now, so a dup shares it
        *val = fd;
        return 1;
    }
    case 363: case 369: {                                  // kevent(kq, ch, nch, ev, nev, ts) / kevent64(..., flags, ts)
        if (!(e = fd_get(a1)) || e->kind != FD_KQUEUE) return 0;   // the workq's own kevent calls go elsewhere
        const int64_t *ts = (const int64_t *)(n == 363 ? a6 : (int64_t)((uint64_t *)blk()->gate_frame)[3]);
        int64_t ms = ts ? ts[0] * 1000 + ts[1] / 1000000 : -1;
        if (n == 369 && ((uint32_t)a6 & 0x1)) ms = 0;        // KEVENT_FLAG_IMMEDIATE
        int stride = n == 363 ? 32 : 48;                   // struct kevent / kevent64_s
        if (a5 > 0) mem_prepare((uint64_t)a4, (uint64_t)a5 * stride, 1);
        int64_t r = do_kevent(e, (const uint8_t *)a2, (int)a3, (uint8_t *)a4, (int)(a5 < 0 ? 0 : a5), ms, stride, err);
        if (r >= 0) *val = r;
        return 1;
    }
    case 230: case 417: {                                  // poll(fds, nfds, timeout ms)
        int64_t r = do_poll((d_pollfd *)a1, (uint32_t)a2, (int32_t)a3, err);
        if (r >= 0) *val = r;
        return 1;
    }
    case 3: case 396: case 153: case 414: {                // read, read_nocancel, pread, pread_nocancel
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        mem_prepare((uint64_t)a2, (uint64_t)a3, 1);        // Windows writes it: lazy pages, the shared cache's data (mem.c)
        if (e->kind == FD_DIR) { *err = D_EISDIR; return 1; }
        if (e->kind == FD_NULL) return 1;
        if (e->kind == FD_FSESTREAM) { int64_t r = fse_read(e->priv, (e->flags & O_NONBLOCK) != 0, (uint8_t *)a2, (uint64_t)a3, err); if (r >= 0) *val = r; return 1; }
        if (e->kind == FD_ZERO) { memset((void *)a2, 0, (size_t)a3); *val = a3; return 1; }
        if (e->kind == FD_RANDOM) {
            for (uint64_t o = 0; o < (uint64_t)a3; o += 1u << 20)
                BCryptGenRandom(NULL, (PUCHAR)a2 + o, (ULONG)((uint64_t)a3 - o < 1u << 20 ? (uint64_t)a3 - o : 1u << 20), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            *val = a3; return 1;
        }
        DWORD got = 0;
        OVERLAPPED o, *po = NULL;
        if (n == 153 || n == 414) { memset(&o, 0, sizeof o); o.Offset = (DWORD)a4; o.OffsetHigh = (DWORD)((uint64_t)a4 >> 32); po = &o; }
        if (IS_PTY(e)) { int64_t r = pty_read(e, (uint8_t *)a2, (size_t)a3, err); if (r >= 0) *val = r; return 1; }
        if (e->kind == FD_SOCKET) {
            if (po) { *err = D_ESPIPE; return 1; }
            int64_t r = sock_read(e, (void *)a2, (size_t)a3, err); if (r >= 0) *val = r; return 1;
        }
        if (e->kind == FD_CONSOLE && !po) { int64_t r = console_read(e, (uint8_t *)a2, (DWORD)a3, err); if (r >= 0) *val = r; return 1; }
        if (e->kind == FD_PIPE && !po) { int64_t r = pipe_read(e, (uint8_t *)a2, (DWORD)a3, err); if (r >= 0) *val = r; return 1; }
        if (!ReadFile(e->h, (void *)a2, (DWORD)a3, &got, po)) {
            DWORD le = GetLastError();
            if (le == ERROR_BROKEN_PIPE || le == ERROR_HANDLE_EOF) { *val = 0; return 1; }
            *err = errno_from_win(le); return 1;
        }
        *val = got;
        return 1;
    }
    case 4: case 397: case 154: case 415: {               // write, write_nocancel, pwrite, pwrite_nocancel
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        mem_prepare((uint64_t)a2, (uint64_t)a3, 0);        // Windows reads it: untouched lazy pages fail (mem.c)
        if (e->kind == FD_NULL || e->kind == FD_ZERO || e->kind == FD_RANDOM) { *val = a3; return 1; }
        if (IS_PTY(e)) { int64_t r = pty_write(e, (const uint8_t *)a2, (size_t)a3, err); if (r >= 0) *val = r; return 1; }
        if (e->kind == FD_SOCKET) {
            if (n == 154 || n == 415) { *err = D_ESPIPE; return 1; }
            int64_t r = sock_write(e, (const void *)a2, (size_t)a3, err); if (r >= 0) *val = r; return 1;
        }
        DWORD put = 0;
        OVERLAPPED o, *po = NULL;
        if (n == 154 || n == 415) { memset(&o, 0, sizeof o); o.Offset = (DWORD)a4; o.OffsetHigh = (DWORD)((uint64_t)a4 >> 32); po = &o; }
        else if (e->kind == FD_PIPE) { int64_t r = pipe_write(e, (const uint8_t *)a2, (DWORD)a3, err); if (r >= 0) *val = r; return 1; }
        else if (e->kind == FD_FILE && (e->flags & O_APPEND)) { LARGE_INTEGER z = { 0 }; SetFilePointerEx(e->h, z, NULL, FILE_END); }
        if (!WriteFile(e->h, (const void *)a2, (DWORD)a3, &put, po)) {
            DWORD le = GetLastError();
            if (le == ERROR_NO_DATA || le == ERROR_BROKEN_PIPE) { *err = 32; sig_raise(D_SIGPIPE); }   // EPIPE, and SIGPIPE
            else *err = errno_from_win(le);
            return 1;
        }
        *val = put;
        return 1;
    }
    case 5: case 398:                                      // open(path, flags, mode)
    case 463: case 464: {                                  // openat(fd, path, flags, mode)
        char ab[LD_PATH];
        const char *path = (const char *)(n >= 463 ? a2 : a1);
        int flags = (int)(n >= 463 ? a3 : a2);
        if (n >= 463 && !(path = at_path(a1, path, ab, sizeof ab))) { *err = D_EBADF; return 1; }
        *val = do_open(path, flags, (flags & O_CREAT) ? (n >= 463 ? a4 : a3) : 0666, err);
        return 1;
    }
    case 6: case 399:                                      // close
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        fd_close(e);
        return 1;
    case 65: case 405:                                     // msync(addr, len, flags): a shared file's view, to the disk
        FlushViewOfFile((void *)a1, (SIZE_T)a2);           // (what is written there is in the file for everyone already)
        return 1;
    case 95: case 408: case 187:                           // fsync, fsync_nocancel, fdatasync
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        if (e->kind == FD_FILE && !FlushFileBuffers(e->h)) *err = errno_from_win(GetLastError());
        return 1;                                          // anything else: nothing buffered here
    case 293: {                                            // identitysvc(opcode, message): the kernel's identity resolver
        // opendirectoryd registers as it (KAUTH_EXTLOOKUP_REGISTER 0) and then waits for the kernel's
        // lookups (WORKER 1 << 1); refused, it deregisters (1 << 2) and registers again forever. The
        // kernel here never asks for one: registering works, and a worker waits until a signal.
        uint32_t op = (uint32_t)a1;
        if (op & 2) {                                      // KAUTH_EXTLOOKUP_WORKER (with RESULT 1: an answer first)
            if (sig_wait(blk(), 0, NULL, INFINITE) == -2) *err = D_EINTR;
            return 1;
        }
        if ((op & 8) && a2) memset((void *)a2, 0, 8);      // KAUTH_GET_CACHE_SIZES: struct kauth_cache_sizes {u32, u32}
        return 1;                                          // REGISTER, RESULT, DEREGISTER, SET_CACHE_SIZES, CLEAR_CACHES
    }
    case 483: {                                            // csrctl(op, buf, size): System Integrity Protection
        // enabled; its configuration (the CSR_ALLOW_* exceptions, csr-active-config, which csrutil sets in a Mac's
        // NVRAM) is the hex number in the root's /Library/Xnuwin/csr-active-config, else none. A GPU plugin in
        // /Library/GPUBundles needs CSR_ALLOW_UNRESTRICTED_FS (0x2) to be trusted, as on a Mac.
        uint32_t cfg = csr_config();
        if (a1 == 0) {                                     // CSR_SYSCALL_CHECK(&mask): 0 when every bit is allowed, else EPERM
            uint32_t mask = a2 && a3 >= 4 ? *(const uint32_t *)a2 : 0;
            if (!mask || (cfg & mask) != mask) *err = 1;
            return 1;
        }
        if (a1 == 1 && a2 && a3 >= 4) { *(uint32_t *)a2 = cfg; return 1; }   // CSR_SYSCALL_GET_ACTIVE_CONFIG
        *err = D_EINVAL;
        return 1;
    }
    case 33: case 466: {                                   // access(path, mode) / faccessat(fd, path, mode, flag)
        char ab[LD_PATH];
        const char *path = n == 466 ? at_path(a1, (const char *)a2, ab, sizeof ab) : (const char *)a1;
        if (!path) { *err = D_EBADF; return 1; }
        d_stat64 st;
        int r = stat_path(path, &st);
        if (r) *err = r;
        else if (((n == 466 ? a3 : a2) & 1) && (st.st_mode & 0170000) == S_IFREG && !(st.st_mode & 0111)) *err = D_EACCES;   // X_OK
        return 1;
    }
    case 338: case 340: {                                  // stat64, lstat64
        int r = n == 340 ? lstat_path((const char *)a1, (d_stat64 *)a2) : stat_path((const char *)a1, (d_stat64 *)a2);
        if (r) *err = r;
        return 1;
    }
    case 341: case 342:                                    // stat64/lstat64_extended(path, buf, xsec, xsec_size)
        if (a4) {
            char ab[LD_PATH], fl[LD_PATH], wp[LD_PATH];
            const char *p = at_path(AT_FDCWD, (const char *)a1, ab, sizeof ab);
            int k, none = !p || is_special(p, &k) || (n == 342 && is_link(p));   // (a link has none)
            if (!none) win_path(follow_links(p, fl, sizeof fl), wp, sizeof wp);
            acl_get(none ? NULL : wp, (uint8_t *)a3, (uint64_t *)a4);
        }
        a3 = a2; a2 = a1; a1 = AT_FDCWD; a4 = n == 342 ? 0x20 : 0;   // as fstatat (AT_SYMLINK_NOFOLLOW for lstat)
        /* fall through */
    case 470: {                                            // fstatat64(fd, path, buf, flag)
        char ab[LD_PATH];
        const char *p = at_path(a1, (const char *)a2, ab, sizeof ab);
        if (!p) { *err = D_EBADF; return 1; }
        int r = (a4 & 0x20) ? lstat_path(p, (d_stat64 *)a3) : stat_path(p, (d_stat64 *)a3);
        if (r) *err = r;
        return 1;
    }
    case 343:                                              // fstat64_extended(fd, buf, acl, acl_size): copyfile's (cp, install, ditto)
        if (a4) {
            e = fd_get(a1);
            acl_get(e && (e->kind == FD_FILE || e->kind == FD_DIR) && !e->linklen ? e->path : NULL, (uint8_t *)a3, (uint64_t *)a4);
        }
        /* fall through */
    case 339: {                                            // fstat64
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        if (e->linklen) { link_stat(e->h, e->linklen - 1, (d_stat64 *)a2); return 1; }
        BY_HANDLE_FILE_INFORMATION fi;
        memset(&fi, 0, sizeof fi);
        if (e->kind == FD_FILE || e->kind == FD_DIR) GetFileInformationByHandle(e->h, &fi);
        fill_stat((d_stat64 *)a2, &fi, e->path, e->kind);
        if (e->kind == FD_FILE || e->kind == FD_DIR) change_time(e->h, (d_stat64 *)a2);
        if (IS_PTY(e)) { d_stat64 *st = (d_stat64 *)a2; st->st_mode = 020620; st->st_rdev = pty_rdev(e); st->st_size = 0; }
        if (e->kind == FD_SHM) {
            d_stat64 *st = (d_stat64 *)a2;
            st->st_mode = 0100644; st->st_size = (int64_t)e->dir_pos;
        }
        return 1;
    }
    case 200: case 201: {                                  // truncate(path, len) / ftruncate(fd, len)
        HANDLE h;
        int own = 0;
        if (n == 201) {
            if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
            if (e->kind == FD_SHM) {                       // shared memory: its size, within the section
                if ((uint64_t)a2 > SHM_MAX) { *err = D_EINVAL; return 1; }
                e->dir_pos = (uint64_t)a2;
                return 1;
            }
            if (e->kind != FD_FILE) { *err = D_EINVAL; return 1; }
            h = e->h;
        } else {
            char wp[LD_PATH], fl[LD_PATH];
            win_path(follow_links((const char *)a1, fl, sizeof fl), wp, sizeof wp);
            WCHAR *w = wide_long(wp);
            h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
            free(w);
            if (h == INVALID_HANDLE_VALUE) { *err = errno_from_win(GetLastError()); return 1; }
            own = 1;
        }
        if (a2 < 0) { *err = D_EINVAL; if (own) CloseHandle(h); return 1; }
        FILE_END_OF_FILE_INFO eof;                         // the file position stays where it is
        eof.EndOfFile.QuadPart = a2;
        if (!SetFileInformationByHandle(h, FileEndOfFileInfo, &eof, sizeof eof)) *err = errno_from_win(GetLastError());
        if (own) CloseHandle(h);
        return 1;
    }
    case 199: {                                            // lseek(fd, off, whence)
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        if (e->kind == FD_DIR) {                           // rewinddir, seekdir (log(1) reads its folders twice)
            int64_t to = a3 == 0 ? a2 : a3 == 1 ? (int64_t)e->dir_pos + a2 : -1;
            if (to < 0) { *err = D_EINVAL; return 1; }
            e->dir_pos = (uint64_t)to;
            *val = to;
            return 1;
        }
        if (e->kind != FD_FILE) { *err = D_ESPIPE; return 1; }
        LARGE_INTEGER d, out; d.QuadPart = a2;
        if (!SetFilePointerEx(e->h, d, &out, a3 == 0 ? FILE_BEGIN : a3 == 1 ? FILE_CURRENT : FILE_END)) { *err = D_EINVAL; return 1; }
        *val = out.QuadPart;
        return 1;
    }
    case 54: {                                             // ioctl(fd, request, arg)
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        uint32_t req = (uint32_t)a2;
        if (req == FIOCLEX) { e->cloexec = 1; return 1; }
        if (req == FIONCLEX) { e->cloexec = 0; return 1; }
        if (IS_PTY(e)) return pty_ioctl(e, req, a3, err);
        if (req == FIONBIO) {                              // as fcntl(F_SETFL, O_NONBLOCK)
            if (a3) e->flags = *(const int32_t *)a3 ? e->flags | O_NONBLOCK : e->flags & ~O_NONBLOCK;
            return 1;
        }
        if (e->kind == FD_SOCKET) {
            if (req == FIONREAD) { *(int32_t *)a3 = sock_nread(e); return 1; }
            VLOG("ioctl 0x%x on a socket: not supported\n", req);
            *err = D_ENOTTY; return 1;
        }
        // /dev/fsevents (fseventsd, and coreservicesd's file-ID tree): FSEVENTS_CLONE gives a stream of file changes
        // as an fd (fsevents.c)
        if (e->kind == FD_FSEVENTS && req == 0x80187301u) {   // FSEVENTS_CLONE: _IOW('s', 1, fsevent_clone_args)
            *err = a3 ? fse_clone((const uint8_t *)a3) : D_EINVAL;
            return 1;
        }
        if (e->kind == FD_FSEVENTS) return 1;
        if (e->kind == FD_FSESTREAM) {
            if (req == FIONREAD) *(int32_t *)a3 = fse_pending(e->priv);
            else *err = fse_ioctl(e->priv, req, a3);
            return 1;
        }
        if (req == FIONREAD && e->kind != FD_CONSOLE) {
            DWORD avail = 0;
            if (e->kind == FD_PIPE) PeekNamedPipe(e->h, NULL, 0, NULL, &avail, NULL);
            else if (e->kind == FD_FILE) {
                LARGE_INTEGER sz, pos, z = { 0 };
                if (GetFileSizeEx(e->h, &sz) && SetFilePointerEx(e->h, z, &pos, FILE_CURRENT) && sz.QuadPart > pos.QuadPart)
                    avail = (DWORD)(sz.QuadPart - pos.QuadPart);
            }
            *(int32_t *)a3 = (int32_t)avail;
            return 1;
        }
        if (e->kind != FD_CONSOLE) { *err = D_ENOTTY; return 1; }
        switch (req) {
        case TIOCGETA: memcpy((void *)a3, TIO, sizeof *TIO); return 1;
        case TIOCSETAF: con_flush();   /* fall through */
        case TIOCSETA: case TIOCSETAW: memcpy(TIO, (const void *)a3, sizeof *TIO); tty_apply(); return 1;
        case TIOCGWINSZ: tty_winsize((uint16_t *)a3); return 1;
        case TIOCGPGRP: { int32_t fg = tty_fg(); *(int32_t *)a3 = fg ? fg : xnuwin_pgid; return 1; }
        case TIOCSPGRP: tsh->fg_pgrp = *(const int32_t *)a3; return 1;    // tcsetpgrp: who gets Ctrl-C
        case FIONREAD: *(int32_t *)a3 = console_pending(); return 1;
        case TIOCOUTQ: *(int32_t *)a3 = 0; return 1;
        case TIOCSWINSZ: case TIOCSCTTY: case TIOCNOTTY: case TIOCDRAIN: return 1;
        case TIOCFLUSH: con_flush(); return 1;
        }
        *err = D_ENOTTY;
        return 1;
    }
    case 92: case 406: {                                   // fcntl(fd, cmd, arg)
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        switch (a2) {
        case 0: case 67: {                                 // F_DUPFD, F_DUPFD_CLOEXEC
            int nfd = fd_reserve((int)a3);
            if (nfd < 0) { *err = D_EMFILE; return 1; }
            fd_copy(&fds[nfd], e);
            fds[nfd].cloexec = a2 == 67;
            *val = nfd;
            return 1;
        }
        case 7: case 8: case 9: case 90: case 91: case 92: case 93:   // advisory locks (see fcntl_lock)
            return fcntl_lock(e, (int)a2, (uint8_t *)a3, err);
        case 95: return 1;                                 // F_SETCONFINED: no fd confinement here
        case 96: *val = 0; return 1;                       // F_GETCONFINED
        case 1: *val = e->cloexec; return 1;               // F_GETFD
        case 2: e->cloexec = (a3 & 1) != 0; return 1;      // F_SETFD
        case 3: *val = e->flags & ~O_CLOEXEC; return 1;    // F_GETFL
        case 4: e->flags = (e->flags & O_ACCMODE) | ((int)a3 & ~O_ACCMODE); return 1;   // F_SETFL
        case 48: case 51: case 85: case 44: return 1;               // F_NOCACHE, F_FULLFSYNC, F_RDADVISE
        case 42:                                           // F_PREALLOCATE(fstore_t *): reserve space, size unchanged
            // fstore_t: u32 fst_flags, int fst_posmode, off_t fst_offset, off_t fst_length, off_t fst_bytesalloc.
            // NTFS allocates as it writes; report the space as allocated.
            if (a3) *(int64_t *)(a3 + 24) = *(int64_t *)(a3 + 16);
            return 1;
        // code signatures (dyld registers one per image before mapping it): nothing is
        // enforced, so every one "covers the whole file"
        case 59: case 61: case 83: case 98: case 103: return 1;   // F_ADDSIGS, F_ADDFILESIGS(_FOR_DYLD_SIM), F_CHECK_LV, _INFO
        case 97:                                           // F_ADDFILESIGS_RETURN: fs_file_start = end of covered range
            if (a3) *(int64_t *)a3 = INT64_MAX;
            return 1;
        case 105:                                          // F_GETSIGSINFO(struct fgetsigsinfo *)
            // {off_t fg_file_start; int fg_info_request; int fg_sig_is_platform}. dyld asks before loading
            // a bundle into a platform process (opendirectoryd's modules): code signatures are not checked
            // here, and what runs is Apple's, so every file is a platform binary
            if (!a3) { *err = D_EINVAL; return 1; }
            if (*(const int32_t *)(a3 + 8) == 1) *(int32_t *)(a3 + 12) = 1;   // GETSIGSINFO_PLATFORM_BINARY
            else { *err = D_EINVAL; return 1; }
            return 1;
        case 63:                                           // F_GETPROTECTIONCLASS: no data protection here
        case 64:                                           // F_SETPROTECTIONCLASS (containermanagerd sets its folders')
            *err = 45;                                     // ENOTSUP, as a volume without classes
            return 1;
        case 76: return 1;                                 // F_SINGLE_WRITER: a hint of copyfile's
        case 50:                                           // F_GETPATH (MAXPATHLEN buffer)
            if (!e->mac_path) { *err = D_EINVAL; return 1; }
            // a file outside the root keeps a relative path, which no macOS path names: getcwd() returning
            // "." sends realpath() back to getcwd() until the stack overflows. ENOENT, as for an unlinked file.
            if (e->mac_path[0] != '/') { *err = 2; return 1; }
            snprintf((char *)a3, 1024, "%s", e->mac_path);
            return 1;
        case 102: {                                        // F_GETPATH_NOFIRMLINK
            if (!e->mac_path || e->mac_path[0] != '/') { *err = e->mac_path ? 2 : D_EINVAL; return 1; }
            d_stat64 st; char nf[LD_PATH + 24]; int64_t v = 0; int se = 0;
            memset(&st, 0, sizeof st);
            bsd_syscall(339, a1, (int64_t)(uintptr_t)&st, 0, 0, 0, 0, &v, &se);   // fstat64
            if (se) { *err = se; return 1; }
            snprintf((char *)a3, 1024, "%s", no_firmlink(e->mac_path, &st, nf, sizeof nf));
            return 1;
        }
        default:
            LOG("fcntl cmd %lld not supported yet\n", (long long)a2);
            *err = D_EINVAL;
            return 1;
        }
    }
    case 131: {                                            // flock(fd, op): LOCK_SH 1, LOCK_EX 2, LOCK_NB 4, LOCK_UN 8
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        int op = (int)a2, type = (op & 8) ? 2 : (op & 2) ? 3 : (op & 1) ? 1 : 0;
        if (!type) { *err = D_EINVAL; return 1; }
        int64_t r = lock_call(e, 1, ofd_of(e), 0, INT64_MAX, type, type != 2 && !(op & 4), 0, NULL);
        if (r) { *err = r == 35 ? 35 : (int)r; return 1; }   // EWOULDBLOCK is EAGAIN
        if (type != 2) e->locks |= 4;
        return 1;
    }
    case 41: case 90: {                                    // dup(fd) / dup2(fd, to)
        if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
        int to = n == 41 ? fd_reserve(0) : (int)a2;
        if (to < 0 || to >= MAX_FDS) { *err = D_EBADF; return 1; }
        if (n == 90 && to == (int32_t)a1) { *val = to; return 1; }
        if (fds[to].kind != FD_FREE) fd_close(&fds[to]);
        fd_copy(&fds[to], e);
        fds[to].cloexec = 0;
        *val = to;
        return 1;
    }
    case 344: {                                            // getdirentries64(fd, buf, n, *basep)
        if (!(e = fd_get(a1)) || e->kind != FD_DIR) { *err = e ? D_ENOTDIR : D_EBADF; return 1; }
        *val = getdirentries64(e, (uint8_t *)a2, (uint64_t)a3, (int64_t *)a4);
        return 1;
    }
    case 89: *val = MAX_FDS; return 1;                     // getdtablesize
    case 24: *val = proc_ruid_v >= 0 ? proc_ruid_v : UID; return 1;   // getuid: the real uid
    case 25: *val = UID; return 1;                         // geteuid
    case 47: case 43: *val = GID; return 1;                // getgid, getegid
    case 39: { extern DWORD xnuwin_ppid(void); *val = xnuwin_ppid(); return 1; }   // getppid (1 = launchd)
    case 327: *val = 0; return 1;                          // issetugid
    case 278: case 60: *val = umask_v; bsd_umask_set((int)a1); return 1;   // umask_extended, umask
    case 277: {                                            // open_extended(path, flags, uid, gid, mode, acl): the ACL is for a new file
        d_stat64 st;
        int made = a6 && a6 != 1 && (a2 & O_CREAT) && stat_path((const char *)a1, &st) == D_ENOENT;
        bsd_syscall(5, a1, a2, (int32_t)a5 == -1 ? 0666 : a5, 0, 0, 0, val, err);
        if (!*err && made && (e = fd_get(*val)) && e->path) *err = acl_set(e->path, (const uint8_t *)a6);
        if (*err && made && *val >= 0) { bsd_syscall(6, *val, 0, 0, 0, 0, 0, val, &(int){ 0 }); *val = -1; }
        return 1;
    }
    case 292: {                                            // mkdir_extended(path, uid, gid, mode, acl)
        bsd_syscall(136, a1, (int32_t)a4 == -1 ? 0777 : a4, 0, 0, 0, 0, val, err);
        if (!*err && a5 && a5 != 1) bsd_syscall(282, a1, -101, -101, -1, a5, 0, val, err);
        return 1;
    }
    case 79: if (a1 > 0 && a2) ((uint32_t *)a2)[0] = GID; *val = 1; return 1;   // getgroups
    // process groups: this process's own is kept (and passed on by fork and execve); others' are not known
    case 81: *val = xnuwin_pgid; return 1;                 // getpgrp
    case 151: case 310: {                                  // getpgid, getsid
        int32_t of = a1 ? (int32_t)a1 : xnuwin_pid, v = n == 151 && of == xnuwin_pid ? xnuwin_pgid : procs_of(of, n == 310);
        if (v) *val = v; else if (of == xnuwin_pid) *val = xnuwin_pgid; else *err = 3;   // ESRCH
        return 1;
    }
    case 82:                                               // setpgid(pid, pgid)
        if (!a1 || (int32_t)a1 == xnuwin_pid) { xnuwin_pgid = a2 ? (int32_t)a2 : xnuwin_pid; procs_group(1, (uint32_t)xnuwin_pgid); }
        return 1;
    case 147:                                              // setsid: a session with no terminal yet
        xnuwin_pgid = xnuwin_pid; *val = xnuwin_pid;
        pty_no_ctty(); procs_group(2, 0);
        return 1;
    // identity: one Windows user underneath; the uid only changes what the process sees (and its audit token
    // for processes it starts). Group changes and the login name are accepted.
    case 23: case 183: case 126: {                         // setuid, seteuid, setreuid(ruid, euid): children inherit it
        // the effective uid is the one everything here uses; the real uid differs only after seteuid/setreuid (a root
        // process acting for a user: loginwindow asks launchd for the user's login so, ruid the user, euid 0)
        int u = n == 126 ? (int)a2 : (int)a1, ru = n == 23 ? (int)a1 : n == 126 ? (int)a1 : -1;
        if (u == -1 && ru == -1) return 1;
        if (u != -1) {
            proc_uid_v = u;
            char v[16]; snprintf(v, sizeof v, "%d", u); SetEnvironmentVariableA("XNUWIN_UID", v);
        }
        if (ru != -1) proc_ruid_v = ru;
        // xnuwin-server's audit tokens too: launchd judges a job by its sender's uid (WindowServer starts as root and
        // becomes _windowserver; its BOOTSTRAP_PRIVILEGED_SERVER lookup of its own service must then fail)
        int eff = (int)proc_uid();
        uint64_t ua[2] = { (uint64_t)(uint32_t)eff, proc_ruid_v < 0 || proc_ruid_v == eff ? 0 : (uint64_t)(uint32_t)proc_ruid_v + 1 }, uo[4];
        server_call(blk(), OP_PROC_UID, ua, 2, NULL, 0, uo, NULL, NULL);
        return 1;
    }
    case 181: case 182: case 127: case 80: case 243: return 1;          // setgid, setegid, setregid, setgroups, initgroups
    // the login name (getlogin, setlogin): as XNU keeps it for the session, here for the process and its children
    // (XNUWIN_LOGIN). Terminal runs `login -pf <getlogin()>`: a login stand-in sets it, as loginwindow does.
    case 50:                                               // setlogin(name)
        if (!a1) { *err = D_EINVAL; return 1; }
        SetEnvironmentVariableA("XNUWIN_LOGIN", (const char *)a1);
        return 1;
    case 49: {                                             // getlogin(buf, size)
        char u[64] = "root";
        // without one set: root, or for uid 501 (the Windows user, xnuwin's) the Windows account's name
        if (!GetEnvironmentVariableA("XNUWIN_LOGIN", u, sizeof u) && UID) {
            if (!GetEnvironmentVariableA("USER", u, sizeof u) && GetEnvironmentVariableA("USERNAME", u, sizeof u))
                for (char *c = u; *c; c++) *c = (char)tolower((unsigned char)*c);
        }
        if (a1 && a2 > 0) { snprintf((char *)a1, (size_t)a2, "%s", u); }
        return 1;
    }
    case 194: {                                            // getrlimit(resource, rlimit*)
        uint64_t *rl = (uint64_t *)a2;
        uint64_t inf = 0x7fffffffffffffffull;
        rl[0] = rl[1] = inf;
        a1 &= 0xfff;                                       // (_RLIMIT_POSIX_FLAG)
        if (a1 == 8) { rl[0] = rl[1] = MAX_FDS; }          // RLIMIT_NOFILE
        if (a1 == 3) {                                     // RLIMIT_STACK: the real main-thread stack
            uint64_t top, size;
            main_stack(&top, &size);
            rl[0] = rl[1] = size;
        }
        return 1;
    }
    case 195: return 1;                                    // setrlimit
    case 75: case 78: return 1;                            // madvise, mincore (ignored)
    case 203: case 204: {                                  // mlock, munlock(addr, len): there from here on (Core Audio's buffers), but
        MEMORY_BASIC_INFORMATION mb;                       // Windows may page it: its own lock counts against a small working set
        uint64_t p = (uint64_t)a1 & ~0xfffull, e = (uint64_t)a1 + (uint64_t)a2;
        if (n == 203) mem_commit_range(p, ((e + 0xfff) & ~0xfffull) - p);
        for (; p < e; p = (uint64_t)mb.BaseAddress + mb.RegionSize)
            if (!VirtualQuery((void *)p, &mb, sizeof mb) || mb.State == MEM_FREE) { *err = D_ENOMEM; return 1; }
        return 1;
    }
    case 324: case 325: return 1;                          // mlockall, munlockall
    case 496: case 497: case 498: {                        // mach_eventlink_signal(port, count), _wait_until(port, seen, deadline, clock,
        extern uint64_t commpage_mach_time(void);          // option), _signal_wait_until(port, seen, count, deadline, clock, option): the
        uint64_t due = n == 497 ? (uint64_t)a3 : n == 498 ? (uint64_t)a4 : 0, now = commpage_mach_time(), o[4] = { 0 };   // result is
        uint64_t a[6] = { (uint32_t)a1, n == 496 ? 1 : n == 497 ? 2 : 3, n == 496 ? 0 : (uint64_t)a2, n == 496 ? (uint64_t)a2 :   // kr << 56 | count
                          n == 498 ? (uint64_t)a3 : 0, !due ? 0 : due > now ? due - now : 1, (uint64_t)(n == 497 ? a5 : n == 498 ? a6 : 0) };
        int64_t kr = server_call(blk(), OP_EVENTLINK, a, 6, NULL, 0, o, NULL, NULL);
        *val = (int64_t)((uint64_t)kr << 56 | (o[0] & 0xffffffffffffffull));
        return 1;
    }
    case 531: case 548: case 557: return 1;                          // debug_syscall_reject(_config): reports of unexpected system calls: none
    case 74: {                                             // mprotect(addr, len, prot)
        DWORD old;
        int p = (int)a3;
        extern int shreg_protect(uint64_t, uint64_t, int);
        if (shreg_protect((uint64_t)a1, (uint64_t)a2, p)) return 1;   // the shared cache's data (shreg.c)
        if ((p & 2) && bsd_fview_writable((uint64_t)a1, (uint64_t)a2) < 0) { *err = D_ENOMEM; return 1; }   // a file view: private
        if (!(p & 7)) { if (mem_protect_none((uint64_t)a1, (uint64_t)a2)) *err = D_ENOMEM; return 1; }   // PROT_NONE: nothing committed (mem.c)
        mem_commit_range((uint64_t)a1, (uint64_t)a2);      // reserved pages take no protection (mem.c)
        DWORD wp = (p & 4) ? ((p & 2) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ) : (p & 2) ? PAGE_READWRITE : (p & 1) ? PAGE_READONLY : PAGE_NOACCESS;
        if (!VirtualProtect((void *)a1, (SIZE_T)a2, wp, &old) &&            // a copy-on-write view (the shared region's data)
            !(((p & 2) && VirtualProtect((void *)a1, (SIZE_T)a2, (p & 4) ? PAGE_EXECUTE_WRITECOPY : PAGE_WRITECOPY, &old))))
            *err = D_ENOMEM;
        return 1;
    }
    case 169: case 170:                                    // csops(pid, ops, useraddr, usersize): from the code signature
        // A signed program is valid, as XNU says of one that passed its checks: Security's SecCodeCheckValidity on a
        // running process asks its status and cdhash and compares the program on disk; sharedfilelistd names its
        // clients (Finder) by the signing identifier it gets so. An unsigned one is not signed, and not restricted.
        if (a2 == 0 || a2 == 5 || a2 == 10 || a2 == 11 || a2 == 14) {   // STATUS, CDHASH, BLOB, IDENTITY, TEAMID
            static csinfo self; static int self_ok = -1;    // this process's own, asked often: read once (exec starts anew)
            csinfo ci; uint8_t *sb = NULL; uint32_t sl = 0;
            uint32_t pid = (uint32_t)a1 ? (uint32_t)a1 : (uint32_t)xnuwin_pid;
            int ok;
            if (pid == (uint32_t)xnuwin_pid && a2 != 10) {
                if (self_ok < 0) { csinfo c; int r = cs_info(pid, &c, NULL, NULL); self = c; self_ok = r; }
                ok = self_ok; ci = self;
            } else ok = cs_info(pid, &ci, a2 == 10 ? &sb : NULL, &sl);
            if (!a3) { if (a2 != 0) *err = 22; free(sb); return 1; }
            if (a2 == 0) {
                if ((uint64_t)a4 < 4) *err = 22; else { memset((void *)a3, 0, (size_t)a4); *(uint32_t *)a3 = ok ? ci.flags : 0; }
            } else if (!ok) {                               // unsigned: no cdhash, empty blobs
                memset((void *)a3, 0, (size_t)a4);
                if (a2 == 5) *err = 22;
            } else if (a2 == 5) { if ((uint64_t)a4 != 20) *err = 22; else memcpy((void *)a3, ci.cdhash, 20); }
            else if (a2 == 10) cs_blob_out((void *)a3, (uint64_t)a4, sb, sl, 0, err);
            else if (a2 == 14 && !ci.team[0]) *err = 2;     // ENOENT: no team (Apple's own programs)
            else { const char *s = a2 == 11 ? ci.ident : ci.team; cs_blob_out((void *)a3, (uint64_t)a4, s, (uint32_t)strlen(s) + 1, 1, err); }
            free(sb);
            return 1;
        }
        // CS_OPS_ENTITLEMENTS_BLOB (7) and CS_OPS_DER_ENTITLEMENTS_BLOB (16): the entitlements in the program's own
        // code signature, as XNU gives them (libxpc's xpc_copy_entitlement_for_token asks so). Nothing is verified.
        if ((a2 == 7 || a2 == 16) && a3) {
            if ((uint64_t)a4 < 8) { *err = 34; return 1; }  // ERANGE
            uint32_t len = 0;
            uint8_t *b = cs_entitlements((uint32_t)a1 ? (uint32_t)a1 : (uint32_t)xnuwin_pid, a2 == 7 ? 5 : 7, &len);
            if (!b) { memset((void *)a3, 0, 8); return 1; } // no blob: a zero header
            if ((uint64_t)a4 < len) {                       // too short: the header, with the length, and ERANGE
                memset((void *)a3, 0, 8); memcpy((uint8_t *)a3 + 4, b + 4, 4);
                *err = 34;
            } else memcpy((void *)a3, b, len);
            free(b);
            return 1;
        }
        if (a3 && a4 && (uint32_t)a2 != 9) memset((void *)a3, 0, (size_t)a4);   // CS_OPS_SET_STATUS (9) passes it in
        return 1;
    case 202: {                                            // sysctl(mib, namelen, old, oldlenp, new, newlen)
        size_t len = a4 ? *(size_t *)a4 : 0;
        const int *mib = (const int *)a1;
        if (a2 == 2 && mib[0] == 0 && mib[1] == 3) {       // sysctl.name2mib: new = the name (sysctlbyname uses it)
            char name[128];
            size_t nl = (size_t)a6 < sizeof name - 1 ? (size_t)a6 : sizeof name - 1;
            memcpy(name, (const void *)a5, nl); name[nl] = 0;
            if (nl && !name[nl - 1]) nl--;
            int r = sysctl_name2mib(name, (int *)a3, &len);
            if (a4) *(size_t *)a4 = len;
            if (r) *err = r;
            return 1;
        }
        sysctl_new = (const void *)a5; sysctl_newlen = (size_t)a6;
        int r = sysctl_mib(mib, (unsigned)a2, (void *)a3, &len);
        sysctl_new = NULL; sysctl_newlen = 0;
        if (a4) *(size_t *)a4 = len;
        if (r) *err = r;
        return 1;
    }
    case 274: {                                            // sysctlbyname(name, namelen, old, oldlenp, new, newlen)
        size_t len = a4 ? *(size_t *)a4 : 0;
        sysctl_new = (const void *)a5; sysctl_newlen = (size_t)a6;
        int r = sysctl_by_name((const char *)a1, (void *)a3, &len);
        sysctl_new = NULL; sysctl_newlen = 0;
        if (a4) *(size_t *)a4 = len;
        if (r) *err = r;
        return 1;
    }
    case 499: {                                            // work_interval_ctl(operation, id, arg, len)
        // Work intervals tell XNU's scheduler about periodic work (WindowServer's frames). Windows
        // schedules here: a create hands out an id, and the rest (notify, join, name...) is accepted.
        static volatile LONG64 next_id;
        if (a1 == 1 && a3 && a4 >= 8) *(uint64_t *)a3 = (uint64_t)InterlockedIncrement64(&next_id);   // CREATE: the id
        else if (a1 == 4 && a3 && a4 >= 16) {              // CREATE2: work_interval_create_params { id, port, flags }
            *(uint64_t *)a3 = (uint64_t)InterlockedIncrement64(&next_id);
            uint64_t a[2] = { 0, *(uint32_t *)(a3 + 12) }, o[4] = { 0 };   // a port to join it by, in another process too: Core
            server_call(blk(), OP_WORKINTERVAL, a, 2, NULL, 0, o, NULL, NULL);   // Audio gives its clients its IO thread's so
            *(uint32_t *)(a3 + 8) = (uint32_t)o[0];
        } else if (a1 == 9 && a3 && a4 >= 16) {            // GET_FLAGS: of the port
            uint64_t a[2] = { 1, *(uint32_t *)(a3 + 8) }, o[4] = { 0 };
            if (a[1] && server_call(blk(), OP_WORKINTERVAL, a, 2, NULL, 0, o, NULL, NULL)) { *err = D_EINVAL; return 1; }
            *(uint32_t *)(a3 + 12) = (uint32_t)o[0];
        }
        return 1;
    }
    case 500:                                              // getentropy(buf, n)
        if (a2 > 256) { *err = D_EINVAL; return 1; }
        {                                                  // into ours, then copied: a kernel write into lazy memory fails
            UCHAR rnd[256];
            BCryptGenRandom(NULL, rnd, (ULONG)a2, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            memcpy((void *)a1, rnd, (size_t)a2);
        }
        return 1;
    case 12: {                                             // chdir(path)
        char wp[LD_PATH];
        char fl[LD_PATH];
        win_path(follow_links((const char *)a1, fl, sizeof fl), wp, sizeof wp);
        if (!SetCurrentDirectoryA(wp)) *err = errno_from_win(GetLastError());
        return 1;
    }
    case 461: {                                            // getattrlistbulk(dirfd, alist, buf, size, options)
        if (!(e = fd_get(a1)) || e->kind != FD_DIR) { *err = e ? D_ENOTDIR : D_EBADF; return 1; }
        int64_t r = getattrlistbulk(e, (const uint32_t *)a2, (uint8_t *)a3, (uint64_t)a4, (uint64_t)a5, err);
        if (r >= 0) *val = r;
        return 1;
    }
    // Extended attributes (xa_get and the rest): getxattr(path, name, value, size, position, options) 234, setxattr
    // (the same) 236, removexattr(path, name, options) 238, listxattr(path, names, size, options) 240; one more each
    // with an fd for the path. Kept on NTFS files and folders; elsewhere (the system volume's files, mounted volumes)
    // a file has none and can't have any.
    case 234: case 235: case 236: case 237: case 238: case 239: case 240: case 241: {
        char wp[LD_PATH + 16];
        int byfd = n & 1, present = 1;
        if (byfd) {
            fdent *fe = fd_get(a1);
            if (!fe) { *err = D_EBADF; return 1; }
            if ((fe->kind != FD_FILE && fe->kind != FD_DIR) || !fe->path) present = 0;
            else snprintf(wp, sizeof wp, "%s", fe->path);
        } else {
            // through the links on the way (/var, /tmp: the system volume's), and the file's own unless XATTR_NOFOLLOW
            // (not followed, no attribute could be set in a temporary folder: every widget's picture was dropped)
            char rp[LD_PATH], fl[LD_PATH];
            const char *p = real_parent((const char *)a1, rp, sizeof rp);
            if (!((n == 238 ? a3 : n == 240 ? a4 : a6) & 1) && is_link(p)) p = real_parent(follow_links(p, fl, sizeof fl), rp, sizeof rp);
            win_path(p, wp, LD_PATH);
            present = path_present(wp);
        }
        int64_t v = 0; int r;
        if (n <= 235) r = present ? xa_get(wp, (const char *)a2, (void *)a3, (uint64_t)a4, (uint64_t)a5, &v) : 93;
        else if (n <= 237) r = present ? xa_set(wp, (const char *)a2, (const void *)a3, (uint64_t)a4, (int)a6) : byfd ? 45 : 2;
        else if (n <= 239) r = present ? xa_remove(wp, (const char *)a2) : byfd ? 45 : 2;
        else r = present ? xa_list(wp, (char *)a2, (uint64_t)a3, &v) : 0;
        if (r) *err = r; else *val = v;
        return 1;
    }
    case 345: case 346: {                                  // statfs64(path, buf) / fstatfs64(fd, buf)
        char wp[LD_PATH];
        if (n == 345) win_path((const char *)a1, wp, sizeof wp);
        else {
            fdent *e = fd_get(a1);
            if (!e) { *err = D_EBADF; return 1; }
            snprintf(wp, sizeof wp, "%s", e->path ? e->path : ".");
        }
        ULARGE_INTEGER avail, total, freeb;
        char vol[LD_PATH];                                 // Windows wants a folder: the file's volume
        if (GetVolumePathNameA(wp, vol, sizeof vol)) snprintf(wp, sizeof wp, "%s", vol);
        if (!GetDiskFreeSpaceExA(wp, &avail, &total, &freeb)) {
            if (n == 345) { *err = errno_from_win(GetLastError()); return 1; }
            avail.QuadPart = total.QuadPart = freeb.QuadPart = 0;   // pipes, consoles
        }
        unsigned char *s = (unsigned char *)a2;           // Darwin struct statfs (64-bit inodes), 2168 bytes
        memset(s, 0, 2168);
        *(uint32_t *)(s + 0) = 4096;                      // f_bsize
        *(int32_t *)(s + 4) = 1 << 20;                    // f_iosize
        *(uint64_t *)(s + 8) = total.QuadPart / 4096;     // f_blocks
        *(uint64_t *)(s + 16) = freeb.QuadPart / 4096;    // f_bfree
        *(uint64_t *)(s + 24) = avail.QuadPart / 4096;    // f_bavail
        *(uint64_t *)(s + 32) = 1u << 30;                 // f_files
        *(uint64_t *)(s + 40) = 1u << 29;                 // f_ffree
        extern uint32_t vfs_data_dev(void);
        *(uint32_t *)(s + 48) = vfs_data_dev();           // f_fsid: the Data volume (vfs.c), where the root folder's files are
        *(uint32_t *)(s + 56) = UID;                      // f_owner
        *(uint32_t *)(s + 60) = 0x1a;                     // f_type
        *(uint32_t *)(s + 64) = 0x101000;                 // f_flags: MNT_LOCAL | MNT_DONTBROWSE
        memcpy(s + 72, "apfs", 5);                        // f_fstypename[16]
        memcpy(s + 88, "/System/Volumes/Data", 21);       // f_mntonname[1024]
        memcpy(s + 88 + 1024, "/dev/disk1s2", 13);        // f_mntfromname[1024]
        return 1;
    }
    // ---- directory entries ----
    case 136: case 475: {                                  // mkdir(path, mode) / mkdirat(fd, path, mode)
        nolink_forget();                                   // (folders known missing may be there now)
        char ab[LD_PATH], wp[LD_PATH];
        const char *p = n == 475 ? at_path(a1, (const char *)a2, ab, sizeof ab) : (const char *)a1;
        if (!p) { *err = D_EBADF; return 1; }
        win_path(p, wp, sizeof wp);
        WCHAR *w = wide_long(wp);
        if (!CreateDirectoryW(w, NULL)) *err = errno_from_win(GetLastError());
        else new_mode(wp, n == 475 ? a3 : a2, 1);
        free(w);
        return 1;
    }
    case 132: case 14: case 553: case 554: {               // mkfifo(path, mode) / mknod(path, mode, dev) / mkfifoat, mknodat(fd, ...)
        char ab[LD_PATH], wp[LD_PATH];
        int at = n >= 553;
        const char *p = at ? at_path(a1, (const char *)a2, ab, sizeof ab) : (const char *)a1;
        uint32_t m = (uint32_t)(at ? a3 : a2);
        d_stat64 st;
        if (!p) { *err = D_EBADF; return 1; }
        if ((n == 14 || n == 554) && (m & 0170000) != S_IFIFO) { *err = D_EPERM; return 1; }   // devices: only the kernel's own here
        if (!lstat_path(p, &st)) { *err = D_EEXIST; return 1; }
        char rp[LD_PATH];
        win_path(real_parent(p, rp, sizeof rp), wp, sizeof wp);
        WCHAR *w = wide_long(wp);
        HANDLE h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_NEW, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) *err = errno_from_win(GetLastError());
        else {
            CloseHandle(h);
            ntfs_meta me = { 0, MODE_SET | MODE_FIFO | (m & 07777 & ~(uint32_t)umask_v) };
            int we = ntfs_meta_set(wp, me);
            if (we) { *err = errno_from_win((DWORD)we); DeleteFileW(w); }
        }
        free(w);
        return 1;
    }
    case 10: case 137: case 472: {                         // unlink(path) / rmdir(path) / unlinkat(fd, path, flag)
        char ab[LD_PATH], wp[LD_PATH + 16];
        const char *p = n == 472 ? at_path(a1, (const char *)a2, ab, sizeof ab) : (const char *)a1;
        if (!p) { *err = D_EBADF; return 1; }
        int dir = n == 137 || (n == 472 && (a3 & 0x180));   // AT_REMOVEDIR, AT_REMOVEDIR_DATALESS (rm uses it)
        win_path(p, wp, LD_PATH);
        if (!dir && is_link(p)) strcat(wp, LINK_SUFFIX);   // the link itself, not its target
        WCHAR *w = wide_long(wp);
        BOOL ok = dir ? RemoveDirectoryW(w) : DeleteFileW(w);
        if (!ok && !dir && (GetFileAttributesW(w) & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ==
                              (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
            ok = RemoveDirectoryW(w);                      // a symlink to a directory: unlink removes the link
        DWORD le = GetLastError();
        if (!ok && !dir && le == ERROR_ACCESS_DENIED) {    // read-only file: macOS unlinks those
            SetFileAttributesW(w, FILE_ATTRIBUTE_NORMAL);
            ok = DeleteFileW(w); le = GetLastError();
        }
        free(w);
        if (ok) { }
        else *err = (!dir && path_present(wp) && le == ERROR_ACCESS_DENIED) ? D_EPERM : errno_from_win(le);
        return 1;
    }
    case 128: case 465: case 488: {                        // rename / renameat(ffd, from, tfd, to) / renameatx_np(..., flags)
        nolink_forget();                                   // (folders known missing may be there now)
        char ab1[LD_PATH], ab2[LD_PATH], w1[LD_PATH + 16], w2[LD_PATH + 16], r1[LD_PATH], r2[LD_PATH];
        const char *from = n == 128 ? (const char *)a1 : at_path(a1, (const char *)a2, ab1, sizeof ab1);
        const char *to = n == 128 ? (const char *)a2 : at_path(a3, (const char *)a4, ab2, sizeof ab2);
        if (!from || !to) { *err = D_EBADF; return 1; }
        from = real_parent(from, r1, sizeof r1); to = real_parent(to, r2, sizeof r2);
        win_path(from, w1, LD_PATH); win_path(to, w2, LD_PATH);
        int lnk = is_link(from);
        char old[LD_PATH + 16];                            // what the target's name also held: the file, or the link
        snprintf(old, sizeof old, lnk ? "%s" : "%s" LINK_SUFFIX, w2);
        if (lnk) { strcat(w1, LINK_SUFFIX); strcat(w2, LINK_SUFFIX); }
        WCHAR *x = wide_long(w1), *y = wide_long(w2);
        if (n == 488 && (a5 & 0x2)) {                      // RENAME_SWAP: through a third name
            WCHAR *t = malloc((wcslen(x) + 32) * sizeof *t);
            swprintf(t, wcslen(x) + 32, L"%ls.xnuwin-%lx", x, GetCurrentThreadId());
            if (!MoveFileExW(x, t, 0)) *err = errno_from_win(GetLastError());
            else if (!MoveFileExW(y, x, 0)) { *err = errno_from_win(GetLastError()); MoveFileExW(t, x, 0); }
            else if (!MoveFileExW(t, y, 0)) *err = errno_from_win(GetLastError());
            free(t); free(x); free(y);
            return 1;
        }
        DWORD fl = MOVEFILE_REPLACE_EXISTING;
        if (n == 488 && (a5 & 0x4)) fl = 0;                // RENAME_EXCL
        if (n == 488 && (a5 & 0x4) && path_present(old)) *err = D_EEXIST;
        else if (!posix_rename(x, y, fl != 0) && !MoveFileExW(x, y, fl)) {
            DWORD le = GetLastError();
            // over an empty folder, as rename(2) may
            if (le == ERROR_ACCESS_DENIED && fl && (GetFileAttributesW(x) & FILE_ATTRIBUTE_DIRECTORY) && RemoveDirectoryW(y) && MoveFileExW(x, y, 0)) le = 0;
            if (le) *err = le == ERROR_ACCESS_DENIED && fl && (GetFileAttributesW(y) & FILE_ATTRIBUTE_DIRECTORY) && GetFileAttributesW(y) != INVALID_FILE_ATTRIBUTES
                               ? ((GetFileAttributesW(x) & FILE_ATTRIBUTE_DIRECTORY) ? 66 : D_EISDIR) : errno_from_win(le);
        }
        if (!*err) fds_renamed(w1, w2, from, to);
        if (!*err && path_present(old)) { WCHAR *o = wide_long(old); DeleteFileW(o); free(o); }
        free(x); free(y);
        return 1;
    }
    case 284: {                                            // access_extended(descriptors, size, results, uid): accessx_np
        // {u32 name offset (0: the file before's), int mode, int pad[2]} each, the names after them; an errno for each.
        // The finer modes than access's: write kinds (append, attributes, xattrs) as W_OK, reading ones as R_OK, delete
        // as writing in the folder. NSFileManager's replaceItemAtURL asks before it swaps a saved file in.
        const uint8_t *in = (const uint8_t *)a1;
        int32_t *out = (int32_t *)a3;
        uint64_t size = (uint64_t)a2, max = size ? (size - 1) / 16 : 0;
        const char *name = NULL;
        if (!in || !out || size <= 16 || size > 1 << 20) { *err = D_EINVAL; return 1; }
        for (uint64_t i = 0; i < max; i++) {
            uint32_t off = *(const uint32_t *)(in + 16 * i), m = *(const uint32_t *)(in + 16 * i + 4);
            if (off) {
                if (off >= size || !memchr(in + off, 0, size - off)) { *err = D_EINVAL; return 1; }
                if (off / 16 < max) max = off / 16;
                name = (const char *)in + off;
            }
            if (!name) { *err = D_EINVAL; return 1; }
            int mode = (int)(m & 7), e = 0; int64_t v = 0;
            if (m & (0x200 | 0x8000 | 0x20000 | 0x80000)) mode |= 4;                               // read; attributes, xattrs, permissions
            if (m & (0x400 | 0x2000 | 0x4000 | 0x10000 | 0x40000)) mode |= 2;                      // write, append, remove from the folder; ...
            if (m & 0x800) mode |= 1;
            bsd_syscall(33, (int64_t)name, mode, 0, 0, 0, 0, &v, &e);
            if (!e && (m & 0x1000)) {                                                              // delete it
                char par[LD_PATH]; snprintf(par, sizeof par, "%s", name);
                size_t l = strlen(par);
                while (l > 1 && par[l - 1] == '/') par[--l] = 0;
                char *sl = strrchr(par, '/');
                if (!sl) strcpy(par, "."); else if (sl == par) par[1] = 0; else *sl = 0;
                bsd_syscall(33, (int64_t)par, 3, 0, 0, 0, 0, &v, &e);
            }
            if (!e && (m & (0x100000 | 0x200000)) && UID) {                                        // its permissions, its owner: the owner's
                d_stat64 st;
                bsd_syscall(338, (int64_t)name, (int64_t)&st, 0, 0, 0, 0, &v, &e);
                if (!e && st.st_uid != UID) e = 1;                                                 // EPERM
            }
            out[i] = e;
        }
        *val = 0;
        return 1;
    }
    case 57: case 474: {                                   // symlink(target, path) / symlinkat(target, fd, path)
        nolink_forget();                                   // (folders known missing may be there now)
        char ab[LD_PATH], wp[LD_PATH + 16];
        const char *target = (const char *)a1;
        const char *p = n == 474 ? at_path(a2, (const char *)a3, ab, sizeof ab) : (const char *)a2;
        if (!p) { *err = D_EBADF; return 1; }
        win_path(p, wp, LD_PATH);
        if (path_present(wp) || is_link(p)) { *err = D_EEXIST; return 1; }
        strcat(wp, LINK_SUFFIX);
        WCHAR *w = wide_long(wp);
        HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        free(w);
        if (h == INVALID_HANDLE_VALUE) { *err = errno_from_win(GetLastError()); return 1; }
        DWORD put = 0;
        WriteFile(h, target, (DWORD)strlen(target), &put, NULL);
        CloseHandle(h);
        return 1;
    }
    case 462: case 517:                                    // clonefileat, fclonefileat: ENOTSUP, as any volume but APFS (then
        *err = 45;                                         // the caller copies; ENOSYS is an error to it)
        return 1;
    case 9: case 471: {                                    // link(from, to) / linkat(ffd, from, tfd, to, flag): hard link
        nolink_forget();                                   // (folders known missing may be there now)
        char ab1[LD_PATH], ab2[LD_PATH], w1[LD_PATH], w2[LD_PATH], fl1[LD_PATH];
        const char *from = n == 9 ? (const char *)a1 : at_path(a1, (const char *)a2, ab1, sizeof ab1);
        const char *to = n == 9 ? (const char *)a2 : at_path(a3, (const char *)a4, ab2, sizeof ab2);
        if (!from || !to) { *err = D_EBADF; return 1; }
        char rp1[LD_PATH], rp2[LD_PATH];                   // through the links on the way (/tmp, /var)
        from = follow_links(real_parent(from, rp1, sizeof rp1), fl1, sizeof fl1);
        win_path(real_parent(from, rp1, sizeof rp1), w1, sizeof w1); win_path(real_parent(to, rp2, sizeof rp2), w2, sizeof w2);
        WCHAR *x = wide_long(w1), *y = wide_long(w2);
        if (!CreateHardLinkW(y, x, NULL)) *err = errno_from_win(GetLastError());
        free(x); free(y);
        return 1;
    }
    case 348:                                              // __pthread_chdir(path)
        *err = thread_chdir((const char *)a1);
        return 1;
    case 349: {                                            // __pthread_fchdir(fd)
        if ((int32_t)a1 == -1) { free(blk()->tcwd); blk()->tcwd = NULL; return 1; }
        fdent *e = fd_get(a1);
        if (!e || !e->mac_path) { *err = D_EBADF; return 1; }
        *err = thread_chdir(e->mac_path);
        return 1;
    }
    case 13: {                                             // fchdir(fd): fts (ls -R, find) walks with it
        fdent *e = fd_get(a1);
        if (!e || !e->path) { *err = D_EBADF; return 1; }
        if (!SetCurrentDirectoryA(e->path)) *err = errno_from_win(GetLastError());
        return 1;
    }
    case 336: {                                            // proc_info(callnum, pid, flavor, arg, buf, size)
        // PROC_INFO_CALL_SET_DYLD_IMAGES (15): dyld's all_image_infos (buf, size), kept for task_info(TASK_DYLD_INFO)
        if (a1 == 15) {
            extern uint64_t xnuwin_dyld_info_addr, xnuwin_dyld_info_size;
            xnuwin_dyld_info_addr = (uint64_t)a5; xnuwin_dyld_info_size = (uint64_t)a6;
            return 1;
        }
        if (procs_info(a1, a2, a3, a4, (void *)a5, a6, val, err)) return 1;   // the lists, task and BSD info (procs.c)
        if (fdinfo(a1, a2, a3, a4, (void *)a5, a6, val, err)) return 1;       // open files (fdinfo.c)
        // PROC_INFO_CALL_PIDINFO (2) about any process, from what xnuwin-server knows of it (OP_PROC_INFO):
        //   PROC_PIDT_SHORTBSDINFO (13), PROC_PIDUNIQIDENTIFIERINFO (17)
        //   (libdispatch's firehose asks about itself; launchd about every caller), and
        //   PROC_PIDPATHINFO (11, proc_pidpath), PROC_PIDT_BSDINFOWITHUNIQID (18: both, launchd's pid domains)
        //   and PROC_PIDCOALITIONINFO (20: in none here, coalitions are not tracked per process)
        if (a1 == 2 && (a3 == 13 || a3 == 17 || a3 == 11 || a3 == 18 || a3 == 20)) {
            uint64_t pa[1] = { (uint64_t)(uint32_t)a2 }, po[4] = { 0 };
            uint8_t *path = NULL; uint32_t pathlen = 0;
            int64_t r = server_call(blk(), OP_PROC_INFO, pa, 1, NULL, 0, po, &path, &pathlen);
            if (r) { free(path); *err = (int)r; return 1; }
            char comm[33] = "";                                    // the program's name, as pbi_name holds it
            const char *slash = NULL;
            for (uint32_t k = 0; k < pathlen; k++) if (path[k] == '/') slash = (const char *)path + k;
            snprintf(comm, sizeof comm, "%.*s", (int)(pathlen - (slash ? (uint32_t)(slash + 1 - (const char *)path) : 0)),
                     slash ? slash + 1 : (const char *)path);
            uint32_t pid = (uint32_t)a2, ppid = (uint32_t)po[0], uid = (uint32_t)po[1], gid = uid ? 20 : 0, pgid = (uint32_t)po[2];
            uint64_t start_us = po[3] > 116444736000000000ull ? (po[3] - 116444736000000000ull) / 10 : 0;
            uint8_t *u = (uint8_t *)a5;
            uint32_t need = a3 == 13 ? 64 : a3 == 17 ? 0x38 : a3 == 18 ? 136 + 0x38 : a3 == 20 ? 40 : pathlen + 1;
            if (!u || (uint64_t)a6 < need) { free(path); *err = a3 == 11 ? 63 : 22; return 1; }   // ENAMETOOLONG / EINVAL
            memset(u, 0, need);
            if (a3 == 18) {                // struct proc_bsdinfowithuniqid: proc_bsdinfo, then proc_uniqidentifierinfo
                exe_uuid((const char *)path, pathlen, u + 136);
                *(uint64_t *)(u + 136 + 16) = pid; *(uint64_t *)(u + 136 + 24) = ppid; *(int64_t *)(u + 136 + 32) = 1;
            }
            if (a3 == 20) { free(path); *val = need; return 1; }   // struct proc_pidcoalitioninfo: no coalition ids
            if (a3 == 18) {               // struct proc_bsdinfo
                uint32_t *w = (uint32_t *)u;
                w[1] = 2;                  // pbi_status SRUN
                w[3] = pid; w[4] = ppid; w[5] = uid; w[6] = gid; w[7] = uid; w[8] = gid; w[9] = uid; w[10] = gid;
                memcpy(u + 48, comm, strlen(comm) < 16 ? strlen(comm) : 16);   // pbi_comm[16]
                memcpy(u + 64, comm, strlen(comm));                            // pbi_name[32]
                *(uint32_t *)(u + 100) = pgid;
                *(uint64_t *)(u + 120) = start_us / 1000000; *(uint64_t *)(u + 128) = start_us % 1000000;
            } else if (a3 == 13) {         // struct proc_bsdshortinfo
                uint32_t *w = (uint32_t *)u;
                w[0] = pid; w[1] = ppid; w[2] = pgid; w[3] = 2;                // ..., pbsi_status SRUN
                memcpy(u + 16, comm, strlen(comm) < 16 ? strlen(comm) : 16);   // pbsi_comm[16]
                w[9] = uid; w[10] = gid; w[11] = uid; w[12] = gid; w[13] = uid; w[14] = gid;
            } else if (a3 == 17) {         // struct proc_uniqidentifierinfo: p_uuid[16], ids
                exe_uuid((const char *)path, pathlen, u);
                // p_idversion: 1, as every audit token says (xnuwin-server); launchd checks they agree
                *(uint64_t *)(u + 16) = pid; *(uint64_t *)(u + 24) = ppid; *(int64_t *)(u + 32) = 1;
            } else memcpy(u, path, pathlen); // PROC_PIDPATHINFO: the path, NUL-terminated
            free(path);
            *val = need;
            return 1;
        }
        // PROC_INFO_CALL_SETCONTROL (5) for ourselves: PROC_SELFSET_THREADNAME (2, pthread_setname_np; also
        // the Windows thread's description, for debuggers), and process control, VM resource owner and
        // idle-sleep delay (1, 3, 4), which change nothing here. launchd stops if naming a thread fails.
        if (a1 == 5) {
            if (a3 == 2 && a5) {
                WCHAR wn[64];
                int k = MultiByteToWideChar(CP_UTF8, 0, (const char *)a5, a6 > 0 && a6 < 63 ? (int)a6 : -1, wn, 63);
                wn[k > 0 && k < 64 ? k : 0] = 0;
                typedef HRESULT (WINAPI *std_t)(HANDLE, PCWSTR);
                static std_t std;
                if (!std) std = (std_t)(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "SetThreadDescription");
                if (std) std(GetCurrentThread(), wn);
            }
            return 1;
        }
        // PROC_INFO_CALL_DIRTYCONTROL (8): launchd's idle-exit tracking (proc_track_dirty, proc_set_dirty,
        // proc_get_dirty, proc_clear_dirty). libxpc's initializer tracks every launchd job and stops the process if
        // that fails. xnuwin-server keeps each process's, as XNU does: launchd reads a job's before it lets the job
        // exit when idle (a "pressured exit" job asks it, xpc_transaction_exit_clean); with "not tracked" it let
        // containermanagerd exit with a request unanswered.
        if (a1 == 8 && a3 >= 1 && a3 <= 4) {
            int32_t pid = (int32_t)a2 == xnuwin_pid ? 0 : (int32_t)a2;
            uint64_t q[3] = { (uint64_t)a3, (uint64_t)(uint32_t)pid, (uint64_t)a4 }, o[4] = { 0 };
            int64_t r = server_call(blk(), OP_PROC_DIRTY, q, 3, NULL, 0, o, NULL, NULL);
            if (r) { *err = (int)r; return 1; }
            if (a3 == 3) *val = (int64_t)o[0];
            return 1;
        }
        VLOG("proc_info(%lld, %lld, flavor %lld) not supported yet\n", (long long)a1, (long long)a2, (long long)a3);
        *err = D_ENOTSUP;
        return 1;
    }
    case 427: {                                            // fsgetpath(buf, size, fsid *, objid): a file's path from its ids
        // (CoreServices turns file reference URLs and DesktopServices nodes back into paths with it: the volumes say
        // VOL_CAP_FMT_PATH_FROM_ID). Returns the length with the NUL. Mounted volumes ask the server; the Data volume
        // (the root folder on NTFS) opens the file by its NTFS id and takes its path under the root.
        char *buf = (char *)a1;
        const uint32_t *fsid = (const uint32_t *)a3;
        uint64_t id = (uint64_t)a4;
        char p[LD_PATH];
        if (!buf || !fsid) { *err = D_EINVAL; return 1; }
        extern int vfs_path_by_id(uint32_t, uint64_t, char *, size_t);
        int e = vfs_path_by_id(fsid[0], id, p, sizeof p);
        if (e) { *err = e; return 1; }
        size_t l = strlen(p) + 1;
        if (l > (uint64_t)a2) { *err = 28; return 1; }    // ENOSPC
        memcpy(buf, p, l);
        *val = (int64_t)l;
        return 1;
    }
    case 220: case 228: case 476: {                        // getattrlist(path, ...) / fgetattrlist(fd, ...) / getattrlistat(dirfd, path, ...)
        // (al, buf, size, options): one entry as getattrlistbulk packs it, from a stat that goes the
        // usual way (mounts first). FSOPT_NOFOLLOW (1): the link itself.
        int at = n == 476;
        const uint32_t *al = (const uint32_t *)(n == 220 ? a2 : n == 228 ? a2 : a3);
        uint8_t *buf = (uint8_t *)(n == 476 ? a4 : a3);
        uint64_t size = (uint64_t)(n == 476 ? a5 : a4), opts = (uint64_t)(n == 476 ? a6 : a5);
        if (!al || al[0] != 5) { *err = D_EINVAL; return 1; }   // ATTR_BIT_MAP_COUNT
        // a file reached by its number ("/.vol/<device>/<id>") has its real name and path, as the vnode's in XNU
        // (TextEdit showed "844424930975545" as the title of a file opened from Finder's search)
        char byid[LD_PATH];
        const char *ap = (const char *)(n == 220 ? a1 : at ? a2 : 0);
        if ((uint64_t)ap >= 0x1000 && ap[0] == '/' && ap[1] == '.' && ap[2] == 'v' && bsd_vol_path(ap, byid, sizeof byid)) {
            if (at) a2 = (int64_t)byid; else a1 = (int64_t)byid;
        }
        // ATTR_CMN_FULLPATH: the object's absolute path, symlinks followed; with FSOPT_NOFOLLOW the last name is
        // not followed (the link's own path: its folder's real path and its name), as XNU's vn_getpath of the link
        char full[LD_PATH], ab[LD_PATH], fl2[LD_PATH];
        const char *fullpath = NULL;
        if ((al[1] & A_CMN_FULLPATH) || ((opts & FSOPT_ATTR_CMN_EXTENDED) && (al[5] & A_CMNEXT_NOFIRMLINKPATH))) {
            extern const char *vfs_realpath(const char *, char *, size_t);
            fdent *fe = n == 228 ? fd_get(a1) : NULL;
            const char *p = n == 228 ? (fe ? fe->mac_path : NULL) : at ? at_path(a1, (const char *)a2, ab, sizeof ab) : (const char *)a1;
            if (p && (opts & 1) && n != 228) {
                char dir[LD_PATH], rd[LD_PATH];
                snprintf(dir, sizeof dir, "%s", mac_abs(p, fl2, sizeof fl2));
                size_t dl = strlen(dir);
                while (dl > 1 && dir[dl - 1] == '/') dir[--dl] = 0;
                char *s = strrchr(dir, '/');
                if (s && s != dir) {
                    *s = 0;
                    const char *rp = vfs_realpath(dir, rd, sizeof rd);
                    if (rp) {
                        const char *fp = follow_links(rp, fl2, sizeof fl2);
                        snprintf(full, sizeof full, "%s/%s", strcmp(fp, "/") ? fp : "", s + 1);
                        fullpath = full;
                    }
                } else if (s) fullpath = dir;                // / or a name in /
            } else if (p) {
                const char *rp = vfs_realpath(mac_abs(p, fl2, sizeof fl2), full, sizeof full);
                if (rp) fullpath = follow_links(rp, fl2, sizeof fl2);
            }
        }
        if (!attrs_supported_opts(al, fullpath, opts)) {
            VLOG("getattrlist %s: EINVAL (full path %s)\n", n == 228 ? "(fd)" : (const char *)(at ? a2 : a1), fullpath ? fullpath : "unknown");
            *err = D_EINVAL; return 1;
        }
        d_stat64 st;
        int64_t v = 0;
        int e2 = 0;
        if (n == 228) bsd_syscall(339, a1, (int64_t)&st, 0, 0, 0, 0, &v, &e2);
        else if (at) bsd_syscall(470, a1, a2, (int64_t)&st, (opts & 1) ? 0x20 : 0, 0, 0, &v, &e2);   // fstatat64
        else bsd_syscall((opts & 1) ? 340 : 338, a1, (int64_t)&st, 0, 0, 0, 0, &v, &e2);
        if (e2) {
            VLOG("getattrlist %s: errno %d\n", n == 228 ? "(fd)" : (const char *)(at ? a2 : a1), e2);
            *err = e2; return 1;
        }
        const char *path = n == 228 ? (fd_get(a1) && fd_get(a1)->mac_path ? fd_get(a1)->mac_path : "") : (const char *)(at ? a2 : a1), *slash = strrchr(path, '/');
        const char *name = slash && slash[1] ? slash + 1 : path;
        uint8_t ent[4096];
        int mountpoint = !strcmp(path, "/") || st.st_ino == 2;   // a volume's root: LaunchServices registers no app on a volume whose root says no
        uint8_t *sf = NULL;
        if (al[2]) {                                       // volume attributes: from the volume's statfs (mounts first)
            sf = calloc(1, 2168);
            int64_t sv = 0; int se = 0;
            char abuf[LD_PATH];
            const char *sp = n == 228 ? NULL : at ? at_path(a1, (const char *)a2, abuf, sizeof abuf) : (const char *)a1;
            if (n == 228) bsd_syscall(346, a1, (int64_t)sf, 0, 0, 0, 0, &sv, &se);
            else if (sp) bsd_syscall(345, (int64_t)sp, (int64_t)sf, 0, 0, 0, 0, &sv, &se);
            else se = 1;
            if (se) { free(sf); sf = NULL; }
        }
        attr_parent = 0;
        if (al[1] & A_CMN_PARENTID) {                      // the parent folder's id, from its path
            char pb[LD_PATH], pb2[LD_PATH];
            fdent *fe = n == 228 ? fd_get(a1) : NULL;
            const char *p = n == 228 ? (fe ? fe->mac_path : NULL) : at ? at_path(a1, (const char *)a2, pb, sizeof pb) : (const char *)a1;
            if (p && !mountpoint) attr_parent = parent_ino(mac_abs(p, pb2, sizeof pb2));
        }
        attr_align = 4;
        uint32_t len = al[2] ? attr_vol_entry(al, &st, sf, ent, sizeof ent)
                             : attr_entry_opts(al, name, fullpath, &st, ent, sizeof ent, opts, mountpoint);
        attr_align = 8;
        attr_parent = 0;
        free(sf);
        if (!len) { *err = 63; return 1; }                // ENAMETOOLONG
        VLOG("getattrlist %s: common %08x vol %08x dir %08x file %08x fork %08x options 0x%llx: %u bytes (of %llu)\n",
             n == 228 ? "(fd)" : path, al[1], al[2], al[3], al[4], al[5], (unsigned long long)opts, len, (unsigned long long)size);
        memcpy(buf, ent, len < size ? len : size);
        return 1;
    }
    case 266: {                                            // shm_open(name, oflag, mode): POSIX shared memory
        // A named section per name, in this Windows session, shared by every process that opens
        // it (notifyd publishes its notification state this way). Its size is fixed at
        // SHM_MAX; ftruncate only sets the size fstat reports.
        const char *name = (const char *)a1;
        if (!name || !*name) { *err = D_EINVAL; return 1; }
        char sec[300];
        shm_name(name, sec, sizeof sec);
        int oflag = (int)a2, rw = (oflag & 3) != 0;
        HANDLE h = OpenFileMappingA(rw ? FILE_MAP_ALL_ACCESS : FILE_MAP_READ, FALSE, sec);
        if (h && (oflag & 0x200) && (oflag & 0x800)) { CloseHandle(h); *err = 17; return 1; }   // O_CREAT|O_EXCL: EEXIST
        if (!h && !(oflag & 0x200)) { *err = 2; return 1; }                                       // ENOENT
        if (!h) {
            h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, SHM_MAX, sec);
            if (!h) { *err = errno_from_win(GetLastError()); return 1; }
            // A Windows name goes with the last handle, a macOS one stays until shm_unlink. notifyd and lsd map theirs
            // and close the file: the next shm_open said ENOENT, and LaunchServices' clients, who look there whether
            // their copy of the database is current, copied all of it (5 MB) for every question: Finder used two
            // cores at rest. So xnuwin-server keeps a handle. (The maker did, until
            // it exits: init_featureflags fills the table of all of Apple's feature flags at boot and is done, and every
            // program found every one of them at its fallback.)
            shm_keep(sec, 1);
        }
        AcquireSRWLockExclusive(&fd_lock);
        int fd = fd_alloc(0);
        if (fd >= 0) { memset(&fds[fd], 0, sizeof fds[fd]); fds[fd].kind = FD_SHM; fds[fd].h = h; fds[fd].flags = oflag & 3;
                       fds[fd].cloexec = 1; fds[fd].dir_pos = SHM_MAX; }
        ReleaseSRWLockExclusive(&fd_lock);
        if (fd < 0) { CloseHandle(h); *err = D_EMFILE; return 1; }
        *val = fd;
        return 1;
    }
    case 267: {                                            // shm_unlink: the section goes with its last handle
        char sec[300];
        if (!a1 || !shm_name((const char *)a1, sec, sizeof sec)) { *err = D_EINVAL; return 1; }
        shm_keep(sec, 0);
        return 1;
    }
    case 242: case 245: {                                  // fsctl(path, cmd, data, options) / ffsctl(fd, ...)
        // APFSIOC_GET_ROOT_DEVICE_STATUS? (_IOR('J', 106, 8)): launchd asks of "/" at boot; 0 is a healthy
        // root volume. Other file-system controls are not there.
        if ((uint32_t)a2 == 0x40084a6a) { if (a3) memset((void *)a3, 0, 8); return 1; }
        VLOG("fsctl 0x%llx not supported\n", (unsigned long long)a2);
        *err = 25;                                         // ENOTTY
        return 1;
    }
    case 478: return 1;                                    // bsdthread_ctl: accepted
    case 331: return 1;                                    // __disable_threadsignal: an exiting thread takes no more signals (accepted)
    case 446: return 1;                                    // proc_rlimit_control(pid, flavor, arg): no such limits here (accepted)
    case 552: return 1;                                    // record_system_event: accepted (not recorded)
    case 322: return 1;                                    // iopolicysys(cmd, policy): I/O policies (accepted; set or get gives 0)
    case 36: return 1;                                     // sync: NTFS writes back by itself
    // Coalitions (resource and jetsam groups launchd puts each service in): nothing is accounted here.
    // Creating one gives a new id; terminating and reaping succeed; asking about one gives zeros.
    case 458: {                                            // coalition(op, *cid, flags)
        static volatile LONG64 next_cid = 100;
        if ((uint32_t)a1 == 1 && a2) *(uint64_t *)a2 = (uint64_t)InterlockedIncrement64(&next_cid);   // COALITION_OP_CREATE
        return 1;
    }
    case 459:                                              // coalition_info(flavor, *cid, buf, *size)
        // only what it returns is cleared: RESOURCE_USAGE (1) and GET_DEBUG_INFO (4). SET_NAME (2) and
        // SET_EFFICIENCY (3) pass their buffer in: launchd names a job's coalition by a pointer into the
        // job's own program path, and clearing it there cut the path to its directory.
        if (((uint32_t)a1 == 1 || (uint32_t)a1 == 4) && a3 && a4 && *(uint64_t *)a4) memset((void *)a3, 0, (size_t)*(uint64_t *)a4);
        return 1;
    case 532: return 1;                                    // coalition_ledger: accepted
    // memory pressure and diagnostics: Windows manages memory; jetsam settings are accepted, free memory is real
    case 440:                                              // memorystatus_control(cmd, pid, flags, buf, size)
        // MEMORYSTATUS_CMD_GET_PRIORITY_LIST (1) for one pid: its memorystatus_priority_entry {pid, priority,
        // user_data, limit, state} (launchd asks for each job). Windows has no jetsam bands: the default band,
        // no limit. The rest is accepted.
        if (a1 == 1 && a2 > 0 && a4 && a5 >= 24) {
            uint8_t *e = (uint8_t *)a4;
            memset(e, 0, 24);
            *(int32_t *)e = (int32_t)a2;
            *(int32_t *)(e + 4) = 180;                     // JETSAM_PRIORITY_DEFAULT
            *(int32_t *)(e + 16) = -1;                     // no limit
            *val = 24;
        }
        return 1;
    case 534: { MEMORYSTATUSEX ms; ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms); *val = (int64_t)ms.ullAvailPhys; return 1; }
    case 529: case 533: return 1;                          // os_fault_with_payload, log_data: accepted (not recorded)
    // Guarded fds (a guard keeps a process from closing or writing a descriptor it depends on by mistake):
    // here the plain call, with the guard not enforced. launchd opens each LaunchDaemons folder so.
    case 441: return bsd_syscall(5, a1, a4, a5, 0, 0, 0, val, err);          // guarded_open_np(path, guard, gflags, flags, mode)
    case 484: return bsd_syscall(5, a1, a4, 0644, 0, 0, 0, val, err);        // guarded_open_dprotected_np(path, guard, gflags, flags, class, dpflags, mode)
    case 442: return bsd_syscall(6, a1, 0, 0, 0, 0, 0, val, err);            // guarded_close_np(fd, guard)
    // open_dprotected_np(path, flags, class, dpflags, mode): a volume without data protection ignores the class
    case 216: return bsd_syscall(5, a1, a2, a5, 0, 0, 0, val, err);
    case 444: return 1;                                                      // change_fdguard_np: accepted
    case 485: return bsd_syscall(4, a1, a3, a4, 0, 0, 0, val, err);          // guarded_write_np(fd, guard, buf, n)
    case 486: return bsd_syscall(154, a1, a3, a4, a5, 0, 0, val, err);       // guarded_pwrite_np(fd, guard, buf, n, off)
    case 487: return bsd_syscall(121, a1, a3, a4, 0, 0, 0, val, err);        // guarded_writev_np(fd, guard, iov, count)
    // BSM audit: no records (audit, auditon, auditctl are accepted). Processes start in audit session 100000, the
    // console session of a Mac (LaunchServices, via Security's SessionGetInfo, aborts on id 0), with auid
    // AU_DEFAUDITID. setaudit_addr makes or names another (AU_ASSIGN_ASID: a new one, as loginwindow does for a
    // login: launchd then gives it a per-user GUI domain) and sets the audit user; children inherit both.
    case 350: case 359: return 1;
    case 351:                                              // auditon(cmd, data, length)
        // A_GETSINFO_ADDR (32): a session's auditinfo_addr, by its asid (at 36). launchd makes a user's GUI domain
        // only for a session with graphic access. Every session here is the Windows user's desktop: the same
        // flags as getaudit_addr's, and the audit user it was made for (xnuwin-server)
        if (a1 == 32 && a2 && a3 >= 48) {
            uint64_t q[3] = { 4, *(const uint32_t *)(a2 + 36), 0 }, o[4] = { 0 };
            if (server_call(blk(), OP_AUDIT, q, 3, NULL, 0, o, NULL, NULL)) { *err = 3; return 1; }   // ESRCH
            uint8_t *ai = (uint8_t *)a2;
            memset(ai, 0, 36);
            *(uint32_t *)ai = (uint32_t)o[1];
            *(uint64_t *)(ai + 40) = audit_flags((uint32_t)o[1]);
        }
        return 1;
    case 353: if (a1) *(uint32_t *)a1 = audit_auid(); return 1;   // getauid
    case 354: {                                            // setauid(*auid)
        if (!a1) { *err = D_EINVAL; return 1; }
        audit_change(*(const uint32_t *)a1, audit_asid());
        return 1;
    }
    case 358: {                                            // setaudit_addr(auditinfo_addr *, size): auid, ..., asid (36)
        if (!a1 || a2 < 40) { *err = D_EINVAL; return 1; }
        audit_change(*(const uint32_t *)a1, *(const uint32_t *)(a1 + 36));
        return 1;
    }
    case 357:                                              // getaudit_addr(auditinfo_addr *, size)
        if (a1 && a2 > 0) {
            uint8_t ai[48] = { 0 };                        // auid, mask, termid, asid (36), flags (u64 at 40)
            *(uint32_t *)ai = audit_auid();
            *(uint32_t *)(ai + 36) = audit_asid();
            *(uint64_t *)(ai + 40) = audit_flags(audit_auid());
            memset((void *)a1, 0, (size_t)a2);
            memcpy((void *)a1, ai, (size_t)a2 < sizeof ai ? (size_t)a2 : sizeof ai);
        }
        return 1;
    case 42: {                                             // pipe(): rax = read fd, rdx = write fd
        HANDLE rh, wh;
        if (!CreatePipe(&rh, &wh, NULL, 65536)) { *err = D_EMFILE; return 1; }
        AcquireSRWLockExclusive(&fd_lock);
        int rfd = fd_alloc(0);
        if (rfd >= 0) fds[rfd].kind = FD_PIPE;             // claim it before looking for the second
        int wfd = rfd >= 0 ? fd_alloc(rfd + 1) : -1;
        if (rfd < 0 || wfd < 0) {
            if (rfd >= 0) fds[rfd].kind = FD_FREE;
            ReleaseSRWLockExclusive(&fd_lock);
            CloseHandle(rh); CloseHandle(wh);
            *err = D_EMFILE; return 1;
        }
        memset(&fds[rfd], 0, sizeof fds[rfd]); memset(&fds[wfd], 0, sizeof fds[wfd]);
        fds[rfd] = (fdent){ FD_PIPE, rh, 0, 0, NULL, NULL, 0, NULL };
        fds[wfd] = (fdent){ FD_PIPE, wh, 1, 0, NULL, NULL, 0, NULL };
        ReleaseSRWLockExclusive(&fd_lock);
        *val = rfd; blk()->sys_second = wfd;
        return 1;
    }
    case 58: case 473: {                                   // readlink(path, buf, n) / readlinkat(fd, path, buf, n)
        const char *p = (const char *)(n == 58 ? a1 : a2);
        int r = read_link(p, (char *)(n == 58 ? a2 : a3), (size_t)(n == 58 ? a3 : a4), val);
        if (r) *err = r;
        return 1;
    }
    case 59:                                               // execve(path, argv, envp): returns only on failure
        *err = do_execve((const char *)a1, (char *const *)a2, (char *const *)a3);
        return 1;
    case 244:                                              // posix_spawn(pid *, path, args desc, argv, envp)
        *err = do_posix_spawn((int32_t *)a1, (const char *)a2, (const uint8_t *)a3, (char *const *)a4, (char *const *)a5);
        return 1;
    case 334: case 423: {                                  // __semwait_signal(cond, mutex, timeout, relative, sec, nsec)
        // nanosleep's wait: ends with ETIMEDOUT, or EINTR when a signal comes
        if (!a3) { *err = D_EINTR; return 1; }             // no timeout: not used by nanosleep; nothing signals cond
        uint64_t ms = (uint64_t)a5 * 1000 + ((uint64_t)a6 + 999999) / 1000000;
        int r = sig_wait(blk(), 0, NULL, ms > 0xFFFFFFF0ull ? INFINITE : (DWORD)ms);
        *err = r == -2 ? D_EINTR : 60;                     // ETIMEDOUT
        if (r == -2) blk()->interrupted = 0;               // nanosleep reports the time left instead
        return 1;
    }
    case 372: {                                            // thread_selfid
        swapblk *s = blk();                                // a new workqueue thread's: its priority again (workq.c)
        if (s && s->wq_pp_fresh) { s->wq_pp_fresh = 0; s->mac[4] = s->wq_pp; }
        *val = GetCurrentThreadId();
        return 1;
    }
    case 286:                                              // gettid(uid_t *, gid_t *): the thread's identity
        if (a1) *(uint32_t *)a1 = UID;
        if (a2) *(uint32_t *)a2 = GID;
        return 1;
    case 191: case 192: {                                  // pathconf(path, name) / fpathconf(fd, name)
        static const int64_t v[28] = { 0, 32767, 255, 255, 255, 1024, 512, 1, 1, 0, 255, 0, 1, 1, 0, 1,
                                       4096, 0, 64, 0, 4096, 1 << 20, 4096, 4096, 1024, 1, 18, 4096 };
        // LINK_MAX MAX_CANON MAX_INPUT NAME_MAX PATH_MAX PIPE_BUF CHOWN_RESTRICTED NO_TRUNC VDISABLE
        // NAME_CHARS_MAX CASE_SENSITIVE(0: NTFS is not) CASE_PRESERVING EXTENDED_SECURITY(ACLs) ... 2_SYMLINKS ALLOC_SIZE_MIN
        // ASYNC_IO FILESIZEBITS PRIO_IO REC_INCR/MAX/MIN_XFER_SIZE REC_XFER_ALIGN SYMLINK_MAX SYNC_IO
        // XATTR_SIZE_BITS MIN_HOLE_SIZE
        if (n == 192 && !fd_get(a1)) { *err = D_EBADF; return 1; }
        if (a2 <= 0 || a2 >= 28) { *err = D_EINVAL; return 1; }
        *val = v[a2];
        return 1;
    }
    case 282: case 283: {                                  // chmod_extended(path, uid, gid, mode, acl) / fchmod_extended(fd, ...)
        if (a5) {                                          // a struct kauth_filesec, or 1: no ACL any more
            char ab[LD_PATH], fl[LD_PATH], wp[LD_PATH];
            int k;
            if (n == 283) {
                if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
                int file = (e->kind == FD_FILE || e->kind == FD_DIR) && e->path && !e->linklen;
                if (file) *err = acl_set(e->path, (const uint8_t *)a5);
                else if (a5 != 1 && ((const uint32_t *)a5)[9] + 1 > 1) *err = e->kind == FD_VFS ? D_EROFS : 45;   // ENOTSUP
            } else {
                const char *p = at_path(AT_FDCWD, (const char *)a1, ab, sizeof ab);
                if (!p || is_special(p, &k)) { *err = p ? 45 : D_EFAULT; return 1; }
                win_path(follow_links(p, fl, sizeof fl), wp, sizeof wp);
                *err = path_present(wp) ? acl_set(wp, (const uint8_t *)a5) : D_ENOENT;
            }
            if (*err) return 1;
        }
        if ((int32_t)a4 == -1) return 1;                   // the mode stays
        return bsd_syscall(n == 282 ? 15 : 124, a1, a4, 0, 0, 0, 0, val, err);
    }
    case 15: case 124: case 467: {                         // chmod(path, mode) / fchmod(fd, mode) / fchmodat(fd, path, mode, flag)
        char ab[LD_PATH], fl[LD_PATH], wp[LD_PATH];
        const char *w = NULL;
        if (n == 124) {
            if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
            if ((e->kind != FD_FILE && e->kind != FD_DIR) || !e->path) return 1;
            w = e->path; e->made = 0;
        } else {
            const char *p = n == 467 ? at_path(a1, (const char *)a2, ab, sizeof ab) : (const char *)a1;
            int k;
            if (!p) { *err = D_EBADF; return 1; }
            if (is_special(p, &k) || !strncmp(p, "/dev/", 5)) return 1;
            if (n == 467 && (a4 & 0x20) && is_link(p)) return 1;
            win_path(follow_links(p, fl, sizeof fl), wp, sizeof wp);
            if (!path_present(wp)) { *err = D_ENOENT; return 1; }
            w = wp;
        }
        int we = ntfs_mode_set(w, (uint32_t)(n == 467 ? a3 : a2));
        if (we && we != ERROR_ACCESS_DENIED) *err = errno_from_win((DWORD)we);
        return 1;
    }
    case 16: case 123: case 364: case 468:                 // chown / fchown / lchown / fchownat: one user anyway
        return 1;
    case 138: case 139: {                                  // utimes(path, timeval[2]) / futimes(fd, ...); NULL: now
        char fl[LD_PATH], wp[LD_PATH];
        HANDLE h = NULL;
        if (n == 139) {
            if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
            if ((e->kind != FD_FILE && e->kind != FD_DIR) || !e->path) return 1;
            h = e->h; snprintf(wp, sizeof wp, "%s", e->path);
        } else win_path(follow_links((const char *)a1, fl, sizeof fl), wp, sizeof wp);
        FILETIME t[2];
        if (a2) for (int i = 0; i < 2; i++) t[i] = ts_to_ft(((const int64_t *)a2)[2 * i], (int64_t)((const int32_t *)a2)[4 * i + 2] * 1000);
        else { GetSystemTimeAsFileTime(&t[0]); t[1] = t[0]; }
        *err = set_dates(h, wp, NULL, &t[0], &t[1]);
        return 1;
    }
    case 221: case 229: case 524: {                        // setattrlist(path, list, buf, size, options) / fsetattrlist(fd, ...) / setattrlistat(dirfd, path, ...)
        int at = n == 524;                                 //   utimensat, futimens, copyfile, tar and Finder set dates with it
        const uint32_t *al = (const uint32_t *)(at ? a3 : a2);
        const uint8_t *p = (const uint8_t *)(at ? a4 : a3), *end = p + (uint64_t)(at ? a5 : a4);
        uint64_t opts = (uint64_t)(at ? a6 : a5);
        char ab[LD_PATH], fl[LD_PATH], wp[LD_PATH];
        HANDLE h = NULL;
        if (!al || (al[0] & 0xffff) != 5) { *err = D_EINVAL; return 1; }
        if (n == 229) {
            if (!(e = fd_get(a1))) { *err = D_EBADF; return 1; }
            if ((e->kind != FD_FILE && e->kind != FD_DIR) || !e->path) return 1;
            h = e->h; snprintf(wp, sizeof wp, "%s", e->path);
        } else {
            const char *mp = at ? at_path(a1, (const char *)a2, ab, sizeof ab) : (const char *)a1;
            if (!mp) { *err = D_EBADF; return 1; }
            if ((opts & 1) && is_link(mp)) return 1;       // FSOPT_NOFOLLOW: a link keeps no dates of its own
            win_path(follow_links(mp, fl, sizeof fl), wp, sizeof wp);
            if (!path_present(wp)) { *err = D_ENOENT; return 1; }
        }
        FILETIME t[3]; int has[3] = { 0, 0, 0 };           // born, accessed, modified
        for (int bit = 0; bit < 32; bit++) {
            uint32_t m = 1u << bit;
            if (!(al[1] & m)) continue;
            uint64_t len = m == 0x100 || (m >= 0x8000 && m <= 0x40000) || m == 0x40000000 ? 4 : m == 0x4000 ? 32 : m == 0x400000 ? 8 : 16;
            if (m < 0x100 || m == 0x80000 || m == 0x100000 || m == 0x200000 || p + len > end) { *err = D_EINVAL; return 1; }
            if (m == 0x200 || m == 0x400 || m == 0x1000) { // ATTR_CMN_CRTIME, _MODTIME, _ACCTIME
                int k = m == 0x200 ? 0 : m == 0x1000 ? 1 : 2;
                t[k] = ts_to_ft(((const int64_t *)p)[0], ((const int64_t *)p)[1]); has[k] = 1;
            } else if (m == 0x4000) {                      // _FNDRINFO
                static const uint8_t none[32];
                if (memcmp(p, none, 32)) xa_set(wp, "com.apple.FinderInfo", p, 32, 0); else xa_remove(wp, "com.apple.FinderInfo");
            } else if (m == 0x20000) ntfs_mode_set(wp, *(const uint32_t *)p);   // _ACCESSMASK
            else if (m == 0x40000) ntfs_flags_set(wp, *(const uint32_t *)p);    // _FLAGS
            else if (m == 0x400000) {                      // _EXTENDED_SECURITY: {i32 offset from here, u32 length} of a kauth_filesec
                const uint8_t *fs = p + *(const int32_t *)p; uint32_t fl2 = *(const uint32_t *)(p + 4);
                if (fs < p || fs > end || fl2 > (uint64_t)(end - fs) || fl2 < 44 || (*(const uint32_t *)(fs + 36) + 1 > 1 && fl2 < FILESEC_SIZE((uint64_t)*(const uint32_t *)(fs + 36)))) { *err = D_EINVAL; return 1; }
                if ((*err = acl_set(wp, fs))) return 1;
            }
            p += len;                                      // the others (owner, group, backup and added date...): accepted
        }
        if (has[0] || has[1] || has[2]) *err = set_dates(h, wp, has[0] ? &t[0] : NULL, has[1] ? &t[1] : NULL, has[2] ? &t[2] : NULL);
        return 1;
    }
    case 100: case 96: return 1;                           // getpriority (0), setpriority: accepted
    case 117: {                                            // getrusage(who, rusage *): this process's times and memory; children: none counted
        if (!a2) { *err = 14; return 1; }
        int64_t *ru = (int64_t *)a2;
        memset(ru, 0, 144);
        if ((int32_t)a1 == 0) {
            FILETIME c, x, k, u; PROCESS_MEMORY_COUNTERS mc;
            GetProcessTimes(GetCurrentProcess(), &c, &x, &k, &u);
            uint64_t ut = (uint64_t)u.dwHighDateTime << 32 | u.dwLowDateTime, kt = (uint64_t)k.dwHighDateTime << 32 | k.dwLowDateTime;
            ru[0] = (int64_t)(ut / 10000000); *(int32_t *)&ru[1] = (int32_t)(ut % 10000000 / 10);
            ru[2] = (int64_t)(kt / 10000000); *(int32_t *)&ru[3] = (int32_t)(kt % 10000000 / 10);
            if (GetProcessMemoryInfo(GetCurrentProcess(), &mc, sizeof mc)) { ru[4] = (int64_t)mc.PeakWorkingSetSize; ru[8] = (int64_t)mc.PageFaultCount; }
        }
        return 1;
    }
    // POSIX named semaphores: Windows' own. sem_t is opaque on macOS: its address here is the handle, which a fork child
    // inherits under the same number. The name goes with the last handle, not with sem_unlink.
    case 268: {                                            // sem_open(name, oflag, mode, value)
        char nm[LD_PATH]; DWORD session = 0;
        if (!a1 || !*(const char *)a1) { *err = D_EINVAL; return 1; }
        ProcessIdToSessionId(GetCurrentProcessId(), &session);
        int k = snprintf(nm, sizeof nm, "Local\\xnuwin-sem-%lu-%s", session, (const char *)a1);
        for (char *c = nm + 6; *c; c++) if (*c == '\\' || *c == '/') *c = '_';
        (void)k;
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE h;
        if (a2 & O_CREAT) {
            h = CreateSemaphoreA(&sa, (LONG)a4, 0x7fffffff, nm);
            if (h && (a2 & O_EXCL) && GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(h); *err = D_EEXIST; return 1; }
        } else h = OpenSemaphoreA(SEMAPHORE_ALL_ACCESS, TRUE, nm);
        if (!h) { *err = D_ENOENT; return 1; }
        *val = (int64_t)h;
        return 1;
    }
    case 269: if (!CloseHandle((HANDLE)a1)) *err = D_EINVAL; return 1;       // sem_close
    case 270: return 1;                                                      // sem_unlink
    case 273: if (!ReleaseSemaphore((HANDLE)a1, 1, NULL)) *err = D_EINVAL; return 1;   // sem_post
    case 271: case 420: case 272: {                                          // sem_wait, sem_wait_nocancel, sem_trywait
        DWORD r = WaitForSingleObject((HANDLE)a1, 0);
        if (r == WAIT_OBJECT_0) return 1;
        if (r == WAIT_FAILED) { *err = D_EINVAL; return 1; }
        if (n == 272) { *err = 35; return 1; }                               // EAGAIN
        HANDLE h = (HANDLE)a1;
        if (sig_wait(blk(), 1, &h, INFINITE) < 0) *err = D_EINTR;
        return 1;
    }
    case 34: case 35: {                                    // chflags(path, flags) / fchflags(fd, flags): kept on NTFS files
        char wp[LD_PATH + 16];                             //   (ntfs_flags_set); elsewhere accepted, not kept
        if (n == 35) {
            fdent *e = fd_get(a1);
            if (!e) { *err = D_EBADF; return 1; }
            if ((e->kind != FD_FILE && e->kind != FD_DIR) || !e->path) return 1;
            snprintf(wp, sizeof wp, "%s", e->path);
        } else {
            if (is_link((const char *)a1)) return 1;
            win_path((const char *)a1, wp, LD_PATH);
            if (!path_present(wp)) { *err = D_ENOENT; return 1; }
        }
        int we = ntfs_flags_set(wp, (uint32_t)a2);
        if (we && we != ERROR_ACCESS_DENIED) *err = errno_from_win((DWORD)we);
        return 1;
    }
    case 120: case 121: case 411: case 412: {              // readv / writev (and _nocancel): one call per iovec
        int wr = n == 121 || n == 412;
        const uint64_t *iov = (const uint64_t *)a2;
        int64_t total = 0;
        for (int64_t i = 0; i < a3; i++) {
            if (!iov[2 * i + 1]) continue;
            int64_t v = 0; int e2 = 0;
            bsd_syscall(wr ? 4 : 3, a1, (int64_t)iov[2 * i], (int64_t)iov[2 * i + 1], 0, 0, 0, &v, &e2);
            if (e2) { if (!total) *err = e2; break; }
            total += v;
            if ((uint64_t)v < iov[2 * i + 1]) break;           // short: stop there
        }
        if (!*err) *val = total;
        return 1;
    }
    }
    return 0;
}

// execve: stdio fd "n:offset:macOS path" is a file of a mount; its handle is the file's section
void bsd_stdio_vfs(const char *spec) {
    char *end;
    int fd = (int)strtol(spec, &end, 10);
    if (fd < 0 || fd > 2 || *end != ':') return;
    uint64_t pos = _strtoui64(end + 1, &end, 10);
    if (*end != ':') return;
    vnode *vn = vfs_adopt(fds[fd].h, end + 1);
    if (!vn) return;
    fds[fd].h = vfs_handle(vn);
    vfs_seek(vn, pos);
    fds[fd].kind = FD_VFS; fds[fd].vn = vn; fds[fd].mac_path = _strdup(end + 1);
}

// execve: stdio fd "n:kind:flags:macOS path" is a pty's master or slave; its handle is the pty's section
void bsd_stdio_pty(const char *spec) {
    char *end;
    int fd = (int)strtol(spec, &end, 10);
    if (fd < 0 || fd > 2 || *end != ':') return;
    int kind = (int)strtol(end + 1, &end, 10);
    if (*end != ':' || (kind != FD_PTM && kind != FD_PTS)) return;
    int flags = (int)strtol(end + 1, &end, 10);
    if (*end != ':') return;
    free(fds[fd].mac_path);
    fds[fd].kind = kind; fds[fd].flags = flags; fds[fd].mac_path = _strdup(end + 1);
}

int bsd_fd_is_console(int fd) { fdent *e = fd_get(fd); return e && e->kind == FD_CONSOLE; }

// its Windows path again, from the macOS one (fchdir, getdirentries, fstat, xattrs go by it)
static void fd_set_path(fdent *e) {
    if ((e->kind != FD_FILE && e->kind != FD_DIR) || !e->mac_path || e->path) return;
    char wp[LD_PATH], full[LD_PATH];
    win_path(e->mac_path, wp, sizeof wp);
    DWORD fn = GetFullPathNameA(wp, sizeof full, full, NULL);
    e->path = _strdup(fn && fn < sizeof full ? full : wp);
}

// execve, posix_spawn: an fd the new image starts with, "fd:kind:flags:sfam:stype:connected:dir_pos:ofd:handle:macOS path"
// (fd_spec writes it). Fds 0-2 have their handle already, as Windows' stdio.
void bsd_exec_fd(const char *spec) {
    int fd, kind, flags, sfam, stype, connected, at = 0;
    unsigned long long pos, ofd, h;
    if (sscanf(spec, "%d:%d:%d:%d:%d:%d:%llu:%llu:%llu:%n", &fd, &kind, &flags, &sfam, &stype, &connected, &pos, &ofd, &h, &at) < 9 || !at) return;
    if (fd < 0 || fd >= MAX_FDS) return;
    fdent *e = &fds[fd];
    HANDLE hh = fd <= 2 ? e->h : (HANDLE)h;
    memset(e, 0, sizeof *e);
    e->kind = kind; e->h = hh; e->flags = flags; e->sfam = sfam; e->stype = stype; e->connected = connected; e->ofd = ofd;
    if (spec[at]) e->mac_path = _strdup(spec + at);
    if (kind == FD_VFS) {
        if (e->mac_path && (e->vn = vfs_adopt(e->h, e->mac_path))) { e->h = vfs_handle(e->vn); vfs_seek(e->vn, pos); }
        else { free(e->mac_path); memset(e, 0, sizeof *e); }
        return;
    }
    if (kind == FD_SOCKET) { extern void sock_init(void); sock_init(); }
    e->dir_pos = pos;
    fd_set_path(e);
}

// ---- fork: hand the fd table to the child ---------------------------------------------------
typedef struct {
    int fd, kind, flags, cloexec, sfam, stype, connected, made;
    uint64_t handle, dir_pos, ofd;
    char mac_path[512];
} fork_fd;

int bsd_export_fds(fork_fd *out, int max) {
    int n = 0;
    AcquireSRWLockShared(&fd_lock);
    for (int i = 0; i < MAX_FDS && n < max; i++) {
        if (fds[i].kind == FD_FREE) continue;
        HANDLE dup = NULL;
        if (!DuplicateHandle(GetCurrentProcess(), fds[i].h, GetCurrentProcess(), &dup, 0, TRUE, DUPLICATE_SAME_ACCESS)) continue;
        if (fds[i].kind == FD_FILE || fds[i].kind == FD_DIR) ofd_of(&fds[i]);   // the child's fds share the locks
        out[n].fd = i; out[n].kind = fds[i].kind; out[n].flags = fds[i].flags; out[n].cloexec = fds[i].cloexec;
        out[n].sfam = fds[i].sfam; out[n].stype = fds[i].stype; out[n].connected = fds[i].connected; out[n].made = fds[i].made;
        out[n].handle = (uint64_t)dup; out[n].dir_pos = fds[i].dir_pos; out[n].ofd = fds[i].ofd;
        if (fds[i].mac_path) snprintf(out[n].mac_path, sizeof out[n].mac_path, "%s", fds[i].mac_path);
        n++;
    }
    ReleaseSRWLockShared(&fd_lock);
    return n;
}

void bsd_import_fds(const fork_fd *in, int n) {
    AcquireSRWLockExclusive(&fd_lock);
    for (int i = 0; i < MAX_FDS; i++)
        if (fds[i].kind != FD_FREE && i > 2) fd_close(&fds[i]);
    for (int i = 0; i < 3; i++) memset(&fds[i], 0, sizeof fds[i]);
    for (int k = 0; k < n; k++) {
        fdent *e = &fds[in[k].fd];
        memset(e, 0, sizeof *e);
        e->kind = in[k].kind; e->h = (HANDLE)in[k].handle; e->flags = in[k].flags; e->cloexec = in[k].cloexec;
        e->sfam = in[k].sfam; e->stype = in[k].stype; e->connected = in[k].connected; e->made = in[k].made;
        e->dir_pos = in[k].dir_pos; e->ofd = in[k].ofd;
        if (e->kind == FD_SOCKET) { extern void sock_init(void); sock_init(); }
        if (in[k].mac_path[0]) e->mac_path = _strdup(in[k].mac_path);
        fd_set_path(e);
        if (e->kind == FD_VFS) {                           // opened again by path: the vnode's section is the fd's now
            if ((e->vn = vfs_adopt(e->h, e->mac_path))) e->h = vfs_handle(e->vn);
            else { free(e->mac_path); memset(e, 0, sizeof *e); }
        }
    }
    ReleaseSRWLockExclusive(&fd_lock);
}

// ---- file mappings ---------------------------------------------------------------------
// dyld maps every dylib with mmap(fd): first an anonymous PROT_NONE reservation for
// the whole image, then each segment MAP_FIXED inside it. Windows cannot map a file
// view into an existing allocation, so the bytes are read in (a private copy, which
// is what MAP_PRIVATE asks for anyway). Executable mappings get their syscall stubs
// exchanged before they become executable.
static fmap fmaps[MAX_FMAPS];
static int nfmaps;
static SRWLOCK fmap_lock = SRWLOCK_INIT;

void bsd_tables(proc_tables *t) {
    t->fds = (uint64_t)(uintptr_t)fds; t->fmaps = (uint64_t)(uintptr_t)fmaps; t->nfmaps = (uint64_t)(uintptr_t)&nfmaps;
    t->vcwd = (uint64_t)(uintptr_t)vfs_cwd_at();
}
int bsd_export_maps(fork_fmap *out, int max) {
    AcquireSRWLockShared(&fmap_lock);
    int n = nfmaps < max ? nfmaps : max;
    for (int i = 0; i < n; i++) {
        out[i].base = fmaps[i].base; out[i].size = fmaps[i].size; out[i].off = fmaps[i].off;
        const char *p = fmaps[i].path;
        size_t l = strlen(p);                      // keep the end of long paths: the file name matters
        snprintf(out[i].path, sizeof out[i].path, "%s", l >= sizeof out[i].path ? p + l - (sizeof out[i].path - 1) : p);
    }
    ReleaseSRWLockShared(&fmap_lock);
    return n;
}
void bsd_import_maps(const fork_fmap *in, int n) {
    for (int i = 0; i < n; i++) bsd_note_mapping(in[i].base, in[i].size, in[i].off, in[i].path);
}

void bsd_note_mapping(uint64_t base, uint64_t size, uint64_t off, const char *path) {
    AcquireSRWLockExclusive(&fmap_lock);
    int i = 0;
    for (; i < nfmaps; i++) if (fmaps[i].base == base) break;      // a remap of the same address replaces it
    if (i == nfmaps && nfmaps < (int)(sizeof fmaps / sizeof fmaps[0])) nfmaps++;
    if (i < nfmaps) { free(fmaps[i].path); fmaps[i] = (fmap){ base, size, off, _strdup(path ? path : "?") }; }
    ReleaseSRWLockExclusive(&fmap_lock);
}

// For crash reports: which file is mapped at addr, and the file offset there.
const char *bsd_mapping_at(uint64_t addr, uint64_t *off) {
    const char *r = NULL;
    AcquireSRWLockShared(&fmap_lock);
    for (int i = 0; i < nfmaps; i++)
        if (addr >= fmaps[i].base && addr < fmaps[i].base + fmaps[i].size) { r = fmaps[i].path; *off = fmaps[i].off + addr - fmaps[i].base; break; }
    ReleaseSRWLockShared(&fmap_lock);
    return r;
}
// the same, for the XNUWIN_WATCH thread: never waits for the table (*busy set instead)
const char *bsd_mapping_try(uint64_t addr, uint64_t *off, int *busy) {
    const char *r = NULL;
    int ok = 0;
    for (int k = 0; k < 50 && !(ok = TryAcquireSRWLockShared(&fmap_lock)); k++) Sleep(2);
    if (!ok) { *busy = 1; return NULL; }
    for (int i = 0; i < nfmaps; i++)
        if (addr >= fmaps[i].base && addr < fmaps[i].base + fmaps[i].size) { r = fmaps[i].path; *off = fmaps[i].off + addr - fmaps[i].base; break; }
    ReleaseSRWLockShared(&fmap_lock);
    return r;
}

static DWORD prot_to_win(int p) {
    if (p & 4) return (p & 2) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    return (p & 2) ? PAGE_READWRITE : (p & 1) ? PAGE_READONLY : PAGE_NOACCESS;
}

// ---- read-only file mappings: views of the file's section ---------------------------------------
// A file mapped without write or execute (ICU's data, 32 MB, in most daemons; fonts; property lists) was copied into
// committed private memory, in every process that maps it. When the file starts a section of its own it is now a
// read-only view of it, as on macOS a file's pages are the page cache's: no commit. mprotect adding write makes it
// private memory again (MAP_PRIVATE allows that); munmap unmaps it whole; fork maps it again in the child.
// MAP_SHARED of a file on the disk is a view too, a writable one when the file is open for writing: what is written
// there is the file's, as every other mapping and read of it sees at once. (It was a private copy, and nothing written
// to it reached the file: iconservicesagent's icon store stayed all zeros; linkers write their output this way.)
typedef struct { uint64_t addr, len, base, secoff; HANDLE sec; int shared; } fview;   // base: the view (64 KB below addr); shared: 1 read, 2 write
#define FVIEW_MAX 512
static fview fviews[FVIEW_MAX];
static SRWLOCK fview_lock = SRWLOCK_INIT;
// a view of [off, off + len) of sec (a duplicate of it is kept); at 'want' if not 0 (a fork child): the address
static uint8_t *fview_map(HANDLE sec, uint64_t off, uint64_t len, uint64_t want_base, int shared) {
    uint64_t soff = off & ~0xFFFFull, vlen = off - soff + len;
    HANDLE d = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), sec, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) return NULL;
    uint8_t *v = MapViewOfFileEx(d, shared == 2 ? FILE_MAP_WRITE : FILE_MAP_READ, (DWORD)(soff >> 32), (DWORD)soff, (SIZE_T)vlen, (void *)want_base);
    if (!v) { CloseHandle(d); return NULL; }
    AcquireSRWLockExclusive(&fview_lock);
    int i = 0;
    while (i < FVIEW_MAX && fviews[i].addr) i++;
    if (i < FVIEW_MAX) fviews[i] = (fview){ (uint64_t)v + (off - soff), len, (uint64_t)v, off, d, shared };
    ReleaseSRWLockExclusive(&fview_lock);
    if (i == FVIEW_MAX) { UnmapViewOfFile(v); CloseHandle(d); return NULL; }   // the table is full: copied, as before
    return v + (off - soff);
}
// munmap: 1 if [addr, addr + len) is in a file view. The whole view goes; part of one stays mapped (Windows unmaps
// views whole), as harmless as unused pages.
int bsd_fview_free(uint64_t addr, uint64_t len) {
    AcquireSRWLockExclusive(&fview_lock);
    int hit = 0;
    for (int i = 0; i < FVIEW_MAX; i++) {
        fview *f = &fviews[i];
        if (!f->addr || addr < f->addr || addr >= f->addr + f->len) continue;
        hit = 1;
        if (addr == f->addr && addr + ((len + 0xFFF) & ~0xFFFull) >= f->addr + f->len) {
            UnmapViewOfFile((void *)f->base); CloseHandle(f->sec);
            memset(f, 0, sizeof *f);
        }
        break;
    }
    ReleaseSRWLockExclusive(&fview_lock);
    return hit;
}
// mprotect / vm_protect adding write over a file view: the view becomes private memory with its contents, at the same
// addresses (MAP_PRIVATE's copy). 0 if nothing there was a view, 1 if done, -1 if it could not be. A shared view stays
// the file's (all: that one too, as something else is about to be put there).
static int fview_private(uint64_t addr, uint64_t len, int all) {
    int r = 0;
    AcquireSRWLockExclusive(&fview_lock);
    for (int i = 0; i < FVIEW_MAX; i++) {
        fview *f = &fviews[i];
        if (!f->addr || addr + len <= f->addr || addr >= f->addr + f->len || (f->shared && !all)) continue;
        uint64_t end = f->addr + f->len, base = f->base;
        uint8_t *tmp = malloc((size_t)(end - base));
        if (!tmp) { r = -1; break; }
        memcpy(tmp, (void *)base, (size_t)(end - base));
        UnmapViewOfFile((void *)base); CloseHandle(f->sec);
        memset(f, 0, sizeof *f);
        uint8_t *p = VirtualAlloc((void *)base, end - base, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
        if (p != (uint8_t *)base) { free(tmp); r = -1; break; }
        memcpy(p, tmp, (size_t)(end - base));
        free(tmp);
        mem_track(base, end - base, MR_ANON);
        r = 1;
    }
    ReleaseSRWLockExclusive(&fview_lock);
    return r;
}
int bsd_fview_writable(uint64_t addr, uint64_t len) { return fview_private(addr, len, 0); }
int bsd_fview_private(uint64_t addr, uint64_t len) { return fview_private(addr, len, 1); }
// A section for a memory entry of [addr, addr + size) in a file view (the caller closes it), NULL if it is in none.
// copy: a new one with what is there now; else the file's own, and addr's offset in it.
HANDLE bsd_fview_section(uint64_t addr, uint64_t size, int copy, uint64_t *off) {
    HANDLE h = NULL;
    AcquireSRWLockShared(&fview_lock);
    for (int i = 0; i < FVIEW_MAX && !h; i++) {
        fview *f = &fviews[i];
        if (!f->addr || addr < f->addr || addr >= f->addr + f->len) continue;
        if (!copy) {
            *off = f->secoff + (addr - f->addr);
            DuplicateHandle(GetCurrentProcess(), f->sec, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS);
            break;
        }
        uint64_t sz = (size + 0xFFF) & ~0xFFFull, have = f->addr + f->len - addr;
        h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, (DWORD)(sz >> 32), (DWORD)sz, NULL);
        void *v = h ? MapViewOfFile(h, FILE_MAP_WRITE, 0, 0, 0) : NULL;
        if (v) { memcpy(v, (void *)addr, (size_t)(have < sz ? have : sz)); UnmapViewOfFile(v); }
        else if (h) { CloseHandle(h); h = NULL; }
        *off = 0;
        break;
    }
    ReleaseSRWLockShared(&fview_lock);
    return h;
}
// MAP_SHARED of a file on the disk. NULL: not possible as a view (past the file's end, or a fixed address within
// memory that must stay): the caller makes a copy, as before.
static uint8_t *map_shared_file(fdent *e, uint64_t addr, uint64_t len, int prot, int flags, uint64_t off) {
    LARGE_INTEGER fs;
    if ((off & 0xFFF) || !GetFileSizeEx(e->h, &fs) || off >= (uint64_t)fs.QuadPart) return NULL;
    if (off + len > (((uint64_t)fs.QuadPart + 0xFFF) & ~0xFFFull)) return NULL;
    uint64_t vlen = off + len > (uint64_t)fs.QuadPart ? (uint64_t)fs.QuadPart - off : len, base = 0;
    int shared = 2;                    // the whole file as a section, writable if the file is open so
    HANDLE sec = CreateFileMappingW(e->h, NULL, PAGE_READWRITE, 0, 0, NULL);
    if (!sec && !(prot & 2)) { shared = 1; sec = CreateFileMappingW(e->h, NULL, PAGE_READONLY, 0, 0, NULL); }
    if (!sec) return NULL;
    if (flags & 0x10) {                // MAP_FIXED: what is there goes, if it is one whole allocation
        base = addr - (off & 0xFFFF);
        MEMORY_BASIC_INFORMATION m;
        if ((base & 0xFFFF) || !VirtualQuery((void *)base, &m, sizeof m)) { CloseHandle(sec); return NULL; }
        if (m.State != MEM_FREE) {
            uint64_t end = (uint64_t)m.AllocationBase;
            if (end == base && m.Type == MEM_MAPPED && bsd_fview_private(addr, len) < 0) end = 0;
            while (end >= base && VirtualQuery((void *)end, &m, sizeof m) && m.State != MEM_FREE && (uint64_t)m.AllocationBase == base) end += m.RegionSize;
            if (end <= base || end > ((addr + len + 0xFFFF) & ~0xFFFFull) || (off & 0xFFFF)) { CloseHandle(sec); return NULL; }
            mem_untrack(base);
            if (!VirtualFree((void *)base, 0, MEM_RELEASE)) { CloseHandle(sec); return NULL; }
        }
    }
    uint8_t *p = fview_map(sec, off, vlen, base, shared);
    CloseHandle(sec);                  // fview_map keeps a duplicate
    if (!p) return NULL;
    DWORD old;
    if (shared == 2 && !(prot & 2)) VirtualProtect(p, vlen, prot_to_win(prot), &old);
    return p;
}
// fork: the views, their sections' handles made inheritable for the child (a fork child's: fview_import)
int bsd_fview_export(fork_fview *out, int max) {
    int n = 0;
    AcquireSRWLockShared(&fview_lock);
    for (int i = 0; i < FVIEW_MAX && n < max; i++) {
        if (!fviews[i].addr) continue;
        SetHandleInformation(fviews[i].sec, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        out[n++] = (fork_fview){ fviews[i].addr, fviews[i].len, fviews[i].base, fviews[i].secoff, (uint64_t)fviews[i].sec, (uint32_t)fviews[i].shared, 0 };
        MEMORY_BASIC_INFORMATION m;
        if (VirtualQuery((void *)fviews[i].addr, &m, sizeof m)) out[n - 1].prot = m.Protect;
    }
    ReleaseSRWLockShared(&fview_lock);
    return n;
}
void bsd_fview_uninherit(void) {       // the parent, once the child has started
    AcquireSRWLockShared(&fview_lock);
    for (int i = 0; i < FVIEW_MAX; i++) if (fviews[i].addr) SetHandleInformation(fviews[i].sec, HANDLE_FLAG_INHERIT, 0);
    ReleaseSRWLockShared(&fview_lock);
}
// a fork child, first thing (before anything else takes the addresses): the parent's views, where they were
int bsd_fview_import(const fork_fview *in, int n) {
    int bad = 0;
    for (int i = 0; i < n; i++) {
        HANDLE h = (HANDLE)in[i].sec;
        uint8_t *p = fview_map(h, in[i].secoff, in[i].len, in[i].base, (int)in[i].shared);
        DWORD old;
        if (p && in[i].shared == 2 && in[i].prot != PAGE_READWRITE) VirtualProtect(p, in[i].len, in[i].prot, &old);
        if (p != (uint8_t *)in[i].addr) bad++;
        CloseHandle(h);                // the inherited handle: fview_map keeps a duplicate
    }
    return bad;
}

int bsd_mmap_file(int64_t fd, uint64_t addr, uint64_t len, int prot, int flags, int64_t off, uint64_t *out) {
    fdent *e = fd_get(fd);
    if (!e) return D_EBADF;
    if (e->kind == FD_SHM) {                                        // shared memory: a view of its section
        if (!len || (uint64_t)off + len > SHM_MAX) return D_EINVAL;
        // kept with the file views, so that a fork's child has it too, at the same address (login: the feature flags' table)
        uint8_t *v = fview_map(e->h, (uint64_t)off, (len + 0xFFF) & ~0xFFFull, (flags & 0x10) ? addr - ((uint64_t)off & 0xFFFF) : 0, (prot & 2) ? 2 : 1);
        if (!v) return D_ENOMEM;
        *out = (uint64_t)v;
        return 0;
    }
    if (e->kind != FD_FILE && !(e->kind == FD_VFS && e->h)) return 19;   // ENODEV
    if (!len) return D_EINVAL;
    uint64_t t0 = prof_now();
    uint64_t sz = (len + 0xFFF) & ~0xFFFull;
    uint8_t *p;
    static int views = -1;             // XNUWIN_FILE_VIEWS=0: copies, as before
    if (views < 0) { const char *v = getenv("XNUWIN_FILE_VIEWS"); views = !v || strcmp(v, "0"); }
    if (views && e->kind == FD_VFS && e->vn && !(prot & 6) && !(flags & 0x10) && !((uint64_t)off & 0xFFF)) {   // read only: a view
        uint64_t fsize = 0;
        vfs_bytes(e->vn, &fsize);
        HANDLE sec = vfs_handle(e->vn);
        // a file that starts its own section (on the system volume, a big file's copy: server/vfs.c), and the
        // mapping within its last 64 KB granule (zeros past the end of the file, as mmap's last page has)
        if (sec && vfs_secoff(e->vn) == 0 && (uint64_t)off + sz <= ((fsize + 0xFFFF) & ~0xFFFFull) &&
            (p = fview_map(sec, (uint64_t)off, sz, 0, 0))) {
            bsd_note_mapping((uint64_t)p, sz, (uint64_t)off, e->mac_path);
            *out = (uint64_t)p;
            prof_maps++; prof_mmap_bytes += len; prof_mmap += prof_now() - t0;
            return 0;
        }
    }
    if (views && e->kind == FD_FILE && (flags & 1) && !(prot & 4)) {   // MAP_SHARED: the file itself
        if ((p = map_shared_file(e, addr, len, prot, flags, (uint64_t)off))) {
            bsd_note_mapping((uint64_t)p, sz, (uint64_t)off, e->mac_path);
            *out = (uint64_t)p;
            prof_maps++; prof_mmap_bytes += len; prof_mmap += prof_now() - t0;
            return 0;
        }
        if (prot & 2) LOG("mmap: %s shared for writing, %llu bytes at %lld: only a copy here, what is written there is lost\n",
                          e->mac_path ? e->mac_path : "?", (unsigned long long)len, (long long)off);
    }
    if ((flags & 0x10) && bsd_fview_private(addr, sz) < 0) return D_ENOMEM;   // over a file's view: not into that file
    if (flags & 0x10) {                                             // MAP_FIXED
        MEMORY_BASIC_INFORMATION m;
        if (VirtualQuery((void *)addr, &m, sizeof m) && m.State != MEM_FREE)
            p = VirtualAlloc((void *)addr, sz, MEM_COMMIT, PAGE_READWRITE);       // inside an earlier reservation
        else if ((p = VirtualAlloc((void *)addr, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE))) mem_track((uint64_t)p, sz, MR_ANON);
        if (p != (uint8_t *)addr) return D_ENOMEM;
    } else if ((p = VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE))) mem_track((uint64_t)p, sz, MR_ANON);
    if (!p) return D_ENOMEM;
    DWORD old;
    VirtualProtect(p, sz, PAGE_READWRITE, &old);
    LARGE_INTEGER cur = { 0 }, zero = { 0 };                        // pread-style: the fd's offset stays put
    uint64_t got_total = 0;
    if (e->kind == FD_VFS) vfs_pread(e->vn, p, len, (uint64_t)off, &got_total);
    else SetFilePointerEx(e->h, zero, &cur, FILE_CURRENT);
    while (e->kind == FD_FILE && got_total < len) {
        OVERLAPPED o = { 0 };
        uint64_t at = (uint64_t)off + got_total;
        o.Offset = (DWORD)at; o.OffsetHigh = (DWORD)(at >> 32);
        DWORD want = len - got_total > 0x10000000 ? 0x10000000 : (DWORD)(len - got_total), got = 0;
        if (!ReadFile(e->h, p + got_total, want, &got, &o) || !got) break;
        got_total += got;
    }
    if (e->kind == FD_FILE) SetFilePointerEx(e->h, cur, NULL, FILE_BEGIN);
    memset(p + got_total, 0, sz - got_total);                       // past end of file: zeros
    uint64_t tp = prof_now();
    if ((prot & 4) && e->path) inject_mapping(e->mac_path ? e->mac_path : "?", e->path, NULL, 0, (uint64_t)off, p, len);
    else if ((prot & 4) && e->kind == FD_VFS) {
        uint64_t whole_len;
        const uint8_t *whole = vfs_bytes(e->vn, &whole_len);
        inject_mapping(e->mac_path ? e->mac_path : "?", NULL, whole, whole_len, (uint64_t)off, p, len);
    }
    prof_patch += prof_now() - tp;
    VirtualProtect(p, sz, prot_to_win(prot), &old);
    if (prot & 4) FlushInstructionCache(GetCurrentProcess(), p, sz);
    bsd_note_mapping((uint64_t)p, sz, (uint64_t)off, e->mac_path);
    *out = (uint64_t)p;
    prof_maps++; prof_mmap_bytes += len; prof_mmap += prof_now() - t0;
    return 0;
}
