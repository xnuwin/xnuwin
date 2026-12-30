// What bsd.c shares with vfs.c: the fd table, Darwin's struct stat64, paths.
#pragma once
#include "xnuwin.h"
#include "../common/proto.h"

#define D_EPERM 1
#define D_ENOENT 2
#define D_EBADF 9
#define D_ENOMEM 12
#define D_EACCES 13
#define D_EFAULT 14
#define D_EEXIST 17
#define D_ENOTDIR 20
#define D_EISDIR 21
#define D_EINVAL 22
#define D_EMFILE 24
#define D_ENOTTY 25
#define D_ESPIPE 29
#define D_EROFS 30
#define D_ERANGE 34
#define D_ENOTSUP 45
#define D_ENAMETOOLONG 63
#define D_ENOSYS 78

#pragma pack(push, 4)
typedef struct { int64_t tv_sec; int64_t tv_nsec; } d_timespec;
typedef struct {
    int32_t st_dev; uint16_t st_mode; uint16_t st_nlink; uint64_t st_ino;
    uint32_t st_uid, st_gid; int32_t st_rdev; int32_t pad0;
    d_timespec st_atimespec, st_mtimespec, st_ctimespec, st_birthtimespec;
    int64_t st_size, st_blocks; int32_t st_blksize; uint32_t st_flags, st_gen; int32_t st_lspare; int64_t st_qspare[2];
} d_stat64;
#pragma pack(pop)
_Static_assert(sizeof(d_stat64) == 144, "struct stat64 is 144 bytes");

// FD_VFS: a file or directory of a mounted file system (vfs.c); h is its section (files) or NULL
// FD_SHM: POSIX shared memory (shm_open): h is a named section, dir_pos its size (ftruncate)
// FD_PTM / FD_PTS: a pty's master / slave (pty.c): h is its section, mac_path names it
// FD_KQUEUE: kqueue(): its knotes are kq (bsd.c, "kqueue"; h is NUL)
// FD_SOCKET: a socket (sock.c): h is a Winsock socket, always non-blocking underneath
// FD_NECP: necp_open's fd (necp.c): priv is its clients (h is NUL)
// FD_FSEVENTS, FD_FSESTREAM: /dev/fsevents, and a stream of file changes cloned from it (fsevents.c): priv (h is NUL)
// FD_ZERO, FD_RANDOM: /dev/zero, /dev/random and /dev/urandom (h is NUL)
enum { FD_FREE, FD_FILE, FD_DIR, FD_CONSOLE, FD_PIPE, FD_NULL, FD_VFS, FD_SHM, FD_FSEVENTS, FD_PTM, FD_PTS, FD_KQUEUE, FD_SOCKET, FD_NECP,
       FD_ZERO, FD_RANDOM, FD_FSESTREAM };
#define MAX_FDS 2560                   // a multiple of 32 (select's sets)
typedef struct vnode vnode;
typedef struct {
    int kind;
    HANDLE h;
    int flags;                         // open flags (O_ACCMODE, O_APPEND, O_NONBLOCK)
    int cloexec;
    char *path;                        // Windows path (for fstat/F_GETPATH)
    char *mac_path;
    uint64_t dir_pos;                  // getdirentries position
    vnode *vn;                         // FD_VFS
    uint64_t ofd;                      // advisory locks: the open file description's owner id (dup shares it; 0: none yet)
    int locks;                         //   which kinds it has taken here: 1 POSIX (the process's), 2 OFD, 4 flock
    int sfam, stype, connected;        // FD_SOCKET: its Windows family, type, whether it was connected
    uint32_t rcvto, sndto;             //   SO_RCVTIMEO / SO_SNDTIMEO in ms (0: none)
    int nosigpipe;                     //   SO_NOSIGPIPE
    struct kqueue_s *kq;               // FD_KQUEUE: its knotes (bsd.c), shared by dup'd fds
    void *priv;                        // FD_NECP: its clients (necp.c), this fd's only
    int made;                          // this open made the file, without x permission (see made_done)
    uint32_t vgen;                     // watched by a kqueue (EVFILT_VNODE, vnwatch.c): which open fd this is (0: not watched)
    int64_t linklen;                   // FD_FILE opened with O_SYMLINK on a link: 1 + its target's length (0: not a link)
} fdent;
#define MAX_FMAPS 2048
typedef struct { uint64_t base, size, off; char *path; } fmap;   // a mapped file (bsd.c, "file mappings")
// Where a process keeps what others may read of it (fdinfo.c): addresses in its memory
typedef struct { uint64_t fds, fmaps, nfmaps, vcwd; } proc_tables;
struct sockaddr_storage;
void bsd_tables(proc_tables *t);
DWORD sig_box_tables(int32_t pid, proc_tables *t);     // of the process with this macOS pid: its Windows pid, or 0
void sock_addr_out(const struct sockaddr_storage *w, int wlen, uint8_t *m, uint32_t *mlen);   // a Windows address as macOS's
int fdinfo(int64_t call, int64_t pid, int64_t flavor, int64_t arg, void *buf, int64_t size, int64_t *val, int *err);
uint32_t fdinfo_count(uint32_t pid);
typedef struct kqueue_s kqueue_t;

// sock.c: sockets on Winsock
int sock_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
int64_t sock_read(fdent *e, void *buf, size_t n, int *err);
int64_t sock_write(fdent *e, const void *buf, size_t n, int *err);
void sock_close(fdent *e);
int sock_ready(fdent *e);              // 1 readable, 2 writable, 4 failed
typedef struct { uintptr_t s[128]; short want[128]; int n, early; } nap;   // the sockets that may end a nap between two looks
void nap_add(nap *s, fdent *e, int want);                                // want: 1 readable, 2 writable
int nap_take(nap *s, int nev, const HANDLE *evs, DWORD ms);              // as sig_wait: -2 a signal
void nap_poller(nap *s, DWORD ms);                                       // workq.c's poller: no signals, but nap_wake ends it
void nap_wake(void);
// A datagram socket that sends to itself: what ends a nap from another thread. ~0: none
uintptr_t waker_new(void);
void waker_send(uintptr_t w);
void waker_drain(uintptr_t w);
void waker_free(uintptr_t w);
void nap_add_waker(nap *s, uintptr_t w);
int sock_nread(fdent *e);              // FIONREAD
int sock_read_state(fdent *e, int64_t *data, int *eof);   // EVFILT_READ: 1 ready, with bytes (or connections) and EOF
int bsd_fd_new(int kind, HANDLE h, int flags);   // a new fd, or -1
// vnwatch.c: what happens to an open file or folder (EVFILT_VNODE)
typedef struct vnw vnw;
vnw *vnw_add(int64_t fd, int *err);    // NULL with *err 0: nothing can happen to it
void vnw_free(vnw *w);
uint32_t vnw_take(vnw *w, int *closed);   // the NOTE_ bits since the last call; *closed: its fd was closed
void vnw_fd_closed(uint32_t gen);
// fsevents.c: /dev/fsevents' streams
typedef struct fse fse;
int fse_clone(const uint8_t *args);
void fse_retain(void *p);
void fse_close(void *p);
int fse_pending(void *p);              // bytes to read
int64_t fse_read(void *p, int nonblock, uint8_t *b, uint64_t n, int *err);
int fse_ioctl(void *p, uint32_t req, int64_t a);
// necp.c: Network.framework's path results
int necp_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
int necp_readable(fdent *e);
void necp_free(void *p);
void bsd_fd_free(int fd);

// pty.c: pseudo-terminals
int pty_open(const char *mac, int flags, fdent *e, int *err);   // 1: a pty path (e set up, or *err)
int64_t pty_read(fdent *e, uint8_t *buf, size_t n, int *err);
int64_t pty_write(fdent *e, const uint8_t *buf, size_t n, int *err);
int pty_ioctl(fdent *e, uint32_t req, int64_t arg, int *err);
int pty_rdev(fdent *e);
int pty_path(const char *mac, int *rdev);   // 1: a pty device that exists, -1: one that doesn't, 0: not a pty path
int pty_readable(fdent *e);
int pty_ctty_dev(void);                // the controlling terminal: its dev_t, 0 none
void pty_no_ctty(void);                // setsid: none any more
int32_t pty_dev_fg(uint32_t dev);      // the foreground process group of the terminal dev, 0 if not known
HANDLE pty_read_event(fdent *e);
#define IS_PTY(e) ((e)->kind == FD_PTM || (e)->kind == FD_PTS)

fdent *bsd_fd(int64_t fd);
int bsd_fd_install(vnode *vn, HANDLE h, const char *mac_path, int flags);   // a new fd, or -1
const char *bsd_mac_abs(const char *p, char *out, size_t n);   // relative -> absolute macOS path
void bsd_win_path(const char *mac, char *out, size_t n);       // absolute macOS path -> Windows path
const char *bsd_real_parent(const char *p, char *out, size_t n);   // p with its folder's system-volume links followed
const char *bsd_root(void);
// One getattrlistbulk entry (attribute list al) into ent: its length, or 0 if it does not fit
uint32_t bsd_attr_entry(const uint32_t *al, const char *name, const d_stat64 *st, uint8_t *ent, uint32_t cap, uint64_t opts);
int bsd_attrs_supported(const uint32_t *al, uint64_t opts);
void bsd_attr_parent(uint64_t ino);   // ATTR_CMN_PARENTID for the entries packed next (0: each its own)

// procs.c: other processes (ps, top)
int procs_sysctl(const int *mib, unsigned n, void *old, size_t *oldlenp, int *r);   // 1: handled
int procs_info(int64_t call, int64_t pid, int64_t flavor, int64_t arg, void *buf, int64_t size, int64_t *val, int *err);   // 1: handled
int procs_members(int32_t pgid, int32_t *pids, int max, int *orphaned);   // the group's processes: how many; orphaned:
                                         // no parent in the session outside the group (no shell would let it go on)
int32_t procs_of(int32_t pid, int session);   // that process's group (or session); 0: not known
void procs_group(int what, uint32_t v);   // this process changed its group, session or terminal (OP_PROC_GROUP)

// shreg.c: the shared region (dyld's shared cache)
int shreg_syscall(uint32_t n, const int64_t *a, int64_t *val, int *err);   // 1: handled
int shreg_enabled(void);

// vfs.c
void vfs_init(void);
int vfs_syscall(uint32_t n, int64_t *a, char *buf, size_t bufn, int64_t *val, int *err);   // 1: handled
const char *vfs_cwd_at(void);
int vfs_folder(const char *mac, char *path, size_t n);         // for chdir: 1 in a mount, 0 not, < 0 -errno; path: where it is
const char *vfs_cwd(void);             // the current directory when it is in a mount, else NULL
void vfs_retain(vnode *vn);
void vfs_release(vnode *vn);
vnode *vfs_adopt(HANDLE sec, const char *mac_path);            // fork: a child's copy of an open file
int vfs_pread(vnode *vn, void *buf, uint64_t len, uint64_t off, uint64_t *got);
const uint8_t *vfs_bytes(vnode *vn, uint64_t *size);           // the whole file, mapped
const uint8_t *vfs_slurp(const char *mac, uint64_t *size);     // a mounted file, whole and mapped; NULL if not one
int vfs_exists(const char *mac);
uint64_t vfs_pos(vnode *vn);
uint64_t vfs_secoff(vnode *vn);       // where the file starts in that section
HANDLE vfs_handle(vnode *vn);          // the section a file's fd hands on (fork, execve)
void vfs_seek(vnode *vn, uint64_t pos);
// /System/Volumes/Data and below: the Data volume, which is the root folder on NTFS (/System/Volumes/Data/Users is
// <root>\Users), never the system volume's empty mount-point folder. CoreServices reaches the Data volume's files
// by this path (fsgetpath of its root), and Finder's home folder with them.
static inline int bsd_data_path(const char *p) {
    static const char pre[] = "/System/Volumes/Data";
    for (size_t i = 0; i < sizeof pre - 1; i++) if (p[i] != pre[i]) return 0;
    return p[sizeof pre - 1] == 0 || p[sizeof pre - 1] == '/';
}
