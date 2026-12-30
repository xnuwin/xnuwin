// Which files another process has open (proc_info's PROC_PIDLISTFDS and PROC_PIDFDINFO, its current directory and its
// mapped files): for lsof. Nobody is asked: each process says in its mailbox (signal.c) where its tables are, and they
// are read out of its memory (ReadProcessMemory), so a process that hangs can be looked at too. A table can change
// while it is read: then an entry is of the moment before or after, and a path freed meanwhile comes out empty.
#include <winsock2.h>
#include <ws2tcpip.h>
#include "xnuwin.h"
#include "bsd.h"

int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);

static void put32(uint8_t *u, uint32_t at, uint32_t v) { memcpy(u + at, &v, 4); }
static void put64(uint8_t *u, uint32_t at, uint64_t v) { memcpy(u + at, &v, 8); }

static int get(HANDLE p, uint64_t at, void *to, size_t n) {
    SIZE_T got = 0;
    return at && ReadProcessMemory(p, (void *)(uintptr_t)at, to, n, &got) && got == n;
}
static void get_str(HANDLE p, uint64_t at, char *to, size_t n) {   // up to its 0, or to the end of what is readable
    size_t k = 0;
    while (at && k + 1 < n) {
        size_t part = 4096 - ((at + k) & 4095);
        if (part > n - 1 - k) part = n - 1 - k;
        SIZE_T got = 0;
        if (!ReadProcessMemory(p, (void *)(uintptr_t)(at + k), to + k, part, &got) || got != part) break;
        if (memchr(to + k, 0, part)) return;
        k += part;
    }
    to[k] = 0;
}

// its current directory as a macOS path ("" when it is outside the root): vfs.c's when in a mounted file system, else Windows's
static void get_cwd(HANDLE p, const proc_tables *t, char *out, size_t n) {
    typedef LONG (NTAPI *query_t)(HANDLE, int, PVOID, ULONG, PULONG);
    query_t query = (query_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    struct { uint64_t status, peb, r[4]; } pb = { 0 };
    uint64_t params = 0;
    struct { uint16_t len, max; uint32_t pad; uint64_t buf; } us;          // UNICODE_STRING
    WCHAR w[1024]; char c[LD_PATH];
    get_str(p, t->vcwd, out, n);
    if (out[0]) return;
    if (!query || query(p, 0 /* ProcessBasicInformation */, &pb, sizeof pb, NULL) < 0) return;
    if (!get(p, pb.peb + 0x20, &params, 8) || !get(p, params + 0x38, &us, sizeof us)) return;   // ProcessParameters, CurrentDirectory
    if (us.len >= sizeof w || !get(p, us.buf, w, us.len)) return;
    int k = WideCharToMultiByte(CP_ACP, 0, w, us.len / 2, c, sizeof c - 1, NULL, NULL);
    if (k <= 0) return;
    while (k && (c[k - 1] == '\\' || c[k - 1] == '/')) k--;
    c[k] = 0;
    const char *root = bsd_root();
    size_t rl = strlen(root);
    while (rl && (root[rl - 1] == '\\' || root[rl - 1] == '/')) rl--;
    if ((size_t)k < rl || _strnicmp(c, root, rl) || (c[rl] && c[rl] != '\\')) return;
    snprintf(out, n, "%s", c[rl] ? c + rl : "/");
    for (char *s = out; *s; s++) if (*s == '\\') *s = '/';
}

// struct vnode_info_path (1176 bytes): vinfo_stat, type, fsid, path. What stat() says of the path; without one it stays 0
#define VIP_SIZE 1176
static void put_stat(uint8_t *u, const d_stat64 *st) {                     // struct vinfo_stat, 136 bytes
    put32(u, 0, (uint32_t)st->st_dev);
    memcpy(u + 4, &st->st_mode, 2); memcpy(u + 6, &st->st_nlink, 2);
    put64(u, 8, st->st_ino); put32(u, 16, st->st_uid); put32(u, 20, st->st_gid);
    memcpy(u + 24, &st->st_atimespec, 64);                                 // access, change of data, of status, birth
    put64(u, 88, (uint64_t)st->st_size); put64(u, 96, (uint64_t)st->st_blocks);
    put32(u, 104, (uint32_t)st->st_blksize); put32(u, 108, st->st_flags); put32(u, 116, (uint32_t)st->st_rdev);
}
static void put_vnode(uint8_t *u, const char *path) {
    d_stat64 st;
    int64_t v = 0; int err = 0;
    snprintf((char *)u + 152, 1024, "%s", path);
    memset(&st, 0, sizeof st);
    if (path[0] != '/') return;
    bsd_syscall(338, (int64_t)(uintptr_t)path, (int64_t)(uintptr_t)&st, 0, 0, 0, 0, &v, &err);
    if (err) return;
    put_stat(u, &st);
    int f = st.st_mode & 0170000;
    put32(u, 136, f == 0100000 ? 1 : f == 0040000 ? 2 : f == 0060000 ? 3 : f == 0020000 ? 4 : f == 0120000 ? 5 : f == 0140000 ? 6 : f == 0010000 ? 7 : 0);
    put32(u, 144, (uint32_t)st.st_dev);                                    // the file system's id
}

static int fdtype(const fdent *e) {    // PROX_FDTYPE_*
    switch (e->kind) {
    case FD_SOCKET: return 2;
    case FD_SHM: return 3;
    case FD_KQUEUE: return 5;
    case FD_PIPE: return e->dir_pos ? 1 : 6;               // a FIFO is a file
    case FD_NECP: return 9;            // NETPOLICY
    default: return 1;                 // VNODE: files, folders, devices, terminals
    }
}
static void vnode_path(HANDLE p, const fdent *e, char *out, size_t n) {
    get_str(p, (uint64_t)(uintptr_t)e->mac_path, out, n);
    if (out[0]) return;
    const char *d = e->kind == FD_CONSOLE ? "/dev/console" : e->kind == FD_NULL ? "/dev/null" : e->kind == FD_ZERO ? "/dev/zero" :
                    e->kind == FD_RANDOM ? "/dev/random" : e->kind == FD_FSEVENTS ? "/dev/fsevents" : "";
    snprintf(out, n, "%s", d);
}

// ---- another process's sockets ----
// Not through Winsock: it keeps a memory of each handle number, so a duplicate closed with CloseHandle leaves a wrong
// one behind for the next, and closesocket() on a duplicate ends the owner's connection. The socket driver (AFD) is
// asked itself: controls that only read, on a duplicate that CloseHandle then closes. Not documented by Microsoft; seen
// on Windows 10 19045. What an answer does not look like stays empty.
#define AFD_GET_NAME    0x1202F        // the local address
#define AFD_GET_REMOTE  0x1203F        // where it connected to (an accepted socket: zeros)
#define AFD_GET_CONTEXT 0x12043        // what Winsock keeps with it: 128 bytes, then the local and the remote address
static ULONG_PTR afd(HANDLE h, ULONG code, void *out, ULONG n) {           // the bytes it gave, 0: none
    typedef struct { ULONG_PTR status, info; } iosb;
    typedef LONG (NTAPI *control_t)(HANDLE, HANDLE, PVOID, PVOID, iosb *, ULONG, PVOID, ULONG, PVOID, ULONG);
    static control_t control;
    if (!control) control = (control_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
    HANDLE ev = control ? CreateEventA(NULL, TRUE, FALSE, NULL) : NULL;
    iosb io = { 0, 0 };
    if (!ev) return 0;
    LONG r = control(h, ev, NULL, NULL, &io, code, NULL, 0, out, n);
    if (r == 0x103) {                  // STATUS_PENDING
        if (WaitForSingleObject(ev, 500)) { CancelIoEx(h, NULL); WaitForSingleObject(ev, INFINITE); }
        r = (LONG)io.status;
    }
    CloseHandle(ev);
    return r >= 0 ? io.info : 0;
}
static void sock_addrs(HANDLE h, int fam, struct sockaddr_storage *me, struct sockaddr_storage *peer) {
    _Alignas(8) uint8_t c[1024] = { 0 };
    memset(me, 0, sizeof *me); memset(peer, 0, sizeof *peer);
    ULONG_PTR n = afd(h, AFD_GET_NAME, c, sizeof c);
    if (n && *(uint16_t *)c == fam) memcpy(me, c, n < sizeof *me ? n : sizeof *me);
    memset(c, 0, sizeof c);
    n = afd(h, AFD_GET_REMOTE, c, sizeof c);
    if (n && *(uint16_t *)c == fam) { memcpy(peer, c, sizeof *peer); return; }
    memset(c, 0, sizeof c);
    n = afd(h, AFD_GET_CONTEXT, c, sizeof c);
    const uint32_t *w = (const uint32_t *)c;                               // state (3: connected), family, ..., [4], [5] the lengths
    if (n <= 128 || w[0] != 3 || w[1] != (uint32_t)fam || w[4] > sizeof *peer || w[5] > sizeof *peer) return;
    uint32_t at = 128 + ((w[4] + 7) & ~7u);
    if (at + w[5] <= n && *(uint16_t *)(c + at) == fam) memcpy(peer, c + at, w[5]);
}
// TCP's state in BSD's numbers (TCPS_*), from Windows's table of connections, found by its two ports (0, 0: closed)
static uint32_t tcp_state(uint32_t lport, uint32_t rport) {
    typedef DWORD (WINAPI *table_t)(PVOID, PDWORD, BOOL, ULONG, int, ULONG);
    // MIB_TCP_STATE 1 to 11: closed, listen, SYN sent, SYN received, established, FIN wait 1, 2, close wait, closing, last ACK, time wait
    static const uint8_t bsd[12] = { 0, 0, 1, 2, 3, 4, 6, 9, 5, 7, 8, 10 };
    static uint32_t *tab[2];
    static ULONGLONG at;
    static SRWLOCK lk = SRWLOCK_INIT;
    uint32_t state = 0;
    if (!lport) return 0;
    AcquireSRWLockExclusive(&lk);
    if (!at || GetTickCount64() - at > 500) {                              // asked once for all sockets of a listing
        HMODULE ip = LoadLibraryA("iphlpapi.dll");
        table_t get_table = ip ? (table_t)(void *)GetProcAddress(ip, "GetExtendedTcpTable") : NULL;
        for (int v6 = 0; v6 < 2; v6++) {
            DWORD n = 64 << 10, r = 1;
            free(tab[v6]); tab[v6] = NULL;
            for (int k = 0; get_table && k < 5 && r; k++) {
                free(tab[v6]);
                if (!(tab[v6] = malloc(n))) break;
                r = get_table(tab[v6], &n, FALSE, v6 ? AF_INET6 : AF_INET, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
                if (r != ERROR_INSUFFICIENT_BUFFER) break;
                n += 16 << 10;
            }
            if (r) { free(tab[v6]); tab[v6] = NULL; }
        }
        at = GetTickCount64();
    }
    for (int v6 = 0; v6 < 2; v6++) {
        // rows: {state, laddr, lport, raddr, rport, pid}; IPv6 {laddr[4], scope, lport, raddr[4], scope, rport, state, pid}
        const uint32_t *t = tab[v6];
        for (uint32_t i = 0; t && i < t[0]; i++) {
            const uint32_t *row = t + 1 + i * (v6 ? 14 : 6);
            uint32_t s = row[v6 ? 12 : 0], rp = s == 2 ? 0 : (uint16_t)row[v6 ? 11 : 4];
            if ((uint16_t)row[v6 ? 5 : 2] == lport && rp == rport && s < 12) state = bsd[s];
        }
    }
    ReleaseSRWLockExclusive(&lk);
    return state;
}

// struct socket_info (768 bytes). The kernel's addresses (soi_so, soi_pcb), buffers and queues are not known: 0
static uint32_t addr_port(const struct sockaddr_storage *a) {              // in network byte order, as macOS keeps it
    return a->ss_family == AF_INET ? ((const struct sockaddr_in *)a)->sin_port : a->ss_family == AF_INET6 ? ((const struct sockaddr_in6 *)a)->sin6_port : 0;
}
static void put_addr(uint8_t *u, const struct sockaddr_storage *a) {       // 16 bytes; an IPv4 address in the last 4
    if (a->ss_family == AF_INET) memcpy(u + 12, &((const struct sockaddr_in *)a)->sin_addr, 4);
    else if (a->ss_family == AF_INET6) memcpy(u, &((const struct sockaddr_in6 *)a)->sin6_addr, 16);
}
static void put_socket(uint8_t *u, const fdent *e, HANDLE h) {
    struct sockaddr_storage me, peer;
    memset(&me, 0, sizeof me); memset(&peer, 0, sizeof peer);
    if (h) sock_addrs(h, e->sfam, &me, &peer);
    put32(u, 4, 0140000 | 0666);                                           // soi_stat's mode: S_IFSOCK
    put32(u, 152, (uint32_t)e->stype);
    put32(u, 160, e->sfam == AF_INET ? 2 : e->sfam == AF_INET6 ? 30 : e->sfam == AF_UNIX ? 1 : 0);
    uint8_t *q = u + 240;                                                  // soi_proto
    if (e->sfam == AF_UNIX) {                                              // un_sockinfo: its own path, the other end's
        uint32_t n = 128;
        put32(u, 232, 3);
        if (((const char *)&me)[2]) sock_addr_out(&me, sizeof me, q + 16, &n);
        n = 128;
        if (((const char *)&peer)[2]) sock_addr_out(&peer, sizeof peer, q + 271, &n);
        return;
    }
    if (e->sfam != AF_INET && e->sfam != AF_INET6) return;
    int tcp = e->stype == SOCK_STREAM;
    put32(u, 156, tcp ? 6 : e->stype == SOCK_DGRAM ? 17 : 0);              // the protocol
    put32(u, 232, tcp ? 2 : 1);                                            // SOCKINFO_TCP (begins with in_sockinfo), _IN
    put32(q, 0, addr_port(&peer)); put32(q, 4, addr_port(&me));
    q[24] = e->sfam == AF_INET ? 1 : 2;                                    // INI_IPV4, INI_IPV6
    put_addr(q + 32, &peer); put_addr(q + 48, &me);
    if (tcp) put32(q, 80, tcp_state(addr_port(&me), addr_port(&peer)));
}

// One fd's struct for a PROC_PIDFD*INFO flavor. Returns its size, or 0 and *err
static uint32_t fd_struct(HANDLE p, const fdent *e, int64_t flavor, uint8_t *u, uint32_t room, int *err) {
    int type = fdtype(e);
    uint32_t need = flavor == 1 ? 176 : flavor == 2 ? 24 + VIP_SIZE : flavor == 3 ? 792 : flavor == 5 ? 1192 : flavor == 6 ? 184 : flavor == 7 ? 168 : 0;
    if (!need || type != (flavor == 1 || flavor == 2 ? 1 : flavor == 3 ? 2 : flavor == 5 ? 3 : flavor == 6 ? 6 : 5)) { *err = D_EBADF; return 0; }
    if (room < need) { *err = D_ENOMEM; return 0; }
    HANDLE h = NULL;
    if ((e->kind == FD_FILE || e->kind == FD_SOCKET) &&
        !DuplicateHandle(p, e->h, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) h = NULL;
    memset(u, 0, need);
    int acc = e->flags & 3;                                                // struct proc_fileinfo, 24 bytes
    put32(u, 0, type == 2 || type == 5 ? 3 : (uint32_t)((acc + 1) | (e->flags & 0xC)));   // FREAD 1, FWRITE 2; O_NONBLOCK, O_APPEND
    put32(u, 4, e->cloexec ? 2 : 0);
    put32(u, 16, (uint32_t)type);
    if (type == 1) {
        LARGE_INTEGER zero = { 0 }, at;
        if (h && SetFilePointerEx(h, zero, &at, FILE_CURRENT)) put64(u, 8, (uint64_t)at.QuadPart);   // (moves nothing)
        uint8_t v[VIP_SIZE] = { 0 };
        char path[1024];
        vnode_path(p, e, path, sizeof path);
        put_vnode(v, path);
        memcpy(u + 24, v, need - 24);
    } else if (type == 2) {
        put_socket(u + 24, e, h);
    } else if (type == 3) {
        put32(u, 28, 0100644); put64(u, 24 + 88, e->dir_pos);              // its size; its name is not kept
    } else if (type == 6) put32(u, 28, 0010600);                           // S_IFIFO
    if (h) CloseHandle(h);
    return need;
}

// proc_info(2, pid, 1, 9, 14 or 22) and proc_info(3, pid, flavor, fd). 1: answered (or *err)
int fdinfo(int64_t call, int64_t pid, int64_t flavor, int64_t arg, void *buf, int64_t size, int64_t *val, int *err) {
    if (!(call == 3 || (call == 2 && (flavor == 1 || flavor == 9 || flavor == 14 || flavor == 22)))) return 0;
    if (call == 2 && flavor == 14) {   // PROC_PIDLISTFILEPORTS: none known here (they are Mach ports, in xnuwin-server)
        *val = buf ? 0 : 20 * 8;
        return 1;
    }
    proc_tables t;
    DWORD winpid = sig_box_tables((int32_t)pid, &t);
    HANDLE p = winpid ? OpenProcess(PROCESS_VM_READ | PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION, FALSE, winpid) : NULL;
    if (!p) { *err = 3; return 1; }    // ESRCH
    uint32_t room = size > 0 ? (uint32_t)size : 0;
    if (call == 3) {
        fdent e;
        if (arg < 0 || arg >= MAX_FDS || !get(p, t.fds + (uint64_t)arg * sizeof e, &e, sizeof e) || e.kind == FD_FREE) *err = D_EBADF;
        else if (!buf) *err = 14;      // EFAULT
        else *val = fd_struct(p, &e, flavor, buf, room, err);
    } else if (flavor == 1) {          // PROC_PIDLISTFDS: {fd, type}
        fdent *f = malloc(sizeof *f * MAX_FDS);
        uint32_t n = 0;
        if (!get(p, t.fds, f, sizeof *f * MAX_FDS)) *err = D_EPERM;
        else for (int i = 0; i < MAX_FDS; i++) {
            if (f[i].kind == FD_FREE) continue;
            if (buf) {
                if ((n + 1) * 8 > room) break;
                put32(buf, n * 8, (uint32_t)i); put32(buf, n * 8 + 4, (uint32_t)fdtype(&f[i]));
            }
            n++;
        }
        free(f);
        if (!*err) *val = (buf ? n : n + 20) * 8;                          // no buffer: how much to bring, as XNU
    } else if (flavor == 9) {          // PROC_PIDVNODEPATHINFO: the current directory, the root directory (none set)
        char path[1024];
        if (!buf || room < 2 * VIP_SIZE) *err = D_ENOMEM;
        else {
            get_cwd(p, &t, path, sizeof path);
            memset(buf, 0, 2 * VIP_SIZE);
            put_vnode(buf, path);
            *val = 2 * VIP_SIZE;
        }
    } else {                           // PROC_PIDREGIONPATHINFO2: the first mapped file at or after arg
        fmap *m = NULL, *hit = NULL;
        int n = 0;
        char path[1024];
        if (!buf || room < 96 + VIP_SIZE) *err = D_ENOMEM;
        else if (!get(p, t.nfmaps, &n, sizeof n) || n < 0 || n > MAX_FMAPS || !(m = malloc(sizeof *m * (size_t)(n + 1))) ||
                 !get(p, t.fmaps, m, sizeof *m * (size_t)n)) *err = D_EPERM;
        else {
            for (int i = 0; i < n; i++) if (m[i].base + m[i].size > (uint64_t)arg && (!hit || m[i].base < hit->base)) hit = &m[i];
            if (!hit) *err = D_EINVAL;                                     // no more
            else {
                uint8_t *u = buf;
                memset(u, 0, 96 + VIP_SIZE);
                put64(u, 16, hit->off); put64(u, 80, hit->base); put64(u, 88, hit->size);
                get_str(p, (uint64_t)(uintptr_t)hit->path, path, sizeof path);
                put_vnode(u + 96, path);
                *val = 96 + VIP_SIZE;
            }
        }
        free(m);
    }
    CloseHandle(p);
    return 1;
}
// pbi_nfiles: the size of its fd table, up to the last one open (lsof makes room for that many)
uint32_t fdinfo_count(uint32_t pid) {
    proc_tables t;
    uint32_t n = 0;
    DWORD winpid = sig_box_tables((int32_t)pid, &t);
    HANDLE p = winpid ? OpenProcess(PROCESS_VM_READ, FALSE, winpid) : NULL;
    fdent *f = malloc(sizeof *f * MAX_FDS);
    if (p && get(p, t.fds, f, sizeof *f * MAX_FDS)) for (uint32_t i = 0; i < MAX_FDS; i++) if (f[i].kind != FD_FREE) n = i + 1;
    free(f);
    if (p) CloseHandle(p);
    return n;
}
