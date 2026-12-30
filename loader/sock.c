// Sockets: BSD's socket calls on Windows' own (Winsock). No network stack here: an fd of kind FD_SOCKET holds a
// Winsock socket, and each call becomes the matching Winsock call. Winsock came from BSD sockets, so most of it
// lines up already: SOL_SOCKET and the SO_* numbers, IPPROTO_*, shutdown's how, and the errors (WSAExxx is BSD's
// errno + 10000, EWOULDBLOCK 35 to EHOSTUNREACH 65). What differs, and is translated:
//   - addresses: BSD's start with a length byte and a one-byte family (AF_INET6 is 30), Windows' with a two-byte
//     family (AF_INET6 23). A Unix-domain socket's path is a macOS path, bound and reached at its Windows path in
//     the root (Windows has stream Unix sockets of its own)
//   - flags of send/recv (MSG_WAITALL, MSG_DONTWAIT, MSG_NOSIGNAL), SO_NOSIGPIPE, the timeouts (a timeval here,
//     milliseconds there), SO_LINGER's struct, TCP keep-alive's option numbers
//   - socketpair, which Windows doesn't have: a connected pair over the loopback
// Every Winsock socket is non-blocking; a call on a blocking fd waits for it here, in short polls that a signal
// interrupts (EINTR), as XNU's would be.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stddef.h>
#include "bsd.h"
#include "mem.h"

#define D_EAGAIN 35
#define D_EINPROGRESS 36
#define D_EAFNOSUPPORT 47
#define D_EPIPE 32
#define D_ENOPROTOOPT 42
#define D_EOPNOTSUPP 102
#define D_ETIMEDOUT 60
#define O_NONBLOCK 0x4

#define MAC_AF_UNIX 1
#define MAC_AF_INET 2
#define MAC_AF_INET6 30

#define MAC_MSG_OOB 0x1
#define MAC_MSG_PEEK 0x2
#define MAC_MSG_DONTROUTE 0x4
#define MAC_MSG_WAITALL 0x40
#define MAC_MSG_DONTWAIT 0x80
#define MAC_MSG_NOSIGNAL 0x80000

typedef struct { ADDRESS_FAMILY sun_family; char sun_path[108]; } win_sockaddr_un;   // afunix.h

static INIT_ONCE wsa_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK wsa_start(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    WSADATA d;
    return WSAStartup(MAKEWORD(2, 2), &d) == 0;
}
static void wsa_init(void) { InitOnceExecuteOnce(&wsa_once, wsa_start, NULL, NULL); }
void sock_init(void) { wsa_init(); }                       // an fd that came from another process (fork, execve)

static int wsa_errno(int w) {
    if (w >= 10004 && w <= 10071) return w - 10000;        // WSAEINTR .. WSAEREMOTE: BSD's numbers
    switch (w) {
    case WSAEDISCON: return D_EPIPE;
    case WSA_NOT_ENOUGH_MEMORY: return D_ENOMEM;
    case WSANOTINITIALISED: return D_ENOSYS;
    default: return 5;                                     // EIO
    }
}
static int last_errno(void) { return wsa_errno(WSAGetLastError()); }

static SOCKET sk(fdent *e) { return (SOCKET)e->h; }

// ---- addresses -------------------------------------------------------------------------------
// A macOS address into a Windows one; 0 and *err on failure
static int addr_in(const uint8_t *m, uint32_t mlen, struct sockaddr_storage *w, int *wlen, int *err) {
    memset(w, 0, sizeof *w);
    if (!m || mlen < 2) { *err = D_EINVAL; return 0; }
    switch (m[1]) {
    case 0:                                                // AF_UNSPEC: a datagram socket's connect undone
        *wlen = sizeof(struct sockaddr_in);
        return 1;
    case MAC_AF_INET:
        if (mlen < 16) { *err = D_EINVAL; return 0; }
        memcpy((uint8_t *)w + 2, m + 2, 14);
        w->ss_family = AF_INET; *wlen = sizeof(struct sockaddr_in);
        return 1;
    case MAC_AF_INET6:
        if (mlen < 28) { *err = D_EINVAL; return 0; }
        memcpy((uint8_t *)w + 2, m + 2, 26);
        w->ss_family = AF_INET6; *wlen = sizeof(struct sockaddr_in6);
        return 1;
    case MAC_AF_UNIX: {
        char mp[LD_PATH], ab[LD_PATH], rp[LD_PATH], wp[LD_PATH];
        size_t n = mlen - 2 < sizeof mp - 1 ? mlen - 2 : sizeof mp - 1;
        memcpy(mp, m + 2, n); mp[n] = 0;
        // its folder with the system volume's links followed: /var/run/x is <root>\private\var\run\x
        bsd_win_path(bsd_real_parent(bsd_mac_abs(mp, ab, sizeof ab), rp, sizeof rp), wp, sizeof wp);
        win_sockaddr_un *u = (win_sockaddr_un *)w;
        if (strlen(wp) >= sizeof u->sun_path) { *err = D_ENAMETOOLONG; return 0; }
        u->sun_family = AF_UNIX;
        strcpy(u->sun_path, wp);
        *wlen = (int)(offsetof(win_sockaddr_un, sun_path) + strlen(wp) + 1);
        return 1;
    }
    }
    *err = D_EAFNOSUPPORT;
    return 0;
}

// A Windows address out to a macOS one (as much as fits in *mlen; *mlen becomes its length)
void sock_addr_out(const struct sockaddr_storage *w, int wlen, uint8_t *m, uint32_t *mlen) {
    if (!m || !mlen) return;
    uint8_t buf[128]; uint32_t n = 0;
    memset(buf, 0, sizeof buf);
    if (w->ss_family == AF_INET) { memcpy(buf + 2, (const uint8_t *)w + 2, 14); n = 16; buf[1] = MAC_AF_INET; }
    else if (w->ss_family == AF_INET6) { memcpy(buf + 2, (const uint8_t *)w + 2, 26); n = 28; buf[1] = MAC_AF_INET6; }
    else if (w->ss_family == AF_UNIX) {                    // the Windows path back to the macOS one, under the root
        const win_sockaddr_un *u = (const win_sockaddr_un *)w;
        char p[110]; size_t pl = 0;
        if (wlen > (int)offsetof(win_sockaddr_un, sun_path)) {
            pl = strnlen(u->sun_path, sizeof u->sun_path);
            memcpy(p, u->sun_path, pl);
        }
        p[pl] = 0;
        const char *r = bsd_root(); size_t rl = strlen(r);
        const char *s = p;
        if (pl >= rl && !_strnicmp(p, r, rl)) s = p + rl;
        char *d = (char *)buf + 2; size_t k = 0;
        for (; *s && k < 103; s++) d[k++] = *s == '\\' ? '/' : *s;
        d[k] = 0;
        n = (uint32_t)(2 + k + 1); buf[1] = MAC_AF_UNIX;
    } else { n = 2; buf[1] = 0; }
    buf[0] = (uint8_t)n;
    uint32_t c = n < *mlen ? n : *mlen;
    memcpy(m, buf, c);
    *mlen = c;
}

// ---- waiting -----------------------------------------------------------------------------------
// What the socket is ready for now: 1 readable (or at its end), 2 writable, 4 an error (a failed connect)
int sock_ready(fdent *e) {
    wsa_init();
    WSAPOLLFD p = { sk(e), POLLRDNORM | POLLWRNORM, 0 };
    if (WSAPoll(&p, 1, 0) <= 0) return 0;
    int r = 0;
    if (p.revents & (POLLRDNORM | POLLHUP)) r |= 1;
    if (p.revents & POLLWRNORM) r |= 2;
    if (p.revents & (POLLERR | POLLNVAL)) r |= 4 | 1 | 2;  // as BSD: a failed socket reads and writes (and fails)
    return r;
}

// The nap of select, poll and kevent between two looks: at most ms, and over at once when one of these sockets gets ready
// (they weren't at the last look), a pty's event comes, or a signal (-2). Without it each piece of a transfer waited out the nap.
// (A socket can end it with what nobody asked for, a hang-up: then the next nap is a plain one, or this would spin.)
void nap_add(nap *s, fdent *e, int want) {
    if (s->n < 128) { s->s[s->n] = sk(e); s->want[s->n++] = (short)((want & 1 ? POLLRDNORM : 0) | (want & 2 ? POLLWRNORM : 0)); }
}
int nap_take(nap *s, int nev, const HANDLE *evs, DWORD ms) {
    WSAPOLLFD p[128];
    int n = s->n;
    s->n = 0;
    if (!n || nev || s->early || !ms) { s->early = 0; return sig_wait(blk(), nev, evs, ms); }
    for (int i = 0; i < n; i++) p[i] = (WSAPOLLFD){ s->s[i], s->want[i], 0 };
    int r = WSAPoll(p, (ULONG)n, (INT)ms);
    if (r < 0) return sig_wait(blk(), 0, NULL, ms);
    s->early = r > 0;
    return sig_wait(blk(), 0, NULL, 0);
}

uintptr_t waker_new(void) {
    wsa_init();
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }; int al = sizeof a; u_long nb = 1;
    SOCKET w = WSASocketW(AF_INET, SOCK_DGRAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);   // (not overlapped, a send waits for the poll)
    if (w != INVALID_SOCKET && (bind(w, (struct sockaddr *)&a, al) || getsockname(w, (struct sockaddr *)&a, &al) ||
                                connect(w, (struct sockaddr *)&a, al) || ioctlsocket(w, FIONBIO, &nb))) { closesocket(w); w = INVALID_SOCKET; }
    return (uintptr_t)w;
}
void waker_send(uintptr_t w) { if (w != ~(uintptr_t)0) send((SOCKET)w, "", 1, 0); }
void waker_drain(uintptr_t w) { char c[16]; if (w != ~(uintptr_t)0) while (recv((SOCKET)w, c, sizeof c, 0) > 0) {} }
void waker_free(uintptr_t w) { if (w != ~(uintptr_t)0) closesocket((SOCKET)w); }
void nap_add_waker(nap *s, uintptr_t w) { if (w != ~(uintptr_t)0 && s->n < 128) { s->s[s->n] = w; s->want[s->n++] = POLLRDNORM; } }

// The same for the workqueue's poller (its lock not held); a new knote wakes it.
static SOCKET waker = INVALID_SOCKET; static DWORD waker_of;   // the process that made it: a fork child makes its own
void nap_poller(nap *s, DWORD ms) {
    WSAPOLLFD p[129];
    int n = s->n;
    s->n = 0;
    if (waker_of != GetCurrentProcessId()) {
        waker = (SOCKET)waker_new(); waker_of = GetCurrentProcessId();
    }
    if (s->early || waker == INVALID_SOCKET) { s->early = 0; Sleep(ms); return; }
    for (int i = 0; i < n; i++) p[i] = (WSAPOLLFD){ s->s[i], s->want[i], 0 };
    p[n] = (WSAPOLLFD){ waker, POLLRDNORM, 0 };
    int r = WSAPoll(p, (ULONG)n + 1, (INT)ms);
    if (r < 0) { Sleep(ms); return; }
    if (p[n].revents) { waker_drain(waker); r--; }
    s->early = r > 0;
}
void nap_wake(void) { if (waker_of == GetCurrentProcessId() && waker != INVALID_SOCKET) send(waker, "", 1, 0); }

// Waits until the socket is readable (want 1) or writable (2), or fails: 0, or EINTR / ETIMEDOUT / EAGAIN
static int sock_wait(fdent *e, int want, uint32_t timeout_ms) {
    ULONGLONG start = GetTickCount64();
    for (;;) {
        WSAPOLLFD p = { sk(e), want == 1 ? POLLRDNORM : POLLWRNORM, 0 };
        int r = WSAPoll(&p, 1, 10);
        if (r > 0) return 0;                               // ready, at its end, or failed: the call says which
        if (r < 0) return last_errno();
        if (sig_wait(blk(), 0, NULL, 0) == -2) return D_EINTR;
        if (timeout_ms && GetTickCount64() - start >= timeout_ms) return D_EAGAIN;   // SO_RCVTIMEO: EWOULDBLOCK, as XNU
    }
}

// ---- the calls ---------------------------------------------------------------------------------
static int nonblocking(fdent *e, int mflags) { return (e->flags & O_NONBLOCK) || (mflags & MAC_MSG_DONTWAIT); }
static int win_msg_flags(int m) { return m & (MAC_MSG_OOB | MAC_MSG_PEEK | MAC_MSG_DONTROUTE); }

static void sigpipe(fdent *e, int mflags) {
    if (!e->nosigpipe && !(mflags & MAC_MSG_NOSIGNAL)) sig_raise(D_SIGPIPE);
}

#define FDS_TAKEN 0x40000000                               // (ours) recvmsg took the passed fds already
static int take_fds(fdent *e, int mflags, uint8_t *ctl, uint32_t *ctllen, int32_t *msgflags, int *err);

// recv/recvfrom/read/readv/recvmsg: bufs, then the sender's address (datagrams)
static int64_t sock_recv(fdent *e, WSABUF *b, DWORD nb, int mflags, uint8_t *from, uint32_t *fromlen, int *err) {
    uint64_t want = 0;
    for (DWORD i = 0; i < nb; i++) { want += b[i].len; mem_prepare((uint64_t)b[i].buf, b[i].len, 1); }   // Windows writes it (mem.c)
    uint64_t total = 0;
    if (from && e->stype == SOCK_STREAM) { *fromlen = 0; from = NULL; }   // a stream's data has no sender address
    // fds passed ahead of these bytes and nowhere to put them (read, recv): closed, as XNU discards them
    if (e->sfam == AF_UNIX && !(mflags & (MAC_MSG_PEEK | FDS_TAKEN)) && take_fds(e, mflags, NULL, NULL, NULL, err) < 0) return -1;
    for (;;) {
        DWORD got = 0, fl = (DWORD)win_msg_flags(mflags);
        struct sockaddr_storage ss; INT sl = sizeof ss;
        int r = from ? WSARecvFrom(sk(e), b, nb, &got, &fl, (struct sockaddr *)&ss, &sl, NULL, NULL)
                     : WSARecv(sk(e), b, nb, &got, &fl, NULL, NULL);
        if (r == 0) {
            if (from) sock_addr_out(&ss, sl, from, fromlen);
            total += got;
            // MSG_WAITALL on a stream: until it is full, or the other end is done
            if (!(mflags & MAC_MSG_WAITALL) || !got || total >= want || e->stype != SOCK_STREAM) return (int64_t)total;
            while (got && nb) {                            // the part not filled yet
                if (got >= b[0].len) { got -= b[0].len; b++; nb--; }
                else { b[0].buf += got; b[0].len -= got; got = 0; }
            }
            continue;
        }
        int w = WSAGetLastError();
        if (w == WSAEMSGSIZE) { if (from) sock_addr_out(&ss, sl, from, fromlen); return (int64_t)(total + want); }   // datagram cut: as BSD
        if (w == WSAESHUTDOWN || w == WSAEDISCON) return (int64_t)total;
        if (w != WSAEWOULDBLOCK) { if (total) return (int64_t)total; *err = wsa_errno(w); return -1; }
        if (total && !(mflags & MAC_MSG_WAITALL)) return (int64_t)total;
        if (nonblocking(e, mflags)) { if (total) return (int64_t)total; *err = D_EAGAIN; return -1; }
        int we = sock_wait(e, 1, e->rcvto);
        if (we) { if (total) return (int64_t)total; *err = we; return -1; }
    }
}

static int64_t sock_send(fdent *e, WSABUF *b, DWORD nb, int mflags, const uint8_t *to, uint32_t tolen, int *err) {
    struct sockaddr_storage ss; int sl = 0;
    if (to && tolen && !addr_in(to, tolen, &ss, &sl, err)) return -1;
    for (DWORD i = 0; i < nb; i++) mem_prepare((uint64_t)b[i].buf, b[i].len, 0);   // Windows reads it: untouched lazy pages fail
    for (;;) {
        DWORD put = 0;
        int r = sl ? WSASendTo(sk(e), b, nb, &put, (DWORD)win_msg_flags(mflags), (struct sockaddr *)&ss, sl, NULL, NULL)
                   : WSASend(sk(e), b, nb, &put, (DWORD)win_msg_flags(mflags), NULL, NULL);
        if (r == 0) return put;
        int w = WSAGetLastError();
        if (verbose) LOG("send on socket: WSA %d\n", w);
        if (w == WSAESHUTDOWN || w == WSAECONNRESET || w == WSAECONNABORTED || (w == WSAENOTCONN && e->stype == SOCK_STREAM && e->connected)) {
            *err = D_EPIPE; sigpipe(e, mflags); return -1;      // the other end is gone: EPIPE and SIGPIPE, as XNU
        }
        if (w != WSAEWOULDBLOCK) { *err = wsa_errno(w); return -1; }
        if (nonblocking(e, mflags)) { *err = D_EAGAIN; return -1; }
        int we = sock_wait(e, 2, e->sndto);
        if (we) { *err = we; return -1; }
    }
}

int64_t sock_read(fdent *e, void *buf, size_t n, int *err) {
    WSABUF b = { (ULONG)(n > 0x7fffffff ? 0x7fffffff : n), buf };
    return sock_recv(e, &b, 1, 0, NULL, NULL, err);
}
int64_t sock_write(fdent *e, const void *buf, size_t n, int *err) {
    WSABUF b = { (ULONG)(n > 0x7fffffff ? 0x7fffffff : n), (char *)buf };
    return sock_send(e, &b, 1, 0, NULL, 0, err);
}

void sock_close(fdent *e) {
    if (closesocket(sk(e)) != 0) CloseHandle(e->h);       // a handle Winsock doesn't know here: a plain one
    e->h = NULL;
}

int sock_nread(fdent *e) {
    u_long n = 0;
    ioctlsocket(sk(e), FIONREAD, &n);
    return (int)n;
}

// EVFILT_SOCK (workq.c): the socket's state as XNU's filt_sockev_common reports it. -1: not a socket
#define NOTE_READCLOSED_ 0x2
#define NOTE_RESUME_ 0x80
#define NOTE_CONNECTED_ 0x800
#define NOTE_DISCONNECTED_ 0x1000
int sock_ev(int64_t fd, uint32_t *notes, int64_t *data, int *eof) {
    fdent *e = bsd_fd(fd);
    if (!e || e->kind != FD_SOCKET) return -1;
    uint32_t n = NOTE_RESUME_;                             // never suspended here
    int so = 0, sol = sizeof so;
    getsockopt(sk(e), SOL_SOCKET, SO_ERROR, (char *)&so, &sol);
    struct sockaddr_storage ss; int sl = sizeof ss;
    // connected: writable and with a peer (Windows answers getpeername while a connect is still under way)
    int rd = sock_ready(e);
    int peer = (rd & 2) && !(rd & 4) && getpeername(sk(e), (struct sockaddr *)&ss, &sl) == 0;
    if (peer) n |= NOTE_CONNECTED_;
    else if (so || (e->connected && WSAGetLastError() == WSAENOTCONN && (sock_ready(e) & 4))) n |= NOTE_DISCONNECTED_;
    if (peer) { char c; if (recv(sk(e), &c, 1, MSG_PEEK) == 0) n |= NOTE_READCLOSED_; }
    *notes = n;
    *eof = so != 0;
    *data = so ? wsa_errno(so) : peer ? 1 : (n & NOTE_DISCONNECTED_) ? 2 : 0;   // SOCKEV_CONNECTED 1, _DISCONNECTED 2
    return 0;
}

int sock_read_state(fdent *e, int64_t *data, int *eof) {
    int r = sock_ready(e);
    if (!(r & 1)) return 0;
    if (r & 4) { *eof = 1; return 1; }
    char c;
    int n = recv(sk(e), &c, 1, MSG_PEEK);
    if (n == 0) { *eof = 1; return 1; }                    // the other end is done
    if (n < 0) {
        int w = WSAGetLastError();
        if (w == WSAEWOULDBLOCK) return 0;
        if (w == WSAENOTCONN || w == WSAEINVAL) { *data = 1; return 1; }   // listening: a connection waits
        *eof = 1; return 1;
    }
    *data = sock_nread(e);
    if (!*data) *data = 1;
    return 1;
}

// A new fd for socket s (already non-blocking)
static int install(SOCKET s, int family, int type, int flags, int *err) {
    int fd = bsd_fd_new(FD_SOCKET, (HANDLE)s, flags);
    if (fd < 0) { closesocket(s); *err = D_EMFILE; return -1; }
    fdent *e = bsd_fd(fd);
    e->sfam = family; e->stype = type;
    return fd;
}

static SOCKET new_socket(int af, int type, int proto, int *err) {
    SOCKET s = WSASocketW(af, type, proto, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) { *err = last_errno(); return INVALID_SOCKET; }
    u_long one = 1;
    ioctlsocket(s, FIONBIO, &one);
    return s;
}

// socketpair: Windows has none; a connected pair over the loopback (TCP for streams, UDP for datagrams)
static int pair(int type, int32_t *sv, int *err) {
    int dgram = type == SOCK_DGRAM;
    SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET, l = INVALID_SOCKET;
    struct sockaddr_in sa = { 0 }, sb = { 0 }; int len = sizeof sa;
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sb = sa;
    if (dgram) {
        if ((a = new_socket(AF_INET, SOCK_DGRAM, 0, err)) == INVALID_SOCKET) goto fail;
        if ((b = new_socket(AF_INET, SOCK_DGRAM, 0, err)) == INVALID_SOCKET) goto fail;
        if (bind(a, (struct sockaddr *)&sa, sizeof sa) || bind(b, (struct sockaddr *)&sb, sizeof sb)) goto wfail;
        len = sizeof sa; getsockname(a, (struct sockaddr *)&sa, &len);
        len = sizeof sb; getsockname(b, (struct sockaddr *)&sb, &len);
        if (connect(a, (struct sockaddr *)&sb, sizeof sb) || connect(b, (struct sockaddr *)&sa, sizeof sa)) goto wfail;
    } else {
        if ((l = new_socket(AF_INET, SOCK_STREAM, 0, err)) == INVALID_SOCKET) goto fail;
        if (bind(l, (struct sockaddr *)&sa, sizeof sa) || listen(l, 1)) goto wfail;
        len = sizeof sa; getsockname(l, (struct sockaddr *)&sa, &len);
        if ((a = new_socket(AF_INET, SOCK_STREAM, 0, err)) == INVALID_SOCKET) goto fail;
        if (connect(a, (struct sockaddr *)&sa, sizeof sa) && WSAGetLastError() != WSAEWOULDBLOCK) goto wfail;
        WSAPOLLFD p = { l, POLLRDNORM, 0 };
        if (WSAPoll(&p, 1, 5000) <= 0) { WSASetLastError(WSAETIMEDOUT); goto wfail; }
        if ((b = accept(l, NULL, NULL)) == INVALID_SOCKET) goto wfail;
        u_long one = 1; ioctlsocket(b, FIONBIO, &one);
        BOOL nd = TRUE;                                    // small writes go at once, as a local socket's do
        setsockopt(a, IPPROTO_TCP, TCP_NODELAY, (const char *)&nd, sizeof nd);
        setsockopt(b, IPPROTO_TCP, TCP_NODELAY, (const char *)&nd, sizeof nd);
        WSAPOLLFD q = { a, POLLWRNORM, 0 };
        WSAPoll(&q, 1, 5000);                              // its connect done
        closesocket(l);
    }
    int fa = install(a, AF_UNIX, type, 0, err);
    if (fa < 0) { closesocket(b); return -1; }
    int fb = install(b, AF_UNIX, type, 0, err);
    if (fb < 0) { bsd_fd_free(fa); return -1; }
    bsd_fd(fa)->connected = bsd_fd(fb)->connected = 1;
    sv[0] = fa; sv[1] = fb;
    return 0;
wfail:
    *err = last_errno();
fail:
    if (a != INVALID_SOCKET) closesocket(a);
    if (b != INVALID_SOCKET) closesocket(b);
    if (l != INVALID_SOCKET) closesocket(l);
    return -1;
}

// ---- options -----------------------------------------------------------------------------------
#define MAC_SOL_SOCKET 0xffff
#define MAC_SO_REUSEADDR 0x4
#define MAC_SO_LINGER 0x80
#define MAC_SO_REUSEPORT 0x200
#define MAC_SO_SNDTIMEO 0x1005
#define MAC_SO_RCVTIMEO 0x1006
#define MAC_SO_ERROR 0x1007
#define MAC_SO_TYPE 0x1008
#define MAC_SO_NREAD 0x1020
#define MAC_SO_NOSIGPIPE 0x1022
#define MAC_SO_NWRITE 0x1024
#define MAC_SO_LINGER_SEC 0x1080
#define MAC_TCP_KEEPALIVE 0x10
#define MAC_TCP_KEEPINTVL 0x101
#define MAC_TCP_KEEPCNT 0x102

static uint32_t tv_ms(const void *v) {                    // struct timeval {i64 sec; i32 usec}
    const int64_t *t = v;
    return (uint32_t)(t[0] * 1000 + *(const int32_t *)(t + 1) / 1000);
}
static void ms_tv(uint32_t ms, void *v) {
    memset(v, 0, 16);
    ((int64_t *)v)[0] = ms / 1000; *(int32_t *)((int64_t *)v + 1) = (int32_t)(ms % 1000) * 1000;
}

static int set_opt(fdent *e, int level, int name, const void *v, uint32_t len, int *err) {
    if (level == MAC_SOL_SOCKET) switch (name) {
    case MAC_SO_RCVTIMEO: if (len >= 12) e->rcvto = tv_ms(v); return 0;
    case MAC_SO_SNDTIMEO: if (len >= 12) e->sndto = tv_ms(v); return 0;
    case MAC_SO_NOSIGPIPE: e->nosigpipe = len >= 4 && *(const int32_t *)v != 0; return 0;
    // SO_REUSEADDR: on Windows it lets another socket take a port in use; what BSD programs want of it (binding
    // again past TIME_WAIT) Windows does anyway
    case MAC_SO_REUSEADDR: case MAC_SO_REUSEPORT: return 0;
    case MAC_SO_LINGER: case MAC_SO_LINGER_SEC: {
        if (len < 8) { *err = D_EINVAL; return -1; }
        struct linger l = { (u_short)(((const int32_t *)v)[0] != 0), (u_short)((const int32_t *)v)[1] };
        if (setsockopt(sk(e), SOL_SOCKET, SO_LINGER, (const char *)&l, sizeof l)) { *err = last_errno(); return -1; }
        return 0;
    }
    }
    // IP_BOUND_IF (25) / IPV6_BOUND_IF (125): Network.framework scopes a socket to the interface NECP chose (en0, which
    // is Windows' routing here): accepted. (25 is IP_RECVDSTADDR to Winsock.)
    if ((level == IPPROTO_IP && name == 25) || (level == IPPROTO_IPV6 && name == 125)) return 0;
    if (level == IPPROTO_TCP) switch (name) {
    case MAC_TCP_KEEPALIVE: name = 3; break;               // TCP_KEEPALIVE (Windows: TCP_KEEPIDLE), seconds
    case MAC_TCP_KEEPINTVL: name = 17; break;
    case MAC_TCP_KEEPCNT: name = 16; break;
    }
    if (setsockopt(sk(e), level, name, v, (int)len) == 0) return 0;
    int w = WSAGetLastError();
    if (w == WSAENOPROTOOPT || w == WSAEINVAL) {           // a Darwin-only option (traffic class, delegation...)
        VLOG("setsockopt(level 0x%x, 0x%x): not on Windows, accepted\n", level, name);
        return 0;
    }
    *err = wsa_errno(w);
    return -1;
}

static int get_opt(fdent *e, int level, int name, void *v, uint32_t *len, int *err) {
    if (!v || !len) { *err = D_EFAULT; return -1; }
    int32_t iv = 0;
    if (level == MAC_SOL_SOCKET) switch (name) {
    case MAC_SO_RCVTIMEO: case MAC_SO_SNDTIMEO:
        if (*len < 16) { *err = D_EINVAL; return -1; }
        ms_tv(name == MAC_SO_RCVTIMEO ? e->rcvto : e->sndto, v); *len = 16; return 0;
    case MAC_SO_NOSIGPIPE: iv = e->nosigpipe; goto out;
    case MAC_SO_NREAD: iv = sock_nread(e); goto out;
    case MAC_SO_NWRITE: iv = 0; goto out;
    case MAC_SO_REUSEADDR: case MAC_SO_REUSEPORT: iv = 0; goto out;
    case MAC_SO_ERROR: {
        int w = 0, wl = sizeof w;
        getsockopt(sk(e), SOL_SOCKET, SO_ERROR, (char *)&w, &wl);
        iv = w ? wsa_errno(w) : 0; goto out;
    }
    case MAC_SO_TYPE: {
        int t = 0, tl = sizeof t;
        getsockopt(sk(e), SOL_SOCKET, SO_TYPE, (char *)&t, &tl);
        iv = t; goto out;
    }
    case MAC_SO_LINGER: case MAC_SO_LINGER_SEC: {
        struct linger l = { 0 }; int ll = sizeof l;
        getsockopt(sk(e), SOL_SOCKET, SO_LINGER, (char *)&l, &ll);
        if (*len < 8) { *err = D_EINVAL; return -1; }
        ((int32_t *)v)[0] = l.l_onoff; ((int32_t *)v)[1] = l.l_linger; *len = 8; return 0;
    }
    }
    if (level == IPPROTO_TCP && name == 0x106) {           // TCP_CONNECTION_INFO: struct tcp_connection_info, its state
        struct sockaddr_storage ss; int sl = sizeof ss;
        uint32_t n = *len < 256 ? *len : 256;
        memset(v, 0, n);
        int rd = sock_ready(e);                            // (getpeername alone answers during a connect too)
        if (n) ((uint8_t *)v)[0] = (rd & 2) && !(rd & 4) && getpeername(sk(e), (struct sockaddr *)&ss, &sl) == 0 ? 4 : 2;   // ESTABLISHED; SYN_SENT
        if (n >= 16) ((uint32_t *)v)[4] = 1460;            // tcpi_maxseg
        *len = n;
        return 0;
    }
    if (level == IPPROTO_TCP) switch (name) {
    case MAC_TCP_KEEPALIVE: name = 3; break;
    case MAC_TCP_KEEPINTVL: name = 17; break;
    case MAC_TCP_KEEPCNT: name = 16; break;
    }
    char buf[64]; int bl = sizeof buf;
    memset(buf, 0, sizeof buf);
    if (getsockopt(sk(e), level, name, buf, &bl)) {
        int w = WSAGetLastError();
        if (w == WSAENOPROTOOPT || w == WSAEINVAL) { VLOG("getsockopt(level 0x%x, 0x%x): not on Windows, 0\n", level, name); iv = 0; goto out; }
        *err = wsa_errno(w); return -1;
    }
    if ((uint32_t)bl > *len) bl = (int)*len;
    if (bl == 1 && *len >= 4) { iv = (uint8_t)buf[0]; goto out; }   // Windows' BOOLEAN-sized answers: an int here
    memcpy(v, buf, (size_t)bl); *len = (uint32_t)bl;
    return 0;
out:
    if (*len < 4) { *err = D_EINVAL; return -1; }
    *(int32_t *)v = iv; *len = 4;
    return 0;
}

// ---- msghdr ------------------------------------------------------------------------------------
// struct msghdr (64-bit): name@0, namelen@8, iov@16, iovlen@24, control@32, controllen@40, flags@44
#define IOV_MAX_HERE 64
static int iov_bufs(const uint8_t *m, WSABUF *b, DWORD *nb, int *err) {
    const uint64_t *iov = *(const uint64_t *const *)(m + 16);
    int32_t n = *(const int32_t *)(m + 24);
    if (n < 0 || n > IOV_MAX_HERE) { *err = D_EINVAL; return 0; }
    for (int32_t i = 0; i < n; i++) { b[i].buf = (char *)iov[2 * i]; b[i].len = (ULONG)iov[2 * i + 1]; }
    *nb = (DWORD)n;
    return 1;
}

// ---- passing fds (SCM_RIGHTS) over a Unix-domain socket ------------------------------------------
// Windows' Unix sockets carry no control data. A sendmsg with SCM_RIGHTS sends a record ahead of its bytes:
// "XNUWINFD", a count, and for each fd its kind and flags and its handle made for the process at the other end
// (a socket: WSADuplicateSocket's protocol info; anything else: DuplicateHandle into that process). A receive
// on a Unix socket takes the record off the stream and makes fds of it: into recvmsg's control data, or closed
// when there is no room for them (MSG_CTRUNC), as XNU discards them. xnuwin-server reads the same record (dnssd.c).
#define FD_MAGIC "XNUWINFD"
#define SIO_AF_UNIX_GETPEERPID_ 0x58000100u                // _WSAIOR(IOC_VENDOR, 256): IOC_OUT | IOC_VENDOR | 256
#define MAC_SCM_RIGHTS 1
#define MAC_MSG_CTRUNC 0x20
#pragma pack(push, 1)
typedef struct { uint32_t kind, flags; uint64_t handle; uint32_t infolen; } fdrec;   // then a socket's info or a file's place (bsd_fd_give)
extern uint32_t bsd_fd_give(const fdent *e, uint8_t *buf, uint32_t n);
extern int bsd_fd_take(int kind, HANDLE h, int flags, const uint8_t *got, uint32_t n);
#define GIVE_MAX 4096
#pragma pack(pop)

static DWORD peer_pid(fdent *e) {
    ULONG pid = 0; DWORD got = 0;
    if (WSAIoctl(sk(e), SIO_AF_UNIX_GETPEERPID_, NULL, 0, &pid, sizeof pid, &got, NULL, NULL)) return 0;
    return pid;
}

// all of it, waiting as needed (the record is small; the other end sends it whole)
static int xfer_all(fdent *e, int wr, void *p, uint32_t n) {
    for (uint32_t done = 0; done < n;) {
        int r = wr ? send(sk(e), (const char *)p + done, (int)(n - done), 0) : recv(sk(e), (char *)p + done, (int)(n - done), 0);
        if (r > 0) { done += (uint32_t)r; continue; }
        if (r == 0 || WSAGetLastError() != WSAEWOULDBLOCK) return 0;
        if (sock_wait(e, wr ? 2 : 1, 0)) return 0;
    }
    return 1;
}

static int send_fds(fdent *e, const int32_t *fds, int n, int *err) {
    DWORD pid = peer_pid(e);
    if (!pid) { VLOG("SCM_RIGHTS: no process at the other end (a socketpair's?)\n"); *err = D_EOPNOTSUPP; return -1; }
    size_t cap = 12 + (size_t)n * (sizeof(fdrec) + GIVE_MAX);
    uint8_t *rec = malloc(cap), *p = rec + 12;
    memcpy(rec, FD_MAGIC, 8); *(uint32_t *)(rec + 8) = (uint32_t)n;
    HANDLE proc = NULL;
    int ok = 1;
    for (int i = 0; i < n && ok; i++) {
        fdent *f = bsd_fd(fds[i]);
        if (!f) { *err = D_EBADF; ok = 0; break; }
        fdrec r = { (uint32_t)f->kind, (uint32_t)f->flags, 0, 0 };
        if (f->kind == FD_SOCKET) {
            WSAPROTOCOL_INFOW info;
            if (WSADuplicateSocketW(sk(f), pid, &info)) { *err = last_errno(); ok = 0; break; }
            r.infolen = sizeof info;
            memcpy(p, &r, sizeof r); memcpy(p + sizeof r, &info, sizeof info); p += sizeof r + sizeof info;
        } else if (f->kind == FD_FILE || f->kind == FD_DIR || f->kind == FD_VFS || f->kind == FD_PIPE || f->kind == FD_NULL || f->kind == FD_CONSOLE) {
            HANDLE th = NULL;
            if (!proc) proc = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
            if (!proc || (f->h && !DuplicateHandle(GetCurrentProcess(), f->h, proc, &th, 0, FALSE, DUPLICATE_SAME_ACCESS))) { *err = D_EACCES; ok = 0; break; }
            r.handle = (uint64_t)(uintptr_t)th;
            r.infolen = bsd_fd_give(f, p + sizeof r, GIVE_MAX);
            memcpy(p, &r, sizeof r); p += sizeof r + r.infolen;
        } else { VLOG("SCM_RIGHTS: fd %d of kind %d can't be passed yet\n", fds[i], f->kind); *err = D_EOPNOTSUPP; ok = 0; }
    }
    if (proc) CloseHandle(proc);
    if (ok && !xfer_all(e, 1, rec, (uint32_t)(p - rec))) { *err = D_EPIPE; ok = 0; }
    free(rec);
    return ok ? 0 : -1;
}

// A record of fds at the front of the stream: taken, into ctl (a cmsghdr with SCM_RIGHTS) if there is room.
// How many went into ctl, or -1 with *err
static int take_fds(fdent *e, int mflags, uint8_t *ctl, uint32_t *ctllen, int32_t *msgflags, int *err) {
    char pk[8];
    for (;;) {
        int r = recv(sk(e), pk, 8, MSG_PEEK);
        if (r >= 0) { if (r < 8 || memcmp(pk, FD_MAGIC, 8)) return 0; break; }
        if (WSAGetLastError() != WSAEWOULDBLOCK || nonblocking(e, mflags)) return 0;   // the receive itself says
        int we = sock_wait(e, 1, e->rcvto);
        if (we) { *err = we; return -1; }
    }
    uint8_t hd[12];
    if (!xfer_all(e, 0, hd, 12)) { *err = 5; return -1; }
    uint32_t n = *(uint32_t *)(hd + 8);
    if (n > 64) { *err = 5; return -1; }
    int32_t got[64]; uint32_t k = 0;
    for (uint32_t i = 0; i < n; i++) {
        fdrec r;
        if (!xfer_all(e, 0, &r, sizeof r)) { *err = 5; return -1; }
        int fd = -1;
        if (r.kind != FD_SOCKET) {
            uint8_t give[GIVE_MAX];
            if (r.infolen > sizeof give || (r.infolen && !xfer_all(e, 0, give, r.infolen))) { *err = 5; return -1; }
            if ((fd = bsd_fd_take((int)r.kind, (HANDLE)(uintptr_t)r.handle, (int)r.flags, give, r.infolen)) < 0 && r.handle && r.kind != FD_VFS) CloseHandle((HANDLE)(uintptr_t)r.handle);
        } else {
            WSAPROTOCOL_INFOW info;
            if (r.infolen != sizeof info || !xfer_all(e, 0, &info, sizeof info)) { *err = 5; return -1; }
            SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            if (s != INVALID_SOCKET) {
                u_long one = 1; ioctlsocket(s, FIONBIO, &one);
                int e2 = 0;
                fd = install(s, info.iAddressFamily, info.iSocketType, (int)r.flags, &e2);
                if (fd >= 0) bsd_fd(fd)->connected = 1;
            }
        }
        if (fd >= 0) got[k++] = fd;
    }
    uint32_t need = 12 + 4 * k;
    if (ctl && ctllen && *ctllen >= need) {
        *(uint32_t *)ctl = need; *(int32_t *)(ctl + 4) = 0xffff; *(int32_t *)(ctl + 8) = MAC_SCM_RIGHTS;
        memcpy(ctl + 12, got, 4 * k);
        *ctllen = (need + 3) & ~3u;
        return (int)k;
    }
    for (uint32_t i = 0; i < k; i++) bsd_fd_free(got[i]);
    if (msgflags && k) *msgflags |= MAC_MSG_CTRUNC;
    return 0;
}

static int bad_fd(int64_t fd, fdent **e, int *err) {
    if (!(*e = bsd_fd(fd))) { *err = D_EBADF; return 1; }
    if ((*e)->kind != FD_SOCKET) { *err = 38; return 1; } // ENOTSOCK
    return 0;
}

// ---- dispatch ----------------------------------------------------------------------------------
// 1: handled (*val / *err as for a Darwin syscall)
int sock_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err) {
    fdent *e;
    (void)a6;
    switch (n) {
    case 97: {                                             // socket(domain, type, protocol)
        wsa_init();
        int af = a1 == MAC_AF_INET ? AF_INET : a1 == MAC_AF_INET6 ? AF_INET6 : a1 == MAC_AF_UNIX ? AF_UNIX : -1;
        if (af < 0) { *err = D_EAFNOSUPPORT; return 1; }   // PF_ROUTE, PF_SYSTEM, PF_NDRV, PF_KEY: not here
        if (af == AF_UNIX && a2 != SOCK_STREAM) {          // Windows' Unix sockets are streams only
            VLOG("socket(AF_UNIX, type %d): only streams here\n", (int)a2);
            *err = 43; return 1;                           // EPROTONOSUPPORT
        }
        SOCKET s = new_socket(af, (int)a2, (int)a3, err);
        if (s == INVALID_SOCKET) return 1;
        int fd = install(s, af, (int)a2, 0, err);
        if (fd >= 0) *val = fd;
        return 1;
    }
    // fileports: an fd as a Mach port send right, for XPC (xpc_fd_create / xpc_fd_dup). launchd hands a job it
    // started on demand its sockets so (launch_activate_socket). xnuwin-server keeps a copy of the fd's object: a
    // duplicate of its handle, or a socket made from WSADuplicateSocket's info; makefd gives the caller its own.
    case 430: {                                            // fileport_makeport(fd, fileport_t *port)
        fdent *f = bsd_fd(a1);
        if (!f) { *err = D_EBADF; return 1; }
        uint64_t a[4] = { 0, (uint64_t)f->kind, (uint64_t)(uint32_t)f->flags, (uint64_t)(uint32_t)(f->sfam | f->stype << 16) }, o[4] = { 0 };
        WSAPROTOCOL_INFOW info;
        uint8_t give[GIVE_MAX];
        const void *pay = &info;
        uint32_t plen = 0;
        if (f->kind == FD_SOCKET) {
            ULONG spid = 0;
            if (!GetNamedPipeServerProcessId(blk()->pipe, &spid) || WSADuplicateSocketW(sk(f), spid, &info)) {
                LOG("fileport_makeport: socket fd %lld: server pid %lu, WSA %d\n", (long long)a1, spid, WSAGetLastError());
                *err = D_EINVAL; return 1;
            }
            plen = sizeof info;
        } else if (f->kind == FD_FILE || f->kind == FD_DIR || f->kind == FD_VFS || f->kind == FD_PIPE || f->kind == FD_NULL || f->kind == FD_CONSOLE) {
            a[0] = (uint64_t)(uintptr_t)f->h;
            if ((plen = bsd_fd_give(f, give, sizeof give))) { pay = give; a[3] = ~0u; }
        } else { VLOG("fileport_makeport: fd %lld of kind %d can't be passed yet\n", (long long)a1, f->kind); *err = D_EOPNOTSUPP; return 1; }
        if (server_call(blk(), OP_FILEPORT_NEW, a, 4, plen ? pay : NULL, plen, o, NULL, NULL)) { *err = D_EINVAL; return 1; }
        if (a2) *(uint32_t *)a2 = (uint32_t)o[0];
        *val = 0;
        return 1;
    }
    case 431: {                                            // fileport_makefd(port) -> a new fd
        uint64_t a[1] = { (uint64_t)(uint32_t)a1 }, o[4] = { 0 };
        uint8_t *out = NULL; uint32_t olen = 0;
        if (server_call(blk(), OP_FILEPORT_GET, a, 1, NULL, 0, o, &out, &olen)) { free(out); *err = D_EINVAL; return 1; }
        int kind = (int)o[1], flags = (int)o[2], fd = -1;
        if (kind == FD_SOCKET) {
            wsa_init();
            WSAPROTOCOL_INFOW info;
            SOCKET s = INVALID_SOCKET;
            if (olen == sizeof info) {
                memcpy(&info, out, sizeof info);
                s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
            }
            if (s == INVALID_SOCKET) { free(out); *err = D_EINVAL; return 1; }
            u_long one = 1; ioctlsocket(s, FIONBIO, &one);
            fd = install(s, (int)(o[3] & 0xffff), (int)(o[3] >> 16), flags, err);
            struct sockaddr_storage ss; int sl = sizeof ss;
            if (fd >= 0 && !getpeername(s, (struct sockaddr *)&ss, &sl)) bsd_fd(fd)->connected = 1;
        } else if ((fd = bsd_fd_take(kind, (HANDLE)(uintptr_t)o[0], flags, out, olen)) < 0) {
            if (o[0] && kind != FD_VFS) CloseHandle((HANDLE)(uintptr_t)o[0]);
            *err = D_EMFILE;
        }
        free(out);
        if (fd >= 0) *val = fd;
        return 1;
    }
    case 135: {                                            // socketpair(domain, type, protocol, int sv[2])
        wsa_init();
        if (a1 != MAC_AF_UNIX) { *err = D_EOPNOTSUPP; return 1; }
        pair((int)a2, (int32_t *)a4, err);
        return 1;
    }
    case 98: case 409: {                                   // connect(s, addr, len), connect_nocancel
        if (bad_fd(a1, &e, err)) return 1;
        struct sockaddr_storage ss; int sl;
        if (!addr_in((const uint8_t *)a2, (uint32_t)a3, &ss, &sl, err)) return 1;
        if (connect(sk(e), (struct sockaddr *)&ss, sl) == 0) { e->connected = 1; return 1; }
        int w = WSAGetLastError();
        if (verbose) LOG("connect fd %lld: family %d port %u: WSA %d\n", (long long)a1, ss.ss_family, ntohs(((struct sockaddr_in *)&ss)->sin_port), w);
        if (w != WSAEWOULDBLOCK) { *err = wsa_errno(w); return 1; }   // WSAEALREADY, WSAEISCONN: as BSD
        if (e->stype != SOCK_STREAM) { e->connected = 1; return 1; }
        e->connected = 1;
        if (e->flags & O_NONBLOCK) { *err = D_EINPROGRESS; return 1; }
        int we = sock_wait(e, 2, e->sndto);
        if (we) { *err = we == D_EAGAIN ? D_ETIMEDOUT : we; return 1; }
        int so = 0, sol = sizeof so;
        getsockopt(sk(e), SOL_SOCKET, SO_ERROR, (char *)&so, &sol);
        if (so) { *err = wsa_errno(so); e->connected = 0; }
        return 1;
    }
    case 447: {                                            // connectx(s, endpoints, associd, flags, iov, iovcnt, *len, *connid)
        // Network.framework connects so. sa_endpoints_t: srcif@0, srcaddr@8, srcaddrlen@16, dstaddr@24, dstaddrlen@32.
        // Data to send with the connect (TCP Fast Open) is sent once connected; on a non-blocking socket still
        // connecting, none is taken (*len 0): the caller writes it later.
        if (bad_fd(a1, &e, err)) return 1;
        const uint8_t *ep = (const uint8_t *)a2;
        uint64_t *gf = blk()->gate_frame;
        uint64_t *lenp = gf ? (uint64_t *)gf[3] : NULL;
        uint32_t *connid = gf ? (uint32_t *)gf[4] : NULL;
        if (lenp) *lenp = 0;
        if (connid) *connid = 1;                           // SAE_CONNID_ANY's one connection
        if (!ep || !*(const uint64_t *)(ep + 24)) { *err = D_EINVAL; return 1; }
        if (*(const uint64_t *)(ep + 8)) {                 // a source address: bind first
            struct sockaddr_storage ss; int sl;
            if (!addr_in(*(const uint8_t *const *)(ep + 8), *(const uint32_t *)(ep + 16), &ss, &sl, err)) return 1;
            if (bind(sk(e), (struct sockaddr *)&ss, sl)) { *err = last_errno(); return 1; }
        }
        int64_t v = 0;
        sock_syscall(98, a1, (int64_t)*(const uint64_t *)(ep + 24), *(const uint32_t *)(ep + 32), 0, 0, 0, &v, err);
        if (*err || !a5 || !a6 || !lenp) return 1;
        WSABUF b[IOV_MAX_HERE]; DWORD nb = 0;
        const uint64_t *iov = (const uint64_t *)a5;
        for (int64_t i = 0; i < a6 && i < IOV_MAX_HERE; i++) { b[nb].buf = (char *)iov[2 * i]; b[nb].len = (ULONG)iov[2 * i + 1]; nb++; }
        int64_t r = sock_send(e, b, nb, 0, NULL, 0, err);
        if (r >= 0) *lenp = (uint64_t)r;
        else if (*err == D_EAGAIN) *err = 0;               // nothing taken yet
        return 1;
    }
    case 448:                                              // disconnectx(s, associd, connid)
        if (bad_fd(a1, &e, err)) return 1;
        if (shutdown(sk(e), SD_BOTH)) *err = last_errno();
        return 1;
    case 104: {                                            // bind(s, addr, len)
        if (bad_fd(a1, &e, err)) return 1;
        struct sockaddr_storage ss; int sl;
        if (!addr_in((const uint8_t *)a2, (uint32_t)a3, &ss, &sl, err)) return 1;
        if (bind(sk(e), (struct sockaddr *)&ss, sl)) *err = last_errno();
        return 1;
    }
    case 106:                                              // listen(s, backlog)
        if (bad_fd(a1, &e, err)) return 1;
        if (listen(sk(e), (int)a2 <= 0 ? SOMAXCONN : (int)a2)) *err = last_errno();
        return 1;
    case 30: case 404: {                                   // accept(s, addr, *len), accept_nocancel
        if (bad_fd(a1, &e, err)) return 1;
        for (;;) {
            struct sockaddr_storage ss; int sl = sizeof ss;
            SOCKET c = accept(sk(e), (struct sockaddr *)&ss, &sl);
            if (c != INVALID_SOCKET) {
                u_long one = 1; ioctlsocket(c, FIONBIO, &one);
                SetHandleInformation((HANDLE)c, HANDLE_FLAG_INHERIT, 0);
                sock_addr_out(&ss, sl, (uint8_t *)a2, (uint32_t *)a3);
                int fd = install(c, e->sfam, e->stype, e->flags & O_NONBLOCK, err);   // as BSD: O_NONBLOCK carries over
                if (fd >= 0) { bsd_fd(fd)->connected = 1; *val = fd; }
                return 1;
            }
            int w = WSAGetLastError();
            if (w != WSAEWOULDBLOCK) { *err = wsa_errno(w); return 1; }
            if (e->flags & O_NONBLOCK) { *err = D_EAGAIN; return 1; }
            int we = sock_wait(e, 1, 0);
            if (we) { *err = we; return 1; }
        }
    }
    case 29: case 403: {                                   // recvfrom(s, buf, len, flags, from, *fromlen)
        if (bad_fd(a1, &e, err)) return 1;
        WSABUF b = { (ULONG)a3, (char *)a2 };
        int64_t r = sock_recv(e, &b, 1, (int)a4, a5 && a6 ? (uint8_t *)a5 : NULL, (uint32_t *)a6, err);
        if (r >= 0) *val = r;
        return 1;
    }
    case 133: case 413: {                                  // sendto(s, buf, len, flags, to, tolen)
        if (bad_fd(a1, &e, err)) return 1;
        WSABUF b = { (ULONG)a3, (char *)a2 };
        int64_t r = sock_send(e, &b, 1, (int)a4, (const uint8_t *)a5, (uint32_t)a6, err);
        if (r >= 0) *val = r;
        return 1;
    }
    case 27: case 401: case 28: case 402: {                // recvmsg / sendmsg(s, msghdr, flags), and _nocancel
        if (bad_fd(a1, &e, err)) return 1;
        uint8_t *m = (uint8_t *)a2;
        WSABUF b[IOV_MAX_HERE]; DWORD nb = 0;
        if (!iov_bufs(m, b, &nb, err)) return 1;
        uint8_t *name = *(uint8_t **)m; uint32_t *namelen = (uint32_t *)(m + 8);
        int64_t r;
        uint8_t *ctl = *(uint8_t **)(m + 32); uint32_t *ctllen = (uint32_t *)(m + 40);
        if (n == 27 || n == 401) {
            uint32_t room = ctl ? *ctllen : 0;
            *ctllen = 0;
            *(int32_t *)(m + 44) = 0;
            int mf = (int)a3;
            if (e->sfam == AF_UNIX && !(mf & MAC_MSG_PEEK)) {   // fds sent with these bytes (SCM_RIGHTS)
                *ctllen = room;
                int t = take_fds(e, mf, ctl, ctllen, (int32_t *)(m + 44), err);
                if (t <= 0) *ctllen = 0;                    // none came (or no room): no control data
                if (t < 0) return 1;
                mf |= FDS_TAKEN;
            }
            r = sock_recv(e, b, nb, mf, name && *namelen ? name : NULL, namelen, err);
        } else {
            for (uint32_t off = 0; ctl && off + 12 <= *ctllen;) {   // each cmsghdr: len, level, type, data (4-aligned)
                uint32_t cl = *(uint32_t *)(ctl + off);
                if (cl < 12) break;
                if (*(int32_t *)(ctl + off + 4) == 0xffff && *(int32_t *)(ctl + off + 8) == MAC_SCM_RIGHTS) {
                    if (e->sfam != AF_UNIX) { *err = D_EOPNOTSUPP; return 1; }
                    if (send_fds(e, (const int32_t *)(ctl + off + 12), (int)((cl - 12) / 4), err) < 0) return 1;
                } else VLOG("sendmsg: control data level 0x%x type %d not passed\n", *(int32_t *)(ctl + off + 4), *(int32_t *)(ctl + off + 8));
                off += (cl + 3) & ~3u;
            }
            r = sock_send(e, b, nb, (int)a3, name, name ? *namelen : 0, err);
        }
        if (r >= 0) *val = r;
        return 1;
    }
    case 31: case 32: {                                    // getpeername / getsockname(s, addr, *len)
        if (bad_fd(a1, &e, err)) return 1;
        struct sockaddr_storage ss; int sl = sizeof ss;
        memset(&ss, 0, sizeof ss);
        int r = n == 31 ? getpeername(sk(e), (struct sockaddr *)&ss, &sl) : getsockname(sk(e), (struct sockaddr *)&ss, &sl);
        if (r) {
            int w = WSAGetLastError();
            if (n == 32 && w == WSAEINVAL) { ss.ss_family = (ADDRESS_FAMILY)e->sfam; sl = sizeof ss; }   // not bound yet: the family, zeros
            else { *err = wsa_errno(w); return 1; }
        }
        sock_addr_out(&ss, sl, (uint8_t *)a2, (uint32_t *)a3);
        return 1;
    }
    case 105:                                              // setsockopt(s, level, name, val, len)
        if (bad_fd(a1, &e, err)) return 1;
        set_opt(e, (int)a2, (int)a3, (const void *)a4, (uint32_t)a5, err);
        return 1;
    case 118:                                              // getsockopt(s, level, name, val, *len)
        if (bad_fd(a1, &e, err)) return 1;
        get_opt(e, (int)a2, (int)a3, (void *)a4, (uint32_t *)a5, err);
        return 1;
    case 134:                                              // shutdown(s, how): SHUT_RD 0, SHUT_WR 1, SHUT_RDWR 2, as SD_*
        if (bad_fd(a1, &e, err)) return 1;
        if (shutdown(sk(e), (int)a2)) *err = last_errno();
        return 1;
    }
    return 0;
}
