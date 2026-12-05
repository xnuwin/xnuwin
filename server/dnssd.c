// Host names for macOS programs, answered by Windows. On a Mac, getaddrinfo (libinfo) and every DNSService* call
// (libsystem_dnssd) ask mDNSResponder over its Unix socket /var/run/mDNSResponder. mDNSResponder itself would need
// the Mac's network configuration (configd, the routing socket, interface lists) to find DNS servers; here the
// server listens on that socket instead (Windows' own Unix sockets, at the path in the root) and answers with
// Windows' resolver, so lookups see what Windows sees: its DNS servers, VPN, hosts file and .local names.
//
// The protocol is mDNSResponder's client IPC (dnssd_ipc.h, open source): a request is a 28-byte header (version 1,
// data length, flags, operation, the client's 8-byte context, an index; numbers big-endian) and its data; the
// daemon answers a 4-byte error code, then reply messages with the same header, each carrying flags, interface,
// error and the operation's fields. Served: getaddrinfo (addrinfo_request) and A/AAAA queries (query_request);
// anything else gets kDNSServiceErr_Unsupported, logged with -v.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

#define LOG(...) do { fprintf(stderr, "[xnuwin-server] dnssd: " __VA_ARGS__); fflush(stderr); } while (0)
#define VLOG(...) do { if (dnssd_verbose) LOG(__VA_ARGS__); } while (0)
static int dnssd_verbose;

typedef struct { ADDRESS_FAMILY sun_family; char sun_path[108]; } win_sockaddr_un;   // afunix.h

enum {
    connection_request = 1, query_request = 8, connection_delegate_request = 19, getproperty_request = 13, addrinfo_request = 15, getpid_request = 17,
    cancel_request = 63,
    query_reply_op = 68, getproperty_reply_op = 70, addrinfo_reply_op = 72,
};
#define FLAG_MORE_COMING 0x1
#define FLAG_ADD 0x2
#define ERR_NO_SUCH_NAME (-65538)
#define ERR_UNSUPPORTED (-65544)
#define ERR_NO_SUCH_RECORD (-65554)
#define T_A 1
#define T_AAAA 28

typedef struct { uint8_t b[28]; } ipc_hdr;

static int recv_all(SOCKET s, void *p, int n) {
    for (int got = 0; got < n;) {
        int r = recv(s, (char *)p + got, n - got, 0);
        if (r <= 0) return 0;
        got += r;
    }
    return 1;
}
static int send_all(SOCKET s, const void *p, int n) {
    for (int put = 0; put < n;) {
        int r = send(s, (const char *)p + put, n - put, 0);
        if (r <= 0) return 0;
        put += r;
    }
    return 1;
}
static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; }
static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

// One reply: header, then flags, interface, error, the name, and a record (type, class IN, rdata, TTL)
static int reply(SOCKET s, const uint8_t *ctx, uint32_t op, uint32_t flags, int32_t err, const char *name,
                 uint16_t rrtype, const void *rdata, uint16_t rdlen) {
    uint8_t m[28 + 12 + 256 + 6 + 16 + 4];
    size_t nl = strlen(name) + 1;
    if (nl > 256) return 0;
    uint8_t *d = m + 28;
    put32(d, flags); put32(d + 4, 0); put32(d + 8, (uint32_t)err); d += 12;
    memcpy(d, name, nl); d += nl;
    put16(d, rrtype); put16(d + 2, 1); put16(d + 4, rdlen); d += 6;
    if (rdlen) { memcpy(d, rdata, rdlen); d += rdlen; }
    put32(d, 60); d += 4;                                  // TTL: Windows caches; the client only shows it
    uint32_t datalen = (uint32_t)(d - (m + 28));
    put32(m, 1); put32(m + 4, datalen); put32(m + 8, 0); put32(m + 12, op);
    memcpy(m + 16, ctx, 8); put32(m + 24, 0);
    return send_all(s, m, (int)(d - m));
}

// The addresses of name in one family, each as a reply (MoreComing on all but the last of the request's); none:
// a negative answer, as mDNSResponder gives (no such name, or no record of that type)
static int answer(SOCKET s, const uint8_t *ctx, uint32_t op, const char *name, int family, int last) {
    char q[260];
    snprintf(q, sizeof q, "%s", name);
    size_t ql = strlen(q);
    if (ql && q[ql - 1] == '.') q[ql - 1] = 0;             // Windows' resolver takes it without the root's dot
    char fq[260];
    snprintf(fq, sizeof fq, "%s.", q);
    struct addrinfo hints = { 0 }, *res = NULL;
    hints.ai_family = family; hints.ai_socktype = SOCK_STREAM;
    int r = getaddrinfo(q, NULL, &hints, &res);
    uint16_t rrtype = family == AF_INET ? T_A : T_AAAA;
    int n = 0;
    for (struct addrinfo *a = res; a; a = a->ai_next) if (a->ai_family == family) n++;
    VLOG("%s %s: %d (getaddrinfo %d)\n", q, family == AF_INET ? "A" : "AAAA", n, r);
    if (!n) {
        if (res) freeaddrinfo(res);
        int32_t err = r == WSAHOST_NOT_FOUND ? ERR_NO_SUCH_NAME : ERR_NO_SUCH_RECORD;
        return reply(s, ctx, op, FLAG_ADD | (last ? 0 : FLAG_MORE_COMING), err, fq, rrtype, NULL, 0);
    }
    int i = 0, ok = 1;
    for (struct addrinfo *a = res; a && ok; a = a->ai_next) {
        if (a->ai_family != family) continue;
        const void *rd = family == AF_INET ? (const void *)&((struct sockaddr_in *)a->ai_addr)->sin_addr
                                           : (const void *)&((struct sockaddr_in6 *)a->ai_addr)->sin6_addr;
        int more = !last || ++i < n;
        ok = reply(s, ctx, op, FLAG_ADD | (more ? FLAG_MORE_COMING : 0), 0, fq, rrtype, rd, family == AF_INET ? 4 : 16);
    }
    freeaddrinfo(res);
    return ok;
}

// A request on a shared connection (DNSServiceCreateConnection, which getaddrinfo uses) brings its own socket for
// the error code: the client writes all but the request's last byte, then sends that byte with the socket
// (SCM_RIGHTS), which xnuwin sends as a record ahead of the byte (loader/sock.c): "XNUWINFD", a count, then per fd
// its kind, flags, handle and WSADuplicateSocket's info. The socket, or INVALID_SOCKET when none came.
#pragma pack(push, 1)
typedef struct { uint32_t kind, flags; uint64_t handle; uint32_t infolen; } fdrec;
#pragma pack(pop)
static SOCKET take_errsd(SOCKET s) {
    char pk[8];
    WSAPOLLFD pf = { s, POLLRDNORM, 0 };
    if (WSAPoll(&pf, 1, 2000) <= 0) return INVALID_SOCKET;
    if (recv(s, pk, 8, MSG_PEEK) != 8 || memcmp(pk, "XNUWINFD", 8)) return INVALID_SOCKET;
    uint8_t hd[12];
    if (!recv_all(s, hd, 12)) return INVALID_SOCKET;
    uint32_t n = *(uint32_t *)(hd + 8);
    SOCKET es = INVALID_SOCKET;
    for (uint32_t i = 0; i < n; i++) {
        fdrec r;
        if (!recv_all(s, &r, sizeof r)) return es;
        if (r.infolen == sizeof(WSAPROTOCOL_INFOW)) {
            WSAPROTOCOL_INFOW info;
            if (!recv_all(s, &info, sizeof info)) return es;
            SOCKET x = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
            if (es == INVALID_SOCKET) es = x; else if (x != INVALID_SOCKET) closesocket(x);
        } else if (r.handle) CloseHandle((HANDLE)(uintptr_t)r.handle);
    }
    if (es != INVALID_SOCKET) { u_long z = 0; ioctlsocket(es, FIONBIO, &z); }   // made non-blocking by its sender
    return es;
}

static DWORD WINAPI client_main(LPVOID p) {
    SOCKET s = (SOCKET)p;
    int shared = 0;                                        // a shared connection: each request brings its error socket
    for (;;) {
        ipc_hdr h;
        if (!recv_all(s, h.b, sizeof h.b)) break;
        uint32_t ver = get32(h.b), datalen = get32(h.b + 4), ipcf = get32(h.b + 8), op = get32(h.b + 12);
        const uint8_t *ctx = h.b + 16;
        if (ver != 1 || datalen > 65536) { LOG("bad request (version %u, %u bytes)\n", ver, datalen); break; }
        uint8_t *d = malloc(datalen + 1);
        int sep = shared && op != cancel_request;          // (a cancel is written straight, without one)
        uint32_t first = sep && datalen ? datalen - 1 : datalen;
        SOCKET es = INVALID_SOCKET;                        // where the error code goes: its own socket, or this one
        if (!d || (first && !recv_all(s, d, (int)first))) { free(d); break; }
        if (sep) {
            es = take_errsd(s);
            if (datalen && !recv_all(s, d + first, 1)) { free(d); break; }
        }
        d[datalen] = 0;
        if (op == connection_request || op == connection_delegate_request) shared = 1;
        if (dnssd_verbose > 1) { char hx[3 * 64 + 1] = ""; for (uint32_t i = 0; i < datalen && i < 64; i++) sprintf(hx + 3 * i, "%02x ", d[i]); LOG("  data: %s\n", hx); }
        uint8_t ok0[4] = { 0 }, unsup[4];
        put32(unsup, (uint32_t)ERR_UNSUPPORTED);
        int alive = 1;
        // with its own error socket, the data starts with the path of a named one (always empty here: the fd came)
        const uint8_t *q = d; uint32_t ql = datalen;
        if (sep) { size_t pl = strnlen((const char *)d, datalen); q = d + (pl < datalen ? pl + 1 : datalen); ql = (uint32_t)(datalen - (q - d)); }
        VLOG("op %u flags 0x%x, %u bytes%s\n", op, ipcf, datalen, es != INVALID_SOCKET ? ", own error socket" : "");
        #define SEND_ERR(b) (es != INVALID_SOCKET ? (send_all(es, b, 4), closesocket(es), es = INVALID_SOCKET, 1) : send_all(s, b, 4))
        switch (op) {
        case connection_request: case connection_delegate_request:   // a shared connection: its requests follow
            alive = SEND_ERR(ok0);
            break;
        case addrinfo_request: {                           // flags, interface, protocol, hostname
            if (ql < 13) { alive = 0; break; }
            uint32_t proto = get32(q + 8);
            const char *name = (const char *)q + 12;
            VLOG("getaddrinfo %s (protocols %u)\n", name, proto);
            if (!SEND_ERR(ok0)) { alive = 0; break; }
            int v4 = (proto & 1) || !proto, v6 = (proto & 2) || !proto;
            if (v4) alive = answer(s, ctx, addrinfo_reply_op, name, AF_INET, !v6);
            if (alive && v6) alive = answer(s, ctx, addrinfo_reply_op, name, AF_INET6, 1);
            break;
        }
        case query_request: {                              // flags, interface, name, type, class
            if (ql < 13) { alive = 0; break; }
            const char *name = (const char *)q + 8;
            size_t nl = strnlen(name, ql - 8);
            if (8 + nl + 5 > ql) { alive = 0; break; }
            uint16_t type = (uint16_t)(q[8 + nl + 1] << 8 | q[8 + nl + 2]);
            VLOG("query %s type %u\n", name, type);
            if (!SEND_ERR(ok0)) { alive = 0; break; }
            if (type == T_A || type == T_AAAA) alive = answer(s, ctx, query_reply_op, name, type == T_A ? AF_INET : AF_INET6, 1);
            else {
                char fq[260]; snprintf(fq, sizeof fq, "%s", name);
                LOG("query %s type %u: not served (A and AAAA only)\n", name, type);
                alive = reply(s, ctx, query_reply_op, FLAG_ADD, ERR_NO_SUCH_RECORD, fq, type, NULL, 0);
            }
            break;
        }
        case cancel_request: break;
        default:
            LOG("operation %u (flags 0x%x, %u bytes): not served\n", op, ipcf, datalen);
            alive = SEND_ERR(unsup);
        }
        if (es != INVALID_SOCKET) closesocket(es);
        #undef SEND_ERR
        free(d);
        if (!alive) break;
    }
    closesocket(s);
    return 0;
}

static char sock_path[MAX_PATH];

// A listening socket at sock_path (an old file there removed first), or INVALID_SOCKET
static SOCKET listen_at(void) {
    win_sockaddr_un a = { AF_UNIX, "" };
    strcpy(a.sun_path, sock_path);
    SOCKET l = socket(AF_UNIX, SOCK_STREAM, 0);
    if (l == INVALID_SOCKET) { LOG("no Unix sockets (%d)\n", WSAGetLastError()); return l; }
    DeleteFileA(sock_path);                                // the last server's
    if (bind(l, (struct sockaddr *)&a, sizeof a) || listen(l, SOMAXCONN)) {
        LOG("cannot listen at %s (%d)\n", sock_path, WSAGetLastError());
        closesocket(l); return INVALID_SOCKET;
    }
    VLOG("listening at %s\n", sock_path);
    return l;
}

// Accepts clients. A boot cleans /var/run (the socket's file goes with it, and nothing can connect any more): the
// file is looked for every 2 s and the socket made again when it's gone.
static DWORD WINAPI listen_main(LPVOID p) {
    SOCKET l = (SOCKET)p;
    for (;;) {
        WSAPOLLFD pf = { l, POLLRDNORM, 0 };
        int r = WSAPoll(&pf, 1, 2000);
        if (r == 0 || r < 0) {
            if (GetFileAttributesA(sock_path) == INVALID_FILE_ATTRIBUTES || r < 0) {
                SOCKET n = listen_at();
                if (n != INVALID_SOCKET) { closesocket(l); l = n; } else Sleep(2000);
            }
            continue;
        }
        SOCKET c = accept(l, NULL, NULL);
        if (c == INVALID_SOCKET) { LOG("accept failed (%d)\n", WSAGetLastError()); Sleep(100); continue; }
        HANDLE t = CreateThread(NULL, 0, client_main, (LPVOID)c, 0, NULL);
        if (t) CloseHandle(t); else closesocket(c);
    }
}

// Listens at <root>\private\var\run\mDNSResponder (where /var/run/mDNSResponder is). XNUWIN_DNSSD=0: not.
void dnssd_start(const char *root, int verbose) {
    dnssd_verbose = verbose;
    char v[8] = "";
    if (GetEnvironmentVariableA("XNUWIN_DNSSD", v, sizeof v) && v[0] == '0') return;
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) return;
    snprintf(sock_path, sizeof sock_path, "%s\\private\\var\\run\\mDNSResponder", root);
    if (strlen(sock_path) >= sizeof ((win_sockaddr_un *)0)->sun_path) { LOG("%s: path too long for a Unix socket\n", sock_path); return; }
    SOCKET l = listen_at();
    if (l == INVALID_SOCKET) return;
    HANDLE t = CreateThread(NULL, 0, listen_main, (LPVOID)l, 0, NULL);
    if (t) CloseHandle(t);
}
// ---- fileports' sockets (server.c, OP_FILEPORT_*): the server holds a socket a process made a fileport of ----
// Made here from WSADuplicateSocket's protocol info (the process made it for this one), and given to another
// process the same way. In this file: server.c includes windows.h's older Winsock.
static INIT_ONCE fp_wsa_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK fp_wsa_start(PINIT_ONCE o, PVOID p, PVOID *c) { (void)o; (void)p; (void)c; WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd); return TRUE; }
uint32_t fileport_sock_infolen(void) { return sizeof(WSAPROTOCOL_INFOW); }
uint64_t fileport_sock_claim(const void *info) {
    InitOnceExecuteOnce(&fp_wsa_once, fp_wsa_start, NULL, NULL);
    WSAPROTOCOL_INFOW pi;
    memcpy(&pi, info, sizeof pi);
    SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) fprintf(stderr, "[xnuwin-server] fileport: a socket (family %d) from its protocol info: WSA %d\n", pi.iAddressFamily, WSAGetLastError());
    return s == INVALID_SOCKET ? 0 : (uint64_t)s;
}
int fileport_sock_dup(uint64_t s, DWORD pid, void *info) {
    if (!WSADuplicateSocketW((SOCKET)s, pid, (WSAPROTOCOL_INFOW *)info)) return 0;
    fprintf(stderr, "[xnuwin-server] fileport: a socket for pid %lu: WSA %d\n", pid, WSAGetLastError());
    return -1;
}
void fileport_sock_close(uint64_t s) { if (s) closesocket((SOCKET)s); }
