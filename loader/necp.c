// NECP clients: how Network.framework (NSURLSession, WebKit) learns whether it may connect. Before a connection,
// libnetwork opens an NECP fd (necp_open), adds a client with the connection's parameters (necp_client_action
// ADD), and reads the kernel's result: TLVs that say whether the path is satisfied, through which interface. With
// no answer it reports "unsatisfied (No network route)" and never tries. The connection itself is a socket.
//
// Here Windows routes, so every client is satisfied, through one wired interface (en0) that has IPv4. The result
// is written as XNU's necp_update_client_result writes it (bsd/net/necp_client.c): flags, client id, policy result
// (none), interface index, the interface, the MTU. The fd is readable while a client's result is unread, which is
// how libnetwork waits for it (EVFILT_READ). COPY_INTERFACE describes en0 as necp_client_copy_interface does.
// ADD_FLOW gives a flow id and assigns nothing (a socket's flow; no Skywalk nexus). Other actions (agents, signing
// resolver answers) are refused with ENOTSUP and logged.
#include "bsd.h"
#include <bcrypt.h>

#define NECP_CLIENT_ACTION_ADD 1
#define NECP_CLIENT_ACTION_REMOVE 2
#define NECP_CLIENT_ACTION_COPY_PARAMETERS 3
#define NECP_CLIENT_ACTION_COPY_RESULT 4
#define NECP_CLIENT_ACTION_COPY_LIST 5
#define NECP_CLIENT_ACTION_COPY_INTERFACE 9
#define NECP_CLIENT_ACTION_COPY_ROUTE_STATISTICS 11
#define NECP_CLIENT_ACTION_UPDATE_CACHE 14
#define NECP_CLIENT_ACTION_ADD_FLOW 17
#define NECP_CLIENT_ACTION_REMOVE_FLOW 18
#define NECP_CLIENT_ACTION_COPY_UPDATED_RESULT 16
#define NECP_CLIENT_ACTION_CLAIM 19
#define NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL 26

#define RESULT_CLIENT_ID 1
#define RESULT_POLICY_RESULT 2
#define RESULT_INTERFACE_INDEX 5
#define RESULT_FLAGS 7
#define RESULT_INTERFACE 8
#define RESULT_EFFECTIVE_MTU 10
#define FLAG_HAS_IPV4 0x0004
#define FLAG_SATISFIED 0x0020
#define FLAG_IS_GLOBAL_INTERNET 0x100000

#define IF_INDEX 4                                         // en0 (lo0 1, gif0 2, stf0 3 on a Mac)
#define IF_NAME "en0"
#define IF_MTU 1500
#define IFRTYPE_FUNCTIONAL_WIRED 2
#define IF_FLAG_SUPPORTS_MULTICAST 0x0200
#define IF_FLAG_HAS_DNS 0x0400
#define IF_FLAG_IPV4_ROUTABLE 0x1000

#define D_EOPNOTSUPP_ 45

struct necp_interface_signature { uint8_t signature[20]; uint8_t signature_len; };
typedef struct {                                           // struct necp_interface_details (necp.h)
    char name[24];
    uint32_t index, generation, functional_type, delegate_index, flags, mtu;
    struct necp_interface_signature ipv4_signature, ipv6_signature;
    uint32_t ipv4_netmask, ipv4_broadcast;
    uint32_t tso_max_segment_size_v4, tso_max_segment_size_v6;
    uint32_t hwcsum_flags;
    uint8_t radio_type, radio_channel;
} necp_interface_details;

#define MAX_FLOWS 16
typedef struct nclient { struct nclient *next; uint8_t id[16]; uint8_t *params; uint32_t plen; int read;
                         uint8_t flows[MAX_FLOWS][16]; int nflows; } nclient;   // flows: ADD_FLOW's registration ids
typedef struct necp_fd { SRWLOCK l; nclient *clients; } necp_fd;

static uint8_t *tlv(uint8_t *p, uint8_t type, uint32_t len, const void *v) {   // struct necp_tlv_header: u8, u32 (packed)
    p[0] = type; memcpy(p + 1, &len, 4); memcpy(p + 5, v, len);
    return p + 5 + len;
}
static uint32_t result(const nclient *c, uint8_t *out) {
    uint8_t *p = out;
    uint32_t flags = FLAG_SATISFIED | FLAG_HAS_IPV4 | FLAG_IS_GLOBAL_INTERNET, none = 0, idx = IF_INDEX, mtu = IF_MTU;
    uint32_t iface[2] = { 1, IF_INDEX };                   // struct necp_client_result_interface: generation, index
    p = tlv(p, RESULT_FLAGS, 4, &flags);
    p = tlv(p, RESULT_CLIENT_ID, 16, c->id);
    p = tlv(p, RESULT_POLICY_RESULT, 4, &none);
    p = tlv(p, RESULT_INTERFACE_INDEX, 4, &idx);
    p = tlv(p, RESULT_EFFECTIVE_MTU, 4, &mtu);
    p = tlv(p, RESULT_INTERFACE, 8, iface);
    return (uint32_t)(p - out);
}

// A client by its id, or by one of its flows' (a flow id has bit 0 of byte 9 set, as XNU's)
static nclient *find(necp_fd *n, const uint8_t *id) {
    for (nclient *c = n->clients; c; c = c->next) {
        if (!memcmp(c->id, id, 16)) return c;
        for (int i = 0; i < c->nflows; i++) if (!memcmp(c->flows[i], id, 16)) return c;
    }
    return NULL;
}
static void new_id(uint8_t *id, int flow) {
    BCryptGenRandom(NULL, id, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    id[6] = (id[6] & 0x0f) | 0x40; id[8] = (id[8] & 0x3f) | 0x80;   // a random (v4) UUID
    if (flow) id[9] |= 0x01; else id[9] &= ~0x01;
}

static necp_fd *nfd(int64_t fd) {
    fdent *e = bsd_fd(fd);
    return e && e->kind == FD_NECP ? (necp_fd *)e->priv : NULL;
}

int necp_readable(fdent *e) {                              // a client's result not read yet
    necp_fd *n = e->priv;
    if (!n) return 0;
    AcquireSRWLockShared(&n->l);
    int r = 0;
    for (nclient *c = n->clients; c; c = c->next) if (!c->read) { r = 1; break; }
    ReleaseSRWLockShared(&n->l);
    return r;
}

void necp_free(void *p) {
    necp_fd *n = p;
    if (!n) return;
    for (nclient *c = n->clients, *x; c; c = x) { x = c->next; free(c->params); free(c); }
    free(n);
}

static int action(necp_fd *n, uint32_t act, uint8_t *id, uint64_t idlen, uint8_t *buf, uint64_t blen, int64_t *val) {
    static const uint8_t zero[16];
    switch (act) {
    case NECP_CLIENT_ACTION_ADD: {
        if (!id || idlen != 16 || !buf || !blen || blen > 64 * 1024) return D_EINVAL;
        nclient *c = calloc(1, sizeof *c);
        new_id(c->id, 0);

        c->params = malloc(blen); memcpy(c->params, buf, blen); c->plen = (uint32_t)blen;
        memcpy(id, c->id, 16);
        AcquireSRWLockExclusive(&n->l);
        c->next = n->clients; n->clients = c;
        ReleaseSRWLockExclusive(&n->l);
        return 0;
    }
    case NECP_CLIENT_ACTION_REMOVE: {
        if (!id || idlen != 16) return D_EINVAL;
        AcquireSRWLockExclusive(&n->l);
        for (nclient **pp = &n->clients; *pp; pp = &(*pp)->next)
            if (!memcmp((*pp)->id, id, 16)) { nclient *c = *pp; *pp = c->next; free(c->params); free(c); ReleaseSRWLockExclusive(&n->l); return 0; }
        ReleaseSRWLockExclusive(&n->l);
        return D_ENOENT;
    }
    case NECP_CLIENT_ACTION_COPY_PARAMETERS: case NECP_CLIENT_ACTION_COPY_RESULT:
    case NECP_CLIENT_ACTION_COPY_UPDATED_RESULT: case NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL: {
        if (!buf || !blen) return D_EINVAL;
        if (id && idlen != 16) return D_ERANGE;
        int wild = !id || !memcmp(id, zero, 16);
        AcquireSRWLockExclusive(&n->l);
        nclient *c = n->clients;
        if (wild) { for (; c; c = c->next) if (!c->read) break; }
        else c = find(n, id);
        int r = 0;
        if (!c) r = wild ? 0 : D_ENOENT;                   // wildcard and nothing unread: 0 bytes
        else if (act == NECP_CLIENT_ACTION_COPY_PARAMETERS) {
            if (blen < c->plen) r = D_EINVAL; else { memcpy(buf, c->params, c->plen); *val = c->plen; }
        } else if (act != NECP_CLIENT_ACTION_COPY_RESULT && c->read) *val = 0;   // updated only: nothing new
        else {
            uint8_t tmp[256];
            uint32_t len = result(c, tmp);
            if (blen < len) { if (act == NECP_CLIENT_ACTION_COPY_UPDATED_RESULT_FINAL) c->read = 1; r = D_EINVAL; }
            else { memcpy(buf, tmp, len); *val = len; c->read = 1; }
        }
        ReleaseSRWLockExclusive(&n->l);
        return r;
    }
    case NECP_CLIENT_ACTION_COPY_LIST: {                   // struct necp_client_list: u32 count, uuids
        if (!buf || blen < 4) return D_EINVAL;
        AcquireSRWLockShared(&n->l);
        uint32_t k = 0;
        for (nclient *c = n->clients; c; c = c->next, k++) if (4 + 16 * (k + 1) <= blen) memcpy(buf + 4 + 16 * k, c->id, 16);
        ReleaseSRWLockShared(&n->l);
        memcpy(buf, &k, 4);
        *val = 4 + 16 * (int64_t)k;
        return 0;
    }
    case NECP_CLIENT_ACTION_COPY_INTERFACE: {              // input: the ifindex (client_id, 4 bytes)
        if (!id || idlen != 4 || !buf || blen < sizeof(necp_interface_details)) return D_EINVAL;
        uint32_t idx; memcpy(&idx, id, 4);
        if (idx != IF_INDEX) return D_ENOENT;
        necp_interface_details d; memset(&d, 0, sizeof d);
        strcpy(d.name, IF_NAME);
        d.index = IF_INDEX; d.generation = 1; d.functional_type = IFRTYPE_FUNCTIONAL_WIRED; d.mtu = IF_MTU;
        d.flags = IF_FLAG_SUPPORTS_MULTICAST | IF_FLAG_HAS_DNS | IF_FLAG_IPV4_ROUTABLE;
        memcpy(buf, &d, sizeof d);
        *val = sizeof d;
        return 0;
    }
    case NECP_CLIENT_ACTION_ADD_FLOW: {                    // struct necp_client_add_flow: agent uuid, registration id (out), flags...
        if (!id || idlen != 16 || !buf || blen < 36) return D_EINVAL;
        AcquireSRWLockExclusive(&n->l);
        nclient *c = find(n, id);
        int r = 0;
        if (!c) r = D_ENOENT;
        else if (c->nflows == MAX_FLOWS) r = D_ENOMEM;
        else { new_id(c->flows[c->nflows], 1); memcpy(buf + 16, c->flows[c->nflows], 16); c->nflows++; }
        ReleaseSRWLockExclusive(&n->l);
        return r;                                          // a socket's flow: nothing to assign (no Skywalk nexus here)
    }
    case NECP_CLIENT_ACTION_REMOVE_FLOW: {
        if (!id || idlen != 16) return D_EINVAL;
        AcquireSRWLockExclusive(&n->l);
        for (nclient *c = n->clients; c; c = c->next)
            for (int i = 0; i < c->nflows; i++)
                if (!memcmp(c->flows[i], id, 16)) { memcpy(c->flows[i], c->flows[--c->nflows], 16); break; }
        ReleaseSRWLockExclusive(&n->l);
        return 0;
    }
    case NECP_CLIENT_ACTION_COPY_ROUTE_STATISTICS:
        if (buf && blen) memset(buf, 0, blen);
        return 0;
    case NECP_CLIENT_ACTION_UPDATE_CACHE: case NECP_CLIENT_ACTION_CLAIM:
        return 0;
    }
    VLOG("necp_client_action %u: not supported\n", act);
    return D_EOPNOTSUPP_;
}

// 1: handled
int necp_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err) {
    switch (n) {
    case 501: {                                            // necp_open(flags)
        HANDLE h = CreateFileA("NUL", GENERIC_READ | GENERIC_WRITE, 3, NULL, OPEN_EXISTING, 0, NULL);
        int fd = bsd_fd_new(FD_NECP, h, 0);
        if (fd < 0) { CloseHandle(h); *err = D_EMFILE; return 1; }
        fdent *e = bsd_fd(fd);
        necp_fd *nf = calloc(1, sizeof *nf);
        InitializeSRWLock(&nf->l);
        e->priv = nf; e->cloexec = 1;                      // FP_CLOEXEC | FP_CLOFORK, as XNU
        *val = fd;
        return 1;
    }
    case 502: {                                            // necp_client_action(fd, action, client_id, len, buffer, size)
        necp_fd *nf = nfd(a1);
        if (!nf) { *err = D_EBADF; return 1; }
        int r = action(nf, (uint32_t)a2, (uint8_t *)a3, (uint64_t)a4, (uint8_t *)a5, (uint64_t)a6, val);
        if (r) *err = r;
        return 1;
    }
    }
    return 0;
}
