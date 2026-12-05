// macOS x86_64 test for milestone 4: two macOS processes talking through
// xnuwin-server.
//
//   ipc server   register "com.xnuwin.test.echo" with bootstrap, serve requests
//   ipc client   look the service up and exercise it:
//                  echo, OOL memory both ways, passing a port right across
//                  processes, semaphores, a MIG error path, and the service
//                  port dying with the server process
//
// The bootstrap calls are hand-written MIG with legacy launchd ids (403/404);
// Apple's real libxpc talks to launchd differently, which comes later.

typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned int mach_port_t;
typedef int kern_return_t;
typedef unsigned long u64;

ssize_t write(int fd, const void *buf, size_t n);
int getpid(void);
void _exit(int) __attribute__((noreturn));

extern mach_port_t mach_task_self_;
#define mach_task_self() mach_task_self_
mach_port_t mach_reply_port(void);
mach_port_t mach_host_self(void);
mach_port_t mig_get_reply_port(void);
kern_return_t mach_port_allocate(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, int);
kern_return_t mach_msg(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t);
kern_return_t mach_vm_deallocate(mach_port_t, u64, u64);
kern_return_t mach_vm_allocate(mach_port_t, u64 *, u64, int);
kern_return_t task_get_special_port(mach_port_t, int, mach_port_t *);
kern_return_t thread_switch(mach_port_t, int, unsigned);
typedef struct { unsigned int tv_sec; int tv_nsec; } mach_timespec_t;
kern_return_t semaphore_create(mach_port_t, mach_port_t *, int, int);
kern_return_t semaphore_destroy(mach_port_t, mach_port_t);
kern_return_t semaphore_signal(mach_port_t);
kern_return_t semaphore_signal_all(mach_port_t);
kern_return_t semaphore_wait(mach_port_t);
kern_return_t semaphore_timedwait(mach_port_t, mach_timespec_t);

#define TASK_BOOTSTRAP_PORT 4
#define MACH_PORT_RIGHT_RECEIVE 1
#define MOVE_SEND 17
#define MOVE_SEND_ONCE 18
#define COPY_SEND 19
#define MAKE_SEND 20
#define MAKE_SEND_ONCE 21
#define PORT_SEND 17
#define MACH_SEND_MSG 1
#define MACH_RCV_MSG 2
#define MACH_SEND_TIMEOUT 0x10
#define MACH_RCV_TIMEOUT 0x100
#define COMPLEX 0x80000000u
#define MACH_SEND_INVALID_DEST 0x10000003
#define KERN_OPERATION_TIMED_OUT 49
#define KERN_TERMINATED 37
#define MIG_BAD_ID (-303)
#define VM_FLAGS_ANYWHERE 1

// Mach message types are 4-byte packed, as in <mach/message.h>: an OOL
// descriptor (which holds a pointer) must follow a 4-byte field directly.
#pragma pack(push, 4)
typedef struct { unsigned bits, size, remote, local, voucher; int id; } hdr_t;
typedef struct { unsigned char b[8]; } ndr_t;
static const ndr_t NDR = { { 0, 0, 0, 0, 1, 0, 0, 0 } };
typedef struct { unsigned name, pad1; unsigned short pad2; unsigned char disposition, type; } port_desc_t;
typedef struct { void *address; unsigned char deallocate, copy, pad1, type; unsigned size; } ool_desc_t;

#define SERVICE "com.xnuwin.test.echo"
#define OOL_SIZE (64 * 1024)

// ---- output --------------------------------------------------------------------------
static size_t len(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { write(1, s, len(s)); }
static void num(long v) {
    char b[24]; int i = 23; b[i] = 0;
    int neg = v < 0; if (neg) v = -v;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    if (neg) b[--i] = '-';
    out(b + i);
}
static void hex(u64 v) {
    char b[11]; b[10] = 0;
    for (int i = 9; i >= 2; i--) { b[i] = "0123456789abcdef"[v & 15]; v >>= 4; }
    b[0] = '0'; b[1] = 'x'; out(b);
}
static int failures;
static void check(const char *what, int ok) { out(ok ? "  ok    " : "  FAIL  "); out(what); out("\n"); failures += !ok; }
static int streq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }
static void copystr(char *d, const char *s, int n) { int i = 0; for (; i < n - 1 && s[i]; i++) d[i] = s[i]; for (; i < n; i++) d[i] = 0; }

// ---- bootstrap (MIG, legacy ids) ----------------------------------------------------------
typedef union {
    struct { hdr_t h; unsigned count; port_desc_t d; unsigned trailer[2]; } port;
    struct { hdr_t h; ndr_t ndr; int ret; unsigned trailer[2]; } simple;
} reply_t;

// mach_msg SEND|RCV reuses the request buffer for the reply: one union, like MIG.
static kern_return_t bootstrap_register(mach_port_t bp, const char *name, mach_port_t sp) {
    union { struct { hdr_t h; unsigned count; port_desc_t d; ndr_t ndr; char name[128]; } req; reply_t rep; } m;
    m.req.h = (hdr_t){ COPY_SEND | (MAKE_SEND_ONCE << 8) | COMPLEX, sizeof m.req, bp, mig_get_reply_port(), 0, 403 };
    m.req.count = 1; m.req.d = (port_desc_t){ sp, 0, 0, COPY_SEND, 0 }; m.req.ndr = NDR;
    copystr(m.req.name, name, 128);
    kern_return_t kr = mach_msg(&m, MACH_SEND_MSG | MACH_RCV_MSG, sizeof m.req, sizeof m, m.req.h.local, 0, 0);
    return kr ? kr : m.rep.simple.ret;
}

static kern_return_t bootstrap_look_up(mach_port_t bp, const char *name, mach_port_t *sp) {
    union { struct { hdr_t h; ndr_t ndr; char name[128]; } req; reply_t rep; } m;
    m.req.h = (hdr_t){ COPY_SEND | (MAKE_SEND_ONCE << 8), sizeof m.req, bp, mig_get_reply_port(), 0, 404 };
    m.req.ndr = NDR;
    copystr(m.req.name, name, 128);
    kern_return_t kr = mach_msg(&m, MACH_SEND_MSG | MACH_RCV_MSG, sizeof m.req, sizeof m, m.req.h.local, 0, 0);
    if (kr) return kr;
    if (!(m.rep.port.h.bits & COMPLEX)) return m.rep.simple.ret;
    *sp = m.rep.port.d.name;
    return 0;
}

// ---- protocol between the two test processes --------------------------------------------
typedef struct { hdr_t h; char text[64]; } echo_msg;                          // id 1 / 101
typedef struct { hdr_t h; unsigned count; ool_desc_t d; unsigned sum; } ool_msg;  // id 2 / 102
typedef struct { hdr_t h; unsigned count; port_desc_t d; } port_msg;          // id 3
typedef struct { hdr_t h; } bare_msg;                                         // 99 quit, 103/199 acks
typedef union { echo_msg e; ool_msg o; port_msg p; bare_msg b; char raw[512]; } any_msg;
#pragma pack(pop)

static unsigned pattern(unsigned i) { return (i * 7 + 3) & 255; }

static int run_server(void) {
    mach_port_t bp = 0, port = 0;
    if (task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp) || !bp) { out("server: no bootstrap port\n"); return 1; }
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    mach_port_insert_right(mach_task_self(), port, port, MAKE_SEND);
    kern_return_t kr = bootstrap_register(bp, SERVICE, port);
    out("server: pid "); num(getpid()); out(kr ? " register FAILED\n" : " registered " SERVICE "\n");
    if (kr) return 1;

    for (;;) {
        any_msg m;
        kr = mach_msg(&m, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 20000, 0);
        if (kr) { out("server: receive failed "); hex((unsigned)kr); out("\n"); return 1; }
        mach_port_t reply = m.b.h.remote;
        if (m.b.h.id == 1) {
            echo_msg r = { { MOVE_SEND_ONCE, sizeof r, reply, 0, 0, 101 }, { 0 } };
            int i = 0;
            for (; m.e.text[i] && i < 60; i++) r.text[i] = m.e.text[i];
            r.text[i] = '!';
            mach_msg(&r, MACH_SEND_MSG, sizeof r, 0, 0, 0, 0);
        } else if (m.b.h.id == 2) {
            unsigned sum = 0;
            unsigned char *p = m.o.d.address;
            for (unsigned i = 0; i < m.o.d.size; i++) sum += p[i];
            mach_vm_deallocate(mach_task_self(), (u64)p, m.o.d.size);
            u64 buf = 0;
            mach_vm_allocate(mach_task_self(), &buf, OOL_SIZE, VM_FLAGS_ANYWHERE);
            for (unsigned i = 0; i < OOL_SIZE; i++) ((unsigned char *)buf)[i] = (unsigned char)pattern(i);
            ool_msg r = { { MOVE_SEND_ONCE | COMPLEX, sizeof r, reply, 0, 0, 102 }, 1,
                          { (void *)buf, 1 /* deallocate after send */, 0, 0, 1 /* OOL */, OOL_SIZE }, sum };
            mach_msg(&r, MACH_SEND_MSG, sizeof r, 0, 0, 0, 0);
        } else if (m.b.h.id == 3) {
            // use the send right we were just given: talk to the client's own port
            echo_msg hello = { { MOVE_SEND, sizeof hello, m.p.d.name, 0, 0, 303 }, "hello via a transferred right" };
            mach_msg(&hello, MACH_SEND_MSG, sizeof hello, 0, 0, 0, 0);
            bare_msg r = { { MOVE_SEND_ONCE, sizeof r, reply, 0, 0, 103 } };
            mach_msg(&r, MACH_SEND_MSG, sizeof r, 0, 0, 0, 0);
        } else if (m.b.h.id == 99) {
            bare_msg r = { { MOVE_SEND_ONCE, sizeof r, reply, 0, 0, 199 } };
            mach_msg(&r, MACH_SEND_MSG, sizeof r, 0, 0, 0, 0);
            out("server: done\n");
            return 0;
        }
    }
}

static kern_return_t rpc(mach_port_t svc, void *req, unsigned size, any_msg *rep) {
    hdr_t *h = req;
    h->local = mach_reply_port();
    h->bits |= MAKE_SEND_ONCE << 8;
    kern_return_t kr = mach_msg(req, MACH_SEND_MSG, size, 0, 0, 0, 0);
    if (kr) return kr;
    return mach_msg(rep, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof *rep, h->local, 5000, 0);
}

static int run_client(void) {
    out("client: pid "); num(getpid()); out("\n");
    mach_port_t bp = 0, svc = 0;
    check("task_get_special_port(TASK_BOOTSTRAP_PORT) via the kernel MIG server",
          task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp) == 0 && bp);
    kern_return_t kr = 1;
    // SWITCH_OPTION_WAIT (2): XNU ignores the time for option 0, so that would not wait at all
    for (int i = 0; i < 100 && kr; i++) { kr = bootstrap_look_up(bp, SERVICE, &svc); if (kr) thread_switch(0, 2, 100); }
    check("bootstrap_look_up finds the other process's service", kr == 0 && svc);
    if (kr) return 1;

    any_msg rep;
    echo_msg e = { { COPY_SEND, sizeof e, svc, 0, 0, 1 }, "ping from another process" };
    kr = rpc(svc, &e, sizeof e, &rep);
    check("cross-process request/reply (echo)", kr == 0 && rep.e.h.id == 101 && streq(rep.e.text, "ping from another process!"));

    u64 buf = 0;
    mach_vm_allocate(mach_task_self(), &buf, OOL_SIZE, VM_FLAGS_ANYWHERE);
    unsigned expect = 0;
    for (unsigned i = 0; i < OOL_SIZE; i++) { ((unsigned char *)buf)[i] = (unsigned char)(i ^ 0x5A); expect += (i ^ 0x5A) & 255; }
    ool_msg o = { { COPY_SEND | COMPLEX, sizeof o, svc, 0, 0, 2 }, 1, { (void *)buf, 0, 0, 0, 1, OOL_SIZE }, 0 };
    kr = rpc(svc, &o, sizeof o, &rep);
    check("64 KB out-of-line memory to the other process (checksum matches)", kr == 0 && rep.o.h.id == 102 && rep.o.sum == expect);
    int back_ok = kr == 0 && rep.o.d.address && rep.o.d.size == OOL_SIZE;
    for (unsigned i = 0; back_ok && i < OOL_SIZE; i++) back_ok = ((unsigned char *)rep.o.d.address)[i] == pattern(i);
    check("64 KB out-of-line memory back, mapped into this process", back_ok);
    if (rep.o.d.address) mach_vm_deallocate(mach_task_self(), (u64)rep.o.d.address, rep.o.d.size);

    mach_port_t mine = 0;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &mine);
    port_msg pm = { { COPY_SEND | COMPLEX, sizeof pm, svc, 0, 0, 3 }, 1, { mine, 0, 0, MAKE_SEND, 0 } };
    kr = rpc(svc, &pm, sizeof pm, &rep);
    check("send a port right to the other process", kr == 0 && rep.b.h.id == 103);
    kr = mach_msg(&rep, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof rep, mine, 5000, 0);
    check("  ...and it used that right to message us", kr == 0 && rep.e.h.id == 303 && streq(rep.e.text, "hello via a transferred right"));

    // semaphores
    mach_port_t sem = 0;
    check("semaphore_create (MIG to the task port)", semaphore_create(mach_task_self(), &sem, 0, 0) == 0 && sem);
    check("semaphore_timedwait times out at count 0",
          semaphore_timedwait(sem, (mach_timespec_t){ 0, 50 * 1000 * 1000 }) == KERN_OPERATION_TIMED_OUT);
    semaphore_signal(sem);
    check("semaphore_signal then wait returns at once", semaphore_wait(sem) == 0);
    check("semaphore_destroy", semaphore_destroy(mach_task_self(), sem) == 0);
    check("  waiting on a destroyed semaphore fails", semaphore_wait(sem) != 0);

    // MIG error path: an id the host port does not implement
    union { struct { hdr_t h; ndr_t ndr; } req; reply_t rep; } bad;
    bad.req.h = (hdr_t){ COPY_SEND | (MAKE_SEND_ONCE << 8), sizeof bad.req, mach_host_self(), mig_get_reply_port(), 0, 999999 };
    bad.req.ndr = NDR;
    kr = mach_msg(&bad, MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TIMEOUT, sizeof bad.req, sizeof bad, bad.req.h.local, 5000, 0);
    check("unknown MIG id to the host port -> MIG_BAD_ID reply", kr == 0 && bad.rep.simple.h.id == 999999 + 100 && bad.rep.simple.ret == MIG_BAD_ID);

    // stop the server, then its service port must die with its process
    bare_msg q = { { COPY_SEND, sizeof q, svc, 0, 0, 99 } };
    kr = rpc(svc, &q, sizeof q, &rep);
    check("quit request acknowledged", kr == 0 && rep.b.h.id == 199);
    kr = 0;
    for (int i = 0; i < 100 && kr != MACH_SEND_INVALID_DEST; i++) {
        bare_msg ping = { { COPY_SEND, sizeof ping, svc, 0, 0, 1 } };
        kr = mach_msg(&ping, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof ping, 0, 0, 0, 0);
        if (kr != MACH_SEND_INVALID_DEST) thread_switch(0, 2, 50);      // SWITCH_OPTION_WAIT
    }
    check("after the server process exits, its port is dead (MACH_SEND_INVALID_DEST)", kr == MACH_SEND_INVALID_DEST);

    out(failures ? "SOME CHECKS FAILED\n" : "all checks passed\n");
    return failures ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && streq(argv[1], "server")) _exit(run_server());
    if (argc > 1 && streq(argv[1], "client")) _exit(run_client());
    out("usage: ipc server | ipc client\n");
    _exit(2);
}
