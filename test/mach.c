// macOS x86_64 test: threads + Mach traps, through Apple's own libSystem.
//
//   - Mach: task/thread/reply ports, port rights, mach_msg, mach_vm_*
//   - pthread_create x4 (Apple's libpthread: bsdthread_create underneath), each
//     thread checking that errno and its pthread_setspecific value (TSD slots,
//     swapped with the TEB at every crossing) survive thousands of round trips
//     into Windows while the other threads interleave

typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned int mach_port_t;
typedef int kern_return_t;
typedef unsigned long u64;
typedef void *pthread_t;
typedef unsigned long pthread_key_t;

ssize_t write(int fd, const void *buf, size_t n);
int getpid(void);
void _exit(int) __attribute__((noreturn));
int *__error(void);
#define errno (*__error())

extern mach_port_t mach_task_self_;
#define mach_task_self() mach_task_self_
mach_port_t mach_thread_self(void);
mach_port_t mach_reply_port(void);
kern_return_t mach_vm_allocate(mach_port_t, u64 *, u64, int);
kern_return_t mach_vm_deallocate(mach_port_t, u64, u64);
kern_return_t mach_port_allocate(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, int);
kern_return_t mach_port_deallocate(mach_port_t, mach_port_t);
kern_return_t mach_port_extract_right(mach_port_t, mach_port_t, int, mach_port_t *, int *);
kern_return_t mach_msg(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t);
kern_return_t thread_switch(mach_port_t, int, unsigned);
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
pthread_t pthread_self(void);
int pthread_threadid_np(pthread_t, u64 *);
int pthread_key_create(pthread_key_t *, void (*)(void *));
int pthread_setspecific(pthread_key_t, const void *);
void *pthread_getspecific(pthread_key_t);

#define VM_FLAGS_ANYWHERE 1
#define MACH_PORT_RIGHT_RECEIVE 1
#define MACH_MSG_TYPE_COPY_SEND 19
#define MACH_MSG_TYPE_MAKE_SEND 20
#define MACH_MSG_TYPE_MAKE_SEND_ONCE 21
#define MACH_MSG_TYPE_PORT_SEND 17
#define MACH_MSG_TYPE_PORT_SEND_ONCE 18
#define MACH_SEND_MSG 1
#define MACH_RCV_MSG 2
#define MACH_RCV_TIMEOUT 0x100
#define MACH_RCV_TIMED_OUT 0x10004003

typedef struct { unsigned bits, size, remote, local, voucher; int id; } mach_msg_header_t;
typedef struct { mach_msg_header_t h; int thread_no, ok, iterations; } report_msg;
typedef struct { report_msg m; unsigned trailer[2]; } report_rcv;

static inline u64 gs_slot0(void) { u64 v; __asm__ volatile("movq %%gs:0x0, %0" : "=r"(v)); return v; }

// ---- output ----------------------------------------------------------------------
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
    char b[19]; b[18] = 0;
    for (int i = 17; i >= 2; i--) { b[i] = "0123456789abcdef"[v & 15]; v >>= 4; }
    b[0] = '0'; b[1] = 'x'; out(b);
}
static int failures;
static void check(const char *what, int ok) { out(ok ? "  ok    " : "  FAIL  "); out(what); out("\n"); failures += !ok; }

// ---- threads ------------------------------------------------------------------------
#define NTHREADS 4
#define ITER 3000
static mach_port_t report_port;
static pthread_key_t key;

static void send_report(int no, int ok, int iters) {
    report_msg m = { { MACH_MSG_TYPE_COPY_SEND, sizeof m, report_port, 0, 0, 1000 + no }, no, ok, iters };
    mach_msg(&m, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0);
}

static void *worker(void *arg) {
    int no = (int)(long)arg;
    int ok = gs_slot0() == (u64)pthread_self();      // gs:[0] is this thread's pthread
    ok = ok && mach_thread_self() != 0;
    errno = 100 + no;
    pthread_setspecific(key, (void *)(long)(0xABC0 + no));
    ok = ok && pthread_getspecific(key) == (void *)(long)(0xABC0 + no);   // at once, no syscall in between
    int i, e = 0;
    void *v = 0;
    for (i = 0; i < ITER && ok; i++) {
        if (i & 1) thread_switch(0, 0, 0); else getpid();   // Windows round trips, other threads interleave
        e = errno; v = pthread_getspecific(key);
        if (e != 100 + no || v != (void *)(long)(0xABC0 + no)) ok = 0;
    }
    if (!ok) { out("        thread "); num(no); out(" saw errno "); num(e); out(", key value "); hex((u64)v); out("\n"); }
    send_report(no, ok, i);
    return 0;
}

// ---- tests ----------------------------------------------------------------------------
int main(void) {
    out("threads + Mach traps\n");

    // ports
    check("mach_task_self() is a port name", mach_task_self() != 0);
    mach_port_t th = mach_thread_self();
    check("mach_thread_self() is a port name, different from the task port", th && th != mach_task_self());
    u64 tid = 0;
    pthread_threadid_np(0, &tid);
    out("        task "); hex(mach_task_self()); out(", thread "); hex(th); out(", thread id "); num((long)tid); out("\n");

    // VM
    u64 a = 0;
    kern_return_t kr = mach_vm_allocate(mach_task_self(), &a, 1 << 20, VM_FLAGS_ANYWHERE);
    int vmok = kr == 0 && a != 0;
    if (vmok) { unsigned char *p = (unsigned char *)a; p[0] = 1; p[(1 << 20) - 1] = 2; vmok = p[0] == 1 && p[(1 << 20) - 1] == 2; }
    check("mach_vm_allocate 1 MB, writable at both ends", vmok);
    check("mach_vm_deallocate", mach_vm_deallocate(mach_task_self(), a, 1 << 20) == 0);

    // Mach IPC on one thread: send to self with a reply port, receive
    mach_port_t port = 0;
    check("mach_port_allocate (receive right)", mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) == 0 && port);
    check("mach_port_insert_right (make send)", mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND) == 0);
    mach_port_t reply = mach_reply_port();
    report_msg m = { { MACH_MSG_TYPE_COPY_SEND | (MACH_MSG_TYPE_MAKE_SEND_ONCE << 8), sizeof m, port, reply, 0, 4242 }, 7, 1, 0 };
    check("mach_msg send", mach_msg(&m, MACH_SEND_MSG, sizeof m, 0, 0, 0, 0) == 0);
    report_rcv r;
    kr = mach_msg(&r, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof r, port, 1000, 0);
    check("mach_msg receive", kr == 0);
    check("  received id, payload and size", r.m.h.id == 4242 && r.m.thread_no == 7 && r.m.h.size == sizeof m);
    // as in XNU, the send-once reply right arrives under its own new name
    check("  header: remote = a send-once right for the reply, local = destination",
          r.m.h.remote != 0 && r.m.h.remote != reply && r.m.h.local == port &&
          (r.m.h.bits & 0x1F) == MACH_MSG_TYPE_PORT_SEND_ONCE && ((r.m.h.bits >> 8) & 0x1F) == MACH_MSG_TYPE_PORT_SEND);
    check("  minimal trailer appended", r.trailer[0] == 0 && r.trailer[1] == 8);
    // QuartzCore makes a send-once right of a receive right so, for a commit that waits on a fence
    mach_port_t so = 0; int sot = 0;
    check("mach_port_extract_right (make send-once)",
          mach_port_extract_right(mach_task_self(), port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &so, &sot) == 0 &&
          so && so != port && sot == MACH_MSG_TYPE_PORT_SEND_ONCE);
    check("mach_msg receive timeout on an empty port",
          mach_msg(&r, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof r, port, 20, 0) == MACH_RCV_TIMED_OUT);

    // threads, through Apple's libpthread
    check("pthread_key_create", pthread_key_create(&key, 0) == 0);
    check("gs:[0] is the main thread's pthread", gs_slot0() == (u64)pthread_self());
    errno = 55;
    pthread_setspecific(key, (void *)0x1111);
    report_port = port;
    pthread_t t[NTHREADS];
    int started = 0;
    for (int i = 0; i < NTHREADS; i++) started += pthread_create(&t[i], 0, worker, (void *)(long)i) == 0;
    check("pthread_create x4", started == NTHREADS);

    int seen = 0, all_ok = 1;
    for (int i = 0; i < started; i++) {
        kr = mach_msg(&r, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof r, port, 10000, 0);
        if (kr) { out("        receive failed: "); hex((u64)kr); out("\n"); all_ok = 0; break; }
        int no = r.m.thread_no;
        out("        thread "); num(no); out(r.m.ok ? ": ok after " : ": FAILED after "); num(r.m.iterations); out(" round trips\n");
        if (no < 0 || no >= NTHREADS || (seen & (1 << no))) all_ok = 0;
        seen |= 1 << no;
        all_ok &= r.m.ok;
    }
    check("each thread kept its own errno and pthread key value across round trips, reported via mach_msg",
          all_ok && seen == (1 << NTHREADS) - 1);
    int joined = 0;
    for (int i = 0; i < started; i++) joined += pthread_join(t[i], 0) == 0;
    check("pthread_join x4", joined == started);
    check("main thread's errno and key value untouched by the workers", errno == 55 && pthread_getspecific(key) == (void *)0x1111);

    out(failures ? "SOME CHECKS FAILED\n" : "all checks passed\n");
    _exit(failures ? 1 : 0);
}
