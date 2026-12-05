// macOS x86_64 test: Mach port sets and mk_timer, as CFRunLoop uses them, through Apple's libSystem.
//   - a message sent to a member is received through the set, under the member's name
//   - a member's message wakes a receiver already blocked on the set (from another thread)
//   - an armed mk_timer's expiry arrives through the set, not before its deadline; a cancelled one doesn't
//   - extracting a member: its messages no longer come through the set
//   - a port in two sets at once: its messages come through either
// Prints "ok ..." / "FAIL ..." lines on stderr; exits 1 on any failure.
typedef unsigned long size_t;
typedef unsigned int mach_port_t;
typedef int kern_return_t;
typedef unsigned long long u64;
typedef void *pthread_t;

typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define printf(...) fprintf(__stderrp, __VA_ARGS__)   // unbuffered: _exit flushes nothing
void _exit(int) __attribute__((noreturn));
extern mach_port_t mach_task_self_;
kern_return_t mach_port_allocate(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, int);
kern_return_t mach_port_insert_member(mach_port_t, mach_port_t, mach_port_t);
kern_return_t mach_port_extract_member(mach_port_t, mach_port_t, mach_port_t);
kern_return_t mach_msg(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t);
mach_port_t mk_timer_create(void);
kern_return_t mk_timer_arm(mach_port_t, u64);
kern_return_t mk_timer_cancel(mach_port_t, u64 *);
kern_return_t mk_timer_destroy(mach_port_t);
u64 mach_absolute_time(void);
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);

typedef struct { unsigned bits, size; mach_port_t remote, local, voucher; int id; } hdr;
typedef struct { hdr h; unsigned char body[128]; } rcvbuf;
#define SEND 1
#define RCV 2
#define RCV_TIMEOUT 0x100
#define RIGHT_RECEIVE 1
#define RIGHT_PORT_SET 3
#define MAKE_SEND 20
#define TIMED_OUT 0x10004003

static int fails;
static void check(const char *what, int ok) { printf("%s %s\n", ok ? "ok  " : "FAIL", what); if (!ok) fails = 1; }

static kern_return_t send_to(mach_port_t p, int id) {
    hdr h = { MAKE_SEND, sizeof h, p, 0, 0, id };
    return mach_msg(&h, SEND, sizeof h, 0, 0, 0, 0);
}
static kern_return_t receive(mach_port_t from, rcvbuf *b, unsigned timeout_ms) {
    return mach_msg(b, RCV | (timeout_ms ? RCV_TIMEOUT : 0), 0, sizeof *b, from, timeout_ms, 0);
}

static mach_port_t set, a, b;
static void *late_sender(void *arg) {
    (void)arg;
    for (volatile long i = 0; i < 20000000; i++) {}   // let the main thread block on the set first
    send_to(b, 202);
    return 0;
}

int main(void) {
    mach_port_t task = mach_task_self_;
    rcvbuf m;
    check("allocate a port set", mach_port_allocate(task, RIGHT_PORT_SET, &set) == 0 && set);
    mach_port_allocate(task, RIGHT_RECEIVE, &a);
    mach_port_allocate(task, RIGHT_RECEIVE, &b);
    check("insert two members", mach_port_insert_member(task, a, set) == 0 && mach_port_insert_member(task, b, set) == 0);

    send_to(a, 101);
    kern_return_t kr = receive(set, &m, 1000);
    check("a member's message through the set", kr == 0 && m.h.id == 101 && m.h.local == a);
    check("then the set is empty", receive(set, &m, 50) == TIMED_OUT);

    pthread_t th;
    pthread_create(&th, 0, late_sender, 0);
    kr = receive(set, &m, 5000);
    pthread_join(th, 0);
    check("a blocked receiver on the set wakes for a member", kr == 0 && m.h.id == 202 && m.h.local == b);

    mach_port_t t = mk_timer_create();
    check("mk_timer_create", t != 0);
    check("the timer joins the set", mach_port_insert_member(task, t, set) == 0);
    u64 start = mach_absolute_time();
    mk_timer_arm(t, start + 100000000ull);            // 100 ms (mach time is ns here)
    kr = receive(set, &m, 2000);
    u64 took = mach_absolute_time() - start;
    check("its expiry comes through the set", kr == 0 && m.h.local == t);
    check("not before the deadline, nor much after", took >= 95000000ull && took < 1000000000ull);
    printf("     (after %llu ms)\n", took / 1000000);

    mk_timer_arm(t, mach_absolute_time() + 100000000ull);
    u64 left = 0;
    mk_timer_cancel(t, &left);
    check("a cancelled timer reports its deadline", left != 0);
    check("and doesn't fire", receive(set, &m, 300) == TIMED_OUT);

    check("extract a member", mach_port_extract_member(task, a, set) == 0);
    send_to(a, 303);
    check("its messages stay off the set", receive(set, &m, 100) == TIMED_OUT);
    check("and come on the port itself", receive(a, &m, 1000) == 0 && m.h.id == 303);

    // one port in several sets, as CFRunLoop has its wake-up port and sources in each mode's set
    mach_port_t set2 = 0;
    mach_port_allocate(task, RIGHT_PORT_SET, &set2);
    check("a member of one set joins a second", mach_port_insert_member(task, b, set2) == 0);
    check("the same set twice: already in it", mach_port_insert_member(task, b, set2) == 0x11);
    send_to(b, 404);
    kr = receive(set2, &m, 1000);
    check("its message comes through the second set", kr == 0 && m.h.id == 404 && m.h.local == b);
    send_to(b, 405);
    kr = receive(set, &m, 1000);
    check("and through the first", kr == 0 && m.h.id == 405 && m.h.local == b);
    check("taken out of the second, still in the first", mach_port_extract_member(task, b, set2) == 0);
    send_to(b, 406);
    check("not on the second set any more", receive(set2, &m, 100) == TIMED_OUT);
    check("still on the first", receive(set, &m, 1000) == 0 && m.h.id == 406);
    mk_timer_destroy(t);
    _exit(fails);
}
