// What a crossing costs: a local syscall (answered in the shim), a Mach call
// that goes to xnuwin-server, and a plain function call for comparison.
//   bench [iterations]

typedef unsigned long size_t;
typedef long ssize_t;
typedef unsigned int mach_port_t;
typedef int kern_return_t;
typedef unsigned long long u64;

ssize_t write(int fd, const void *buf, size_t n);
unsigned getuid(void);
void _exit(int) __attribute__((noreturn));
u64 mach_absolute_time(void);
extern mach_port_t mach_task_self_;
kern_return_t semaphore_create(mach_port_t, mach_port_t *, int, int);
kern_return_t semaphore_signal(mach_port_t);

static size_t len(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { write(1, s, len(s)); }
static void num(u64 v) {
    char b[24]; int i = 23; b[i] = 0;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    out(b + i);
}
static void report(const char *what, u64 ns, u64 n) {
    out("  "); out(what); out(": "); num(ns / n); out("."); num(ns * 10 / n % 10); out(" ns per call\n");
}

__attribute__((noinline)) static unsigned plain(unsigned x) { __asm__ volatile(""); return x + 1; }

int main(int argc, char **argv) {
    u64 n = 200000;
    if (argc > 1) { n = 0; for (const char *p = argv[1]; *p; p++) n = n * 10 + (u64)(*p - '0'); }
    unsigned sink = 0;
    u64 t0 = mach_absolute_time();
    for (u64 i = 0; i < n; i++) sink += plain((unsigned)i);
    u64 t1 = mach_absolute_time();
    for (u64 i = 0; i < n; i++) sink += getuid();
    u64 t2 = mach_absolute_time();
    mach_port_t sem = 0;
    semaphore_create(mach_task_self_, &sem, 0, 0);
    u64 m = n / 10 ? n / 10 : 1;
    for (u64 i = 0; i < m; i++) semaphore_signal(sem);
    u64 t3 = mach_absolute_time();
    out("crossing cost ("); num(n); out(" calls):\n");
    report("function call", t1 - t0, n);
    report("getuid (syscall answered in the shim)", t2 - t1, n);
    report("semaphore_signal (to xnuwin-server)", t3 - t2, m);
    _exit(sink == 1);
}
