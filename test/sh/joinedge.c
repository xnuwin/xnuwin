// A thread's pthread is freed while the thread still runs, as the thread that joins it does: what may go wrong then.    joinedge
// A thread that makes only traps needs nothing of its pthread, so on a Mac it runs on. (libpthread still has
// it in its list, so all threads start before the first one is freed.) One line for each check; ends with the number of failed ones.
extern int printf(const char *, ...), pthread_create(void **, void *, void *(*)(void *), void *), pthread_join(void *, void **), munmap(void *, unsigned long), swtch_pri(int), fork(void), waitpid(int, int *, int);
extern int pthread_attr_init(void *), pthread_attr_setstacksize(void *, unsigned long); extern void *mmap(void *, unsigned long, int, int, int, long); extern unsigned long mach_absolute_time(void); extern void _exit(int), __bsdthread_terminate(void *, unsigned long, unsigned, unsigned);
#define P(t) ((char *)((unsigned long)(t) & ~0xffful))
#define SEC 1000000000ul
static volatile long go[8], ticks[8]; static int bad;
static void ok(int y, const char *s) { printf("%s %s\n", y ? "ok  " : "FAIL", s); bad += !y; }
static void wait_ns(unsigned long n) { unsigned long t = mach_absolute_time(); while (mach_absolute_time() - t < n) swtch_pri(0); }
static void *runs(void *a) { long i = (long)a; while (!go[i]) { ticks[i]++; swtch_pri(0); } __bsdthread_terminate(0, 0, 0, 0); return 0; }
static int moves(long i) { long t = ticks[i]; wait_ns(SEC / 20); return ticks[i] > t; }
static void *start(long i) { void *t = 0; pthread_create(&t, 0, runs, (void *)i); while (!ticks[i]) swtch_pri(0); return t; }
static int all(char *p, unsigned long n, char v) { for (unsigned long i = 0; i < n; i++) if (p[i] != v) return 0; return 1; }
static void fill(char *p, unsigned long n, char v) { for (unsigned long i = 0; i < n; i++) ((volatile char *)p)[i] = v; }
static char *fixed(char *p) { return mmap(p, 0x2000, 3, 0x1012, -1, 0); }              // MAP_FIXED | MAP_ANON | MAP_PRIVATE
static volatile long waiting, leave; static void *waits(void *a) { __sync_fetch_and_add(&waiting, 1); while (!leave) swtch_pri(0); return a; }
int main(void) {
    int st = 0;
    static char attr[64]; pthread_attr_init(attr); pthread_attr_setstacksize(attr, 0x8000); static void *many[1200]; int n = 0; while (n < 1200 && !pthread_create(&many[n], attr, waits, 0)) n++;
    while (waiting < n) swtch_pri(0); leave = 1; int j = 0; for (int i = 0; i < n; i++) j += !pthread_join(many[i], 0); printf("     %d threads at once\n", n); ok(n > 1022 && j == n, "more threads than the first list holds, all joined");
    void *t = start(0), *t2 = start(2), *t3 = start(3), *u = start(4);
    ok(!munmap(P(t), 0x2000) && moves(0), "freed: the thread runs on");
    ok(!munmap(P(t), 0x2000) && !munmap(P(t) + 0x1000, 0x1000) && moves(0), "the same part freed twice, and a page of it");
    int c = fork(); if (!c) { unsigned long b = mach_absolute_time(); char *p = fixed(P(t)); if (p != P(t)) _exit(2); if (mach_absolute_time() - b > SEC / 20) _exit(5); if (!all(p, 0x2000, 0)) _exit(3); fill(p, 0x2000, 7); wait_ns(SEC / 20); _exit(all(p, 0x2000, 7) ? 0 : 4); }
    ok(c > 0 && waitpid(c, &st, 0) == c && !st, "a fork meanwhile: the child uses the address, at once"); ok(moves(0), "  and the thread still runs");
    go[0] = 1; char *p = fixed(P(t)); ok(p == P(t) && all(p, 0x2000, 0), "the thread ends while something new is put there"); if (p == P(t)) { fill(p, 0x2000, 9); wait_ns(SEC / 5); ok(all(p, 0x2000, 9), "  which stays"); }
    munmap(P(t2) + 0x1000, 0x1000); ok(moves(2), "only the second page freed"); go[2] = 1; wait_ns(SEC / 20);
    munmap(P(t3), 0x2000); unsigned long b = mach_absolute_time(); go[4] = 1; ok(moves(3) && !munmap(P(u), 0x2000), "one thread never ends: another ends and is freed"); ok(mach_absolute_time() - b < 2 * SEC, "  without waiting for it");
    b = mach_absolute_time(); p = fixed(P(t3)); b = mach_absolute_time() - b; printf("     %lu ms\n", b / 1000000); ok(p == P(t3) && b < SEC / 2, "something new where a thread that never ends still is: not a long wait");
    printf("%d failed\n", bad); return bad;
}
