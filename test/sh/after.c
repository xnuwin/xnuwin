// dispatch_after in a program that does nothing else (the menu bar's clock) comes on time, one after the other:  after [SECONDS...]
extern int printf(const char *, ...), atoi(const char *), fflush(void *); extern void exit(int); extern unsigned sleep(unsigned);
typedef unsigned long long u64; typedef long long i64; struct tv { long s; int u; };
extern u64 dispatch_time(u64, i64), dispatch_walltime(void *, i64), mach_continuous_time(void), mach_absolute_time(void); extern int gettimeofday(struct tv *, void *);
extern void dispatch_after_f(u64, void *, void *, void (*)(void *)), dispatch_main(void); extern void *dispatch_get_global_queue(long, unsigned long);
extern char _dispatch_main_q;
static double now(void) { struct tv t; gettimeofday(&t, 0); return t.s + t.u / 1e6; }
static int plan[16] = { 2, 5, 11, 16 }, n = 4, i, bad; static double due;
static void go(void *c) {
    if (i) { double late = now() - due; int ok = late > -0.05 && late < plan[i - 1] / 10.0 + 0.3; bad |= !ok; printf("%s after %d s: %.2f s late\n", ok ? "ok  " : "FAIL", plan[i - 1], late); fflush(0); }
    if (i == n) exit(bad);
    due = now() + plan[i]; i++;
    dispatch_after_f((i & 1) ? dispatch_time(0, plan[i - 1] * 1000000000ll) : dispatch_walltime(0, plan[i - 1] * 1000000000ll), &_dispatch_main_q, 0, go);
}
int main(int argc, char **argv) {
    for (int k = 1; k < argc && k < 16; k++) { plan[k - 1] = atoi(argv[k]); n = k; }
    go(0); dispatch_main(); return 0;
}
