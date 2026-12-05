// macOS x86_64 test program: process exits through libdispatch (DISPATCH_SOURCE_TYPE_PROC, kqueue's EVFILT_PROC in
// a workloop), as launchd watches its jobs. kproc
//   Starts /bin/sleep 1 and waits (10 s at most) for its DISPATCH_PROC_EXIT; then watches a second child, cancels the
//   watch before the child exits, and checks that nothing fires and nothing hangs. Prints how long the exit took.
typedef unsigned long size_t;
typedef unsigned long long u64;
int printf(const char *, ...);
int posix_spawn(int *, const char *, const void *, const void *, char *const[], char *const[]);
int waitpid(int, int *, int);
int gettimeofday(void *, void *);
extern char **environ;
typedef void *dispatch_object;
extern const char _dispatch_source_type_proc[];
dispatch_object dispatch_get_global_queue(long, unsigned long);
dispatch_object dispatch_source_create(const void *, unsigned long, unsigned long, dispatch_object);
void dispatch_set_context(dispatch_object, void *);
void dispatch_source_set_event_handler_f(dispatch_object, void (*)(void *));
void dispatch_resume(dispatch_object);
void dispatch_source_cancel(dispatch_object);
dispatch_object dispatch_semaphore_create(long);
long dispatch_semaphore_wait(dispatch_object, u64);
long dispatch_semaphore_signal(dispatch_object);
u64 dispatch_time(u64, long long);
#define DISPATCH_PROC_EXIT 0x80000000ul
static double now(void) { struct { long s; int us; } tv; gettimeofday(&tv, 0); return tv.s + tv.us / 1e6; }
static int failures;
static void check(const char *what, int ok) { printf("  %s  %s\n", ok ? "ok  " : "FAIL", what); failures += !ok; }
static volatile int fired2;
static void on_exit(void *sem) { dispatch_semaphore_signal(sem); }
static void on_exit2(void *unused) { (void)unused; fired2 = 1; }
static dispatch_object watch(int pid, void (*f)(void *), void *ctx) {
    dispatch_object s = dispatch_source_create(_dispatch_source_type_proc, (unsigned long)pid, DISPATCH_PROC_EXIT,
                                               dispatch_get_global_queue(0, 0));
    if (!s) return 0;
    dispatch_set_context(s, ctx);
    dispatch_source_set_event_handler_f(s, f);
    dispatch_resume(s);
    return s;
}
int main(void) {
    char *argv[] = { "/bin/sleep", "1", 0 };
    int pid = 0, st = 0;
    check("posix_spawn /bin/sleep 1", posix_spawn(&pid, "/bin/sleep", 0, 0, argv, environ) == 0 && pid > 0);
    dispatch_object sem = dispatch_semaphore_create(0);
    double t0 = now();
    check("a proc source on it", watch(pid, on_exit, sem) != 0);
    long timed_out = dispatch_semaphore_wait(sem, dispatch_time(0, 10000000000ll));
    double dt = now() - t0;
    printf("        exit arrived after %.2f s (the child sleeps 1 s)\n", dt);
    check("DISPATCH_PROC_EXIT within 2 s", !timed_out && dt < 2.0);
    waitpid(pid, &st, 0);

    char *argv2[] = { "/bin/sleep", "2", 0 };
    int pid2 = 0;
    posix_spawn(&pid2, "/bin/sleep", 0, 0, argv2, environ);
    dispatch_object s2 = watch(pid2, on_exit2, 0);
    t0 = now();
    dispatch_source_cancel(s2);                  // the watch goes before the process does
    waitpid(pid2, &st, 0);
    dispatch_semaphore_wait(dispatch_semaphore_create(0), dispatch_time(0, 500000000ll));
    check("a cancelled source doesn't fire", !fired2);
    printf(failures ? "%d failed\n" : "all checks passed\n", failures);
    return failures != 0;
}
