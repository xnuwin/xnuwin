// macOS x86_64 test program: libdispatch timers (kevent EVFILT_TIMER underneath, loader/workq.c).
//   dtimer [ms] [seconds] [first-ms]: a repeating timer on a serial queue of its own, every ms milliseconds (default 4) for
//   seconds (default 2); prints the ticks and exits 0 when at least half the expected ticks arrived.
typedef unsigned long size_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;
typedef unsigned long uintptr_t;
typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
void _exit(int) __attribute__((noreturn));
int atoi(const char *);

static volatile long ticks;
static void tick(void *ctx) { (void)ctx; ticks++; }

int main(int argc, char **argv) {
    int ms = argc > 1 ? atoi(argv[1]) : 4, secs = argc > 2 ? atoi(argv[2]) : 2, delay = argc > 3 ? atoi(argv[3]) : 0;
    void *sys = dlopen("/usr/lib/libSystem.B.dylib", 1);
    void *(*queue_create)(const char *, void *) = dlsym(sys, "dispatch_queue_create");
    void *(*source_create)(const void *, uintptr_t, uintptr_t, void *) = dlsym(sys, "dispatch_source_create");
    void (*set_timer)(void *, uint64_t, uint64_t, uint64_t) = dlsym(sys, "dispatch_source_set_timer");
    void (*set_handler)(void *, void (*)(void *)) = dlsym(sys, "dispatch_source_set_event_handler_f");
    void (*resume)(void *) = dlsym(sys, "dispatch_resume");
    uint64_t (*dtime)(uint64_t, int64_t) = dlsym(sys, "dispatch_time");
    const void *timer_type = dlsym(sys, "_dispatch_source_type_timer");
    unsigned (*usleep)(unsigned) = dlsym(sys, "usleep");
    if (!queue_create || !source_create || !set_timer || !set_handler || !resume || !dtime || !timer_type || !usleep) {
        say("dlsym failed\n");
        _exit(2);
    }
    void *q = queue_create("dtimer", 0);
    void *t = source_create(timer_type, 0, 0, q);
    set_handler(t, tick);
    set_timer(t, dtime(0, (int64_t)delay * 1000000), (uint64_t)ms * 1000000ull, 1000000ull);
    resume(t);
    long last = 0;
    for (int i = 0; i < secs * 4; i++) {
        usleep(250000);
        long now = ticks;
        say("%.2f s: %ld ticks (+%ld)\n", (i + 1) / 4.0, now, now - last);
        last = now;
    }
    long expect = (long)secs * 1000 / ms;
    say(ticks >= expect / 2 ? "ok: %ld of %ld ticks\n" : "FAIL: %ld of %ld ticks\n", (long)ticks, expect);
    _exit(ticks >= expect / 2 ? 0 : 1);
}
