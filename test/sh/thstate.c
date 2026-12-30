// thread_get_state of another thread: one that computes, one that waits in the kernel. rsp must lie in its stack, below a
// variable of its, and a mark kept in a register or on the stack must be found from rsp up (what a garbage collector does).   thstate
typedef unsigned long u64; typedef struct opaque *pthread_t;
extern int printf(const char *, ...), pthread_create(pthread_t *, const void *, void *(*)(void *), void *), usleep(unsigned), pause(void); extern pthread_t pthread_self(void);
extern unsigned pthread_mach_thread_np(pthread_t), mach_thread_self(void); extern void *pthread_get_stackaddr_np(pthread_t); extern u64 pthread_get_stacksize_np(pthread_t);
extern int thread_suspend(unsigned), thread_resume(unsigned), thread_get_state(unsigned, int, unsigned *, unsigned *);
static volatile u64 local[2]; static volatile int ready[2]; static volatile u64 key = 0x5A17; static int bad;
static void check(int ok, const char *what) { printf("%s %s\n", ok ? "PASS" : "FAIL", what); bad += !ok; }
static void *spin(void *a) { u64 mark = key * 0x100010001ul; local[0] = (u64)&a; ready[0] = 1; for (u64 n = 0;; n++) __asm__ volatile("" : "+r"(mark), "+r"(n)); }
static void *wait_(void *a) { u64 mark = key * 0x300010001ul; local[1] = (u64)&a; ready[1] = 1; for (;;) { __asm__ volatile("" : "+r"(mark)); pause(); } }
int main(void) {
    pthread_t t[2]; pthread_create(&t[0], 0, spin, 0); pthread_create(&t[1], 0, wait_, 0); while (!ready[0] || !ready[1]) usleep(1000); usleep(50000);
    static const char *nm[2] = { "computing", "waiting" };
    for (int i = 0; i < 2; i++) {
        u64 s[23] = { 0 }; unsigned n = 42, p = pthread_mach_thread_np(t[i]); char w[90]; extern int snprintf(char *, u64, const char *, ...);
        int k1 = thread_suspend(p), k2 = thread_get_state(p, 4, (unsigned *)s, &n);
        u64 top = (u64)pthread_get_stackaddr_np(t[i]), lo = top - pthread_get_stacksize_np(t[i]), mark = key * (i ? 0x300010001ul : 0x100010001ul); int found = 0;
        for (int r = 0; r < 16; r++) if (r != 7 && s[r] == mark) found = 1;
        if (s[7] > lo && s[7] < top) for (u64 a = s[7] & ~7ul; a < top; a += 8) if (*(u64 *)a == mark) found = 1;
        snprintf(w, sizeof w, "%s: answers (%d, %d, count %u)", nm[i], k1, k2, n); check(!k1 && !k2 && n == 42, w);
        snprintf(w, sizeof w, "%s: rsp in its stack, below its variable (or its red zone)", nm[i]); check(s[7] > lo && s[7] - 128 <= local[i], w);
        snprintf(w, sizeof w, "%s: its value is found", nm[i]); check(found, w);
        unsigned g[44] = { 0 }; n = 44; k2 = thread_get_state(p, 7, g, &n); check(!k2 && n == 44 && g[0] == 4 && g[1] == 42, "the general flavor");
        n = 3; k2 = thread_get_state(p, 4, g, &n); check(k2 == 4, "too little room is refused"); check(!thread_resume(p), "goes on");
    }
    return bad;
}
