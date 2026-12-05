// Contended pthread rwlocks (psynch_rw_rdlock / _wrlock / _unlock, loader/psynch_rw.c):
// readers and writers that really block on each other, through Apple's libpthread.
// Writers bump two counters with the lock held; readers check they are equal and
// that no writer is inside with them. XNUWIN_PSYNCH=1 makes the loader count the
// kernel calls (stderr), to confirm the contended path ran.
typedef unsigned long size_t;
typedef struct { long sig; char opaque[192]; } pthread_rwlock_t;
typedef struct _opaque_pthread_t *pthread_t;
#define PTHREAD_RWLOCK_INITIALIZER { 0x2DA8B3B4, { 0 } }
#define EBUSY 16

int printf(const char *, ...);
long write(int, const void *, size_t);
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
int pthread_rwlock_init(pthread_rwlock_t *, const void *);
int pthread_rwlock_destroy(pthread_rwlock_t *);
int pthread_rwlock_rdlock(pthread_rwlock_t *);
int pthread_rwlock_wrlock(pthread_rwlock_t *);
int pthread_rwlock_unlock(pthread_rwlock_t *);
int pthread_rwlock_tryrdlock(pthread_rwlock_t *);
int pthread_rwlock_trywrlock(pthread_rwlock_t *);
unsigned long long mach_absolute_time(void);
struct sigaction { void (*handler)(int); unsigned mask; int flags; };
int sigaction(int, const struct sigaction *, struct sigaction *);
int pthread_kill(pthread_t, int);
int pthread_sigmask(int, const unsigned *, unsigned *);
#define SIG_BLOCK 1
#define SIGUSR1 30

static int failures;
static void check(int ok, const char *what) { printf("  %s    %s\n", ok ? "ok" : "FAIL", what); if (!ok) failures++; }

#define inc(p) __atomic_add_fetch((p), 1, __ATOMIC_SEQ_CST)
#define dec(p) __atomic_sub_fetch((p), 1, __ATOMIC_SEQ_CST)
#define ld(p)  __atomic_load_n((p), __ATOMIC_SEQ_CST)

// libpthread's rwlock reads the thread id as %gs:-8 (EDEADLK check). The loader now sets it before a new thread
// runs, as XNU does; this used to be a syscall to make it settle. Threads start right away to keep that covered.
static void settle_thread(void) { }

struct run {
    pthread_rwlock_t *l;
    int writers, readers, witers, riters;
    volatile long a, b;                 // written only under the write lock
    int readers_in, writers_in, max_readers;
    int bad_pair, bad_excl, bad_ret, last_bad;
    long reads_done;
};

static void bad_ret(struct run *r, int code) { inc(&r->bad_ret); r->last_bad = code; }

static void *writer(void *arg) {
    struct run *r = arg;
    settle_thread();
    for (int i = 0; i < r->witers; i++) {
        int e;
        if ((e = pthread_rwlock_wrlock(r->l))) bad_ret(r, 1000 + e);
        if (inc(&r->writers_in) != 1 || ld(&r->readers_in) != 0) inc(&r->bad_excl);
        long a = r->a;
        for (volatile int k = 0; k < 50; k++) {}
        r->a = a + 1;
        for (volatile int k = 0; k < 50; k++) {}
        r->b = r->b + 1;
        dec(&r->writers_in);
        if ((e = pthread_rwlock_unlock(r->l))) bad_ret(r, 2000 + e);
        for (volatile int k = 0; k < 100; k++) {}      // let the readers in between
    }
    return 0;
}

static void *reader(void *arg) {
    struct run *r = arg;
    settle_thread();
    for (int i = 0; i < r->riters; i++) {
        int e;
        if ((e = pthread_rwlock_rdlock(r->l))) bad_ret(r, 3000 + e);
        int n = inc(&r->readers_in), m;
        while (n > (m = ld(&r->max_readers)) &&
               !__atomic_compare_exchange_n(&r->max_readers, &m, n, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {}
        if (ld(&r->writers_in) != 0) inc(&r->bad_excl);
        long a = r->a;
        for (volatile int k = 0; k < 50; k++) {}
        long b = r->b;
        if (a != b) inc(&r->bad_pair);
        dec(&r->readers_in);
        inc(&r->reads_done);
        if ((e = pthread_rwlock_unlock(r->l))) bad_ret(r, 4000 + e);
    }
    return 0;
}

static void run(struct run *r, const char *name) {
    pthread_t t[32];
    int n = 0;
    unsigned long long t0 = mach_absolute_time();
    for (int i = 0; i < r->writers || i < r->readers; i++) {     // interleaved: all start together
        if (i < r->writers) pthread_create(&t[n++], 0, writer, r);
        if (i < r->readers) pthread_create(&t[n++], 0, reader, r);
    }
    for (int i = 0; i < n; i++) pthread_join(t[i], 0);
    unsigned long long ms = (mach_absolute_time() - t0) / 1000000;
    long want = (long)r->writers * r->witers;
    printf("  %s: %d writers x %d, %d readers x %d: %llu ms, up to %d readers at once\n",
           name, r->writers, r->witers, r->readers, r->riters, ms, r->max_readers);
    check(r->a == want && r->b == want, "every write landed (writers excluded each other)");
    check(r->bad_pair == 0, "readers never saw a half-done write");
    check(r->bad_excl == 0, "no reader beside a writer, no two writers");
    check(r->bad_ret == 0, "every lock and unlock returned 0");
    check(r->reads_done == (long)r->readers * r->riters, "every read completed");
    if (r->bad_pair || r->bad_excl || r->bad_ret)
        printf("        (torn reads %d, exclusion violations %d, bad returns %d, last 1000*op+errno %d)\n",
               r->bad_pair, r->bad_excl, r->bad_ret, r->last_bad);
}

static pthread_rwlock_t l1 = PTHREAD_RWLOCK_INITIALIZER;
static pthread_rwlock_t l2, l3;

static int try_rd, try_wr;
static void *try_both(void *arg) {     // from another thread: the same thread would get EDEADLK
    pthread_rwlock_t *l = arg;
    settle_thread();
    if ((try_rd = pthread_rwlock_tryrdlock(l)) == 0) pthread_rwlock_unlock(l);
    if ((try_wr = pthread_rwlock_trywrlock(l)) == 0) pthread_rwlock_unlock(l);
    return 0;
}
static void try_from_thread(pthread_rwlock_t *l) {
    pthread_t t;
    pthread_create(&t, 0, try_both, l);
    pthread_join(t, 0);
}

// 5: a reader blocked in the kernel is interrupted by signals (EINTR inside
// libpthread, which calls again) and still gets the lock once it is free
static pthread_rwlock_t l4;
static volatile int handled, blocked_ret = -1;
static void on_usr1(int sig) { (void)sig; handled++; }
static void *blocked_reader(void *arg) {
    (void)arg;
    settle_thread();
    blocked_ret = pthread_rwlock_rdlock(&l4);
    if (blocked_ret == 0) pthread_rwlock_unlock(&l4);
    return 0;
}
static void spin_ms(unsigned ms) { unsigned long long t = mach_absolute_time(); while (mach_absolute_time() - t < ms * 1000000ull) {} }

int main(void) {
    unsigned long long t0 = mach_absolute_time();

    // 1: balanced, static initializer
    static struct run r1 = { &l1, 4, 4, 10000, 10000 };
    run(&r1, "mixed");

    // 2: read-mostly, pthread_rwlock_init: readers share, a writer cuts in now and then
    pthread_rwlock_init(&l2, 0);
    static struct run r2 = { &l2, 1, 8, 2000, 10000 };
    run(&r2, "read-mostly");
    check(r2.max_readers > 1, "readers held the lock together");

    // 3: write-heavy
    pthread_rwlock_init(&l3, 0);
    static struct run r3 = { &l3, 6, 2, 5000, 5000 };
    run(&r3, "write-heavy");

    // 4: try-locks against a held lock, from another thread
    pthread_rwlock_rdlock(&l2);
    try_from_thread(&l2);
    pthread_rwlock_unlock(&l2);
    check(try_rd == 0 && try_wr == EBUSY, "read-held: tryrdlock succeeds, trywrlock is EBUSY");
    pthread_rwlock_wrlock(&l2);
    try_from_thread(&l2);
    pthread_rwlock_unlock(&l2);
    check(try_rd == EBUSY && try_wr == EBUSY, "write-held: tryrdlock and trywrlock are EBUSY");
    try_from_thread(&l2);
    check(try_rd == 0 && try_wr == 0, "unlocked: both try-locks succeed");
    check(pthread_rwlock_destroy(&l2) == 0 && pthread_rwlock_destroy(&l3) == 0, "destroy the unlocked rwlocks");

    pthread_rwlock_init(&l4, 0);
    struct sigaction sa = { on_usr1, 0, 0 };
    sigaction(SIGUSR1, &sa, 0);
    pthread_rwlock_wrlock(&l4);
    pthread_t bt;
    pthread_create(&bt, 0, blocked_reader, 0);         // created before main blocks SIGUSR1: it may take it
    unsigned usr1 = 1u << (SIGUSR1 - 1), old;
    pthread_sigmask(SIG_BLOCK, &usr1, &old);           // pthread_kill is process-directed here: keep it off main
    spin_ms(100);
    for (int i = 0; i < 3; i++) { pthread_kill(bt, SIGUSR1); spin_ms(50); }
    int still = blocked_ret == -1;
    pthread_rwlock_unlock(&l4);
    pthread_join(bt, 0);
    pthread_sigmask(3, &old, 0);                        // SIG_SETMASK
    check(handled == 3 && still && blocked_ret == 0, "a blocked reader takes 3 signals, keeps waiting, then gets the lock");
    if (handled != 3 || !still || blocked_ret)
        printf("        (signals handled %d, still waiting before unlock %d, rdlock returned %d)\n", handled, still, blocked_ret);

    printf("  (%llu ms in all)\n", (mach_absolute_time() - t0) / 1000000);
    printf(failures ? "FAILED\n" : "all checks passed\n");
    return failures != 0;
}
