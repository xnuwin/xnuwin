// Contended pthread mutexes and condition variables (the psynch syscalls):
// threads that really block on each other, through Apple's libpthread.
typedef unsigned long size_t;
typedef struct { long sig; char opaque[56]; } pthread_mutex_t;
typedef struct { long sig; char opaque[40]; } pthread_cond_t;
typedef struct _opaque_pthread_t *pthread_t;
struct timespec { long tv_sec; long tv_nsec; };
#define PTHREAD_MUTEX_INITIALIZER { 0x32AAABA7, { 0 } }
#define PTHREAD_COND_INITIALIZER { 0x3CB0B1BB, { 0 } }

int printf(const char *, ...);
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);
int pthread_mutex_lock(pthread_mutex_t *);
int pthread_mutex_unlock(pthread_mutex_t *);
int pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);
int pthread_cond_signal(pthread_cond_t *);
int pthread_cond_broadcast(pthread_cond_t *);
int pthread_cond_timedwait_relative_np(pthread_cond_t *, pthread_mutex_t *, const struct timespec *);
unsigned long long mach_absolute_time(void);

static int failures;
static void check(int ok, const char *what) { printf("  %s    %s\n", ok ? "ok" : "FAIL", what); if (!ok) failures++; }

// 1: four threads, one mutex, a counter that only adds up if the mutex holds
static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
static volatile long counter;
static void *adder(void *arg) {
    (void)arg;
    for (int i = 0; i < 200000; i++) {
        pthread_mutex_lock(&m);
        long c = counter;
        for (volatile int k = 0; k < 20; k++) {}        // hold it a while: others must wait
        counter = c + 1;
        pthread_mutex_unlock(&m);
    }
    return 0;
}

// 2: producer/consumer on a ring of 8 through two condition variables
static pthread_mutex_t qm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t notempty = PTHREAD_COND_INITIALIZER, notfull = PTHREAD_COND_INITIALIZER;
static int ring[8], head, tail, count;
static long consumed_sum;
#define ITEMS 20000
static void *producer(void *arg) {
    (void)arg;
    for (int i = 1; i <= ITEMS; i++) {
        pthread_mutex_lock(&qm);
        while (count == 8) pthread_cond_wait(&notfull, &qm);
        ring[head] = i; head = (head + 1) & 7; count++;
        pthread_cond_signal(&notempty);
        pthread_mutex_unlock(&qm);
    }
    return 0;
}
static void *consumer(void *arg) {
    (void)arg;
    for (int i = 0; i < ITEMS / 2; i++) {
        pthread_mutex_lock(&qm);
        while (count == 0) pthread_cond_wait(&notempty, &qm);
        consumed_sum += ring[tail]; tail = (tail + 1) & 7; count--;
        pthread_cond_signal(&notfull);
        pthread_mutex_unlock(&qm);
    }
    return 0;
}

// 3: broadcast releases every waiter
static pthread_mutex_t gm = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t go = PTHREAD_COND_INITIALIZER;
static int started, released, gate_open;
static void *waiter(void *arg) {
    (void)arg;
    pthread_mutex_lock(&gm);
    started++;
    while (!gate_open) pthread_cond_wait(&go, &gm);
    released++;
    pthread_mutex_unlock(&gm);
    return 0;
}

int main(void) {
    pthread_t t[4];
    unsigned long long t0 = mach_absolute_time();
    for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, adder, 0);
    for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
    check(counter == 800000, "mutex: 4 threads x 200000 increments under contention add up");
    printf("        (%llu ms)\n", (mach_absolute_time() - t0) / 1000000);

    t0 = mach_absolute_time();
    pthread_create(&t[0], 0, producer, 0);
    pthread_create(&t[1], 0, consumer, 0);
    pthread_create(&t[2], 0, consumer, 0);
    for (int i = 0; i < 3; i++) pthread_join(t[i], 0);
    check(consumed_sum == (long)ITEMS * (ITEMS + 1) / 2, "condition variables: 20000 items through a ring of 8, 1 producer, 2 consumers");
    printf("        (%llu ms)\n", (mach_absolute_time() - t0) / 1000000);

    for (int i = 0; i < 4; i++) pthread_create(&t[i], 0, waiter, 0);
    for (;;) { pthread_mutex_lock(&gm); int s = started; pthread_mutex_unlock(&gm); if (s == 4) break; }
    pthread_mutex_lock(&gm); gate_open = 1; pthread_cond_broadcast(&go); pthread_mutex_unlock(&gm);
    for (int i = 0; i < 4; i++) pthread_join(t[i], 0);
    check(released == 4, "broadcast releases all 4 waiters");

    pthread_mutex_lock(&gm);
    struct timespec ts = { 0, 200000000 };              // 200 ms, nobody signals
    t0 = mach_absolute_time();
    int r = pthread_cond_timedwait_relative_np(&go, &gm, &ts);
    unsigned long long ms = (mach_absolute_time() - t0) / 1000000;
    pthread_mutex_unlock(&gm);
    check(r == 60 && ms >= 150 && ms < 2000, "timed wait times out (ETIMEDOUT) after about 200 ms");
    printf("        (returned %d after %llu ms)\n", r, ms);

    printf(failures ? "FAILED\n" : "all checks passed\n");
    return failures != 0;
}
