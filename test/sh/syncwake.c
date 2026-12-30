// dispatch_async_and_wait and dispatch_sync from many threads on few queues: each waiter is woken, also when its wake comes before
// it waits (libdispatch's wake finds no waiter: ENOENT, and is left there for it). Hangs for ever when one is lost.
//   syncwake [SECONDS]      ok, or FAIL and the threads that stand still
typedef unsigned long u64; typedef void *q_t;
extern int printf(const char *, ...); extern int atoi(const char *); extern void exit(int); extern unsigned sleep(unsigned); extern int usleep(unsigned);
extern int pthread_create(void **, void *, void *(*)(void *), void *);
extern q_t dispatch_queue_create(const char *, void *); extern q_t dispatch_get_global_queue(long, u64); extern q_t dispatch_queue_create_with_target$V2(const char *, void *, q_t);
extern void dispatch_async_and_wait_f(q_t, void *, void (*)(void *)); extern void dispatch_sync_f(q_t, void *, void (*)(void *)); extern void dispatch_async_f(q_t, void *, void (*)(void *));
#define N 12
static q_t q[4]; static volatile u64 did[N], ran; static volatile int stop;
static void work(void *c) { ran++; for (volatile int i = (int)(u64)c; i > 0; i--); }
static void *go(void *a) {
    u64 me = (u64)a, r = me * 7919 + 1;
    while (!stop) {
        r = r * 6364136223846793005ul + 1442695040888963407ul;
        q_t t = q[(r >> 33) % 2];
        switch ((r >> 40) % 4) { case 0: dispatch_async_f(t, (void *)((r >> 50) % 300), work); break; case 1: dispatch_sync_f(t, (void *)((r >> 50) % 300), work); break;
                                 default: dispatch_async_and_wait_f(t, (void *)((r >> 50) % 300), work); }
        did[me]++;
    }
    return 0;
}
int main(int c, char **v) {
    int s = c > 1 ? atoi(v[1]) : 10;
    for (int i = 0; i < 2; i++) q[i] = dispatch_queue_create_with_target$V2("test", 0, dispatch_get_global_queue(0x19, 0));
    void *t; for (u64 i = 0; i < N; i++) pthread_create(&t, 0, go, (void *)i);
    u64 was[N] = { 0 }, all = 0; int bad = 0;
    for (int k = 0; k < s && !bad; k++) { sleep(1); for (int i = 0; i < N; i++) { if (did[i] == was[i] && k) bad++; was[i] = did[i]; } }
    if (bad) { sleep(3); bad = 0; for (int i = 0; i < N; i++) if (did[i] == was[i]) { bad++; printf("thread %d stands still after %lu calls\n", i, did[i]); } }
    for (int i = 0; i < N; i++) all += did[i];
    printf(bad ? "FAIL %d of %d threads were never woken, after %lu calls\n" : "ok   %3$lu calls, all woken\n", bad, N, all);
    exit(bad != 0);
}

