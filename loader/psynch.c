// psynch: the kernel half of contended pthread mutexes and condition
// variables (XNU's pthread kext, bsd/pthread/pthread_support.c).
//
// XNU's protocol tracks lock and unlock generations to hand ownership over
// and to "prepost" wakeups that arrive before their waiter. libpthread copes
// with a much simpler kernel, and this is one:
//   - psynch_mutexwait sleeps until a psynch_mutexdrop on the same mutex, then
//     returns; libpthread (first-fit policy, the default) takes the lock in user
//     space and calls again if it lost the race.
//   - psynch_cvwait sleeps until a psynch_cvsignal/cvbroad on the same
//     condition, then returns -1 with EINTR. libpthread takes that as a spurious
//     wakeup: it does its own waiter accounting (_pthread_cond_dropwait), and
//     pthread_cond_wait returns 0, so callers re-check their predicate as POSIX
//     has them do. Signal and broadcast return 0 (no counter update), which
//     keeps libpthread's counters balanced: each waiter leaving counts itself.
//   - A wakeup with nobody waiting is preposted: the next waiter on that address
//     returns at once (a spurious wakeup at worst, never a lost one).
// One wait queue per address: a generation counter, waited on with
// WaitOnAddress, so a wakeup between deciding to sleep and sleeping is not
// lost. Waits wake in slices to let signals in (EINTR).
//
// This simplification still loses a wakeup now and then (2 runs in 10 of
// test/psynch.c forced onto this path), so waits are capped (mutex 10 ms,
// condition 100 ms) and return as a retry / spurious wakeup: latency, never a
// hang. Normal mutexes and their condition variables don't come here at all:
// bsdthread_register asks libpthread for ulock mutexes (kern.c), as XNU does.
// What does: recursive and error-checking mutexes, PTHREAD_MUTEX_USE_ULOCK=0.
// Read-write locks (psynch_rw_*) are not simplified: psynch_rw.c ports XNU's protocol.
#include "xnuwin.h"

#define D_ETIMEDOUT 60
#define PREPOST_MAX 64

typedef struct { uint64_t addr; volatile LONG gen; LONG waiters, pending, ul_waiters; } kwq;
#define NQ 16384
static kwq queues[NQ];                 // open addressing; entries are never removed
static SRWLOCK qlock = SRWLOCK_INIT;

static kwq *queue(uint64_t addr) {
    uint32_t h = (uint32_t)((addr >> 3) * 2654435761u) & (NQ - 1);
    for (int i = 0; i < NQ; i++, h = (h + 1) & (NQ - 1)) {
        if (queues[h].addr == addr) return &queues[h];
        if (!queues[h].addr) { queues[h].addr = addr; return &queues[h]; }
    }
    static int warned;
    if (!warned++) LOG("psynch: wait-queue table full; sharing a queue (more spurious wakeups)\n");
    return &queues[0];
}

// ulock_wait (kern.c): threads waiting on an address. XNU's ulock_wait returns how
// many others still wait, and os_unfair_lock / libpthread's ulock mutexes rely on
// it: a woken thread that takes the lock keeps the waiters bit set only if that
// count is > 0. Returning 0 lost the next unlock's wakeup (a second waiter slept
// on an unlocked mutex). A shared slot (full table) only overcounts: extra wakes.
int psynch_ulock_waiters(uint64_t addr, int delta) {
    AcquireSRWLockExclusive(&qlock);
    kwq *q = queue(addr);
    q->ul_waiters += delta;
    if (q->ul_waiters < 0) q->ul_waiters = 0;
    int n = q->ul_waiters;
    ReleaseSRWLockExclusive(&qlock);
    return n;
}

// 0: woken (or preposted), D_ETIMEDOUT, D_EINTR (a signal for this thread)
static int kwq_wait(swapblk *b, uint64_t addr, uint64_t timeout_ms) {
    AcquireSRWLockExclusive(&qlock);
    kwq *q = queue(addr);
    if (q->pending) { q->pending--; ReleaseSRWLockExclusive(&qlock); return 0; }
    LONG g = q->gen;
    q->waiters++;
    ReleaseSRWLockExclusive(&qlock);
    uint64_t start = GetTickCount64(), t0 = prof_now();
    int r = 0;
    for (;;) {
        if (q->gen != g) break;
        if (sig_deliverable(b)) { r = D_EINTR; break; }
        uint64_t slice = 50;
        if (timeout_ms != ~0ull) {
            uint64_t el = GetTickCount64() - start;
            if (el >= timeout_ms) { r = D_ETIMEDOUT; break; }
            if (timeout_ms - el < slice) slice = timeout_ms - el;
        }
        WaitOnAddress(&q->gen, &g, sizeof g, (DWORD)slice);
    }
    AcquireSRWLockExclusive(&qlock);
    q->waiters--;
    ReleaseSRWLockExclusive(&qlock);
    static volatile LONG64 waits, wait_ticks;           // XNUWIN_PSYNCH: a summary line every 2000 waits
    LONG64 nw = InterlockedIncrement64(&waits), tw = InterlockedAdd64(&wait_ticks, (LONG64)(prof_now() - t0));
    static int trace = -1;
    if (trace < 0) trace = getenv("XNUWIN_PSYNCH") != NULL;
    if (trace && nw % 2000 == 0) {
        LARGE_INTEGER fq; QueryPerformanceFrequency(&fq);
        fprintf(stderr, "[psynch] %lld waits, %.1f us each on average\n", nw, (double)tw * 1e6 / (double)fq.QuadPart / (double)nw);
    }
    return r;
}

static void kwq_wake(uint64_t addr, int all) {
    AcquireSRWLockExclusive(&qlock);
    kwq *q = queue(addr);
    int any = q->waiters > 0;
    if (any) q->gen++;
    else if (q->pending < PREPOST_MAX) q->pending += all ? PREPOST_MAX - q->pending : 1;
    ReleaseSRWLockExclusive(&qlock);
    if (any) { if (all) WakeByAddressAll((void *)&q->gen); else WakeByAddressSingle((void *)&q->gen); }
}

int psynch_syscall(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6,
                   int64_t *val, int *err) {
    (void)a3; (void)a5; (void)a6;
    // rwlocks (297-300, 306-309): the full XNU protocol, psynch_rw.c
    extern int psynch_rw_syscall(swapblk *, uint32_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t *, int *);
    if (n >= 297 && n <= 309 && psynch_rw_syscall(b, n, a1, a2, a3, a4, a5, val, err)) return 1;
    switch (n) {
    case 301:                          // psynch_mutexwait(mutex, mgen, ugen, tid, flags): until a drop
        // at most 10 ms: libpthread retries the lock either way, so a wakeup this
        // simplified protocol loses costs latency, never a hang
        *err = kwq_wait(b, (uint64_t)a1, 10);
        if (*err) *err = 0;                // timeout or signal: libpthread just calls again
        *val = (uint32_t)a2;
        return 1;
    case 302:                          // psynch_mutexdrop(mutex, mgen, ugen, tid, flags)
        kwq_wake((uint64_t)a1, 0);
        *val = 0;
        return 1;
    case 305: {                        // psynch_cvwait(cv, cvlsgen, cvugen, mutex, mugen, flags, sec, nsec)
        if (a4) kwq_wake((uint64_t)a4, 0);   // libpthread left the mutex's waiter wakeup to us
        uint64_t *f = b->gate_frame;   // arguments 7 and 8: the caller's stack (kern.c's gate frame)
        int64_t sec = f ? (int64_t)f[3] : 0;
        uint32_t nsec = f ? (uint32_t)f[4] : 0;
        uint64_t ms = (sec || nsec) ? (uint64_t)sec * 1000 + (nsec + 999999) / 1000000 : ~0ull;
        // untimed: at most 100 ms per call, then a spurious wakeup (callers re-check), so a
        // lost wakeup costs latency only; timed waits keep their deadline (ETIMEDOUT)
        int capped = ms == ~0ull;
        int r = kwq_wait(b, (uint64_t)a1, capped ? 100 : ms);
        if (r == D_ETIMEDOUT && capped) r = 0;
        *err = r == D_ETIMEDOUT ? D_ETIMEDOUT : D_EINTR;   // woken: a "spurious" wakeup to libpthread
        if (r == D_EINTR) b->interrupted = 0;              // never restarted
        return 1;
    }
    case 304:                          // psynch_cvsignal(cv, cvlsgen, cvugen, thread_port, mutex, mugen, tid, flags)
        kwq_wake((uint64_t)a1, 0);
        *val = 0;
        return 1;
    case 303:                          // psynch_cvbroad(cv, cvlsgen, cvudgen, flags, mutex, mugen, tid)
        kwq_wake((uint64_t)a1, 1);
        *val = 0;
        return 1;
    case 312:                          // psynch_cvclrprepost(cv, cvgen, cvugen, cvsgen, prepocnt, preposeq, flags)
        AcquireSRWLockExclusive(&qlock);
        queue((uint64_t)a1)->pending = 0;
        ReleaseSRWLockExclusive(&qlock);
        *val = 0;
        return 1;
    }
    return 0;
}
