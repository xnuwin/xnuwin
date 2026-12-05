// psynch rwlocks: the kernel half of contended pthread_rwlock_t, a port of
// XNU's pthread kext (libpthread's kern/kern_synch.c, the "pthread_rwlock"
// part and the wait-queue helpers it uses). Unlike the mutex/cv simplification
// in psynch.c, this is the real protocol: libpthread's user half trusts the
// update bits returned here (lock counts, K/E/W bits, the M overlap bit), so
// anything less hands the lock to two writers or loses a reader.
//
// Kept as in XNU: one wait queue (kwq) per rwlock address with a reader and a
// writer queue ordered by lock sequence, low/high sequence tracking, preposted
// unlocks (an unlock that arrives before its waiters are all in the kernel),
// read overlap grants, interrupted-wakeup bookkeeping, the reset (I bit)
// handling, and the delayed release of idle queues (10 s).
// Replaced: the per-process hash + per-kwq spinlock become one table under one
// SRWLOCK (pthread_list_lock and ksyn_wqlock together); a blocked thread
// waits with WaitOnAddress on a flag in its own wait element (kwe, on its
// stack), and ksyn_signal dequeues it, stores its return bits and sets the
// flag, all under the lock. Waits wake every 50 ms to let signals in: a
// waiter still queued then leaves with EINTR (libpthread calls again); one
// already granted returns its grant (the wakeup "won"), so XNU's
// KERN_NOT_WAITING case never arises here and kw_intr stays empty, though
// its code paths are kept. Process-shared rwlocks share the per-process table.
#include "xnuwin.h"
#include "bsd.h"

#define D_ESRCH 3
#define D_EBUSY 16

// ---- kern/synch_internal.h ---------------------------------------------------------------
#define PTHRW_COUNT_SHIFT   8
#define PTHRW_INC           (1 << PTHRW_COUNT_SHIFT)
#define PTHRW_BIT_MASK      ((1 << PTHRW_COUNT_SHIFT) - 1)
#define PTHRW_COUNT_MASK    ((uint32_t)~PTHRW_BIT_MASK)
#define PTHRW_MAX_READERS   PTHRW_COUNT_MASK

#define PTH_RWL_KBIT        0x01
#define PTH_RWL_EBIT        0x02
#define PTH_RWL_WBIT        0x04
#define PTH_RWL_MBIT        0x40
#define PTH_RWL_IBIT        0x80
#define PTHRW_RWL_INIT      PTH_RWL_IBIT

#define PTH_RWS_SBIT        0x01
#define PTH_RWS_WSVBIT      0x04
#define PTHRW_RWS_SAVEMASK  (PTH_RWS_WSVBIT)
#define PTHRW_RWS_INIT      PTH_RWS_SBIT

#define is_rwl_wbit_set(x)      (((x) & PTH_RWL_WBIT) != 0)
#define is_rws_sbit_set(x)      (((x) & PTH_RWS_SBIT) != 0)
#define is_rws_savemask_set(x)  (((x) & PTHRW_RWS_SAVEMASK) != 0)

static inline int is_seqlower(uint32_t x, uint32_t y) {
    x &= PTHRW_COUNT_MASK; y &= PTHRW_COUNT_MASK;
    if (x < y) return (y - x) < (PTHRW_MAX_READERS / 2);
    return (x - y) > (PTHRW_MAX_READERS / 2);
}
static inline int is_seqlower_eq(uint32_t x, uint32_t y) {
    if ((x & PTHRW_COUNT_MASK) == (y & PTHRW_COUNT_MASK)) return 1;
    return is_seqlower(x, y);
}
static inline int is_seqhigher(uint32_t x, uint32_t y) {
    x &= PTHRW_COUNT_MASK; y &= PTHRW_COUNT_MASK;
    if (x > y) return (x - y) < (PTHRW_MAX_READERS / 2);
    return (y - x) > (PTHRW_MAX_READERS / 2);
}
static inline int is_seqhigher_eq(uint32_t x, uint32_t y) {
    if ((x & PTHRW_COUNT_MASK) == (y & PTHRW_COUNT_MASK)) return 1;
    return is_seqhigher(x, y);
}
static inline int diff_genseq(uint32_t x, uint32_t y) {
    x &= PTHRW_COUNT_MASK; y &= PTHRW_COUNT_MASK;
    if (x == y) return 0;
    if (x > y) return (int)(x - y);
    return (int)((PTHRW_MAX_READERS - y) + x + PTHRW_INC);
}
static inline int find_diff(uint32_t upto, uint32_t lowest) {
    uint32_t diff;
    if (upto == lowest) return 0;
    if (is_seqlower(upto, lowest) != 0) diff = (uint32_t)diff_genseq(lowest, upto);
    else diff = (uint32_t)diff_genseq(upto, lowest);
    return (int)(diff >> PTHRW_COUNT_SHIFT);
}

// ---- kern/kern_synch.c: types and flags ------------------------------------------------------
#define SEQFIT      0
#define FIRSTFIT    1

#define PTH_RW_TYPE_READ        0x01
#define PTH_RW_TYPE_WRITE       0x04
#define PTH_RW_TYPE_MASK        0xff
#define PTH_RWSHFT_TYPE_READ    0x0100
#define PTH_RWSHFT_TYPE_WRITE   0x0400
#define PTH_RWSHFT_TYPE_MASK    0xff00

#define KSYN_WQ_INHASH  2
#define KSYN_WQ_FLIST   0x10

#define KSYN_KWF_INITCLEARED    0x1
#define KSYN_KWF_OVERLAP_GUARD  0x8

#define KSYN_CLEANUP_DEADLINE   10      // seconds

#define KSYN_WQTYPE_RWLOCK  0x04

#define KW_UNLOCK_PREPOST           0x01
#define KW_UNLOCK_PREPOST_READLOCK  0x08
#define KW_UNLOCK_PREPOST_WRLOCK    0x20

#define KERN_SUCCESS        0
#define KERN_NOT_WAITING    37

typedef enum { KSYN_QUEUE_READ = 0, KSYN_QUEUE_WRITE, KSYN_QUEUE_MAX } kwq_queue_type_t;
typedef enum { KWQ_INTR_NONE = 0, KWQ_INTR_READ = 0x1, KWQ_INTR_WRITE = 0x2 } kwq_intr_type_t;

struct ksyn_wait_queue;
typedef struct ksyn_waitq_element {     // one per blocked thread, on its stack
    struct ksyn_waitq_element *next, *prev;
    struct ksyn_wait_queue *kwe_kwqqueue;  // the kwq it is queued on, or NULL
    uint32_t kwe_lockseq;
    uint32_t kwe_psynchretval;          // the update bits it is granted
    volatile LONG woken;                // set (under the lock) by ksyn_signal
} *ksyn_waitq_element_t;

typedef struct ksyn_queue {
    ksyn_waitq_element_t head, tail;
    uint32_t ksynq_count, ksynq_firstnum, ksynq_lastnum;
} *ksyn_queue_t;

typedef struct ksyn_wait_queue {
    struct ksyn_wait_queue *kw_hash;    // bucket chain
    uint64_t kw_addr;
    uint64_t kw_stamp;                  // GetTickCount64 when put on the "free list"
    int kw_pflags, kw_iocount;
    uint16_t kw_type, kw_kflags;
    uint32_t kw_inqueue, kw_highseq, kw_lowseq;
    uint32_t kw_lword, kw_uword, kw_sword;
    uint32_t kw_lastunlockseq, kw_lastseqword, kw_nextseqword;
    struct { uint32_t count, lseq, sseq; } kw_prepost;
    struct { kwq_intr_type_t type; uint32_t count, seq, returnbits; } kw_intr;
    struct ksyn_queue kw_ksynqueues[KSYN_QUEUE_MAX];
} *ksyn_wait_queue_t;

#define NBUCKET 256
static ksyn_wait_queue_t buckets[NBUCKET];
static SRWLOCK rwlk = SRWLOCK_INIT;     // the table and every kwq in it
static uint64_t last_cleanup;

static volatile LONG64 n_rd, n_wr, n_unlock, n_blocked, n_eintr, n_prepost, sleep_ticks, n_total;
static void rw_trace(void) {
    static int trace = -1;
    if (trace < 0) trace = getenv("XNUWIN_PSYNCH") != NULL;
    if (!trace) return;
    static LONG64 last_eintr;          // also a line after each EINTR (rare)
    LONG64 total = InterlockedIncrement64(&n_total);
    if (total == 1 || total % 10000 == 0 || n_eintr != last_eintr) {
        last_eintr = n_eintr;
        LARGE_INTEGER fq; QueryPerformanceFrequency(&fq);
        double us = n_blocked ? (double)sleep_ticks * 1e6 / (double)fq.QuadPart / (double)n_blocked : 0;
        fprintf(stderr, "[psynch] rwlock: %lld calls (rdlock %lld, wrlock %lld, unlock %lld; slept %lld, %.1f us each; eintr %lld, unlock preposts %lld)\n",
                total, n_rd, n_wr, n_unlock, n_blocked, us, n_eintr, n_prepost);
    }
}


static void rw_panic(const char *what, uint32_t v) {
    static int warned;
    if (warned++ < 8) LOG("psynch rwlock: %s %x (XNU would panic)\n", what, v);
}

// ---- queue primitives (TAILQ) ------------------------------------------------------------------
static void tq_insert_head(ksyn_queue_t kq, ksyn_waitq_element_t e) {
    e->prev = NULL; e->next = kq->head;
    if (kq->head) kq->head->prev = e; else kq->tail = e;
    kq->head = e;
}
static void tq_insert_tail(ksyn_queue_t kq, ksyn_waitq_element_t e) {
    e->next = NULL; e->prev = kq->tail;
    if (kq->tail) kq->tail->next = e; else kq->head = e;
    kq->tail = e;
}
static void tq_insert_before(ksyn_queue_t kq, ksyn_waitq_element_t at, ksyn_waitq_element_t e) {
    e->next = at; e->prev = at->prev;
    if (at->prev) at->prev->next = e; else kq->head = e;
    at->prev = e;
}
static void tq_remove(ksyn_queue_t kq, ksyn_waitq_element_t e) {
    if (e->prev) e->prev->next = e->next; else kq->head = e->next;
    if (e->next) e->next->prev = e->prev; else kq->tail = e->prev;
    e->next = e->prev = NULL;
}

// ---- kwq state helpers -------------------------------------------------------------------------
static inline void _kwq_clear_preposted_wakeup(ksyn_wait_queue_t kwq) {
    kwq->kw_prepost.lseq = 0;
    kwq->kw_prepost.sseq = PTHRW_RWS_INIT;
    kwq->kw_prepost.count = 0;
}
static inline void _kwq_mark_preposted_wakeup(ksyn_wait_queue_t kwq, uint32_t count, uint32_t lseq, uint32_t sseq) {
    kwq->kw_prepost.count = count;
    kwq->kw_prepost.lseq = lseq;
    kwq->kw_prepost.sseq = sseq;
}
static inline void _kwq_clear_interrupted_wakeup(ksyn_wait_queue_t kwq) {
    kwq->kw_intr.type = KWQ_INTR_NONE;
    kwq->kw_intr.count = 0;
    kwq->kw_intr.seq = 0;
    kwq->kw_intr.returnbits = 0;
}
static inline void _kwq_mark_interruped_wakeup(ksyn_wait_queue_t kwq, kwq_intr_type_t type, uint32_t count,
                                               uint32_t lseq, uint32_t returnbits) {
    kwq->kw_intr.count = count;
    kwq->kw_intr.seq = lseq;
    kwq->kw_intr.returnbits = returnbits;
    kwq->kw_intr.type = type;
}

static void CLEAR_REINIT_BITS(ksyn_wait_queue_t kwq) {
    // (rwlock only here)
    kwq->kw_nextseqword = PTHRW_RWS_INIT;
    kwq->kw_kflags &= ~KSYN_KWF_OVERLAP_GUARD;
    _kwq_clear_preposted_wakeup(kwq);
    kwq->kw_lastunlockseq = PTHRW_RWL_INIT;
    kwq->kw_lastseqword = PTHRW_RWS_INIT;
    _kwq_clear_interrupted_wakeup(kwq);
    kwq->kw_lword = 0;
    kwq->kw_uword = 0;
    kwq->kw_sword = PTHRW_RWS_INIT;
}

static inline int _kwq_is_used(ksyn_wait_queue_t kwq) {
    return kwq->kw_inqueue != 0 || kwq->kw_prepost.count != 0 || kwq->kw_intr.count != 0;
}

static int _ksyn_check_init(ksyn_wait_queue_t kwq, uint32_t lgenval) {
    int res = (lgenval & PTHRW_RWL_INIT) != 0;
    if (res) {
        if ((kwq->kw_kflags & KSYN_KWF_INITCLEARED) == 0) {
            // first to notice the reset of the lock, clear preposts
            CLEAR_REINIT_BITS(kwq);
            kwq->kw_kflags |= KSYN_KWF_INITCLEARED;
        }
    }
    return res;
}

// ---- sequence tracking -------------------------------------------------------------------------
static void update_low_high(ksyn_wait_queue_t kwq, uint32_t lockseq) {
    if (kwq->kw_inqueue == 1) {
        kwq->kw_lowseq = lockseq;
        kwq->kw_highseq = lockseq;
    } else {
        if (is_seqlower(lockseq, kwq->kw_lowseq)) kwq->kw_lowseq = lockseq;
        if (is_seqhigher(lockseq, kwq->kw_highseq)) kwq->kw_highseq = lockseq;
    }
}

static uint32_t find_nextlowseq(ksyn_wait_queue_t kwq) {
    uint32_t lowest = 0;
    int first = 1;
    for (int i = 0; i < KSYN_QUEUE_MAX; i++) {
        if (kwq->kw_ksynqueues[i].ksynq_count > 0) {
            uint32_t current = kwq->kw_ksynqueues[i].ksynq_firstnum;
            if (first || is_seqlower(current, lowest)) { lowest = current; first = 0; }
        }
    }
    return lowest;
}

static uint32_t find_nexthighseq(ksyn_wait_queue_t kwq) {
    uint32_t highest = 0;
    int first = 1;
    for (int i = 0; i < KSYN_QUEUE_MAX; i++) {
        if (kwq->kw_ksynqueues[i].ksynq_count > 0) {
            uint32_t current = kwq->kw_ksynqueues[i].ksynq_lastnum;
            if (first || is_seqhigher(current, highest)) { highest = current; first = 0; }
        }
    }
    return highest;
}

static uint32_t ksyn_queue_count_tolowest(ksyn_queue_t kq, uint32_t upto) {
    uint32_t i = 0;
    if (kq->ksynq_count == 0 || is_seqhigher(kq->ksynq_firstnum, upto)) return 0;
    if (upto == kq->ksynq_firstnum) return 1;
    for (ksyn_waitq_element_t kwe = kq->head; kwe; kwe = kwe->next) {
        uint32_t curval = kwe->kwe_lockseq & PTHRW_COUNT_MASK;
        if (is_seqhigher(curval, upto)) break;
        ++i;
        if (upto == curval) break;
    }
    return i;
}

static int find_seq_till(ksyn_wait_queue_t kwq, uint32_t upto, uint32_t nwaiters, uint32_t *countp) {
    uint32_t count = 0;
    for (int i = 0; i < KSYN_QUEUE_MAX; i++) {
        count += ksyn_queue_count_tolowest(&kwq->kw_ksynqueues[i], upto);
        if (count >= nwaiters) break;
    }
    if (countp != NULL) *countp = count;
    if (count == 0) return 0;
    else if (count >= nwaiters) return 1;
    else return 0;
}

// ---- individual queues -------------------------------------------------------------------------
static int ksyn_queue_insert(ksyn_wait_queue_t kwq, int kqi, ksyn_waitq_element_t kwe, uint32_t mgen, int fit) {
    ksyn_queue_t kq = &kwq->kw_ksynqueues[kqi];
    uint32_t lockseq = mgen & PTHRW_COUNT_MASK;
    int res = 0;

    if (kwe->kwe_kwqqueue != NULL) { rw_panic("adding enqueued item to another queue", lockseq); return D_EBUSY; }

    if (kq->ksynq_count == 0) {
        tq_insert_head(kq, kwe);
        kq->ksynq_firstnum = lockseq;
        kq->ksynq_lastnum = lockseq;
    } else if (fit == FIRSTFIT) {
        tq_insert_tail(kq, kwe);
        if (is_seqlower(lockseq, kq->ksynq_firstnum)) kq->ksynq_firstnum = lockseq;
        if (is_seqhigher(lockseq, kq->ksynq_lastnum)) kq->ksynq_lastnum = lockseq;
    } else if (lockseq == kq->ksynq_firstnum || lockseq == kq->ksynq_lastnum) {
        // XNU lets a KWE_THREAD_PREPOST element in beside a cancelled thread
        // here; rwlock waiters are always KWE_THREAD_INWAIT
        res = D_EBUSY;
    } else if (is_seqlower(kq->ksynq_lastnum, lockseq)) {
        tq_insert_tail(kq, kwe);
        kq->ksynq_lastnum = lockseq;
    } else if (is_seqlower(lockseq, kq->ksynq_firstnum)) {
        tq_insert_head(kq, kwe);
        kq->ksynq_firstnum = lockseq;
    } else {
        res = D_ESRCH;
        for (ksyn_waitq_element_t q_kwe = kq->head; q_kwe; q_kwe = q_kwe->next) {
            if (is_seqhigher(q_kwe->kwe_lockseq, lockseq)) {
                tq_insert_before(kq, q_kwe, kwe);
                res = 0;
                break;
            }
        }
    }

    if (res == 0) {
        kwe->kwe_kwqqueue = kwq;
        kq->ksynq_count++;
        kwq->kw_inqueue++;
        update_low_high(kwq, lockseq);
    }
    return res;
}

static void ksyn_queue_remove_item(ksyn_wait_queue_t kwq, ksyn_queue_t kq, ksyn_waitq_element_t kwe) {
    if (kq->ksynq_count == 0) { rw_panic("removing item from empty queue", 0); return; }
    if (kwe->kwe_kwqqueue != kwq) { rw_panic("removing item from wrong queue", 0); return; }

    tq_remove(kq, kwe);
    kwe->kwe_kwqqueue = NULL;

    if (--kq->ksynq_count > 0) {
        kq->ksynq_firstnum = kq->head->kwe_lockseq & PTHRW_COUNT_MASK;
        kq->ksynq_lastnum = kq->tail->kwe_lockseq & PTHRW_COUNT_MASK;
    } else {
        kq->ksynq_firstnum = 0;
        kq->ksynq_lastnum = 0;
    }

    if (--kwq->kw_inqueue > 0) {
        uint32_t curseq = kwe->kwe_lockseq & PTHRW_COUNT_MASK;
        if (kwq->kw_lowseq == curseq) kwq->kw_lowseq = find_nextlowseq(kwq);
        if (kwq->kw_highseq == curseq) kwq->kw_highseq = find_nexthighseq(kwq);
    } else {
        kwq->kw_lowseq = 0;
        kwq->kw_highseq = 0;
    }
}

// ---- wait queue lookup / release (pthread_list_lock held: rwlk) --------------------------------
static void psynch_wq_cleanup(void) {
    uint64_t now = GetTickCount64();
    for (int i = 0; i < NBUCKET; i++) {
        for (ksyn_wait_queue_t *pp = &buckets[i], kwq; (kwq = *pp); ) {
            if ((kwq->kw_pflags & KSYN_WQ_FLIST) && !_kwq_is_used(kwq) && kwq->kw_iocount == 0 &&
                now - kwq->kw_stamp >= KSYN_CLEANUP_DEADLINE * 1000ull) {
                *pp = kwq->kw_hash;
                free(kwq);
            } else {
                pp = &kwq->kw_hash;
            }
        }
    }
}

static uint32_t bucket_of(uint64_t addr) { return (uint32_t)((addr >> 3) * 2654435761u) % NBUCKET; }

static ksyn_wait_queue_t ksyn_wqfind(uint64_t uaddr, uint32_t mgen, uint32_t ugen, uint32_t sgen) {
    uint64_t now = GetTickCount64();
    if (now - last_cleanup >= KSYN_CLEANUP_DEADLINE * 1000ull) {   // XNU: a delayed thread call
        last_cleanup = now;
        psynch_wq_cleanup();
    }
    ksyn_wait_queue_t kwq;
    uint32_t h = bucket_of(uaddr);
    for (kwq = buckets[h]; kwq; kwq = kwq->kw_hash)
        if (kwq->kw_addr == uaddr) break;
    if (!kwq) {
        kwq = calloc(1, sizeof *kwq);
        if (!kwq) return NULL;
        kwq->kw_hash = buckets[h];
        buckets[h] = kwq;
        kwq->kw_pflags |= KSYN_WQ_INHASH;
    } else if (kwq->kw_pflags & KSYN_WQ_FLIST) {
        kwq->kw_pflags &= ~KSYN_WQ_FLIST;
    }
    // (XNU: a kwq of another type, a mutex or condition at this address, is
    // reinitialised or refused here; this table holds only rwlocks)
    if (kwq->kw_type == 0) {
        kwq->kw_addr = uaddr;
        kwq->kw_type = KSYN_WQTYPE_RWLOCK;
        CLEAR_REINIT_BITS(kwq);
        kwq->kw_lword = mgen;
        kwq->kw_uword = ugen;
        kwq->kw_sword = sgen;
        kwq->kw_kflags = 0;
    }
    kwq->kw_iocount++;
    return kwq;
}

static void ksyn_wqrelease(ksyn_wait_queue_t kwq) {
    if (--kwq->kw_iocount == 0 && !_kwq_is_used(kwq)) {
        kwq->kw_stamp = GetTickCount64();     // freed by psynch_wq_cleanup after 10 s idle
        kwq->kw_pflags |= KSYN_WQ_FLIST;
    }
}

// ---- wakeups -----------------------------------------------------------------------------------
static int ksyn_signal(ksyn_wait_queue_t kwq, kwq_queue_type_t kqi, ksyn_waitq_element_t kwe, uint32_t updateval) {
    if (!kwe) {
        kwe = kwq->kw_ksynqueues[kqi].head;
        if (!kwe) { rw_panic("ksyn_signal: signaling empty queue", updateval); return KERN_NOT_WAITING; }
    }
    ksyn_queue_remove_item(kwq, &kwq->kw_ksynqueues[kqi], kwe);
    kwe->kwe_psynchretval = updateval;
    // the waiter is either asleep on 'woken' or about to look at it; it cannot
    // leave (EINTR) without the lock, which we hold, so this always lands
    InterlockedExchange(&kwe->woken, 1);
    WakeByAddressSingle((void *)&kwe->woken);
    return KERN_SUCCESS;
}

// lowest of kw_fr, kw_flr, kw_fwr, kw_fywr
static int kwq_find_rw_lowest(ksyn_wait_queue_t kwq, int flags, uint32_t premgen, int *typep, uint32_t lowest[]) {
    uint32_t kw_fr, kw_fwr, low;
    int type = 0, lowtype, typenum[2] = { 0 };
    uint32_t numbers[2] = { 0 };
    int count = 0;

    if (kwq->kw_ksynqueues[KSYN_QUEUE_READ].ksynq_count != 0 || (flags & KW_UNLOCK_PREPOST_READLOCK) != 0) {
        type |= PTH_RWSHFT_TYPE_READ;
        if (kwq->kw_ksynqueues[KSYN_QUEUE_READ].ksynq_count != 0) {
            kw_fr = kwq->kw_ksynqueues[KSYN_QUEUE_READ].ksynq_firstnum;
            if ((flags & KW_UNLOCK_PREPOST_READLOCK) != 0 && is_seqlower(premgen, kw_fr) != 0) kw_fr = premgen;
        } else
            kw_fr = premgen;
        lowest[KSYN_QUEUE_READ] = kw_fr;
        numbers[count] = kw_fr;
        typenum[count] = PTH_RW_TYPE_READ;
        count++;
    } else
        lowest[KSYN_QUEUE_READ] = 0;

    if (kwq->kw_ksynqueues[KSYN_QUEUE_WRITE].ksynq_count != 0 || (flags & KW_UNLOCK_PREPOST_WRLOCK) != 0) {
        type |= PTH_RWSHFT_TYPE_WRITE;
        if (kwq->kw_ksynqueues[KSYN_QUEUE_WRITE].ksynq_count != 0) {
            kw_fwr = kwq->kw_ksynqueues[KSYN_QUEUE_WRITE].ksynq_firstnum;
            if ((flags & KW_UNLOCK_PREPOST_WRLOCK) != 0 && is_seqlower(premgen, kw_fwr) != 0) kw_fwr = premgen;
        } else
            kw_fwr = premgen;
        lowest[KSYN_QUEUE_WRITE] = kw_fwr;
        numbers[count] = kw_fwr;
        typenum[count] = PTH_RW_TYPE_WRITE;
        count++;
    } else
        lowest[KSYN_QUEUE_WRITE] = 0;

    if (count == 0) rw_panic("nothing in the queue???", 0);

    low = numbers[0];
    lowtype = typenum[0];
    for (int i = 1; i < count; i++) {
        if (is_seqlower(numbers[i], low) != 0) { low = numbers[i]; lowtype = typenum[i]; }
    }
    type |= lowtype;
    if (typep != 0) *typep = type;
    return 0;
}

// wakeup readers to upto the writer limits
static int ksyn_wakeupreaders(ksyn_wait_queue_t kwq, uint32_t limitread, int allreaders, uint32_t updatebits, int *wokenp) {
    ksyn_queue_t kq = &kwq->kw_ksynqueues[KSYN_QUEUE_READ];
    int failedwakeup = 0, numwoken = 0;
    while (kq->ksynq_count != 0 && (allreaders || is_seqlower(kq->ksynq_firstnum, limitread) != 0)) {
        if (ksyn_signal(kwq, KSYN_QUEUE_READ, NULL, updatebits) == KERN_NOT_WAITING) failedwakeup++;
        numwoken++;
    }
    if (wokenp != NULL) *wokenp = numwoken;
    return failedwakeup;
}

// the unlock grants for the next set, on rw_unlock() or on arrival of all preposted waiters
static int kwq_handle_unlock(ksyn_wait_queue_t kwq, uint32_t mgen, uint32_t rw_wc, uint32_t *updatep, int flags,
                             int *blockp, uint32_t premgen) {
    (void)mgen;
    uint32_t low_writer, limitrdnum;
    int rwtype, error = 0;
    int allreaders, nfailed;
    uint32_t updatebits = 0, numneeded = 0;
    int woken = 0;
    int block = 1;
    uint32_t lowest[KSYN_QUEUE_MAX];
    ksyn_queue_t kq = &kwq->kw_ksynqueues[KSYN_QUEUE_READ];
    int curthreturns = 0;

    kwq->kw_lastseqword = rw_wc;
    kwq->kw_lastunlockseq = rw_wc & PTHRW_COUNT_MASK;
    kwq->kw_kflags &= ~KSYN_KWF_OVERLAP_GUARD;

    error = kwq_find_rw_lowest(kwq, flags, premgen, &rwtype, lowest);
    low_writer = lowest[KSYN_QUEUE_WRITE];
    allreaders = 0;
    updatebits = 0;

    switch (rwtype & PTH_RW_TYPE_MASK) {
    case PTH_RW_TYPE_READ:
        if ((rwtype & PTH_RWSHFT_TYPE_MASK) != 0) {
            if (rwtype & PTH_RWSHFT_TYPE_WRITE) updatebits |= (PTH_RWL_WBIT | PTH_RWL_KBIT);
        }
        limitrdnum = 0;
        if ((rwtype & PTH_RWSHFT_TYPE_WRITE) != 0) limitrdnum = low_writer;
        else allreaders = 1;

        numneeded = 0;
        if ((rwtype & PTH_RWSHFT_TYPE_WRITE) != 0) {
            limitrdnum = low_writer;
            numneeded = ksyn_queue_count_tolowest(kq, limitrdnum);
            if ((flags & KW_UNLOCK_PREPOST_READLOCK) != 0 && is_seqlower(premgen, limitrdnum) != 0) {
                curthreturns = 1;
                numneeded += 1;
            }
        } else {
            // no writers at all; no other waiters, only readers
            kwq->kw_kflags |= KSYN_KWF_OVERLAP_GUARD;
            numneeded += kwq->kw_ksynqueues[KSYN_QUEUE_READ].ksynq_count;
            if ((flags & KW_UNLOCK_PREPOST_READLOCK) != 0) {
                curthreturns = 1;
                numneeded += 1;
            }
        }

        updatebits += (numneeded << PTHRW_COUNT_SHIFT);
        kwq->kw_nextseqword = (rw_wc & PTHRW_COUNT_MASK) + updatebits;

        if (curthreturns != 0) block = 0;   // (the caller returns updatebits itself)

        nfailed = ksyn_wakeupreaders(kwq, limitrdnum, allreaders, updatebits, &woken);
        if (nfailed != 0) _kwq_mark_interruped_wakeup(kwq, KWQ_INTR_READ, (uint32_t)nfailed, limitrdnum, updatebits);

        error = 0;
        if (kwq->kw_ksynqueues[KSYN_QUEUE_WRITE].ksynq_count != 0 && (updatebits & PTH_RWL_WBIT) == 0)
            rw_panic("kwq_handle_unlock: writer pending but no writebit set", updatebits);
        break;

    case PTH_RW_TYPE_WRITE:
        // only one thread is going to be granted
        updatebits |= PTHRW_INC;
        updatebits |= PTH_RWL_KBIT | PTH_RWL_EBIT;

        if ((flags & KW_UNLOCK_PREPOST_WRLOCK) != 0 && low_writer == premgen) {
            block = 0;
            if (kwq->kw_ksynqueues[KSYN_QUEUE_WRITE].ksynq_count != 0) updatebits |= PTH_RWL_WBIT;
        } else {
            // not granting the write lock to the preposting thread: if there are
            // writers present or the preposting write thread, the W bit is set
            if (kwq->kw_ksynqueues[KSYN_QUEUE_WRITE].ksynq_count > 1 || (flags & KW_UNLOCK_PREPOST_WRLOCK) != 0)
                updatebits |= PTH_RWL_WBIT;
            // setup next in the queue
            if (ksyn_signal(kwq, KSYN_QUEUE_WRITE, NULL, updatebits) == KERN_NOT_WAITING)
                _kwq_mark_interruped_wakeup(kwq, KWQ_INTR_WRITE, 1, low_writer, updatebits);
            error = 0;
        }
        kwq->kw_nextseqword = (rw_wc & PTHRW_COUNT_MASK) + updatebits;
        if ((updatebits & (PTH_RWL_KBIT | PTH_RWL_EBIT)) != (PTH_RWL_KBIT | PTH_RWL_EBIT))
            rw_panic("kwq_handle_unlock: writer lock granted but no ke set", updatebits);
        break;

    default:
        rw_panic("rwunlock: invalid type for lock grants", (uint32_t)rwtype);
    }

    if (updatep != NULL) *updatep = updatebits;
    if (blockp != NULL) *blockp = block;
    return error;
}

static int _kwq_handle_preposted_wakeup(ksyn_wait_queue_t kwq, uint32_t type, uint32_t lseq, uint32_t *retval) {
    if (kwq->kw_prepost.count == 0 || !is_seqlower_eq(lseq, kwq->kw_prepost.lseq)) return 0;

    kwq->kw_prepost.count--;
    if (kwq->kw_prepost.count > 0) return 0;

    int should_block = 0;
    uint32_t updatebits = 0;
    uint32_t pp_lseq = kwq->kw_prepost.lseq;
    uint32_t pp_sseq = kwq->kw_prepost.sseq;
    _kwq_clear_preposted_wakeup(kwq);

    kwq->kw_kflags &= ~KSYN_KWF_INITCLEARED;

    int error = kwq_handle_unlock(kwq, pp_lseq, pp_sseq, &updatebits, (int)(type | KW_UNLOCK_PREPOST), &should_block, lseq);
    if (error) rw_panic("_kwq_handle_preposted_wakeup: kwq_handle_unlock failed", (uint32_t)error);

    if (should_block) return 0;
    *retval = updatebits;
    return 1;
}

static int _kwq_handle_overlap(ksyn_wait_queue_t kwq, uint32_t type, uint32_t lgenval, uint32_t rw_wc, uint32_t *retval) {
    int res = 0;
    // overlaps only occur on read lockers
    if (type != PTH_RW_TYPE_READ) return 0;

    // check for overlap and no pending W bit (indicates writers)
    if ((kwq->kw_kflags & KSYN_KWF_OVERLAP_GUARD) && !is_rws_savemask_set(rw_wc) && !is_rwl_wbit_set(lgenval)) {
        if (is_seqlower_eq(rw_wc, kwq->kw_nextseqword) || is_seqhigher_eq(kwq->kw_lastseqword, rw_wc)) {
            // increase the next expected seq by one
            kwq->kw_nextseqword += PTHRW_INC;
            // set count by one & bits from the nextseq and add M bit
            *retval = PTHRW_INC | ((kwq->kw_nextseqword & PTHRW_BIT_MASK) | PTH_RWL_MBIT);
            res = 1;
        }
    }
    return res;
}

// consumes a pending interrupted waiter: true if the current thread should
// return to user space because it was previously interrupted
static int _kwq_handle_interrupted_wakeup(ksyn_wait_queue_t kwq, kwq_intr_type_t type, uint32_t lseq, uint32_t *retval) {
    if (kwq->kw_intr.count != 0 && kwq->kw_intr.type == type &&
        (!kwq->kw_intr.seq || is_seqlower_eq(lseq, kwq->kw_intr.seq))) {
        kwq->kw_intr.count--;
        *retval = kwq->kw_intr.returnbits;
        if (kwq->kw_intr.returnbits == 0) _kwq_clear_interrupted_wakeup(kwq);
        return 1;
    }
    return 0;
}

// ---- the system calls --------------------------------------------------------------------------
static int __psynch_rw_lock(swapblk *b, int type, uint64_t rwlock, uint32_t lgenval, uint32_t ugenval, uint32_t rw_wc,
                            uint32_t *retval) {
    uint32_t lockseq = lgenval & PTHRW_COUNT_MASK;
    int error = 0, prepost_type, kqi;

    if (type == PTH_RW_TYPE_READ) { prepost_type = KW_UNLOCK_PREPOST_READLOCK; kqi = KSYN_QUEUE_READ; }
    else { prepost_type = KW_UNLOCK_PREPOST_WRLOCK; kqi = KSYN_QUEUE_WRITE; }

    AcquireSRWLockExclusive(&rwlk);
    ksyn_wait_queue_t kwq = ksyn_wqfind(rwlock, lgenval, ugenval, rw_wc);
    if (!kwq) { ReleaseSRWLockExclusive(&rwlk); return D_ENOMEM; }

    _ksyn_check_init(kwq, lgenval);
    if (_kwq_handle_interrupted_wakeup(kwq, (kwq_intr_type_t)(type == PTH_RW_TYPE_READ ? KWQ_INTR_READ : KWQ_INTR_WRITE), lockseq, retval) ||
        // overlap first, as they are not counted against pre_rwwc; it uses the flags in lgenval
        _kwq_handle_overlap(kwq, (uint32_t)type, lgenval, rw_wc, retval) ||
        _kwq_handle_preposted_wakeup(kwq, (uint32_t)prepost_type, lockseq, retval)) {
        goto out;
    }

    // ksyn_wait
    struct ksyn_waitq_element kwe = { 0 };
    kwe.kwe_lockseq = lockseq;
    error = ksyn_queue_insert(kwq, kqi, &kwe, lgenval, SEQFIT);
    if (error) goto out;
    ReleaseSRWLockExclusive(&rwlk);

    InterlockedIncrement64(&n_blocked);
    uint64_t t0 = prof_now();
    int intr = 0;
    for (;;) {
        if (kwe.woken) break;
        if (sig_deliverable(b)) { intr = 1; break; }
        LONG zero = 0;
        WaitOnAddress(&kwe.woken, &zero, sizeof zero, 50);
    }

    InterlockedAdd64(&sleep_ticks, (LONG64)(prof_now() - t0));
    // _psynch_rw_continue
    AcquireSRWLockExclusive(&rwlk);
    if (intr && kwe.kwe_kwqqueue) {         // not granted yet: leave the queue
        ksyn_queue_remove_item(kwq, &kwq->kw_ksynqueues[kqi], &kwe);
        error = D_EINTR;
        InterlockedIncrement64(&n_eintr);
    } else {
        while (!kwe.woken) {}                // set under the lock we now hold; never spins
        *retval = kwe.kwe_psynchretval;
    }
out:
    ksyn_wqrelease(kwq);
    ReleaseSRWLockExclusive(&rwlk);
    return error;
}

static int _psynch_rw_unlock(uint64_t rwlock, uint32_t lgenval, uint32_t ugenval, uint32_t rw_wc, uint32_t *retval) {
    int error = 0;
    uint32_t updatebits = 0;
    int diff;
    uint32_t count = 0;
    uint32_t curgen = lgenval & PTHRW_COUNT_MASK;
    int clearedkflags = 0;

    AcquireSRWLockExclusive(&rwlk);
    ksyn_wait_queue_t kwq = ksyn_wqfind(rwlock, lgenval, ugenval, rw_wc);
    if (!kwq) { ReleaseSRWLockExclusive(&rwlk); return D_ENOMEM; }

    int isinit = _ksyn_check_init(kwq, lgenval);

    // if lastunlock seq is set, ensure the current one is not lower than that, as it would be spurious
    if (kwq->kw_lastunlockseq != PTHRW_RWL_INIT && is_seqlower(ugenval, kwq->kw_lastunlockseq) != 0) {
        error = 0;
        goto out;
    }

    // if L-U != num of waiters, then it needs to be preposted or spr
    diff = find_diff(lgenval, ugenval);

    if (find_seq_till(kwq, curgen, (uint32_t)diff, &count) == 0) {
        if (count == 0 || count < (uint32_t)diff) goto prepost;
    }

    // no prepost and all threads are in place, reset the bit
    if (isinit != 0 && (kwq->kw_kflags & KSYN_KWF_INITCLEARED) != 0) {
        kwq->kw_kflags &= ~KSYN_KWF_INITCLEARED;
        clearedkflags = 1;
    }

    // can handle unlock now
    _kwq_clear_preposted_wakeup(kwq);
    error = kwq_handle_unlock(kwq, lgenval, rw_wc, &updatebits, 0, NULL, 0);
out:
    if (error == 0) *retval = updatebits;

    // <rdar://problem/22244050> if any of the wakeups failed because they
    // already returned to user space because of a signal, keep the reset state
    // until that thread returns, or _pthread_rwlock_lock clears the
    // interrupted state before it is read
    if (clearedkflags != 0 && kwq->kw_intr.count > 0) kwq->kw_kflags |= KSYN_KWF_INITCLEARED;

    ksyn_wqrelease(kwq);
    ReleaseSRWLockExclusive(&rwlk);
    return error;

prepost:
    // update if the new seq is higher than prev prepost, or first set
    if (is_rws_sbit_set(kwq->kw_prepost.sseq) || is_seqhigher_eq(rw_wc, kwq->kw_prepost.sseq)) {
        _kwq_mark_preposted_wakeup(kwq, (uint32_t)diff - count, curgen, rw_wc);
        updatebits = lgenval;   // let this not do unlock handling
        InterlockedIncrement64(&n_prepost);
    }
    error = 0;
    goto out;
}

// psynch_rw_*(rwlock, lgenval, ugenval, rw_wc, flags): a1..a5. *val: the
// returned uint32_t, *err: errno. psynch_syscall (psynch.c) forwards here.
int psynch_rw_syscall(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5,
                      int64_t *val, int *err) {
    (void)a5;                          // flags: only process-shared vs private, one table here
    uint32_t rv = 0;
    int e;
    switch (n) {
    case 306:                          // psynch_rw_rdlock
        InterlockedIncrement64(&n_rd);
        e = __psynch_rw_lock(b, PTH_RW_TYPE_READ, (uint64_t)a1, (uint32_t)a2, (uint32_t)a3, (uint32_t)a4, &rv);
        if (e == D_EINTR) b->interrupted = 0;   // as XNU: EINTR, never restarted (libpthread calls again)
        break;
    case 307:                          // psynch_rw_wrlock
        InterlockedIncrement64(&n_wr);
        e = __psynch_rw_lock(b, PTH_RW_TYPE_WRITE, (uint64_t)a1, (uint32_t)a2, (uint32_t)a3, (uint32_t)a4, &rv);
        if (e == D_EINTR) b->interrupted = 0;
        break;
    case 308:                          // psynch_rw_unlock
        InterlockedIncrement64(&n_unlock);
        e = _psynch_rw_unlock((uint64_t)a1, (uint32_t)a2, (uint32_t)a3, (uint32_t)a4, &rv);
        break;
    case 297: case 298:                // psynch_rw_longrdlock, psynch_rw_yieldwrlock: the kext returns ESRCH
        *val = 0; *err = D_ESRCH;
        return 1;
    case 299: case 300: case 309:      // psynch_rw_downgrade, _upgrade, _unlock2: unsupported
        *val = 0; *err = D_ENOTSUP;
        return 1;
    default:
        return 0;
    }
    rw_trace();
    *val = rv;
    *err = e;
    return 1;
}
