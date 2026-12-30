// The workqueue: the thread pool XNU runs for libdispatch, and the kevent queues that
// feed it.
//
//   - libpthread registers start_wqthread (bsdthread_register, kern.c); libdispatch asks
//     for threads with workq_kernreturn(WQOPS_QUEUE_REQTHREADS, n, priority)
//   - a workqueue thread is a Windows thread with a macOS stack laid out as XNU's:
//     [guard page][512 KB stack][struct _pthread]. It enters start_wqthread with
//     (self, kport, stack bottom, kevent list, upcall flags, nkevents)
//   - when its work is done it calls WQOPS_THREAD_RETURN (or _KEVENT_ / _WORKLOOP_RETURN),
//     which never returns: the thread goes back to the Windows stack, waits for the next
//     unit of work, and enters start_wqthread again (WQ_FLAG_THREAD_REUSE)
//   - the workq kqueue (kevent_qos with KEVENT_FLAG_WORKQ): its knotes that fire are
//     delivered as a kevent list on a thread's stack, the event manager's (knotes with the
//     event-manager priority) or a kevent thread's
//   - workloops (kevent_id): a kqueue per serial queue, named by libdispatch's own pointer.
//     One thread at a time serves it; it gets the workloop's fired knotes, its id just
//     before the list. A thread request (EVFILT_WORKLOOP, NOTE_WL_THREAD_REQUEST) asks for
//     that thread until libdispatch deletes it; it is delivered as an event too.
//     NOTE_WL_SYNC_WAIT blocks the caller until a NOTE_WL_SYNC_WAKE (dispatch_sync).
//   - filters: EVFILT_USER, EVFILT_TIMER, EVFILT_MACHPORT (a watcher thread per port),
//     EVFILT_READ / EVFILT_WRITE on fds and EVFILT_SOCK (a poller thread, every 10 ms: dispatch sources on sockets),
//     EVFILT_VNODE on files and folders (vnwatch.c: dispatch sources on files), EVFILT_WORKLOOP; memory pressure and
//     signals are accepted and never fire.

#include "xnuwin.h"
#include "mem.h"
#include "bsd.h"
#include "../common/proto.h"

#define D_ENOENT 2
#define D_EBADF  9
#define D_EINVAL 22
#define D_ENOTSUP 45
#define D_ESTALE 70

#define WQOPS_THREAD_RETURN              0x004
#define WQOPS_QUEUE_NEWSPISUPP           0x010
#define WQOPS_QUEUE_REQTHREADS           0x020
#define WQOPS_QUEUE_REQTHREADS2          0x030
#define WQOPS_THREAD_KEVENT_RETURN       0x040
#define WQOPS_SET_EVENT_MANAGER_PRIORITY 0x080
#define WQOPS_THREAD_WORKLOOP_RETURN     0x100
#define WQOPS_SHOULD_NARROW              0x200
#define WQOPS_SETUP_DISPATCH             0x400

#define WQ_FLAG_THREAD_PRIO_QOS       0x00004000
#define WQ_FLAG_THREAD_OVERCOMMIT     0x00010000
#define WQ_FLAG_THREAD_REUSE          0x00020000
#define WQ_FLAG_THREAD_NEWSPI         0x00040000
#define WQ_FLAG_THREAD_KEVENT         0x00080000
#define WQ_FLAG_THREAD_EVENT_MANAGER  0x00100000
#define WQ_FLAG_THREAD_TSD_BASE_SET   0x00200000
#define WQ_FLAG_THREAD_WORKLOOP       0x00400000

#define PP_OVERCOMMIT     0x80000000u    // pthread_priority_t flags
// The cooperative pool: Swift's async tasks. Its threads must be told they are of it: a plain one drains the plain
// global queue, and the task stays where it is (WallpaperAgent stopped at a different await at each start)
#define PP_COOPERATIVE    0x08000000u
#define WQ_FLAG_THREAD_COOPERATIVE 0x01000000u
#define PP_EVENT_MANAGER  0x02000000u
#define PP_QOS_MASK       0x003fff00u
#define THREAD_QOS_LEGACY 4

#define STACK_SIZE   (512 * 1024)        // PTH_DEFAULT_STACKSIZE
#define GUARD        0x1000
#define KEV_LIST_LEN 16                  // WQ_KEVENT_LIST_LEN
#define KEV_DATA     (32 * 1024)         // WQ_KEVENT_DATA_SIZE
#define MAX_THREADS  64

#define KEVENT_FLAG_IMMEDIATE    0x001
#define KEVENT_FLAG_ERROR_EVENTS 0x002
#define KEVENT_FLAG_STACK_DATA   0x008
#define KEVENT_FLAG_WORKQ        0x020
#define KEVENT_FLAG_WORKLOOP     0x400
#define KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST 0x20000

#define EVFILT_READ     (-1)
#define EVFILT_WRITE    (-2)
#define EVFILT_SOCK     (-13)
#define SOCK_LEVEL_NOTES 0x18c6u          // EVFILT_SOCK_LEVEL_TRIGGER_MASK: READ/WRITECLOSED, SUSPEND, RESUME, (DIS)CONNECTED
#define EVFILT_VNODE    (-4)
#define EVFILT_TIMER    (-7)
#define EVFILT_MACHPORT (-8)
#define EVFILT_USER     (-10)
#define EVFILT_PROC     (-5)
#define EVFILT_SIGNAL   (-6)
#define NOTE_EXIT       0x80000000u
#define NOTE_EXEC       0x20000000u
#define NOTE_EXITSTATUS 0x04000000u
#define EV_EOF          0x8000
#define EVFILT_WORKLOOP (-17)
#define EV_ADD      0x0001
#define EV_DELETE   0x0002
#define EV_ENABLE   0x0004
#define EV_DISABLE  0x0008
#define EV_ONESHOT  0x0010
#define EV_CLEAR    0x0020
#define EV_RECEIPT  0x0040
#define EV_DISPATCH 0x0080
#define EV_UDATA_SPECIFIC 0x0100
#define EV_ERROR    0x4000
#define NOTE_TRIGGER     0x01000000u
#define NOTE_FFCTRLMASK  0xc0000000u
#define NOTE_FFLAGSMASK  0x00ffffffu
#define NOTE_FFAND       0x40000000u
#define NOTE_FFOR        0x80000000u
#define NOTE_FFCOPY      0xc0000000u
#define NOTE_SECONDS     0x01
#define NOTE_USECONDS    0x02
#define NOTE_NSECONDS    0x04
#define NOTE_ABSOLUTE    0x08
#define NOTE_MACH_CONTINUOUS_TIME 0x80
#define NOTE_MACHTIME    0x100
#define NOTE_WL_THREAD_REQUEST 0x001
#define NOTE_WL_SYNC_WAIT      0x004
#define NOTE_WL_SYNC_WAKE      0x008
#define NOTE_WL_IGNORE_ESTALE  0x100
#define NOTE_WL_END_OWNERSHIP  0x020
#define NOTE_WL_DISCOVER_OWNER 0x080

#define MACH_RCV_MSG     0x002
#define MACH_RCV_LARGE   0x004
#define MACH_RCV_TIMEOUT 0x100
#define MACH_RCV_TIMED_OUT 0x10004003
#define MACH_RCV_TOO_LARGE 0x10004004

typedef struct {                         // struct kevent_qos_s (72 bytes)
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    int32_t qos;
    uint64_t udata;
    uint32_t fflags, xflags;
    int64_t data;
    uint64_t ext[4];
} kev_qos;
_Static_assert(sizeof(kev_qos) == 72, "kevent_qos_s");

typedef struct wloop {                   // a workloop: kevent_id's kqueue
    struct wloop *next;
    uint64_t id;
    int serving;                         // a thread serves it now
    uint32_t owner;                      // a thread that drains it synchronously (NOTE_WL_DISCOVER_OWNER): no other
                                         //   thread is handed it until NOTE_WL_END_OWNERSHIP, as XNU's kqworkloop owner
} wloop;

typedef struct knote {
    struct knote *next;
    wloop *wl;                           // its workloop; NULL: the workq kqueue
    kev_qos kev;                         // as registered
    int disabled, active;                // active: fired, not delivered yet (a thread request: until deleted)
    uint32_t ufflags;                    // EVFILT_USER's fflags
    int64_t count;                       // EVFILT_TIMER, EVFILT_SIGNAL: expirations, signals not yet delivered
    uint64_t deadline, period;           // EVFILT_TIMER, mach time (ns); deadline 0: not armed
    int watching, waiters, deleted;      // a port watcher / sync waiters hold it; off the queue (the last holder frees it)
    HANDLE pw_thread; int pw_busy;       // EVFILT_PROC: its watcher thread, and whether it waits on xnuwin-server now
    int woken;                           // NOTE_WL_SYNC_WAKE came
    uint32_t pfired;                     // EVFILT_PROC: the notes that happened, not delivered yet
    int64_t pstatus;                     //   and the exit status (NOTE_EXITSTATUS)
    uint64_t pseen;                      //   the process image when it was registered (newer ones: execs)
    uint64_t pn_id;                      // EVFILT_MACHPORT: its cookie with xnuwin-server (OP_PORT_NOTIFY); 0: port gone
    struct knote *rnext, *rprev;         // on the ready list (active, enabled): what pick/collect look at
    int in_ready;
    int defer_del;                       // KN_DEFERDELETE: a delivered oneshot EV_DISPATCH2 knote, or a delete answered
                                         // EINPROGRESS: kept until deleted with EV_ENABLE, or re-enabled (then del_ev)
    int del_ev;                          // deliver one last event with EV_DELETE (the deferred delete's end), then free
    int64_t fdata, flast; LONG fmoves; int feof, farmed;   // EVFILT_READ/WRITE/SOCK: what fired; EV_CLEAR: last delivered, not ready since
    struct vnw *vw; uint32_t vnotes;     // EVFILT_VNODE: its watch (NULL: nothing can happen to it), what happened of what was asked
    uint32_t sdelivered;                 // EVFILT_SOCK: level-triggered notes delivered once already (XNU's kn_hook32)
} knote;
#define EV_DISPATCH2 (EV_DISPATCH | EV_UDATA_SPECIFIC)
#define D_EINPROGRESS 36
// XNUWIN_KQ_DEFER=0: no deferred deletes of EV_DISPATCH2 knotes (oneshot ones dropped as they are delivered)
static int kq_defer(void) {
    static int v = -1;
    if (v < 0) { const char *s = getenv("XNUWIN_KQ_DEFER"); v = !(s && s[0] == '0'); }
    return v;
}

uint64_t commpage_mach_time(void);
HANDLE kern_connect(void);
int64_t kern_call(HANDLE pipe, uint32_t op, uint64_t a0, uint64_t a1, uint64_t a2);
int64_t kern_call_cancelable(HANDLE pipe, uint32_t op, uint64_t a0, uint64_t a1, uint64_t a2);
int64_t kern_call_out(HANDLE pipe, uint32_t op, uint64_t a0, uint64_t a1, uint64_t a2, uint8_t **out, uint32_t *outlen);
int64_t kern_mach_msg(swapblk *b, uint8_t *msg, uint32_t option, uint32_t send_size, uint32_t rcv_size,
                      uint32_t rcv_name, uint32_t timeout);
swapblk *thread_attach(uint32_t thread_port);
void swap_track_mac(swapblk *b);

static SRWLOCK lock = SRWLOCK_INIT;
static CONDITION_VARIABLE idle_cv = CONDITION_VARIABLE_INIT, timer_cv = CONDITION_VARIABLE_INIT,
                          watch_cv = CONDITION_VARIABLE_INIT, sync_cv = CONDITION_VARIABLE_INIT;
static int req[7], req_oc[7], req_co[7]; // requested threads per thread QoS (1..6): plain, overcommit, cooperative
static int mgr_req, mgr_out, kev_out;    // event manager requested / running; a kevent thread running
static int nthreads, idle, starting;
static knote *knotes;                    // all of them: the workq kqueue's and every workloop's
static wloop *wloops;
static int timer_thread;

enum { W_NONE, W_WORKER, W_KEVENT, W_MANAGER, W_WORKLOOP };
typedef struct { int kind, qos, overcommit; wloop *wl; int cooperative; } unit;

static int pp_qos(uint64_t pp) {
    uint32_t bits = (uint32_t)(pp & PP_QOS_MASK) >> 8;
    int q = bits ? __builtin_ffs((int)bits) : THREAD_QOS_LEGACY;
    return q < 1 ? 1 : q > 6 ? 6 : q;
}
static int is_mgr(const knote *k) { return !k->wl && ((uint32_t)k->kev.qos & PP_EVENT_MANAGER) != 0; }
static int ready(const knote *k) { return k->active && !k->disabled; }
// The ready knotes, apart: choosing work looks at these only. (It walked every knote, for every workloop: a
// daemon whose replies never came had thousands, and each hand-off cost milliseconds under the lock.)
// Each change of active / disabled is followed by kn_upd.
static knote *ready_list;
static void kn_upd(knote *k) {
    int r = ready(k) && !k->deleted;
    if (r == k->in_ready) return;
    if (r) { k->rprev = NULL; k->rnext = ready_list; if (ready_list) ready_list->rprev = k; ready_list = k; }
    else {
        if (k->rprev) k->rprev->rnext = k->rnext; else ready_list = k->rnext;
        if (k->rnext) k->rnext->rprev = k->rprev;
        k->rnext = k->rprev = NULL;
    }
    k->in_ready = r;
}
// knotes of one queue: a workloop's, or the workq kqueue's for the manager (mgr 1) or kevent threads (mgr 0)
static int of_queue(const knote *k, wloop *wl, int mgr) { return k->wl == wl && (wl || is_mgr(k) == mgr); }

// ---- choosing the next unit of work (lock held) -----------------------------------------
static int pending(wloop *wl, int mgr, int *qos) {
    int any = 0, q = 0;
    for (knote *k = ready_list; k; k = k->rnext)
        if (of_queue(k, wl, mgr)) { any = 1; int kq = pp_qos((uint32_t)k->kev.qos); if (kq > q) q = kq; }
    if (qos) *qos = q ? q : THREAD_QOS_LEGACY;
    return any;
}
static unit pick(int take) {
    unit u = { W_NONE, 0, 0, NULL, 0 };
    int q;
    if (!mgr_out && (mgr_req || pending(NULL, 1, NULL))) {
        u.kind = W_MANAGER; u.qos = 6;
        if (take) { mgr_req = 0; mgr_out = 1; }
        return u;
    }
    if (!kev_out && pending(NULL, 0, &q)) {
        u.kind = W_KEVENT; u.qos = q;
        if (take) kev_out = 1;
        return u;
    }
    for (wloop *w = wloops; w; w = w->next)
        if (!w->serving && !w->owner && pending(w, 0, &q)) {
            u.kind = W_WORKLOOP; u.qos = q; u.wl = w;
            if (take) w->serving = 1;
            return u;
        }
    for (q = 6; q >= 1; q--)
        if (req_oc[q] || req_co[q] || req[q]) {
            u.kind = W_WORKER; u.qos = q; u.overcommit = req_oc[q] > 0; u.cooperative = !u.overcommit && req_co[q] > 0;
            if (take) { if (req_oc[q]) req_oc[q]--; else if (req_co[q]) req_co[q]--; else req[q]--; }
            return u;
        }
    return u;
}
static int pending_units(void) {
    int n = (!mgr_out && (mgr_req || pending(NULL, 1, NULL))) + (!kev_out && pending(NULL, 0, NULL));
    for (wloop *w = wloops; w; w = w->next) n += !w->serving && !w->owner && pending(w, 0, NULL);
    for (int q = 1; q <= 6; q++) n += req[q] + req_oc[q] + req_co[q];
    return n;
}

static DWORD WINAPI wq_thread_main(LPVOID);
static void kick(void) {                 // lock held: wake idle threads, or start new ones
    int n = pending_units();
    if (!n) return;
    // as many idle threads as there are units, not all of them: with dozens idle, waking all at each hand-off
    // (a workloop handing work to the next, a port message) made them fight for the lock and sleep again, ~6 ms
    // of CPU per hand-off (opendirectoryd: four threads at a quarter of a core each). A thread that takes a
    // unit kicks again for the rest.
    for (int w = n < idle ? n : idle; w > 0; w--) WakeConditionVariable(&idle_cv);
    n -= idle + starting;
    while (n-- > 0 && nthreads < MAX_THREADS) {
        HANDLE h = CreateThread(NULL, 64 * 1024, wq_thread_main, NULL, 0, NULL);
        if (!h) break;
        CloseHandle(h);
        nthreads++; starting++;
    }
}

// the workqueue's state, for the dump (signal.c): the counts, and each workloop that is served, owned or has work or waiters
void wq_dump(void (*out)(const char *fmt, ...)) {
    int locked = 0;
    for (int k = 0; k < 50 && !(locked = TryAcquireSRWLockShared(&lock)); k++) Sleep(10);
    out("  workqueue%s: %d threads (%d idle, %d starting), manager %d/%d, kevent %d, asked for", locked ? "" : " (lock busy)", nthreads, idle, starting, mgr_req, mgr_out, kev_out);
    for (int q = 6; q >= 1; q--) if (req[q] || req_oc[q] || req_co[q]) out(" qos%d %d/%d/%d", q, req[q], req_oc[q], req_co[q]);
    out("\n");
    for (wloop *w = locked ? wloops : NULL; w; w = w->next) {
        int n = 0, r = 0, wt = 0;
        for (knote *k = knotes; k; k = k->next) if (k->wl == w) { n++; r += ready(k); wt += k->waiters; }
        if (!w->serving && !w->owner && !r && !wt) continue;
        SIZE_T got; uint64_t st = 0;
        ReadProcessMemory(GetCurrentProcess(), (void *)(w->id + 0x38), &st, 8, &got);
        out("  workloop 0x%llx: serving %d, owner 0x%x, dq_state 0x%llx, %d knotes, %d ready\n", (unsigned long long)w->id, w->serving, w->owner, (unsigned long long)st, n, r);
        for (knote *k = knotes; k; k = k->next) if (k->wl == w)
            out("    f %d id 0x%llx flags 0x%x ff 0x%x qos 0x%x%s%s waiters %d woken %d ext %llx %llx %llx\n", k->kev.filter, (unsigned long long)k->kev.ident, k->kev.flags,
                k->kev.fflags, (unsigned)k->kev.qos, k->active ? " active" : "", k->disabled ? " disabled" : "", k->waiters, k->woken,
                (unsigned long long)k->kev.ext[1], (unsigned long long)k->kev.ext[2], (unsigned long long)k->kev.ext[3]);
    }
    if (locked) ReleaseSRWLockShared(&lock);
}
static wloop *wl_find(uint64_t id, int create) {
    for (wloop *w = wloops; w; w = w->next) if (w->id == id) return w;
    if (!create) return NULL;
    wloop *w = calloc(1, sizeof *w);
    w->id = id;
    w->next = wloops; wloops = w;
    return w;
}

// ---- delivering knotes (lock held) ------------------------------------------------------
static void port_arm(knote *k);
static void port_unarm(knote *k);
struct vnw *vnw_add(int64_t fd, int *err);   // vnwatch.c
void vnw_free(struct vnw *w);
uint32_t vnw_take(struct vnw *w, int *closed);
static void knote_free(knote *k) {      // off the queue; a process watcher or a sync waiter frees it last
    for (knote **p = &knotes; *p; p = &(*p)->next) if (*p == k) { *p = k->next; break; }
    k->active = 0; kn_upd(k);
    vnw_free(k->vw); k->vw = NULL;
    if (k->kev.filter == EVFILT_MACHPORT) port_unarm(k);
    if (k->watching || k->waiters) {
        if (k->pw_busy && k->pw_thread) CancelSynchronousIo(k->pw_thread);   // its watcher: stop waiting now
        k->deleted = 1;
        WakeAllConditionVariable(&watch_cv);
        WakeAllConditionVariable(&sync_cv);
    } else free(k);
}

// Where received messages go (EVFILT_MACHPORT with MACH_RCV_MSG): the free area [lo, hi). With
// KEVENT_FLAG_STACK_DATA (a workqueue thread's stack) it is used from the top down, and what is
// left below becomes stack.
typedef struct { uint8_t *lo, *hi; int stack; } databuf;

static void port_receive(knote *k, kev_qos *e, swapblk *b, databuf *d, int *skip) {
    static uint8_t nowhere[64];
    uint32_t name = (uint32_t)k->kev.ident;
    e->data = name;                      // MACH_RCV_LARGE_IDENTITY: the port
    e->fflags = 0; e->ext[0] = e->ext[1] = 0;
    if (!(k->kev.fflags & MACH_RCV_MSG)) return;
    uint8_t *buf = nowhere;
    uint32_t cap = 8;                    // no room: learn the size (MACH_RCV_LARGE)
    if (k->kev.ext[1]) { buf = (uint8_t *)k->kev.ext[0]; cap = (uint32_t)k->kev.ext[1]; }
    else if (d && d->hi - d->lo >= 64) { buf = d->lo; cap = (uint32_t)(d->hi - d->lo); }
    uint32_t opt = (k->kev.fflags & ~1u) | MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_LARGE;
    int64_t kr = kern_mach_msg(b, buf, opt, 0, cap, name, 0);
    if (kr == MACH_RCV_TIMED_OUT) { *skip = 1; return; }   // someone else took it
    mach_msg_header_t *h = (mach_msg_header_t *)buf;
    if (kr) {
        e->fflags = (uint32_t)kr;
        e->ext[0] = (uint64_t)buf;
        if (kr == MACH_RCV_TOO_LARGE) e->ext[1] = h->msgh_size;
        return;
    }
    uint32_t size = h->msgh_size + ((uint32_t *)(buf + h->msgh_size))[1];   // and its trailer
    if (d && buf == d->lo && !k->kev.ext[1]) {
        uint32_t used = (size + 15) & ~15u;
        if (d->stack) { d->hi -= used; memmove(d->hi, buf, size); buf = d->hi; }
        else d->lo += used;
    }
    e->ext[0] = (uint64_t)buf;
    e->ext[1] = size;
}

// up to max ready knotes of one queue into out; ONESHOT, DISPATCH and CLEAR applied as XNU does
static int collect(wloop *wl, int mgr, kev_qos *out, int max, swapblk *b, databuf *d) {
    int n = 0;
    knote *k = ready_list, *next;
    for (; k && n < max; k = next) {
        next = k->rnext;
        if (!of_queue(k, wl, mgr)) continue;
        kev_qos *e = &out[n++];
        *e = k->kev;
        // EV_VANISHED (0x200) asked for on registration means "the port vanished" on an event
        e->flags = k->kev.flags & ~(EV_ADD | EV_ENABLE | EV_DISABLE | EV_DELETE | EV_RECEIPT | 0x200);
        e->fflags = 0; e->data = 0;
        if (k->del_ev) {                 // a deferred delete ends: one event that says EV_DELETE, and the knote goes
            e->flags |= EV_DELETE | EV_ONESHOT;
            knote_free(k);
            continue;
        }
        switch (k->kev.filter) {
        case EVFILT_USER: e->fflags = k->ufflags; break;
        case EVFILT_VNODE: e->fflags = k->vnotes; break;
        case EVFILT_TIMER: case EVFILT_SIGNAL: e->data = k->count; k->count = 0; k->active = 0; kn_upd(k); break;
        case EVFILT_READ: case EVFILT_WRITE:   // looked at again by the poller (level-triggered unless EV_CLEAR)
            e->data = k->fdata; if (k->feof) e->flags |= EV_EOF;
            k->active = 0; kn_upd(k);
            break;
        case EVFILT_SOCK:
            e->fflags = k->ufflags; e->data = k->fdata; if (k->feof) e->flags |= EV_EOF;
            k->sdelivered |= (k->ufflags & SOCK_LEVEL_NOTES) | (k->feof ? 0x80000000u : 0);
            k->active = 0; kn_upd(k);
            break;
        case EVFILT_WORKLOOP: e->fflags = k->kev.fflags; continue;   // the thread request: stays until deleted
        case EVFILT_PROC:                // what happened of what was asked for; an exit ends the knote
            e->fflags = k->pfired;
            if (k->pfired & NOTE_EXIT) { e->flags |= EV_EOF | EV_ONESHOT; if (k->kev.fflags & NOTE_EXITSTATUS) e->data = k->pstatus; }
            k->pfired = 0; k->active = 0; kn_upd(k);
            WakeAllConditionVariable(&watch_cv);
            if (e->fflags & NOTE_EXIT) { knote_free(k); continue; }
            break;
        case EVFILT_MACHPORT: {
            int skip = 0;
            k->active = 0; kn_upd(k);    // armed again below, once this is delivered
            port_receive(k, e, b, d, &skip);
            if (skip) { n--; port_arm(k); continue; }
            break;
        }
        }
        if (verbose > 1)
            LOG("kevent deliver%s: ident 0x%llx filter %d flags 0x%x fflags 0x%x data %lld ext %llx %llx\n", wl ? " (workloop)" : "",
                (unsigned long long)e->ident, e->filter, e->flags, e->fflags, (long long)e->data, (unsigned long long)e->ext[0],
                (unsigned long long)e->ext[1]);
        // A oneshot EV_DISPATCH2 knote (libdispatch's mach reply ports) is not dropped as it is delivered, as XNU's
        // knote_process: it is disabled and kept for its owner's delete, so a cancel racing the delivery gets
        // EINPROGRESS (below, in change) and waits for this event instead of unlinking the reply a second time.
        if (kq_defer() && (k->kev.flags & EV_ONESHOT) && (k->kev.flags & EV_DISPATCH2) == EV_DISPATCH2 && !k->defer_del) {
            k->defer_del = 1; k->disabled = 1; k->active = 0; kn_upd(k);
            continue;
        }
        if (k->kev.flags & EV_ONESHOT) { knote_free(k); continue; }
        if (k->kev.flags & EV_DISPATCH) k->disabled = 1;
        if (k->kev.flags & EV_CLEAR) { k->active = 0; if (k->kev.filter == EVFILT_USER) k->ufflags = 0; k->vnotes = 0; }
        kn_upd(k);
        if (k->kev.filter == EVFILT_MACHPORT) port_arm(k);   // the next message (DISPATCH: on EV_ENABLE)
    }
    return n;
}

// EVFILT_MACHPORT: xnuwin-server tells when the port has a message (OP_PORT_NOTIFY). A knote arms its port when
// it is added, after each delivery and on EV_ENABLE; the registration fires once (at once if a message is queued),
// and one watcher thread per process, waiting in the server without polling, marks the knote active. (A thread
// per port, each with its own connection and polling every 250 ms, cost thousands of threads and cores' worth
// of CPU once a daemon had many replies outstanding.)
static HANDLE pn_pipe;                   // the watcher's connection
static DWORD pn_owner;                   // the process that started it (a fork child has none yet)
static volatile LONG pn_seq;
static DWORD WINAPI pn_watcher(LPVOID);
static void port_arm(knote *k) {         // lock held
    if (!k->pn_id || k->deleted || k->disabled || k->active) return;
    if (pn_owner != GetCurrentProcessId()) {
        pn_owner = GetCurrentProcessId();
        pn_pipe = kern_connect();
        HANDLE h = pn_pipe ? CreateThread(NULL, 64 * 1024, pn_watcher, NULL, 0, NULL) : NULL;
        if (h) CloseHandle(h);
    }
    uint64_t a[3] = { 0, (uint32_t)k->kev.ident, k->pn_id }, o[4];
    int64_t kr = server_call(blk(), OP_PORT_NOTIFY, a, 3, NULL, 0, o, NULL, NULL);
    if (kr) {                            // the receive right is gone: it never fires again
        static int kqdebug = -1;
        if (kqdebug < 0) kqdebug = getenv("XNUWIN_KQDEBUG") != NULL;
        if (kqdebug) LOG("kqdebug: port 0x%llx cannot be watched: 0x%llx\n", (unsigned long long)k->kev.ident, (unsigned long long)kr);
        k->pn_id = 0;
    }
}
static void port_unarm(knote *k) {       // lock held: no more notifications for it (stale ones find no knote)
    if (!k->pn_id) return;
    uint64_t a[3] = { 1, (uint32_t)k->kev.ident, k->pn_id }, o[4];
    server_call(blk(), OP_PORT_NOTIFY, a, 3, NULL, 0, o, NULL, NULL);
    k->pn_id = 0;
}
static DWORD WINAPI pn_watcher(LPVOID param) {
    (void)param;
    HANDLE pipe = pn_pipe;
    for (;;) {
        uint8_t *out = NULL; uint32_t len = 0;
        int64_t kr = kern_call_out(pipe, OP_PORT_NOTIFY, 2, 0, 0, &out, &len);
        if (kr) { free(out); break; }    // the task is going away
        AcquireSRWLockExclusive(&lock);
        for (uint32_t i = 0; i + 8 <= len; i += 8) {
            uint64_t c = *(uint64_t *)(out + i), id = c & ~(1ull << 63);
            for (knote *k = knotes; k; k = k->next) {
                if (k->kev.filter != EVFILT_MACHPORT || k->pn_id != id) continue;
                if (c >> 63) { k->pn_id = 0; break; }   // the port died or left this task: as the old watcher, it stops
                if (!k->disabled) { k->active = 1; kn_upd(k); kick(); }   // disabled: armed again on EV_ENABLE
                break;
            }
        }
        ReleaseSRWLockExclusive(&lock);
        free(out);
    }
    return 0;
}

// EVFILT_PROC: a helper thread asks xnuwin-server about the process (OP_PROC_WATCH): a newer
// image of its pid is an exec (launchd follows xpcproxy becoming the daemon so), its end an exit.
static DWORD WINAPI proc_watch(LPVOID param) {
    knote *k = param;
    HANDLE pipe = kern_connect();
    uint32_t pid = (uint32_t)k->kev.ident;
    if (!pipe) { AcquireSRWLockExclusive(&lock); if (k->pw_thread) { CloseHandle(k->pw_thread); k->pw_thread = NULL; } k->watching = 0; int last = k->deleted && !k->waiters; ReleaseSRWLockExclusive(&lock); if (last) free(k); return 0; }
    AcquireSRWLockExclusive(&lock);
    uint64_t seen = k->pseen;
    while (pipe) {
        while (!k->deleted && k->active) SleepConditionVariableSRW(&watch_cv, &lock, INFINITE, 0);
        if (k->deleted) break;
        // Long waits: each watched process has a watcher, and a short one (it was 250 ms) kept xnuwin-server busy with
        // thousands of requests a second while nothing happened. A delete cancels the wait (knote_free).
        k->pw_busy = 1;
        ReleaseSRWLockExclusive(&lock);
        int64_t r = kern_call_cancelable(pipe, OP_PROC_WATCH, pid, seen, 30000);
        AcquireSRWLockExclusive(&lock);
        k->pw_busy = 0;
        if (k->deleted || r == -1) break;    // deleted, or the connection is gone (it can't be used after a cancel)
        int what = (int)(r & 0xff);
        if (what == 1) { seen = (uint64_t)r >> 8; if (k->kev.fflags & NOTE_EXEC) k->pfired |= NOTE_EXEC; }
        else if (what == 2 || what == 3) { k->pfired |= NOTE_EXIT; k->pstatus = what == 2 ? (int64_t)((uint64_t)r >> 8) : 0; }
        if (k->pfired) { k->active = 1; kn_upd(k); if (!k->disabled) kick(); }   // disabled (EV_DISPATCH): delivered on EV_ENABLE
        if (what >= 2) {                 // nothing more will happen to it
            while (!k->deleted && k->active) SleepConditionVariableSRW(&watch_cv, &lock, INFINITE, 0);
            break;
        }
    }
    if (k->pw_thread) { CloseHandle(k->pw_thread); k->pw_thread = NULL; }
    k->watching = 0;
    int last = k->deleted && !k->waiters;
    ReleaseSRWLockExclusive(&lock);
    if (last) free(k);
    if (pipe) CloseHandle(pipe);
    return 0;
}

// ---- fds: EVFILT_READ / EVFILT_WRITE -----------------------------------------------------
// libdispatch's read and write sources (sockets for CFNetwork, pipes, ptys). One poller thread per process looks
// at the enabled knotes every 10 ms (bsd_fd_event: the same readiness as select and kqueue fds) and marks the
// ready ones active. EV_CLEAR fires on a change: ready after not, or a new amount of data, or EOF.
int bsd_fd_event(int64_t fd, int filter, int64_t *data, int *eof);
int sock_ev(int64_t fd, uint32_t *notes, int64_t *data, int *eof);
LONG fd_moves(int64_t fd, int filter);       // bsd.c: how often it was read, or found full
static CONDITION_VARIABLE fd_cv = CONDITION_VARIABLE_INIT;
static DWORD fd_owner;                   // the process whose poller runs (a fork child starts its own)
static void nap_fd(nap *s, knote *k, int want) {
    fdent *e = bsd_fd((int64_t)k->kev.ident);
    if (e && e->kind == FD_SOCKET) nap_add(s, e, want);
}
static DWORD WINAPI fd_main(LPVOID unused) {
    (void)unused;
    static nap np;
    np.n = np.early = 0;
    AcquireSRWLockExclusive(&lock);
    for (;;) {
        int any = 0, fired = 0;
        for (knote *k = knotes; k; k = k->next) {
            if (k->kev.filter != EVFILT_READ && k->kev.filter != EVFILT_WRITE && k->kev.filter != EVFILT_SOCK) continue;
            any = 1;
            if (k->disabled || k->active || k->deleted) continue;
            int64_t data; int eof;
            if (k->kev.filter == EVFILT_SOCK) {          // the asked-for notes that hold, each level one once
                uint32_t notes;
                if (sock_ev((int64_t)k->kev.ident, &notes, &data, &eof) < 0) continue;
                if (!data) nap_fd(&np, k, 2);        // still connecting
                uint32_t fire = notes & k->kev.fflags;
                if (!(fire & ~(k->sdelivered & SOCK_LEVEL_NOTES)) && !(eof && !(k->sdelivered & 0x80000000u))) continue;
                k->ufflags = fire; k->fdata = data; k->feof = eof;
                k->active = 1; kn_upd(k);
                fired = 1;
                continue;
            }
            LONG moves = fd_moves((int64_t)k->kev.ident, k->kev.filter);
            if (bsd_fd_event((int64_t)k->kev.ident, k->kev.filter, &data, &eof) <= 0) { k->farmed = 1; nap_fd(&np, k, k->kev.filter == EVFILT_READ ? 1 : 2); continue; }
            if ((k->kev.flags & EV_CLEAR) && !k->farmed && data == k->flast && moves == k->fmoves && !eof) continue;
            k->farmed = 0; k->flast = data; k->fmoves = moves; k->fdata = data; k->feof = eof;
            k->active = 1; kn_upd(k);
            fired = 1;
        }
        if (fired) { kick(); np.early = 0; }
        if (!any) { np.n = 0; SleepConditionVariableSRW(&fd_cv, &lock, INFINITE, 0); continue; }
        ReleaseSRWLockExclusive(&lock);              // until 10 ms went by, a socket got ready, or a knote was added
        nap_poller(&np, 10);
        AcquireSRWLockExclusive(&lock);
    }
}
static void fd_arm(knote *k) {           // lock held: added, or enabled again
    k->farmed = 1; k->flast = -1;
    if (fd_owner != GetCurrentProcessId()) {
        HANDLE h = CreateThread(NULL, 64 * 1024, fd_main, NULL, 0, NULL);
        if (h) { CloseHandle(h); fd_owner = GetCurrentProcessId(); }
    }
    WakeConditionVariable(&fd_cv);
    nap_wake();
}

// ---- files: EVFILT_VNODE ------------------------------------------------------------------
static int vnode_look(knote *k) {        // lock held: gathers what happened; 0: its fd was closed, and the knote is gone
    int closed = 0;
    if (!k->vw) return 1;
    k->vnotes |= vnw_take(k->vw, &closed) & k->kev.fflags;
    if (closed) { knote_free(k); return 0; }
    if (k->vnotes && !k->active) { k->active = 1; kn_upd(k); }   // disabled: delivered on EV_ENABLE
    return 1;
}
void workq_vnodes(void) {                // from vnwatch.c's thread, when something happened
    AcquireSRWLockExclusive(&lock);
    for (knote *k = knotes, *next; k; k = next) { next = k->next; if (k->kev.filter == EVFILT_VNODE) vnode_look(k); }
    kick();
    ReleaseSRWLockExclusive(&lock);
}

void workq_signal(int sig) {             // from signal.c, on any thread: a signal was sent to the process
    AcquireSRWLockExclusive(&lock);
    int any = 0;
    for (knote *k = knotes; k; k = k->next)
        if (k->kev.filter == EVFILT_SIGNAL && (int)k->kev.ident == sig) { k->count++; k->active = 1; kn_upd(k); any = 1; }
    if (any) kick();
    ReleaseSRWLockExclusive(&lock);
}

// ---- timers ---------------------------------------------------------------------------
static uint64_t wall_ns(void) {
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return ((((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ull) * 100;
}
static DWORD WINAPI timer_main(LPVOID unused) {
    (void)unused;
    AcquireSRWLockExclusive(&lock);
    for (;;) {
        uint64_t now = commpage_mach_time(), next = 0;
        int fired = 0;
        for (knote *k = knotes; k; k = k->next) {
            if (k->kev.filter != EVFILT_TIMER || !k->deadline) continue;
            if (k->deadline <= now) {
                uint64_t n = k->period ? (now - k->deadline) / k->period + 1 : 1;
                k->count += (int64_t)n;
                k->deadline = k->period ? k->deadline + n * k->period : 0;
                k->active = 1; kn_upd(k);
                fired = 1;
            }
            if (k->deadline && (!next || k->deadline < next)) next = k->deadline;
        }
        if (fired) kick();
        DWORD ms = INFINITE;
        if (next) { uint64_t d = next > now ? next - now : 0; ms = (DWORD)((d + 999999) / 1000000); }
        SleepConditionVariableSRW(&timer_cv, &lock, ms, 0);
    }
}
static void timer_arm(knote *k) {        // lock held
    uint64_t v = (uint64_t)k->kev.data, f = k->kev.fflags, ns;
    if (f & NOTE_SECONDS) ns = v * 1000000000ull;
    else if (f & NOTE_USECONDS) ns = v * 1000ull;
    else if (f & (NOTE_NSECONDS | NOTE_MACHTIME)) ns = v;     // mach time is in nanoseconds here
    else ns = v * 1000000ull;                                 // milliseconds
    uint64_t now = commpage_mach_time();
    k->count = 0; k->active = 0; kn_upd(k);
    if (f & NOTE_ABSOLUTE) {
        k->period = 0;
        if (f & (NOTE_MACHTIME | NOTE_MACH_CONTINUOUS_TIME)) k->deadline = ns ? ns : 1;
        else { uint64_t w = wall_ns(); k->deadline = now + (ns > w ? ns - w : 0); }
    } else {
        k->period = (k->kev.flags & EV_ONESHOT) ? 0 : ns;
        k->deadline = now + ns;
        if (!k->deadline) k->deadline = 1;
    }
    if (!timer_thread) {
        HANDLE h = CreateThread(NULL, 64 * 1024, timer_main, NULL, 0, NULL);
        if (h) { CloseHandle(h); timer_thread = 1; }
    }
    WakeConditionVariable(&timer_cv);
}

// ---- changes ---------------------------------------------------------------------------
// A workloop request carries the queue state it was made against: ext[1] its address, ext[2]
// a mask, ext[3] the value. A changed state means the request is stale (another thread got there).
static int wl_stale(const kev_qos *c) {
    if (!c->ext[1]) return 0;
    return (*(volatile uint64_t *)c->ext[1] & c->ext[2]) != (c->ext[3] & c->ext[2]);
}

static int change(wloop *wl, const kev_qos *c) {    // lock held; 0 or an errno
    knote *k = knotes;
    for (; k; k = k->next)
        if (k->wl == wl && k->kev.ident == c->ident && k->kev.filter == c->filter &&
            (!(c->flags & EV_UDATA_SPECIFIC) || k->kev.udata == c->udata)) break;
    {
        static int kqd = -1;
        if (kqd < 0) kqd = getenv("XNUWIN_KQDEBUG") ? (getenv("XNUWIN_KQDEBUG")[0] == 'a' ? 2 : 1) : 0;   // a: every filter
        if (kqd == 2 && c->filter != EVFILT_MACHPORT)
            LOG("kqdebug: change filter %d ident 0x%llx flags 0x%x fflags 0x%x qos 0x%x data %lld ext 0x%llx 0x%llx wl 0x%llx: %s\n",
                c->filter, (unsigned long long)c->ident, c->flags, c->fflags, (unsigned)c->qos, (long long)c->data,
                (unsigned long long)c->ext[0], (unsigned long long)c->ext[1], (unsigned long long)(wl ? wl->id : 0), k ? "existing" : "new");
        if (kqd && c->filter == EVFILT_MACHPORT)
            LOG("kqdebug: change port 0x%llx flags 0x%x fflags 0x%x udata 0x%llx wl 0x%llx: %s (knote udata 0x%llx)\n",
                (unsigned long long)c->ident, c->flags, c->fflags, (unsigned long long)c->udata, (unsigned long long)(wl ? wl->id : 0),
                k ? "existing" : "new", (unsigned long long)(k ? k->kev.udata : 0));
    }
    // accepted, and never fire here (yet): memory pressure (EVFILT_MEMORYSTATUS -14, EVFILT_VM -12)
    // XNUWIN_NO_EVFILT_PROC=1 (debugging): process events never fire either
    static int proc_off = -1;
    if (proc_off < 0) proc_off = getenv("XNUWIN_NO_EVFILT_PROC") != NULL;
    int inert = c->filter == -14 || c->filter == -12 || (proc_off && c->filter == EVFILT_PROC);
    if (c->filter != EVFILT_USER && c->filter != EVFILT_TIMER && c->filter != EVFILT_MACHPORT && c->filter != EVFILT_READ && c->filter != EVFILT_WRITE && c->filter != EVFILT_SOCK &&
        c->filter != EVFILT_WORKLOOP && c->filter != EVFILT_PROC && c->filter != EVFILT_SIGNAL && c->filter != EVFILT_VNODE && !inert) {
        static unsigned char seen[32];
        int f = -c->filter & 31;
        if (!seen[f]++) VLOG("kevent: filter %d not supported yet\n", c->filter);
        return D_ENOTSUP;
    }
    if (k && c->filter == EVFILT_VNODE && !vnode_look(k)) k = NULL;   // an earlier fd's, of the same number
    int wlf = c->filter == EVFILT_WORKLOOP;
    // A synchronous drainer's end comes first, even with a stale state: refused, it would keep the workloop
    // from ever getting a thread again.
    if (wlf && wl && (c->fflags & NOTE_WL_END_OWNERSHIP) && wl->owner) { wl->owner = 0; kick(); }
    // Any workloop change made against a queue state that has since changed is refused, as XNU's
    // filt_wlupdate does: nothing is applied. A drain's end (EV_DELETE) is refused while the queue has
    // new work, so the thread looks again; a thread request (EV_ADD, NOTE_WL_IGNORE_ESTALE) made before
    // the queue stopped being a workloop is dropped (applied, it hands a thread a queue that is not one:
    // libdispatch's "Invalid wlh state").
    if (wlf && wl_stale(c)) return (c->fflags & NOTE_WL_IGNORE_ESTALE) ? 0 : D_ESTALE;
    if (c->flags & EV_DELETE) {
        if (!k) return wlf ? 0 : D_ENOENT;
        // XNU's kevent_register: deleting a disabled EV_DISPATCH2 knote (delivered, or disabled by its owner) without
        // EV_ENABLE is deferred: EINPROGRESS, and the owner's delete with EV_ENABLE (after its event) drops it
        if (kq_defer() && !(c->flags & EV_ENABLE) && (k->kev.flags & EV_DISPATCH2) == EV_DISPATCH2 && k->disabled) {
            k->defer_del = 1;
            return D_EINPROGRESS;
        }
        knote_free(k);
        return 0;
    }
    if (k && k->defer_del && (c->flags & EV_ADD)) { knote_free(k); k = NULL; }   // added again: a new knote replaces it
    if (k && k->defer_del && (c->flags & EV_ENABLE)) {   // re-enabled after a deferred delete: XNU drops it with one last
        k->del_ev = 1; k->disabled = 0; k->active = 1;  // event that says EV_DELETE (libdispatch waits for it)
        kn_upd(k);
        kick();
        return 0;
    }
    if (!k) {
        if (!(c->flags & EV_ADD)) return D_ENOENT;
        uint64_t pseen = 0;
        if (c->filter == EVFILT_PROC) {  // a process that isn't there: ESRCH, as XNU; else its image now
            uint64_t pa[3] = { (uint32_t)c->ident, 0, 0 }, po[4];
            int64_t r = server_call(blk(), OP_PROC_WATCH, pa, 3, NULL, 0, po, NULL, NULL);
            if ((r & 0xff) == 3) return 3;
            if ((r & 0xff) == 1) pseen = (uint64_t)r >> 8;
        }
        struct vnw *vw = NULL;
        if (c->filter == EVFILT_VNODE) {
            int ve = 0;
            vw = vnw_add((int64_t)c->ident, &ve);
            if (ve) return ve;
        }
        k = calloc(1, sizeof *k);
        k->pseen = pseen; k->vw = vw;
        k->kev = *c;
        k->wl = wl;
        k->next = knotes; knotes = k;
        if (c->filter == EVFILT_PROC) {
            HANDLE h = CreateThread(NULL, 64 * 1024, proc_watch, k, 0, NULL);
            if (h) { k->pw_thread = h; k->watching = 1; }   // the watcher closes it
        }
        if (c->filter == EVFILT_MACHPORT) k->pn_id = (uint64_t)InterlockedIncrement(&pn_seq);   // armed below
    } else if (c->flags & EV_ADD) {      // modify
        k->kev.udata = c->udata; k->kev.qos = c->qos; k->kev.flags = c->flags;
        if (c->filter != EVFILT_USER) { k->kev.fflags = c->fflags; k->kev.data = c->data; }
        if (c->filter == EVFILT_VNODE && !(k->vnotes &= c->fflags)) k->active = 0;
        memcpy(k->kev.ext, c->ext, sizeof c->ext);
    }
    if (c->flags & EV_DISABLE) k->disabled = 1;
    if (c->flags & EV_ENABLE) { k->disabled = 0; WakeAllConditionVariable(&watch_cv); }
    if (c->filter == EVFILT_MACHPORT) port_arm(k);   // new, or enabled again (armed already: nothing)
    if ((c->filter == EVFILT_READ || c->filter == EVFILT_WRITE || c->filter == EVFILT_SOCK) && (c->flags & (EV_ADD | EV_ENABLE))) fd_arm(k);
    switch (c->filter) {
    case EVFILT_USER: {
        uint32_t ff = c->fflags & NOTE_FFLAGSMASK;
        switch (c->fflags & NOTE_FFCTRLMASK) {
        case NOTE_FFAND: k->ufflags &= ff; break;
        case NOTE_FFOR: k->ufflags |= ff; break;
        case NOTE_FFCOPY: k->ufflags = ff; break;
        }
        if (c->fflags & NOTE_TRIGGER) k->active = 1;
        break;
    }
    case EVFILT_TIMER:
        if (c->flags & EV_ADD) timer_arm(k);
        break;
    case EVFILT_WORKLOOP:
        // the queue's drain lock holder, from the state the change was made against (validated above): a
        // thread that drains it synchronously owns it, and no workloop thread is handed it meanwhile
        if ((c->fflags & NOTE_WL_DISCOVER_OWNER) && wl && c->ext[1]) {
            wl->owner = (uint32_t)c->ext[3] & 0xfffffffcu;           // DLOCK_OWNER_MASK; 0: nobody
            if (!wl->owner) kick();
        }
        if (c->fflags & NOTE_WL_THREAD_REQUEST) k->active = 1;   // a thread for the workloop
        if (c->fflags & NOTE_WL_SYNC_WAKE) { k->woken = 1; WakeAllConditionVariable(&sync_cv); }
        kn_upd(k);
        if (c->fflags & NOTE_WL_SYNC_WAIT) {                     // dispatch_sync: wait for the owner's wake
            k->waiters++;
            while (!k->woken && !k->deleted) SleepConditionVariableSRW(&sync_cv, &lock, INFINITE, 0);
            k->waiters--;
            if (k->deleted && !k->waiters && !k->watching) free(k);
            else k->woken = 0;
            return 0;
        }
        break;
    }
    kn_upd(k);
    if (ready(k)) kick();
    return 0;
}

// changes, with errors (and receipts) as events in out; returns how many were written
static int apply(wloop *wl, const kev_qos *cs, int nc, kev_qos *out, int nout, int *err) {
    int n = 0;
    for (int i = 0; i < nc; i++) {
        int e = change(wl, &cs[i]);
        static int kqd = -1;
        if (kqd < 0) kqd = getenv("XNUWIN_KQDEBUG") != NULL;
        if (verbose > 1 || (e && verbose) || (kqd && cs[i].filter == EVFILT_WORKLOOP))
            LOG("kevent%s: ident 0x%llx filter %d flags 0x%x fflags 0x%x qos 0x%x data %lld ext %llx %llx %llx (now %llx) -> %d\n",
                wl ? "_id" : "", (unsigned long long)cs[i].ident, cs[i].filter, cs[i].flags, cs[i].fflags, (unsigned)cs[i].qos,
                (long long)cs[i].data, (unsigned long long)cs[i].ext[1], (unsigned long long)cs[i].ext[2],
                (unsigned long long)cs[i].ext[3],
                (unsigned long long)(cs[i].filter == EVFILT_WORKLOOP && cs[i].ext[1] ? *(uint64_t *)cs[i].ext[1] : 0), e);
        if (e || (cs[i].flags & EV_RECEIPT)) {
            // the change's own flags and EV_ERROR, as XNU: libdispatch's error report reads the udata as a live
            // object unless it sees EV_DELETE there (a deleted unote's udata is freed; reading it crashes)
            if (n < nout) { out[n] = cs[i]; out[n].flags = (uint16_t)(cs[i].flags | EV_ERROR); out[n].data = e; n++; }
            else if (e && err && !*err) *err = e;
        }
    }
    return n;
}

// ---- the workqueue threads ------------------------------------------------------------
// On the Windows stack: wait for a unit of work, then enter start_wqthread. Never returns.
static void wq_run(void *arg) {
    swapblk *b = arg;
    uint64_t self = b->wq_self;
    kev_qos *list = (kev_qos *)(self - KEV_LIST_LEN * sizeof(kev_qos));
    AcquireSRWLockExclusive(&lock);
    if (!b->wq_used) starting--;
    unit u;
    idle++;
    while ((u = pick(1)).kind == W_NONE) SleepConditionVariableSRW(&idle_cv, &lock, INFINITE, 0);
    idle--;
    int nev = 0;
    // the kevent data area lies below the list; a workloop's id just below the list
    uint8_t *top = (uint8_t *)list - (u.kind == W_WORKLOOP ? 8 : 0);
    databuf d = { top - KEV_DATA, top, 1 };
    if (u.kind == W_WORKLOOP) ((uint64_t *)list)[-1] = u.wl->id;
    if (u.kind != W_WORKER) nev = collect(u.wl, u.kind == W_MANAGER, list, KEV_LIST_LEN, b, &d);
    static int kqdebug = -1;
    if (kqdebug < 0) kqdebug = getenv("XNUWIN_KQDEBUG") ? (getenv("XNUWIN_KQDEBUG")[0] == 'a' ? 2 : 1) : 0;
    if (kqdebug == 2 && u.kind != W_WORKLOOP) {
        char line[512]; int o = snprintf(line, sizeof line, "%.3f kqdebug: thread 0x%x takes a %s unit (qos %d, %d events):", commpage_mach_time() / 1e6, b->thread_port,
                                         u.kind == W_MANAGER ? "manager" : u.kind == W_KEVENT ? "kevent" : "worker", u.qos, nev);
        for (int i = 0; i < nev && o < (int)sizeof line - 48; i++)
            o += snprintf(line + o, sizeof line - o, " [f %d id 0x%llx ff 0x%x]", list[i].filter, (unsigned long long)list[i].ident, list[i].fflags);
        LOG("%s\n", line);
    }
    if (kqdebug && u.kind == W_WORKLOOP) {   // debugging: what each workloop thread is handed (with its dq_state)
        char line[512]; int o = snprintf(line, sizeof line, "kqdebug: thread 0x%x serves workloop 0x%llx (state now 0x%llx):",
                                         b->thread_port, (unsigned long long)u.wl->id,
                                         IsBadReadPtr((void *)(u.wl->id + 0x38), 8) ? 0ull : *(unsigned long long *)(u.wl->id + 0x38));
        for (int i = 0; i < nev && o < (int)sizeof line - 48; i++)
            o += snprintf(line + o, sizeof line - o, " [f %d id 0x%llx ff 0x%x u 0x%llx]", list[i].filter, (unsigned long long)list[i].ident, list[i].fflags, (unsigned long long)list[i].udata);
        LOG("%s\n", line);
    }
    // A kevent thread serves the workq kqueue only while it collects, as XNU's kqworkq does (its
    // end_processing asks for another thread when more events come): with its events it is a plain
    // thread, and may block for long (a synchronous call), so the next events get a thread of their
    // own. (The manager stays one at a time, and a workloop's thread owns it until it returns.)
    if (u.kind == W_KEVENT) kev_out = 0;
    kick();                              // more work than this thread: others take it
    ReleaseSRWLockExclusive(&lock);

    uint32_t flags = WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_TSD_BASE_SET;
    if (b->wq_used) flags |= WQ_FLAG_THREAD_REUSE;
    if (u.kind == W_MANAGER) flags |= WQ_FLAG_THREAD_KEVENT | WQ_FLAG_THREAD_EVENT_MANAGER;
    else {
        flags |= WQ_FLAG_THREAD_PRIO_QOS | (uint32_t)u.qos;
        if (u.kind == W_KEVENT) flags |= WQ_FLAG_THREAD_KEVENT;
        if (u.kind == W_WORKLOOP) flags |= WQ_FLAG_THREAD_KEVENT | WQ_FLAG_THREAD_WORKLOOP;
        if (u.overcommit) flags |= WQ_FLAG_THREAD_OVERCOMMIT;
        if (u.cooperative) flags |= WQ_FLAG_THREAD_COOPERATIVE;
    }
    b->wq_used = 1;
    b->wq_kind = u.kind;
    b->wq_wl = u.wl;
    // the stack ends below the kevent list and the messages received into its data area
    uint64_t stop = u.kind == W_WORKER ? self : (uint64_t)d.hi;
    jumpregs r = { (stop & ~15ull) - 128, self, b->thread_port, b->wq_bottom,
                   u.kind == W_WORKER ? 0 : (uint64_t)list, flags, (uint64_t)nev, preg.wqthread };
    // The thread's pthread priority (TSD slot 4, _PTHREAD_TSD_SLOT_PTHREAD_QOS_CLASS), as _pthread_wqthread is
    // about to compute it from the flags. libpthread writes it to the TSD in memory (self->tsd[4] = pp), not
    // through %gs, and libdispatch reads it through %gs before any syscall has reloaded the TEB: a reused
    // thread kept its last unit's priority, so a former event manager ran a workloop or a queue as the
    // manager ("Locking the manager should not fail", "Cannot turn a manager thread into a normal one") and
    // its daemon stopped answering. Set here, it is in both copies when the thread starts.
    // A new thread (not REUSE) is a second case: libpthread's struct init writes the default 0x8ff to tsd[4] in
    // memory and calls thread_selfid, which loads that into the TEB; the priority it then writes to memory is not
    // loaded before libdispatch reads it. So a new event manager ran as a plain kevent thread: it never drained the
    // manager queue nor armed a timer, and no libdispatch timer fired. thread_selfid sets it again (bsd.c).
    {
        uint32_t pp = (flags << 5) & 0x1000000u;                       // a kevent thread: NEEDS_UNBIND
        if (flags & WQ_FLAG_THREAD_EVENT_MANAGER) pp |= PP_EVENT_MANAGER;
        else {
            pp |= ((flags << 15) & PP_OVERCOMMIT) | ((flags << 3) & PP_COOPERATIVE);
            uint32_t q = flags & 0xff;
            if ((flags & WQ_FLAG_THREAD_PRIO_QOS) && q >= 1 && q <= 6) { pp += 1u << (q + 7); pp |= 0xff; }
        }
        b->mac[4] = pp;
        b->wq_pp = pp;
        b->wq_pp_fresh = !(flags & WQ_FLAG_THREAD_REUSE);
    }
    uint64_t *t = teb64();
    t[TEB_STACK_BASE] = self;
    t[TEB_STACK_LIMIT] = b->wq_bottom;
    swap_to_mac(b);
    xnuwin_jump_mac(&r);
}

static DWORD WINAPI wq_thread_main(LPVOID unused) {
    (void)unused;
    swapblk *b = thread_attach(0);       // the server makes its thread port
    b->is_mac_thread = 1;
    if (!b->peb_copy) {                  // as bsdthread_create's threads: a PEB copy to lend
        b->peb_copy = (uint64_t)VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (b->peb_copy) memcpy((void *)b->peb_copy, (void *)teb64()[SLOT_PEB], 0x800);
    }
    uint64_t psz = (preg.pthsize + 0xFFFull) & ~0xFFFull, size = GUARD + STACK_SIZE + psz;
    uint8_t *base = VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
    if (!base) DIE("workqueue: cannot allocate a thread stack\n");
    mem_track((uint64_t)base, size, MR_ANON);
    DWORD old;
    VirtualProtect(base, GUARD, PAGE_NOACCESS, &old);
    b->wq_bottom = (uint64_t)base + GUARD;
    b->wq_self = b->wq_bottom + STACK_SIZE;
    b->mac = (uint64_t *)(b->wq_self + preg.tsd_offset);   // the TSD base, set as XNU does (TSD_BASE_SET)
    b->mac[-1] = GetCurrentThreadId();                     // pthread->thread_id before the thread runs (see kern.c)
    swap_track_mac(b);
    volatile char here;
    b->exit_rsp = ((uint64_t)&here - 1024) & ~15ull;
    uint64_t *t = teb64();
    b->orig_stack_base = t[TEB_STACK_BASE];
    b->orig_stack_limit = t[TEB_STACK_LIMIT];
    wq_run(b);
    return 0;
}

// ---- syscalls --------------------------------------------------------------------------
// kevent_qos / kevent_id: changes, then (for a thread serving that queue) its events
static int kevent_common(swapblk *b, wloop *wl, int64_t changes, int64_t nchanges, int64_t events, int64_t nevents,
                         int64_t data_out, uint32_t flags, int64_t *val, int *err) {
    int e = 0;
    kev_qos *out = (kev_qos *)events;
    int nout = (int)nevents, got = apply(wl, (const kev_qos *)changes, (int)nchanges, out, nout, &e);
    int serving = wl ? b->wq_kind == W_WORKLOOP && b->wq_wl == wl : b->wq_kind == W_MANAGER || b->wq_kind == W_KEVENT;
    if (!(flags & KEVENT_FLAG_ERROR_EVENTS) && got < nout && serving) {
        size_t *avail = (size_t *)b->gate_frame[3];             // 7th argument: on the caller's stack
        databuf d = { (uint8_t *)data_out, (uint8_t *)data_out + (data_out && avail ? *avail : 0), (flags & KEVENT_FLAG_STACK_DATA) != 0 };
        got += collect(wl, b->wq_kind == W_MANAGER, out + got, nout - got, b, data_out ? &d : NULL);
        if (data_out && avail) *avail = (size_t)(d.hi - d.lo);
    }
    if (e && !got) { *err = e; return 1; }
    *val = got;
    return 1;
}

int workq_syscall(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6,
                  int64_t *val, int *err) {
    switch (n) {
    case 367:                            // workq_open
        return 1;
    case 368: {                          // workq_kernreturn(op, item, arg2, arg3)
        uint32_t op = (uint32_t)a1;
        switch (op) {
        case WQOPS_QUEUE_NEWSPISUPP: case WQOPS_SETUP_DISPATCH: case WQOPS_SET_EVENT_MANAGER_PRIORITY:
            return 1;
        case WQOPS_SHOULD_NARROW:
            *val = 0;
            return 1;
        case WQOPS_QUEUE_REQTHREADS: case WQOPS_QUEUE_REQTHREADS2: {
            uint32_t pp = (uint32_t)a4;
            int cnt = (int)a3;
            if (cnt <= 0) { *err = D_EINVAL; return 1; }
            AcquireSRWLockExclusive(&lock);
            if (pp & PP_EVENT_MANAGER) mgr_req = 1;
            else if (pp & PP_OVERCOMMIT) req_oc[pp_qos(pp)] += cnt;
            else if (pp & PP_COOPERATIVE) req_co[pp_qos(pp)] += cnt;
            else req[pp_qos(pp)] += cnt;
            kick();
            ReleaseSRWLockExclusive(&lock);
            return 1;
        }
        case WQOPS_THREAD_RETURN: case WQOPS_THREAD_KEVENT_RETURN: case WQOPS_THREAD_WORKLOOP_RETURN: {
            if (!b->wq_self) { *err = D_EINVAL; return 1; }
            AcquireSRWLockExclusive(&lock);
            wloop *wl = b->wq_kind == W_WORKLOOP ? b->wq_wl : NULL;
            if (op != WQOPS_THREAD_RETURN && a2 && a3 > 0) {
                int e = 0;
                apply(wl, (const kev_qos *)a2, (int)a3, NULL, 0, &e);
            }
            b->wq_pp_fresh = 0;
            if (b->wq_kind == W_MANAGER) mgr_out = 0;
            if (b->wq_kind == W_KEVENT) kev_out = 0;
            if (wl) wl->serving = 0;
            b->wq_kind = W_NONE; b->wq_wl = NULL;
            kick();
            ReleaseSRWLockExclusive(&lock);
            b->sys_num = 0;
            uint64_t *t = teb64();       // the Windows stack again, then wait there for more work
            t[TEB_STACK_BASE] = b->orig_stack_base;
            t[TEB_STACK_LIMIT] = b->orig_stack_limit;
            xnuwin_call_on_stack(b->exit_rsp, wq_run, b);
        }
        }
        VLOG("workq_kernreturn: op 0x%x not supported\n", op);
        *err = D_EINVAL;
        return 1;
    }
    case 374: {                          // kevent_qos(kq, changes, nchanges, events, nevents, data_out, data_available, flags)
        // the 8th argument is on the caller's stack: gate frame [rbp+24] = 7th, [rbp+32] = 8th
        uint32_t flags = (uint32_t)b->gate_frame[4];
        if ((int)a1 != -1 || !(flags & KEVENT_FLAG_WORKQ)) {
            VLOG("kevent_qos on kqueue %d (flags 0x%x) not supported yet\n", (int)a1, flags);
            *err = D_EBADF;
            return 1;
        }
        AcquireSRWLockExclusive(&lock);
        kevent_common(b, NULL, a2, a3, a4, a5, a6, flags, val, err);
        ReleaseSRWLockExclusive(&lock);
        return 1;
    }
    case 375: {                          // kevent_id(id, changes, nchanges, events, nevents, data_out, data_available, flags)
        uint32_t flags = (uint32_t)b->gate_frame[4];
        AcquireSRWLockExclusive(&lock);
        wloop *wl = wl_find((uint64_t)a1, !(flags & KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST));
        if (!wl) *err = D_ENOENT;
        else kevent_common(b, wl, a2, a3, a4, a5, a6, flags, val, err);
        ReleaseSRWLockExclusive(&lock);
        return 1;
    }
    case 530: {                          // kqueue_workloop_ctl(cmd, options, params, size)
        if (!a3 || a4 < 16) { *err = D_EINVAL; return 1; }
        uint64_t id = *(uint64_t *)(a3 + 8);                    // struct kqueue_workloop_params: kqwlp_id
        AcquireSRWLockExclusive(&lock);
        if (a1 == 1) wl_find(id, 1);                            // KQ_WORKLOOP_CREATE
        ReleaseSRWLockExclusive(&lock);                         // DESTROY: its knotes are gone by then
        return 1;
    }
    }
    (void)a5;
    return 0;
}
