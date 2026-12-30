// xnuwin-server: the subsystem server. One per Windows session.
//
// Owns all Mach IPC for macOS processes run by the xnuwin loader:
//   - one IPC space (port names -> rights) per task (= macOS process)
//   - ports, message queues, port rights in messages, out-of-line memory
//   - the kernel MIG server for task / thread / host ports
//   - Mach semaphores
//   - a bootstrap server for MIG register / look_up (launchd, when it runs, owns XPC's)
// When a process dies, its receive rights die with it.
//
// Transport: a named pipe that only the current user (and SYSTEM) can open,
// one connection per macOS thread, synchronous requests. One big lock keeps
// the IPC model simple and correct for now; blocking operations wait on
// condition variables tied to that lock.
//
// Started on demand by the loader; exits a few seconds after the last macOS
// process is gone. Run it by hand with -v to watch the traffic.

#include <windows.h>
#include <sddl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/proto.h"
#include "vfs.h"
#include "ondemand.h"
#include "../common/timeres.h"
#include "../common/winproc.h"
#include <psapi.h>

static int verbose;
#include "../common/logline.h"
#define LOG(...)  log_line("[xnuwin-server] " __VA_ARGS__)
#define VLOG(...) do { if (verbose) LOG(__VA_ARGS__); } while (0)

// ---- Mach constants -----------------------------------------------------------
#define KERN_SUCCESS              0
#define KERN_NO_SPACE             3
#define KERN_INVALID_ARGUMENT     4
#define KERN_INVALID_NAME         15
#define KERN_INVALID_RIGHT        17
#define KERN_INVALID_VALUE        18
#define KERN_FAILURE              5
#define KERN_TERMINATED           37
#define KERN_OPERATION_TIMED_OUT  49
#define MIG_BAD_ID                (-303)
#define MIG_BAD_ARGUMENTS         (-304)
#define BOOTSTRAP_NAME_IN_USE     1101
#define BOOTSTRAP_UNKNOWN_SERVICE 1102
#define MACH_SEND_INVALID_DEST    0x10000003
#define MACH_SEND_INVALID_RIGHT   0x1000000A   // (0x10000007 is MACH_SEND_INTERRUPTED: libsystem resends forever)
#define MACH_SEND_MSG_TOO_SMALL   0x10000008
#define MACH_SEND_INVALID_REPLY   0x10000009
#define MACH_SEND_INVALID_TYPE    0x1000000F
#define MACH_RCV_INVALID_NAME     0x10004002
#define MACH_RCV_TIMED_OUT        0x10004003
#define MACH_RCV_TOO_LARGE        0x10004004
#define MACH_RCV_PORT_DIED        0x10004009

#define MACH_PORT_RIGHT_SEND      0
#define MACH_PORT_RIGHT_RECEIVE   1
#define MACH_PORT_RIGHT_SEND_ONCE 2
#define MACH_PORT_RIGHT_PORT_SET  3

#define MOVE_RECEIVE   16
#define MOVE_SEND      17
#define MOVE_SEND_ONCE 18
#define COPY_SEND      19
#define MAKE_SEND      20
#define MAKE_SEND_ONCE 21
#define PORT_RECEIVE   16
#define PORT_SEND      17
#define PORT_SEND_ONCE 18

#define MACH_SEND_MSG     0x001
#define MACH_RCV_MSG      0x002
#define MACH_RCV_LARGE    0x004
#define MACH_RCV_TIMEOUT  0x100

#define TASK_KERNEL_PORT    1
#define TASK_HOST_PORT      2
#define TASK_BOOTSTRAP_PORT 4
#define TASK_SPECIAL_MAX    16             // XNU's go up to TASK_RESOURCE_NOTIFY_PORT (11); debug control is 10

// MIG message ids (from XNU's task.defs / legacy launchd's bootstrap.defs;
// to be re-verified against the real .defs when Apple's libraries arrive)
#define MIG_TASK_INFO             3405
#define MIG_TASK_GET_SPECIAL_PORT 3409
#define MIG_TASK_SET_SPECIAL_PORT 3410
#define MIG_SEMAPHORE_CREATE      3418
#define MIG_SEMAPHORE_DESTROY     3419
#define MIG_HOST_INFO             200      // mach_host.defs: first routine
#define MIG_HOST_GET_CLOCK_SERVICE 206
#define MIG_CLOCK_GET_TIME        1000     // clock.defs
#define MIG_CLOCK_GET_ATTRIBUTES  1001
#define MIG_BOOTSTRAP_REGISTER    403
#define MIG_BOOTSTRAP_LOOK_UP     404

// ---- objects -------------------------------------------------------------------
typedef struct port port;
typedef struct task task;
typedef struct kmsg kmsg;

enum { KO_NONE, KO_TASK, KO_THREAD, KO_HOST, KO_SEMAPHORE, KO_BOOTSTRAP, KO_CLOCK, KO_SESSION, KO_MEMENTRY, KO_IOMAIN, KO_IOOBJECT, KO_IOITER, KO_IOCONNECT, KO_TASKTOKEN, KO_IOSURFACE, KO_FILEPORT, KO_PSET, KO_EVENTLINK, KO_WORKINTERVAL };
static const char *ko_name[] = { "port", "task", "thread", "host", "semaphore", "bootstrap", "clock", "audit session", "memory entry", "IOKit main", "IOKit object", "IOKit iterator", "IOKit connection", "task identity token", "IOSurface", "fileport", "processor set", "event link", "work interval" };

struct port {
    int ko;
    task *ko_task;                 // KO_TASK: the task this port names; KO_THREAD: the thread's
    DWORD tid;                     // KO_THREAD: its Windows thread (0: not started, or ended)
    port *el_peer; uint64_t el_count;   // KO_EVENTLINK: the other end, and how often it signalled this one (KO_WORKINTERVAL: its flags)
    uint32_t rt[4];                // KO_THREAD: a real-time thread's period, computation, constraint, preemptible; none: constraint 0
    kmsg *head, *tail;
    int dead;
    CONDITION_VARIABLE cv;
    long sem_count, sem_waiters;
    int clock_id;                  // KO_CLOCK: SYSTEM_CLOCK 0, CALENDAR_CLOCK 1
    HANDLE section;                // KO_MEMENTRY: the memory, a section handle of the server's
    uint64_t me_size, me_offset;   //   the entry's part of it
    int me_prot;                   //   the most a mapping may have
    PTP_WAIT timer;                // an mk_timer: a threadpool wait on timer_h queues its expiry message
    HANDLE timer_h;                // a high-resolution waitable timer (a threadpool timer fired on the 15.6 ms tick)
    uint64_t timer_due;            //   when (FILETIME units), 0 if not armed
    int is_set;                    // a port set: receiving on it takes a message from any member
#define PSETS 64                   // port sets a port can be in at once (CFRunLoop: its wake-up port is in every mode's set)
    port **psets;                    // PSETS of them, once it is in one (else NULL: most never are, and ports are never freed): the sets this port is a member of (as in XNU, several: CFRunLoop puts a source's
                                   // port in the set of each mode it is scheduled in); NULL slots and dead sets: none
    char svc[64];                  // -v: the service a lookup reply named it (launchd's service ports)
    char lookup[64];               // -v: a reply port: the service its lookup asked for
    void *io;                      // KO_IOOBJECT: its registry entry; KO_IOITER: the iterator (iokit.c)
    uint32_t sess_asid;            // KO_SESSION: the audit session it names
    int fp_kind, fp_flags;         // KO_FILEPORT: the fd's kind and open flags (the loader's), its object in section
    uint32_t fp_famtype;           //   (a handle of the server's) or, a socket, fp_sock; socket family | type << 16
    uint64_t fp_sock;
    void *fp_path; uint32_t fp_pathlen;   //   a file or folder: its position (8 bytes) and macOS path, handed on as they came
    uint64_t context;              // mach_port_set_context / construct's guard: the receiver's (libxpc keeps its connection there)
    port *pd_notify;               // MACH_NOTIFY_PORT_DESTROYED: where the receive right goes when it is destroyed
    struct dnreq *dn;              // MACH_NOTIFY_DEAD_NAME requests of the holders of send rights
    // MACH_NOTIFY_NO_SENDERS: srights counts the send references there are anywhere, in name tables and in messages
    // in flight; mscount the send rights made from the receive right. Rights the kernel keeps (a registered service,
    // a task's special ports) are never taken off, so the count errs high: a notification may come late, never early.
    int srights;
    uint32_t mscount;
    port *ns_notify;               // the receive right's holder asked: tell this send-once right once srights is 0
    uint32_t ns_sync;              //   and mscount has reached this
    struct pnreg *pn;              // OP_PORT_NOTIFY: who wants to hear of its next message (kevent's EVFILT_MACHPORT)
    int pinged;                    // XNUWIN_PING_LOG: got a header-only message from another process
};
typedef struct dnreq { task *t; uint32_t name; port *notify; struct dnreq *next; } dnreq;

typedef struct { port *p; int type; } right;   // type: PORT_RECEIVE / PORT_SEND / PORT_SEND_ONCE, 0 = none

typedef struct {
    uint32_t name;                 // (index << 8) | generation
    uint8_t gen;
    port *p;
    int recv;
    uint32_t send, sendonce;
} entry;

struct task {
    DWORD pid;                     // the Windows process
    DWORD mac_pid;                 // its macOS pid (differs after execve, which keeps the pid): audit tokens
    uint32_t uid;                  // its uid (501; XNUWIN_UID, launchd: 0): audit tokens
    uint32_t asid;                 // its audit session (100000 unless it made or joined another: OP_AUDIT)
    uint32_t auid; int auid_set;   //   and audit user (until set, audit tokens give its uid)
    uint32_t ruid; int ruid_diff;  // its real uid, when it differs from uid (setreuid): audit tokens
    uint32_t dirty_track; int dirty;   // proc_track_dirty's flags and the dirty bit (launchd reads them: idle exit)
    HANDLE proc, wait;
    entry *ents; uint32_t cap;
    uint32_t free_lo;              // no free entry below this one (ent_new takes the lowest free, as before)
    uint32_t *hx, hcap, hfill;     // port -> its send/receive entry: open addressing over entry numbers, 0 = never used
    port *self;
    port *special[TASK_SPECIAL_MAX];
    port *registered[3];           // mach_ports_register: what tasks it starts look up (launchd's inheritance port)
    int inherited;                 // its ports were set by its parent's posix_spawn (OP_TASK_INHERIT)
    int execd;                     // it exec'd into a newer image (xpcproxy into a daemon): its crashes are that one's
    DWORD ppid, pgid;              // its macOS parent and process group (OP_PROC_SET)
    DWORD sid;                     // its session: the pid of the process that made it (setsid)
    uint32_t tdev;                 // its controlling terminal's dev_t (0: none)
    uint8_t *args; uint32_t argslen;   // int32 argc and the argv strings it was started with (OP_PROC_ARGS)
    port **threads; int nthreads, capthreads;   // its macOS threads' ports, while they run
    char path[512];                // its program's macOS path ("": a fork child, as its parent's)
    char comm[40];                 // its program's file name (a fork child: its parent's)
    ULONGLONG start;               // when it connected (FILETIME units): proc_info's start time
    uint32_t seq;                  // creation order: a newer image of the same macOS pid (execve) has a higher one
    DWORD exit_code;               // its Windows exit code, once dead (EVFILT_PROC's NOTE_EXIT status)
    int dead;
    uint64_t *pn_q; uint32_t pn_n, pn_cap;   // OP_PORT_NOTIFY: fired cookies, for its watcher to collect
    CONDITION_VARIABLE pn_cv;
    task *next;
};
// OP_PORT_NOTIFY: a task's interest in a port's next message, by the name it receives it under
typedef struct pnreg { task *t; uint32_t name; uint64_t cookie; struct pnreg *next; } pnreg;

struct kmsg {
    kmsg *next;
    uint8_t *data; uint32_t size;  // message as sent; port names are re-filled on receive
    int local_type;                // what the destination right becomes in the received header
    right reply;
    right *rights; int nrights;    // port descriptors, in order
    uint8_t **ool; uint32_t *oolsz; int nool;
    int32_t sender_pid;            // the sender's macOS pid: the audit trailer (0: the kernel)
    int32_t sender_uid;            // and its euid
    int32_t sender_auid, sender_asid, sender_ruid;   // and its audit user and session, and real uid
    int counted;                   // its send rights are in their ports' srights (a sender's at copyin, the kernel's
                                   // when queued)
};

static SRWLOCK L = SRWLOCK_INIT;   // the big lock
// Taken and left through these: with XNUWIN_SERVER_STATS a hold of 3 ms or more is written down with its request. Everyone
// waits meanwhile, and a sound's cycle is only 10.7 ms: holds of 20-120 ms were gaps in every sound.
static int stats_on;
static FILE *stats_f;
static uint32_t cur_op; static unsigned long cur_pid;   // -v: the request being served (port_kill's log says who)
static _Thread_local int64_t l_since;
static _Thread_local uint32_t l_op; static _Thread_local unsigned long l_pid;
static _Thread_local int32_t l_msg;
static int64_t l_now(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); return t.QuadPart; }
static void l_held(void) {
    static int64_t f; if (!f) { LARGE_INTEGER q; QueryPerformanceFrequency(&q); f = q.QuadPart; }
    int64_t us = (l_now() - l_since) * 1000000 / f;
    if (us >= 3000) fprintf(stats_f, "held %lld us: op %u msg %d of pid %lu\n", (long long)us, l_op, l_msg, l_pid);
}
static volatile LONG l_holder; static volatile LONG64 l_from;    // for the watchdog: who has it, since when
static void l_lock(void) { AcquireSRWLockExclusive(&L); if (stats_on) { l_from = l_since = l_now(); l_holder = (LONG)GetCurrentThreadId(); } }
// XNUWIN_SERVER_STATS: every ms, whether someone has held the lock for 4 ms; if so, what that thread is doing (module+offset, innermost first)
static DWORD WINAPI l_watch(LPVOID p) {
    (void)p;
    LARGE_INTEGER f; QueryPerformanceFrequency(&f); LONG64 seen = 0;
    HANDLE tm = CreateWaitableTimerExA(NULL, NULL, 0x2, TIMER_ALL_ACCESS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    for (;;) {
        LARGE_INTEGER due; due.QuadPart = -10000; SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE); WaitForSingleObject(tm, INFINITE);
        LONG id = l_holder; LONG64 from = l_from;
        if (!id || from == seen || (l_now() - from) * 1000 / f.QuadPart < 4) continue;
        HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, (DWORD)id);
        if (!h) continue;
        DWORD64 pcs[16]; int n = 0; __attribute__((aligned(16))) CONTEXT c; c.ContextFlags = CONTEXT_FULL;
        if (SuspendThread(h) != (DWORD)-1) {
            if (l_holder == id && l_from == from && GetThreadContext(h, &c))
                while (n < 16 && c.Rip) {
                    pcs[n++] = c.Rip;
                    DWORD64 base; PRUNTIME_FUNCTION fn = RtlLookupFunctionEntry(c.Rip, &base, NULL);
                    if (!fn) { c.Rip = *(DWORD64 *)c.Rsp; c.Rsp += 8; continue; }
                    void *hd; DWORD64 fr; RtlVirtualUnwind(0, base, c.Rip, fn, &c, &hd, &fr, NULL);
                }
            ResumeThread(h);
        }
        CloseHandle(h);
        if (!n) continue;
        seen = from;
        char line[1200]; int k = snprintf(line, sizeof line, "holder:");
        for (int i = 0; i < n && k < 1100; i++) {
            HMODULE m = NULL; char name[MAX_PATH] = "?"; GetModuleHandleExA(6, (const char *)pcs[i], &m);
            if (m) GetModuleFileNameA(m, name, sizeof name);
            const char *b = strrchr(name, '\\'); k += snprintf(line + k, sizeof line - (size_t)k, " %s+%llx", b ? b + 1 : name, (unsigned long long)(pcs[i] - (DWORD64)m));
        }
        fprintf(stats_f, "%s\n", line);
    }
}
static void l_unlock(void) { if (stats_on) { l_holder = 0; l_held(); } ReleaseSRWLockExclusive(&L); }
static BOOL l_sleep(CONDITION_VARIABLE *cv, DWORD ms) {
    if (stats_on) { l_holder = 0; l_held(); }
    BOOL ok = SleepConditionVariableSRW(cv, &L, ms, 0);
    if (stats_on) { DWORD e = GetLastError(); l_from = l_since = l_now(); l_holder = (LONG)GetCurrentThreadId(); SetLastError(e); }
    return ok;
}
static task *tasks;
static port *host_port, *bootstrap_port, *clock_ports[2];
static port *lite_bootstrap;           // xnuwin-server's own (launchd-lite): the bootstrap port while no launchd runs
static port *ld_ports[32];             // launchd ports seen as daemons' bootstrap ports (see live_bootstrap)
static int ld_n;
// One per macOS pid (hashed): with one for all, each program's start or end woke hundreds of threads, 5-20 ms in the big lock
static CONDITION_VARIABLE proc_cvs[1024];
#define proc_cv(mac) proc_cvs[(mac) & 1023]
//   // a task got its macOS pid, or died (OP_PROC_WATCH)
static uint32_t task_seq;
// Users' logins: the launchd domain a login's bootstrap port names (gui/<uid>, set by the session stand-in or
// loginwindow) and its audit session. A program started from Windows as that user joins it (OP_AUDIT 6).
static struct { uint32_t uid, asid; port *p; } logins[8];
static int launchd_receives(port *p);
static int nlogins;
static port *default_registered[3];   // mach_ports_register'ed ports a new task starts with (launchd's)
static struct { char name[128]; port *p; } services[512];
static int nconns;
static LONG ever_connected;

static uint64_t nports;                // made so far
static port *port_new(int ko) {
    nports++;
    port *p = calloc(1, sizeof *p);
    p->ko = ko;
    InitializeConditionVariable(&p->cv);
    return p;
}

static void kmsg_free(kmsg *m) {
    if (!m) return;
    for (int i = 0; i < m->nool; i++) free(m->ool[i]);
    free(m->ool); free(m->oolsz); free(m->rights); free(m->data); free(m);
}

static int pset_del(port *p, port *s);
static void enqueue(port *p, kmsg *m);
static void port_kill(port *p);
static entry *ent_get(task *t, uint32_t name);

// A send-once right destroyed unused: its port gets MACH_NOTIFY_SEND_ONCE (a bare header from the
// kernel, through that right), as in XNU. Whoever waits there for a reply learns that none will come:
// MIG returns MIG_SERVER_DIED, libdispatch and XPC end the call with an error.
#define MACH_NOTIFY_SEND_ONCE 71
static void send_once_notify(port *p) {
    if (!p || p->dead || p->ko != KO_NONE) return;
    kmsg *m = calloc(1, sizeof *m);
    m->size = sizeof(mach_msg_header_t); m->data = calloc(1, m->size);
    mach_msg_header_t *h = (void *)m->data;
    h->msgh_size = m->size; h->msgh_id = MACH_NOTIFY_SEND_ONCE;
    m->local_type = PORT_SEND_ONCE;
    VLOG("send-once notification to port %p\n", (void *)p);
    enqueue(p, m);
}

// MACH_NOTIFY_DEAD_NAME (72): header, NDR, the dead name (in the requester's space), through its send-once right
#define MACH_NOTIFY_DEAD_NAME 72
#define MACH_NOTIFY_PORT_DESTROYED 69
static void dead_name_notify(port *n, uint32_t name) {
    if (!n || n->dead) return;
    kmsg *m = calloc(1, sizeof *m);
    m->size = 36; m->data = calloc(1, 36);
    mach_msg_header_t *h = (void *)m->data;
    h->msgh_size = 36; h->msgh_id = MACH_NOTIFY_DEAD_NAME;
    static const uint8_t ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };
    memcpy(m->data + 24, ndr, 8);
    memcpy(m->data + 32, &name, 4);
    m->local_type = PORT_SEND_ONCE;
    VLOG("dead-name notification (name 0x%x) to port %p\n", name, (void *)n);
    enqueue(n, m);
}

// MACH_NOTIFY_NO_SENDERS (70): header, NDR, the make-send count, through the requester's send-once right. Sent
// once the port's last send reference is gone (XPC and libdispatch end connections so; WindowServer's transaction
// fences end so, else only on their timeout). Only for ports of programs: no one asks about the kernel's.
#define MACH_NOTIFY_NO_SENDERS 70
static void ns_check(port *p) {
    if (!p || p->srights > 0 || !p->ns_notify || p->dead || p->ko != KO_NONE || p->mscount < p->ns_sync) return;
    port *n = p->ns_notify;
    p->ns_notify = NULL;
    if (n->dead) return;
    kmsg *m = calloc(1, sizeof *m);
    m->size = 36; m->data = calloc(1, 36);
    mach_msg_header_t *h = (void *)m->data;
    h->msgh_size = 36; h->msgh_id = MACH_NOTIFY_NO_SENDERS;
    static const uint8_t ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };
    memcpy(m->data + 24, ndr, 8);
    memcpy(m->data + 32, &p->mscount, 4);
    m->local_type = PORT_SEND_ONCE;
    m->counted = 1;
    VLOG("no-senders notification (mscount %u) for port %p to port %p\n", p->mscount, (void *)p, (void *)n);
    enqueue(n, m);
}
static void sr_add(port *p, int n) { if (p) p->srights += n; }
static void sr_sub(port *p, int n) {
    if (!p) return;
    p->srights -= n;
    if (p->srights <= 0) {
        p->srights = 0; ns_check(p);
        // a memory entry nobody holds any more: its memory goes with the last view mapped of it. It was kept to the
        // end: lsd hands each client a 5 MB copy of its database so, hundreds in a boot, all charged to the commit
        // limit. (srights never runs low: see above.)
        static int keep = -1;          // XNUWIN_KEEP_MEMENTRIES=1: kept to the end, as before
        if (keep < 0) keep = getenv("XNUWIN_KEEP_MEMENTRIES") != NULL;
        if (!keep && p->ko == KO_MEMENTRY && p->section) { CloseHandle(p->section); p->section = NULL; }
        extern void ios_port_unused(port *p);
        if (p->ko == KO_IOSURFACE) ios_port_unused(p);
        if (p->ko == KO_EVENTLINK && !p->dead) {   // an end nobody holds: the link is over, for a waiter at the other too
            port *o = p->el_peer;
            port_kill(p); if (o) port_kill(o);
        }
        if (p->ko == KO_FILEPORT) {    // a fileport nobody holds: its file or socket goes
            extern void fileport_sock_close(uint64_t s);
            if (p->section) { CloseHandle(p->section); p->section = NULL; }
            if (p->fp_sock) { fileport_sock_close(p->fp_sock); p->fp_sock = 0; }
            free(p->fp_path); p->fp_path = NULL;
        }
    }
}
// a message's send rights in flight (its reply right and the ones it carries; not its destination's): counted
// (add) or gone (receive: they are in the receiver's table now; destroy)
static void kmsg_sends(kmsg *m, int add) {
    if (m->reply.p && m->reply.type == PORT_SEND) { if (add) sr_add(m->reply.p, 1); else sr_sub(m->reply.p, 1); }
    for (int i = 0; i < m->nrights; i++)
        if (m->rights[i].p && m->rights[i].type == PORT_SEND) { if (add) sr_add(m->rights[i].p, 1); else sr_sub(m->rights[i].p, 1); }
}

// An undelivered message destroyed: the rights it carries go with it, as XNU's ipc_kmsg_destroy does
// (a send-once right notifies its port, a receive right destroys its port and that port's queue).
static void kmsg_destroy(kmsg *m) {
    if (!m) return;
    if (m->counted) kmsg_sends(m, 0);
    if (m->reply.p && m->reply.type == PORT_SEND_ONCE) send_once_notify(m->reply.p);
    for (int i = 0; i < m->nrights; i++) {
        right r = m->rights[i];
        if (r.p && r.type == PORT_SEND_ONCE) send_once_notify(r.p);
        else if (r.p && r.type == PORT_RECEIVE) port_kill(r.p);
    }
    kmsg_free(m);
}

// Receive right gone: queued messages are destroyed, blocked receivers wake up, and the holders of send rights
// that asked are told (dead-name). With a port-destroyed request the port lives on instead: its receive right
// (and queue) goes to the requester in MACH_NOTIFY_PORT_DESTROYED (launchd keeps its services' ports so, across
// the jobs that check in and die).
static void pn_fire(port *p, int dead);
static void port_kill(port *p) {
    if (!p || p->dead) return;
    if (p->pn) pn_fire(p, 1);
    if (p->pd_notify && !p->is_set && p->ko == KO_NONE && !p->pd_notify->dead) {
        port *n = p->pd_notify;
        p->pd_notify = NULL;
        kmsg *m = calloc(1, sizeof *m);
        m->size = 24 + 4 + 12; m->data = calloc(1, m->size);
        mach_msg_header_t *h = (void *)m->data;
        h->msgh_bits = MACH_MSGH_BITS_COMPLEX; h->msgh_size = m->size; h->msgh_id = MACH_NOTIFY_PORT_DESTROYED;
        *(uint32_t *)(m->data + 24) = 1;                                   // one descriptor: the receive right
        m->data[28 + 10] = PORT_RECEIVE; m->data[28 + 11] = MACH_MSG_PORT_DESCRIPTOR;
        m->rights = calloc(1, sizeof *m->rights); m->rights[0] = (right){ p, PORT_RECEIVE }; m->nrights = 1;
        m->local_type = PORT_SEND_ONCE;
        VLOG("port-destroyed notification (op %u of pid %lu): port %p goes to port %p\n", cur_op, cur_pid, (void *)p, (void *)n);
        enqueue(n, m);
        return;
    }
    p->dead = 1;
    free(p->psets); p->psets = NULL;
    if (p->ns_notify) { send_once_notify(p->ns_notify); p->ns_notify = NULL; }   // a no-senders request ends unsent
    for (dnreq *d = p->dn, *nx; d; d = nx) {
        nx = d->next;
        entry *e = d->t && !d->t->dead ? ent_get(d->t, d->name) : NULL;
        if (e && e->p == p) { e->send++; dead_name_notify(d->notify, d->name); }   // the notification's reference
        free(d);
    }
    p->dn = NULL;
    kmsg *q = p->head;
    p->head = p->tail = NULL;
    for (kmsg *m = q, *n; m; m = n) { n = m->next; kmsg_destroy(m); }
    WakeAllConditionVariable(&p->cv);
}

// ---- IPC spaces (L held) ------------------------------------------------------------
static entry *ent_get(task *t, uint32_t name) {
    uint32_t i = name >> 8;
    if (!i || i >= t->cap) return NULL;
    entry *e = &t->ents[i];
    return e->p && e->name == name ? e : NULL;
}
static entry *ent_new(task *t, port *p) {
    uint32_t i = t->free_lo ? t->free_lo : 1;
    while (i < t->cap && t->ents[i].p) i++;
    t->free_lo = i + 1;
    if (i >= t->cap) {
        uint32_t ncap = t->cap ? t->cap * 2 : 64;
        t->ents = realloc(t->ents, ncap * sizeof *t->ents);
        memset(t->ents + t->cap, 0, (ncap - t->cap) * sizeof *t->ents);
        t->cap = ncap;
    }
    entry *e = &t->ents[i];
    // Generation 3, 7, 11, ... as in XNU: every name's low two bits are 11.
    // userspace depends on it: os_unfair_lock stores the owner's thread port
    // name and uses bit 0 as its "no waiters" bit.
    uint8_t gen = e->gen ? (uint8_t)(e->gen + 4) : 3;
    memset(e, 0, sizeof *e);
    e->gen = gen; e->name = (i << 8) | gen; e->p = p;
    return e;
}
// The entry of a port's send and receive rights, found by a hash of the port: a scan of the whole table for every
// right received held the big lock for 60 ms at a time once launchd's and Finder's tables had grown. An entry that
// was freed or used again stays in the index and does not match; the index is made anew when it is 3/4 full.
static uint32_t hx_slot(const task *t, const port *p) { return (uint32_t)(((uint64_t)(uintptr_t)p * 0x9E3779B97F4A7C15ull) >> 32) & (t->hcap - 1); }
static int ent_rights(const entry *e) { return e->p && (e->recv || e->send); }
static void hx_put(task *t, uint32_t i) {
    uint32_t k = hx_slot(t, t->ents[i].p);
    for (; t->hx[k]; k = (k + 1) & (t->hcap - 1)) if (t->hx[k] == i) return;
    t->hx[k] = i; t->hfill++;
}
static void hx_add(task *t, entry *e) {    // after the entry's first send or receive right
    if ((t->hfill + 1) * 4 > t->hcap * 3) {
        uint32_t live = 1;
        for (uint32_t i = 1; i < t->cap; i++) live += ent_rights(&t->ents[i]);
        uint32_t n = 64;
        while (n < live * 4) n *= 2;
        free(t->hx); t->hx = calloc(n, sizeof *t->hx); t->hcap = n; t->hfill = 0;
        for (uint32_t i = 1; i < t->cap; i++) if (ent_rights(&t->ents[i])) hx_put(t, i);
    }
    hx_put(t, (uint32_t)(e - t->ents));
}
static entry *ent_find(task *t, port *p) {
    if (!t->hcap) return NULL;
    for (uint32_t k = hx_slot(t, p); t->hx[k]; k = (k + 1) & (t->hcap - 1)) {
        entry *e = &t->ents[t->hx[k]];
        if (e->p == p && ent_rights(e)) return e;
    }
    return NULL;
}
static void ent_maybe_free(task *t, entry *e) {
    uint32_t i = (uint32_t)(e - t->ents);
    if (!e->recv && !e->send && !e->sendonce) { e->p = NULL; e->name = 0; if (i < t->free_lo) t->free_lo = i; }
}

// Give task t a right; returns its name there. Send and receive rights for
// one port share a name; every send-once right gets its own, as in XNU.
static uint32_t insert_right(task *t, right r) {
    if (!r.p || !r.type) return 0;
    entry *e;
    if (r.type == PORT_SEND_ONCE) { e = ent_new(t, r.p); e->sendonce = 1; return e->name; }
    e = ent_find(t, r.p);
    int isnew = !e;
    if (!e) e = ent_new(t, r.p);
    if (r.type == PORT_RECEIVE) e->recv = 1; else { e->send++; sr_add(r.p, 1); }
    if (isnew) hx_add(t, e);
    return e->name;
}

// Take a right out of task t according to a message disposition.
static int copyin(task *t, uint32_t name, int disp, right *out) {
    entry *e = ent_get(t, name);
    if (!e) return KERN_INVALID_NAME;
    switch (disp) {
    case MOVE_RECEIVE:   if (!e->recv) return KERN_INVALID_RIGHT; e->recv = 0; pset_del(e->p, NULL); *out = (right){ e->p, PORT_RECEIVE }; break;   // out of its sets, as in XNU
    case MOVE_SEND:      if (!e->send) return KERN_INVALID_RIGHT; e->send--; *out = (right){ e->p, PORT_SEND }; break;
    case MOVE_SEND_ONCE: if (!e->sendonce) return KERN_INVALID_RIGHT; e->sendonce--; *out = (right){ e->p, PORT_SEND_ONCE }; break;
    // MOVE_SEND takes a reference from the table into flight (srights unchanged); these two make one
    case COPY_SEND:      if (!e->send) return KERN_INVALID_RIGHT; *out = (right){ e->p, PORT_SEND }; sr_add(e->p, 1); break;
    case MAKE_SEND:      if (!e->recv) return KERN_INVALID_RIGHT; *out = (right){ e->p, PORT_SEND }; sr_add(e->p, 1); e->p->mscount++; break;
    case MAKE_SEND_ONCE: if (!e->recv) return KERN_INVALID_RIGHT; *out = (right){ e->p, PORT_SEND_ONCE }; break;
    default: return KERN_INVALID_VALUE;
    }
    ent_maybe_free(t, e);
    return KERN_SUCCESS;
}

// ---- port notifications (OP_PORT_NOTIFY; L held) ---------------------------------------------
// A registration fires once, on the port's next message (at once if it has one), or when the port dies or its
// receive right has left the task: the cookie goes onto the task's queue (a dead one with bit 63), for its
// watcher thread, which waits without polling. kevent arms a port again after each delivery.
static entry *ent_get(task *t, uint32_t name);
static void pn_push(task *t, uint64_t cookie) {
    if (t->dead) return;
    if (t->pn_n == t->pn_cap) { t->pn_cap = t->pn_cap ? t->pn_cap * 2 : 16; t->pn_q = realloc(t->pn_q, t->pn_cap * sizeof *t->pn_q); }
    t->pn_q[t->pn_n++] = cookie;
    WakeAllConditionVariable(&t->pn_cv);
}
static void pn_fire(port *p, int dead) {
    while (p->pn) {
        pnreg *r = p->pn;
        p->pn = r->next;
        entry *e = dead ? NULL : ent_get(r->t, r->name);
        pn_push(r->t, r->cookie | (!e || !e->recv || e->p != p ? 1ull << 63 : 0));
        free(r);
    }
}

// ---- messages (L held) -----------------------------------------------------------------
static void enqueue(port *p, kmsg *m) {
    m->next = NULL;
    if (!m->counted) { kmsg_sends(m, 1); m->counted = 1; }   // the kernel's (a reply's rights are new ones)
    if (p->tail) p->tail->next = m; else p->head = m;
    p->tail = m;
    WakeAllConditionVariable(&p->cv);
    if (p->pn) pn_fire(p, 0);
    for (int i = 0; p->psets && i < PSETS; i++) {      // a receiver on any of its sets
        port *s = p->psets[i];
        if (!s || s->dead) continue;
        WakeAllConditionVariable(&s->cv);
        if (s->pn) pn_fire(s, 0);
    }
}
// port sets: is p a member of set s; add it (0, or 0x11 KERN_ALREADY_IN_SET; full: 6 KERN_RESOURCE_SHORTAGE);
// take it out of s (0, or 0x12 KERN_NOT_IN_SET), or of every set (s NULL)
static int pset_has(port *p, port *s) { if (!p->psets) return 0; for (int i = 0; i < PSETS; i++) if (p->psets[i] == s && s && !s->dead) return 1; return 0; }
static int pset_add(port *p, port *s) {
    if (pset_has(p, s)) return 0x11;
    if (!p->psets) p->psets = calloc(PSETS, sizeof *p->psets);
    for (int i = 0; i < PSETS; i++) if (!p->psets[i] || p->psets[i]->dead) { p->psets[i] = s; return 0; }
    return 6;
}
static int pset_del(port *p, port *s) {
    if (!p->psets) return s ? 0x12 : 0;
    if (!s) { free(p->psets); p->psets = NULL; return 0; }
    for (int i = 0; i < PSETS; i++) if (p->psets[i] == s) { p->psets[i] = NULL; return 0; }
    return 0x12;
}

// ---- mk_timer: a port that receives a message when its deadline passes (CFRunLoop's timers) ----
static uint64_t ft_now(void) { FILETIME f; GetSystemTimePreciseAsFileTime(&f); return ((uint64_t)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static void timer_arm(port *p, uint64_t ns);
static void CALLBACK timer_fired(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WAIT tp, TP_WAIT_RESULT r) {
    (void)inst; (void)tp; (void)r;
    port *p = ctx;
    l_lock();
    uint64_t now = ft_now();
    // armed, and due; else (early, or re-armed later after this callback was queued) wait the rest
    if (!p->dead && p->timer_due && now < p->timer_due) { uint64_t due = p->timer_due; timer_arm(p, (due - now) * 100); p->timer_due = due; }
    else if (!p->dead && p->timer_due) {
        p->timer_due = 0;
        kmsg *m = calloc(1, sizeof *m);        // mk_timer_expire_msg: a header and three unused u64s
        m->size = 48; m->data = calloc(1, 48);
        mach_msg_header_t *h = (void *)m->data;
        h->msgh_size = 48;
        m->local_type = PORT_SEND;
        enqueue(p, m);
    }
    l_unlock();
}
// WindowServer sets one for each display update, just before the next vblank: a threadpool timer, which fires on
// Windows' 15.6 ms tick whatever the timer resolution, came 8 ms late on average and up to 16, past the vblank,
// so it drew on every other one. A high-resolution waitable timer fires within about a millisecond.
static void timer_arm(port *p, uint64_t ns) {
    if (!p->timer_h) p->timer_h = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    if (!p->timer_h) p->timer_h = CreateWaitableTimerW(NULL, FALSE, NULL);   // before Windows 10 1803
    if (!p->timer) p->timer = CreateThreadpoolWait(timer_fired, p, NULL);
    p->timer_due = ft_now() + ns / 100;
    LARGE_INTEGER rel; rel.QuadPart = -(LONGLONG)(ns / 100 ? ns / 100 : 1);   // relative, in 100 ns
    SetWaitableTimer(p->timer_h, &rel, 0, NULL, NULL, FALSE);
    SetThreadpoolWait(p->timer, p->timer_h, NULL);
}
static uint64_t timer_cancel(port *p) {            // ns it had left
    uint64_t left = p->timer_due ? (p->timer_due > ft_now() ? (p->timer_due - ft_now()) * 100 : 1) : 0;
    p->timer_due = 0;
    if (p->timer) { SetThreadpoolWait(p->timer, NULL, NULL); CancelWaitableTimer(p->timer_h); }
    return left;
}

// Port sets (CFRunLoop waits on one): the first member of set (receive rights in t) with a
// message queued, or NULL
static entry *set_ready(task *t, port *set) {
    for (uint32_t i = 1; i < t->cap; i++) {
        entry *e = &t->ents[i];
        if (e->p && e->recv && e->p->head && pset_has(e->p, set)) return e;
    }
    return NULL;
}
// Wait (L held) until a member of set has a message, the set dies or the deadline (GetTickCount64) passes
static entry *set_wait(task *t, port *set, uint32_t set_name, ULONGLONG deadline, int forever) {
    entry *m;
    while (!(m = set_ready(t, set)) && !set->dead && !t->dead) {
        DWORD left = INFINITE;
        if (!forever) {
            ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            left = (DWORD)(deadline - now);
        }
        l_sleep(&set->cv, left);
        entry *s = ent_get(t, set_name);
        if (!s || s->p != set || !s->recv) return NULL;
    }
    return m;
}

static void kernel_server(task *t, port *kp, kmsg *m);

static void xpc_name(const uint8_t *b, uint32_t n, char *out);
// XNUWIN_TRACE_DIR (a client's procmon-style trace): name service ports as -v does, quietly, from the first
// traced message on (or from the start, when the server itself has the variable); and per OP_MSG that asks
// (a[5]): who receives what was sent, the service the port is, and who sent what was received
static int trace_names;
static __thread int tr_want;
static __thread int32_t tr_holder, tr_sender;
static __thread char tr_svc[64], tr_rsvc[64];
static int audittrace;                 // XNUWIN_AUDITTRACE: audit sessions given out, taken and used

static int msg_send(task *t, const uint8_t *msg, uint32_t size, const uint8_t *ool, uint32_t oollen) {
    if (size < sizeof(mach_msg_header_t) || (size & 3)) return MACH_SEND_MSG_TOO_SMALL;
    const mach_msg_header_t *h = (const void *)msg;
    int rdisp = h->msgh_bits & 0x1F, ldisp = (h->msgh_bits >> 8) & 0x1F;

    right dest;
    if (copyin(t, h->msgh_remote_port, rdisp, &dest)) return MACH_SEND_INVALID_DEST;
    if (dest.p->dead) return MACH_SEND_INVALID_DEST;

    kmsg *m = calloc(1, sizeof *m);
    m->local_type = dest.type;
    m->counted = 1;                    // copyin counts its send rights (an error path below leaves them counted: late, not early)
    if (h->msgh_local_port && copyin(t, h->msgh_local_port, ldisp, &m->reply)) { kmsg_free(m); return MACH_SEND_INVALID_REPLY; }
    m->data = malloc(size); memcpy(m->data, msg, size); m->size = size;
    m->sender_pid = (int32_t)(t->mac_pid ? t->mac_pid : t->pid / 4);
    m->sender_uid = (int32_t)t->uid;
    m->sender_auid = (int32_t)(t->auid_set ? t->auid : t->uid);
    m->sender_asid = (int32_t)t->asid;
    m->sender_ruid = (int32_t)(t->ruid_diff ? t->ruid : t->uid);

    if (h->msgh_bits & MACH_MSGH_BITS_COMPLEX) {
        if (size < 28) { kmsg_free(m); return MACH_SEND_MSG_TOO_SMALL; }
        uint32_t count = *(const uint32_t *)(msg + 24), off = 28, oolpos = 0;
        m->rights = calloc(count + 1, sizeof *m->rights);
        m->ool = calloc(count + 1, sizeof *m->ool);
        m->oolsz = calloc(count + 1, sizeof *m->oolsz);
        for (uint32_t i = 0; i < count; i++) {
            if (off + PORT_DESC_SIZE > size) { kmsg_free(m); return MACH_SEND_MSG_TOO_SMALL; }
            int type = DESC_TYPE(msg + off);
            if (type == MACH_MSG_PORT_DESCRIPTOR) {
                uint32_t name = *(const uint32_t *)(msg + off);
                right r = { 0, 0 };
                if (name && copyin(t, name, msg[off + 10], &r)) {
                    VLOG("pid %lu: msg id %d carries port 0x%x (disposition %d), which it has no such right to\n",
                         t->pid, h->msgh_id, name, msg[off + 10]);
                    kmsg_free(m); return MACH_SEND_INVALID_RIGHT;
                }
                m->rights[m->nrights++] = r;
                off += PORT_DESC_SIZE;
            } else if (type == MACH_MSG_OOL_PORTS_DESCRIPTOR) {   // a port array: its names follow, one right each
                if (off + OOL_DESC_SIZE > size) { kmsg_free(m); return MACH_SEND_MSG_TOO_SMALL; }
                uint32_t cnt = *(const uint32_t *)(msg + off + 12);
                if (oolpos + 4ull * cnt > oollen) { kmsg_free(m); return MACH_SEND_MSG_TOO_SMALL; }
                m->rights = realloc(m->rights, (size_t)(m->nrights + cnt + count + 1) * sizeof *m->rights);
                for (uint32_t k = 0; k < cnt; k++) {
                    uint32_t name = *(const uint32_t *)(ool + oolpos + 4 * k);
                    right r = { 0, 0 };
                    if (name && name != ~0u && copyin(t, name, msg[off + 10], &r)) { kmsg_free(m); return MACH_SEND_INVALID_RIGHT; }
                    m->rights[m->nrights++] = r;
                }
                m->ool[m->nool] = NULL; m->oolsz[m->nool++] = 4 * cnt;   // the names, made again on receive
                oolpos += 4 * cnt;
                off += OOL_DESC_SIZE;
            } else if (type == MACH_MSG_OOL_DESCRIPTOR || type == MACH_MSG_OOL_VOLATILE_DESCRIPTOR) {
                if (off + OOL_DESC_SIZE > size) { kmsg_free(m); return MACH_SEND_MSG_TOO_SMALL; }
                uint32_t sz = *(const uint32_t *)(msg + off + 12);
                if (oolpos + sz > oollen) { kmsg_free(m); return MACH_SEND_MSG_TOO_SMALL; }
                m->ool[m->nool] = malloc(sz ? sz : 1);
                memcpy(m->ool[m->nool], ool + oolpos, sz);
                m->oolsz[m->nool++] = sz;
                oolpos += sz;
                off += OOL_DESC_SIZE;
            } else {
                LOG("pid %lu: descriptor type %d not supported yet (msg id %d)\n", t->pid, type, h->msgh_id);
                kmsg_free(m);
                return MACH_SEND_INVALID_TYPE;
            }
        }
    }
    // XNUWIN_PING_LOG=1 (debugging): header-only messages (id 0) between processes - WindowServer's "datagrams
    // available" pings - with the receiver's name for the port, its port set, and the queue; and their receipt
    static int ping_log = -1;
    if (ping_log < 0) ping_log = getenv("XNUWIN_PING_LOG") != NULL;
    if (ping_log && h->msgh_id == 0 && size == 24 && dest.p->ko == KO_NONE) {
        task *ht = NULL; uint32_t rname = 0, sname = 0;
        for (task *o = tasks; o && !ht; o = o->next)
            for (uint32_t i = 1; !o->dead && i < o->cap; i++) if (o->ents[i].p == dest.p && o->ents[i].recv) { ht = o; rname = o->ents[i].name; break; }
        if (ht && ht != t) {
            int nsets = 0;
            for (int k = 0; dest.p->psets && k < PSETS; k++) if (dest.p->psets[k] && !dest.p->psets[k]->dead) {
                if (!nsets++) for (uint32_t i = 1; i < ht->cap; i++) if (ht->ents[i].p == dest.p->psets[k]) { sname = ht->ents[i].name; break; }
            }
            int q = 0; for (kmsg *k = dest.p->head; k; k = k->next) q++;
            dest.p->pinged = 1;
            LOG("ping: pid %lu -> pid %lu (macOS %lu) port %p: its name 0x%x, in %d sets (first 0x%x), %d queued, %d port notes\n", t->pid,
                ht->pid, (unsigned long)ht->mac_pid, (void *)dest.p, rname, nsets, sname, q, dest.p->pn ? 1 : 0);
        }
    }
    if (verbose || tr_want) {          // and who receives it (its receive right's holder)
        DWORD holder = 0;
        task *ht = NULL;
        for (task *o = tasks; o && !holder && dest.p->ko == KO_NONE; o = o->next)
            for (uint32_t i = 1; !o->dead && i < o->cap; i++) if (o->ents[i].p == dest.p && o->ents[i].recv) { holder = o->pid; ht = o; break; }
        if (tr_want) {
            tr_holder = ht ? (int32_t)(ht->mac_pid ? ht->mac_pid : ht->pid / 4) : dest.p->ko != KO_NONE ? -1 : 0;   // -1: the kernel
            snprintf(tr_svc, sizeof tr_svc, "%s", dest.p->ko != KO_NONE ? ko_name[dest.p->ko] : dest.p->svc);
        }
        VLOG("pid %lu: send id %d to %s port %p%s, received by pid %lu\n", t->pid, h->msgh_id, ko_name[dest.p->ko], (void *)dest.p,
             m->nrights || m->nool ? " (complex)" : "", holder);
        if (verbose && dest.p->svc[0]) LOG("  (port %p is %s)\n", (void *)dest.p, dest.p->svc);
        if (verbose && m->reply.p) LOG("  (reply port %p, right type %d)\n", (void *)m->reply.p, m->reply.type);
        if (verbose) for (int i = 0; i < m->nrights; i++) if (m->rights[i].p) LOG("  (carries port %p, right type %d)\n", (void *)m->rights[i].p, m->rights[i].type);
    }
    if (verbose || trace_names) {      // service names: -v's log, and XNUWIN_TRACE_DIR's records
        if (m->reply.p) {              // a lookup: remember the name it asks for on its reply port
            char nm[64]; xpc_name(msg, size, nm);
            if (nm[0]) { strcpy(m->reply.p->lookup, nm); VLOG("  (asks for %s)\n", nm); }
        }
        if (dest.p->lookup[0]) {       // that lookup's reply: the ports it carries are the service's
            for (int i = 0; i < m->nrights; i++) if (m->rights[i].p && !m->rights[i].p->svc[0]) {
                strcpy(m->rights[i].p->svc, dest.p->lookup);
                VLOG("  (port %p is %s)\n", (void *)m->rights[i].p, dest.p->lookup);
            }
            dest.p->lookup[0] = 0;
        }
    }
    if (dest.p->ko != KO_NONE) {      // a kernel call: a reply right it did not answer through is destroyed
        kernel_server(t, dest.p, m);
        if (m->reply.p && m->reply.type == PORT_SEND_ONCE) send_once_notify(m->reply.p);
        kmsg_free(m); return KERN_SUCCESS;
    }
    enqueue(dest.p, m);
    return KERN_SUCCESS;
}

// -v: the service name an XPC bootstrap request asks for (its "name" key, an XPC string)
static void xpc_name(const uint8_t *b, uint32_t n, char *out) {
    out[0] = 0;
    for (uint32_t i = 0; i + 16 < n; i++) {
        if (memcmp(b + i, "name", 5)) continue;
        uint32_t o = (i + 5 + 3) & ~3u;
        if (o + 8 > n || *(const uint32_t *)(b + o) != 0x9000) continue;
        uint32_t len = *(const uint32_t *)(b + o + 4);
        if (!len || len > 63 || o + 8 + len > n) continue;
        memcpy(out, b + o + 8, len); out[len] = 0; out[63] = 0;
        return;
    }
}

// Receive into a freshly allocated buffer: message + trailer, then OOL data.
static int msg_receive(task *t, uint32_t name, uint32_t option, uint32_t rcv_size, uint32_t timeout,
                       uint8_t **outp, uint32_t *outlen, uint32_t *msglen) {
    entry *e = ent_get(t, name);
    if (!e || !e->recv) return MACH_RCV_INVALID_NAME;
    port *p = e->p;
    DWORD wait = (option & MACH_RCV_TIMEOUT) ? timeout : INFINITE;
    ULONGLONG deadline = GetTickCount64() + wait;
    if (p->is_set) {                   // a set: the message comes from a member, under the member's name
        entry *m = set_wait(t, p, name, deadline, wait == INFINITE);
        if (!m) return p->dead || !ent_get(t, name) ? MACH_RCV_PORT_DIED : MACH_RCV_TIMED_OUT;
        e = m; p = m->p; name = m->name;
    }
    while (!p->head && !p->dead && !t->dead) {
        DWORD left = INFINITE;
        if (wait != INFINITE) {
            ULONGLONG now = GetTickCount64();
            if (now >= deadline) break;
            left = (DWORD)(deadline - now);
        }
        if (!l_sleep(&p->cv, left) && GetLastError() == ERROR_TIMEOUT) break;
    }
    e = ent_get(t, name);              // the right may have moved while we slept
    if (!e || !e->recv || e->p != p || p->dead) return MACH_RCV_PORT_DIED;
    kmsg *m = p->head;
    if (!m) return MACH_RCV_TIMED_OUT;
    // the trailer the receiver asked for: MACH_RCV_TRAILER_ELEMENTS(n) in bits 24-27 (format 0, then
    // seqno, sender token, audit token, context, filter id/av, labels), as XNU sizes them
    static const uint32_t tsize[8] = { 8, 12, 20, 52, 60, 68, 68, 68 };
    uint32_t tlen = tsize[(option >> 24) & 7], need = m->size + tlen;
    if (need > rcv_size) {
        *msglen = m->size;             // MACH_RCV_LARGE: the client tells the caller how big it is
        if (!(option & MACH_RCV_LARGE)) {
            p->head = m->next; if (!p->head) p->tail = NULL;
            int through = m->counted && m->local_type == PORT_SEND;
            kmsg_destroy(m);
            if (through) sr_sub(p, 1);
        }
        return MACH_RCV_TOO_LARGE;
    }
    p->head = m->next; if (!p->head) p->tail = NULL;
    if (p->pinged) LOG("ping: pid %lu received id %d on 0x%x (port %p)\n", t->pid, ((mach_msg_header_t *)m->data)->msgh_id, name, (void *)p);

    uint32_t total = need;
    for (int i = 0; i < m->nool; i++) total += m->oolsz[i];
    uint8_t *out = malloc(total);
    memcpy(out, m->data, m->size);
    mach_msg_header_t *h = (void *)out;
    uint32_t complex = h->msgh_bits & MACH_MSGH_BITS_COMPLEX;
    // e points into t->ents, which insert_right may grow (realloc): read it first. (Read after, a big table's
    // freed pages - launchd's - made xnuwin-server fault.)
    h->msgh_local_port = e->name;
    e = NULL;
    h->msgh_remote_port = insert_right(t, m->reply);
    h->msgh_voucher_port = 0;
    h->msgh_bits = (m->reply.p ? m->reply.type : 0) | (m->local_type << 8) | complex;
    if (complex) {
        uint32_t count = *(uint32_t *)(out + 24), off = 28, k = 0, o = 0, oolpos = need;
        for (uint32_t i = 0; i < count; i++) {
            int type = DESC_TYPE(out + off);
            if (type == MACH_MSG_PORT_DESCRIPTOR) {
                right r = m->rights[k++];
                *(uint32_t *)(out + off) = insert_right(t, r);
                // the received type; a null port keeps its sent one, as received (COPY/MAKE_SEND: PORT_SEND...)
                uint8_t d = out[off + 10];
                out[off + 10] = r.type ? (uint8_t)r.type : d == 19 || d == 20 ? 17 : d == 21 ? 18 : d;
                off += PORT_DESC_SIZE;
            } else if (type == MACH_MSG_OOL_PORTS_DESCRIPTOR) {   // the array's names, in the receiver's space
                *(uint64_t *)(out + off) = 0;
                uint32_t cnt = m->oolsz[o] / 4;
                for (uint32_t c = 0; c < cnt; c++) {
                    right r = m->rights[k++];
                    *(uint32_t *)(out + oolpos + 4 * c) = insert_right(t, r);
                    if (r.type) out[off + 10] = (uint8_t)r.type;
                }
                oolpos += m->oolsz[o++];
                off += OOL_DESC_SIZE;
            } else {                   // OOL: the client maps the data and fills in the address
                *(uint64_t *)(out + off) = 0;
                memcpy(out + oolpos, m->ool[o], m->oolsz[o]);
                oolpos += m->oolsz[o++];
                off += OOL_DESC_SIZE;
            }
        }
    }
    uint32_t *trailer = (uint32_t *)(out + m->size);
    memset(trailer, 0, tlen);
    trailer[0] = 0; trailer[1] = tlen; // MACH_MSG_TRAILER_FORMAT_0; seqno 0
    int32_t uid = m->sender_uid, gid = uid ? 20 : 0;
    if (tlen >= 20) { trailer[3] = uid; trailer[4] = gid; }                 // sender security token: uid, gid
    if (tlen >= 52) {                  // audit token: auid, euid, egid, ruid, rgid, pid, asid, pidversion
        int k = !m->sender_pid;        // the kernel's (no sending task): as before
        int32_t auid = k ? uid : m->sender_auid, asid = k ? 100000 : m->sender_asid;
        int32_t ruid = k ? uid : m->sender_ruid;
        int32_t tok[8] = { auid, uid, gid, ruid, gid, m->sender_pid, asid, 1 };
        if (audittrace && t->uid == 88 && !k && asid != 100000) {   // XNUWIN_AUDITTRACE: who, outside the login, talks to WindowServer
            static int32_t seen[64]; static int nseen; int i = 0;
            while (i < nseen && seen[i] != m->sender_pid) i++;
            if (i == nseen && nseen < 64) {
                SYSTEMTIME st; GetLocalTime(&st); seen[nseen++] = m->sender_pid;
                LOG("audit: %02d:%02d:%02d mac pid %d (uid %d, asid %d) to user 88's pid %lu: id %d on %s\n", st.wHour, st.wMinute, st.wSecond, m->sender_pid, uid, asid, t->pid, ((const mach_msg_header_t *)out)->msgh_id, p->svc);
            }
        }
        memcpy(trailer + 5, tok, sizeof tok);
    }
    // the receive port's context (mach_port_construct's guard): libdispatch finds an async reply's object by it
    if (tlen >= 60) memcpy(trailer + 13, &p->context, 8);
    if (tr_want) { tr_sender = m->sender_pid; snprintf(tr_rsvc, sizeof tr_rsvc, "%s", p->svc); }
    VLOG("pid %lu: received id %d on 0x%x (port %p)\n", t->pid, h->msgh_id, name, (void *)p);
    if (verbose) for (int i = 0; i < m->nrights; i++) if (m->rights[i].p) LOG("  (carries port %p, right type %d)\n", (void *)m->rights[i].p, m->rights[i].type);
    // its send rights left flight for the receiver's table (insert_right counted them there), and the one it was
    // sent through is used up; last, so that no count passes 0 on the way
    if (m->counted) {
        kmsg_sends(m, 0);
        if (m->local_type == PORT_SEND) sr_sub(p, 1);
    }
    kmsg_free(m);
    *outp = out; *outlen = total; *msglen = need;
    return KERN_SUCCESS;
}

// ---- the kernel MIG server (L held) ---------------------------------------------------------
static const uint8_t NDR_record[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };

static kmsg *reply_simple(int id, int32_t ret) {
    kmsg *r = calloc(1, sizeof *r);
    r->size = 36; r->data = calloc(1, 36);
    mach_msg_header_t *h = (void *)r->data;
    h->msgh_size = 36; h->msgh_id = id + 100;
    memcpy(r->data + 24, NDR_record, 8);
    *(int32_t *)(r->data + 32) = ret;
    return r;
}
static kmsg *reply_port(int id, right give) {
    kmsg *r = calloc(1, sizeof *r);
    r->size = 40; r->data = calloc(1, 40);
    mach_msg_header_t *h = (void *)r->data;
    h->msgh_bits = MACH_MSGH_BITS_COMPLEX; h->msgh_size = 40; h->msgh_id = id + 100;
    *(uint32_t *)(r->data + 24) = 1;                 // descriptor count
    r->data[28 + 10] = PORT_SEND;                    // also for a null port, as XNU does (MIG checks the disposition)
    r->data[28 + 11] = MACH_MSG_PORT_DESCRIPTOR;
    r->rights = calloc(1, sizeof *r->rights);
    r->rights[0] = give; r->nrights = 1;
    return r;
}

// host_get_exception_ports / task_get_exception_ports: MIG's reply with no handlers set: 32 port
// descriptors (all MACH_PORT_NULL), NDR, masksCnt 0, and the three arrays empty (MIG packs them)
static kmsg *reply_no_exc_ports(int id) {
    uint32_t size = 24 + 4 + 32 * PORT_DESC_SIZE + 8 + 4;
    kmsg *r = calloc(1, sizeof *r);
    r->size = size; r->data = calloc(1, size);
    mach_msg_header_t *h = (void *)r->data;
    h->msgh_bits = MACH_MSGH_BITS_COMPLEX; h->msgh_size = size; h->msgh_id = id + 100;
    *(uint32_t *)(r->data + 24) = 32;
    for (int i = 0; i < 32; i++) r->data[28 + PORT_DESC_SIZE * i + 11] = MACH_MSG_PORT_DESCRIPTOR;
    r->rights = calloc(32, sizeof *r->rights);
    r->nrights = 32;                   // all empty rights: MACH_PORT_NULL
    memcpy(r->data + 28 + 32 * PORT_DESC_SIZE, NDR_record, 8);
    return r;
}

static const char *server_root;      // --root: the macOS root (Windows path) of the loader that started us
#include "iokit.c"
#include "procs.c"
#include "fifo.c"

static void kernel_server(task *t, port *kp, kmsg *m) {
    const mach_msg_header_t *h = (const void *)m->data;
    int id = h->msgh_id;
    kmsg *r = NULL;
    switch (kp->ko) {
    case KO_TASK: {
        task *tt = kp->ko_task;
        if (!tt || tt->dead) { r = reply_simple(id, KERN_TERMINATED); break; }
        if (id == MIG_TASK_INFO) {     // task_info(task, flavor, count) -> task_info_out[count]
            if (m->size < 40) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            int flavor = *(const int32_t *)(m->data + 32);
            uint32_t maxcnt = *(const uint32_t *)(m->data + 36), cnt = 0;
            _Alignas(8) int32_t out[96] = { 0 };
            if (flavor == 15) {        // TASK_AUDIT_TOKEN: auid, euid, egid, ruid, rgid, pid, asid, pidversion
                int32_t u = (int32_t)tt->uid, g = u ? 20 : 0;
                int32_t tok[8] = { tt->auid_set ? (int32_t)tt->auid : u, u, g, tt->ruid_diff ? (int32_t)tt->ruid : u, g, (int32_t)(tt->mac_pid ? tt->mac_pid : tt->pid / 4), (int32_t)tt->asid, 1 };
                memcpy(out, tok, sizeof tok); cnt = 8;
            } else if (task_measure(tt, flavor, out, &cnt)) { r = reply_simple(id, KERN_INVALID_ARGUMENT); VLOG("task_info flavor %d not supported\n", flavor); break; }
            if (cnt > maxcnt) cnt = maxcnt;
            r = reply_simple(id, KERN_SUCCESS);
            r->data = realloc(r->data, 40 + cnt * 4);
            *(uint32_t *)(r->data + 36) = cnt;
            memcpy(r->data + 40, out, cnt * 4);
            r->size = 40 + cnt * 4;
            ((mach_msg_header_t *)r->data)->msgh_size = r->size;
        } else if (id == 3402) {       // task_threads
            r = reply_threads(id, tt);
        } else if (id == 3413) {       // task_set_exception_ports: accepted (exceptions are not delivered as messages)
            r = reply_simple(id, KERN_SUCCESS);
        } else if (id == 8000 || id == 8001) {   // task_restartable_ranges_register / _synchronize: no preemption to restart from
            r = reply_simple(id, KERN_SUCCESS);
        } else if (id == 3420) {       // task_policy_set (xpcproxy sets the service's role before exec): Windows schedules it
            r = reply_simple(id, KERN_SUCCESS);
        } else if (id == 3218) {       // mach_port_set_attributes: a queue limit, importance and de-nap hints; nothing to change
            r = reply_simple(id, KERN_SUCCESS);
        } else if (id == 3242) {       // mach_port_assert_attributes(task, name, flavor, info[]): guards and limits are not
            // enforced here, so what a caller asserts holds. launchd asserts a port it got back (port-destroyed) so.
            r = reply_simple(id, KERN_SUCCESS);
        } else if (id == 3240) {       // mach_port_is_connection_for_service(connection, service) -> filter_policy_id
            // launchd asks before it serves a request that came on a connection port. Ports here keep no
            // link to the service port they were made for: yes, with no filter policy (reply: RetCode, u64)
            r = reply_simple(id, KERN_SUCCESS);
            r->data = realloc(r->data, 44);
            memset(r->data + 36, 0, 8);
            r->size = 44;
            ((mach_msg_header_t *)r->data)->msgh_size = 44;
        } else if (id == 3228 || id == 3229) {   // mach_port_get_context(task, name) / set_context(task, name, context)
            if (m->size < (id == 3228 ? 36u : 44u)) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            entry *e = ent_get(tt, *(const uint32_t *)(m->data + 32));
            if (!e) { r = reply_simple(id, 15); break; }                  // KERN_INVALID_NAME
            if (!e->recv) { r = reply_simple(id, 17); break; }            // KERN_INVALID_RIGHT
            if (id == 3229) { memcpy(&e->p->context, m->data + 36, 8); r = reply_simple(id, KERN_SUCCESS); break; }
            r = reply_simple(id, KERN_SUCCESS);                            // NDR, RetCode, context
            r->data = realloc(r->data, 44);
            memcpy(r->data + 36, &e->p->context, 8);
            r->size = 44;
            ((mach_msg_header_t *)r->data)->msgh_size = 44;
        } else if (id == 3215) {       // mach_port_extract_right(task, name, msgt_name) -> poly right, polyPoly its type
            // QuartzCore makes a send-once right of a receive right it just allocated for a commit that needs a fence
            // (CA::Render::encode_sync_request); when that failed, apps aborted with "Assertion failed: (scheduled)".
            if (m->size < 40) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            right got = { 0 };
            int kr = copyin(tt, *(const uint32_t *)(m->data + 32), *(const int32_t *)(m->data + 36), &got);
            if (kr) { r = reply_simple(id, kr); break; }
            r = reply_port(id, got);                       // delivery sets the disposition to the right's type
        } else if (id == 3207) {       // mach_port_get_refs(task, name, right) -> refs (CarbonCore checks its server port so)
            if (m->size < 40) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            uint32_t name = *(const uint32_t *)(m->data + 32), right = *(const uint32_t *)(m->data + 36), refs = 0;
            entry *e = ent_get(tt, name);
            if (!e) { r = reply_simple(id, 15); break; }                  // KERN_INVALID_NAME
            switch (right) {
            case MACH_PORT_RIGHT_SEND: refs = e->p->dead ? 0 : e->send; break;
            case MACH_PORT_RIGHT_RECEIVE: refs = e->recv && !e->p->is_set; break;
            case MACH_PORT_RIGHT_SEND_ONCE: refs = e->sendonce; break;
            case MACH_PORT_RIGHT_PORT_SET: refs = e->recv && e->p->is_set; break;
            case 4: refs = e->p->dead ? e->send + e->sendonce : 0; break;  // MACH_PORT_RIGHT_DEAD_NAME
            default: r = reply_simple(id, KERN_INVALID_VALUE); break;
            }
            if (r) break;
            r = reply_simple(id, KERN_SUCCESS);                            // NDR, RetCode, refs
            r->data = realloc(r->data, 40);
            *(uint32_t *)(r->data + 36) = refs;
            r->size = 40;
            ((mach_msg_header_t *)r->data)->msgh_size = 40;
        } else if (id == 4811 && m->nrights >= 1 && m->rights[0].p && m->rights[0].p->ko == KO_MEMENTRY && m->size >= 100) {
            // mach_vm_map(task, address, size, mask, flags, object, offset, copy, cur, max, inheritance) of a memory
            // entry into another task (a task's own mappings never get here: the loader does them). coreservicesd
            // shares a page with each client so. A view of the entry's section, mapped in that process.
            static PVOID (WINAPI *map2)(HANDLE, HANDLE, ULONG64, PVOID, SIZE_T, ULONG, ULONG, ULONG);
            if (!map2) map2 = (PVOID (WINAPI *)(HANDLE, HANDLE, ULONG64, PVOID, SIZE_T, ULONG, ULONG, ULONG))
                (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "MapViewOfFileNuma2");
            port *me = m->rights[0].p;
            uint64_t addr = *(const uint64_t *)(m->data + 48), size = *(const uint64_t *)(m->data + 56);
            int flags = *(const int32_t *)(m->data + 72), cur = *(const int32_t *)(m->data + 88);
            uint64_t off = *(const uint64_t *)(m->data + 76);
            if (!size) size = me->me_size;
            uint64_t at = me->me_offset + off, base = at & ~0xFFFFull, lead = at - base;   // views start at 64 KB
            PVOID v = NULL;
            if (!me->section) LOG("a memory entry mapped into another task after its memory was let go (send rights counted 0)\n");
            if (map2 && tt->proc && off + size <= me->me_size)
                v = map2(me->section, tt->proc, base, (flags & 1) || !addr ? NULL : (PVOID)(uintptr_t)(addr - lead), (SIZE_T)(size + lead), 0,
                         (cur & 2) ? PAGE_READWRITE : PAGE_READONLY, 0xffffffffu);
            if (!v) { LOG("pid %lu: mach_vm_map into pid %lu failed (error %lu; address 0x%llx, flags 0x%x, offset 0x%llx, size 0x%llx of 0x%llx, process %p)\n", t->pid, tt->pid, GetLastError(), (unsigned long long)addr, flags, (unsigned long long)off, (unsigned long long)size, (unsigned long long)me->me_size, (void *)tt->proc); r = reply_simple(id, 3); break; }   // KERN_NO_SPACE
            r = reply_simple(id, KERN_SUCCESS);                              // NDR, RetCode, address
            r->data = realloc(r->data, 44);
            uint64_t got = (uint64_t)(uintptr_t)v + lead;
            memcpy(r->data + 36, &got, 8);
            r->size = 44;
            ((mach_msg_header_t *)r->data)->msgh_size = 44;
        } else if (id == 3457) {       // task_create_identity_token(task) -> a token that stands for the task
            port *tok = port_new(KO_TASKTOKEN);
            tok->ko_task = tt;
            r = reply_port(id, (right){ tok, PORT_SEND });
        } else if (id == 3414) {       // task_get_exception_ports: none set
            r = reply_no_exc_ports(id);
        } else if (id == 3403) {       // mach_ports_register(task, ports[], count): up to 3 send rights
            for (int i = 0; i < 3; i++) tt->registered[i] = i < m->nrights ? m->rights[i].p : NULL;
            if (getenv("XNUWIN_BOOTTRACE")) LOG("pid %lu (mac %lu): mach_ports_register %p %p %p\n", tt->pid, tt->mac_pid,
                                               (void *)tt->registered[0], (void *)tt->registered[1], (void *)tt->registered[2]);
            if (tt->mac_pid == 1)      // launchd's: what every task starts with from now on (its inheritance port)
                for (int i = 0; i < 3; i++) default_registered[i] = tt->registered[i];
            r = reply_simple(id, KERN_SUCCESS);
        } else if (id == 3404) {       // mach_ports_lookup(task) -> port1, port2, port3
            // today's XNU answers with three port descriptors (libsystem_kernel checks for exactly that:
            // size 64, each a copied send right), not the old OOL port array
            uint32_t size = 24 + 4 + 3 * PORT_DESC_SIZE;
            r = calloc(1, sizeof *r);
            r->size = size; r->data = calloc(1, size);
            mach_msg_header_t *rh = (void *)r->data;
            rh->msgh_bits = MACH_MSGH_BITS_COMPLEX; rh->msgh_size = size; rh->msgh_id = id + 100;
            *(uint32_t *)(r->data + 24) = 3;
            r->rights = calloc(3, sizeof *r->rights);
            for (int i = 0; i < 3; i++) {
                r->data[28 + PORT_DESC_SIZE * i + 10] = PORT_SEND;   // also for a null port, as XNU does
                r->data[28 + PORT_DESC_SIZE * i + 11] = MACH_MSG_PORT_DESCRIPTOR;
                r->rights[r->nrights++] = (right){ tt->registered[i], tt->registered[i] ? PORT_SEND : 0 };
            }
        } else if (id == MIG_TASK_GET_SPECIAL_PORT) {
            if (m->size < 36) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            int which = *(const int32_t *)(m->data + 32);
            // an unset port is MACH_PORT_NULL, not an error (libdispatch asks for TASK_DEBUG_CONTROL_PORT)
            if (which < 0 || which >= TASK_SPECIAL_MAX) r = reply_simple(id, KERN_INVALID_ARGUMENT);
            else r = reply_port(id, (right){ tt->special[which], tt->special[which] ? PORT_SEND : 0 });
        } else if (id == MIG_TASK_SET_SPECIAL_PORT) {
            if (m->nrights < 1 || m->size < 52) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            int which = *(const int32_t *)(m->data + 48);
            if (which <= 0 || which >= TASK_SPECIAL_MAX) r = reply_simple(id, KERN_INVALID_ARGUMENT);
            else {
                VLOG("pid %lu (macOS pid %lu): task_set_special_port(%d) to %s port %p (right type %d)\n", tt->pid, tt->mac_pid, which,
                     m->rights[0].p ? ko_name[m->rights[0].p->ko] : "no", (void *)m->rights[0].p, m->rights[0].type);
                tt->special[which] = m->rights[0].p;
                if (getenv("XNUWIN_BOOTTRACE")) LOG("pid %lu (mac %lu): task_set_special_port(%d) %p (%s)\n", tt->pid, tt->mac_pid, which,
                                                   (void *)m->rights[0].p, m->rights[0].p ? ko_name[m->rights[0].p->ko] : "-");
                // launchd (pid 1) setting a bootstrap port of its own: the bootstrap port of every task from
                // now on. (Today's launchd sets none; see OP_TASK_INHERIT for the port it hands its jobs.)
                if (tt->mac_pid == 1 && which == TASK_BOOTSTRAP_PORT && m->rights[0].p) {
                    bootstrap_port = m->rights[0].p;
                    LOG("pid %lu (launchd) is the bootstrap server now\n", tt->pid);
                }
                // a login's process (its audit user a user's) taking a launchd port other than the system domain's
                // as its bootstrap port: that user's login domain (create_and_switch_to_per_session_launchd)
                port *bp = m->rights[0].p;
                if (which == TASK_BOOTSTRAP_PORT && bp && bp != bootstrap_port && tt->auid_set && tt->auid && tt->auid != 0xffffffffu
                    && launchd_receives(bp)) {
                    int k = 0;
                    while (k < nlogins && logins[k].uid != tt->auid) k++;
                    if (k < 8) {
                        if (k == nlogins) nlogins++;
                        logins[k].uid = tt->auid; logins[k].asid = tt->asid; logins[k].p = bp;
                        LOG("uid %u's login: audit session %u, its launchd domain's port %p (from pid %lu)\n", tt->auid, tt->asid, (void *)bp, tt->pid);
                    }
                }
                r = reply_simple(id, KERN_SUCCESS);
            }
        } else if (id == MIG_SEMAPHORE_CREATE) {
            if (m->size < 40) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            int value = *(const int32_t *)(m->data + 36);
            if (value < 0) { r = reply_simple(id, KERN_INVALID_ARGUMENT); break; }
            port *s = port_new(KO_SEMAPHORE);
            s->sem_count = value;
            r = reply_port(id, (right){ s, PORT_SEND });
        } else if (id == 716200) {     // mach_eventlink_create(task, option) -> both ends
            port *a = port_new(KO_EVENTLINK), *b = port_new(KO_EVENTLINK);
            a->el_peer = b; b->el_peer = a;
            r = calloc(1, sizeof *r);
            r->size = 52; r->data = calloc(1, 52);
            mach_msg_header_t *h = (void *)r->data;
            h->msgh_bits = MACH_MSGH_BITS_COMPLEX; h->msgh_size = 52; h->msgh_id = id + 100;
            *(uint32_t *)(r->data + 24) = 2;
            r->rights = calloc(2, sizeof *r->rights); r->nrights = 2;
            for (int i = 0; i < 2; i++) {
                r->data[28 + PORT_DESC_SIZE * i + 10] = PORT_SEND;
                r->data[28 + PORT_DESC_SIZE * i + 11] = MACH_MSG_PORT_DESCRIPTOR;
                r->rights[i] = (right){ i ? b : a, PORT_SEND };
            }
        } else if (id == MIG_SEMAPHORE_DESTROY) {
            port *s = m->nrights ? m->rights[0].p : NULL;
            if (!s || s->ko != KO_SEMAPHORE) r = reply_simple(id, KERN_INVALID_ARGUMENT);
            else { port_kill(s); r = reply_simple(id, KERN_SUCCESS); }
        } else if (id == 4815 || id == 4816) {   // mach_vm_region(_recurse) of another task: ps and top do without its regions
            r = reply_simple(id, 46);  // KERN_NOT_SUPPORTED
        } else { LOG("pid %lu: task routine %d not supported yet\n", t->pid, id); r = reply_simple(id, MIG_BAD_ID); }
        break;
    }
    case KO_BOOTSTRAP: {
        // name_t is char[128]
        if (id == MIG_BOOTSTRAP_REGISTER) {
            if (m->nrights < 1 || m->size < 48 + 128) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            char name[128]; memcpy(name, m->data + 48, 128); name[127] = 0;
            int slot = -1, inuse = 0;
            for (int i = 0; i < 512; i++) {
                if (services[i].p && !services[i].p->dead && !strcmp(services[i].name, name)) inuse = 1;
                if (slot < 0 && (!services[i].p || services[i].p->dead)) slot = i;
            }
            if (inuse) r = reply_simple(id, BOOTSTRAP_NAME_IN_USE);
            else if (slot < 0) r = reply_simple(id, KERN_NO_SPACE);
            else {
                strcpy(services[slot].name, name); services[slot].p = m->rights[0].p;
                VLOG("bootstrap: pid %lu registered \"%s\"\n", t->pid, name);
                r = reply_simple(id, KERN_SUCCESS);
            }
        } else if (id == MIG_BOOTSTRAP_LOOK_UP) {
            if (m->size < 32 + 128) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            char name[128]; memcpy(name, m->data + 32, 128); name[127] = 0;
            port *found = NULL;
            for (int i = 0; i < 512 && !found; i++)
                if (services[i].p && !services[i].p->dead && !strcmp(services[i].name, name)) found = services[i].p;
            r = found ? reply_port(id, (right){ found, PORT_SEND }) : reply_simple(id, BOOTSTRAP_UNKNOWN_SERVICE);
        } else r = reply_simple(id, MIG_BAD_ID);   // XPC's own requests (0x40000000 | routine) are launchd's
        break;
    }
    case KO_HOST:
        if (id == MIG_HOST_INFO) {     // host_info(host, flavor, count) -> host_info_out[count]
            if (m->size < 40) { r = reply_simple(id, MIG_BAD_ARGUMENTS); break; }
            int flavor = *(const int32_t *)(m->data + 32);
            uint32_t maxcnt = *(const uint32_t *)(m->data + 36);
            int32_t out[16] = { 0 };
            uint32_t cnt = 0;
            SYSTEM_INFO si; GetSystemInfo(&si);
            MEMORYSTATUSEX ms; ms.dwLength = sizeof ms; GlobalMemoryStatusEx(&ms);
            int ncpu = (int)si.dwNumberOfProcessors;
            if (flavor == 1) {         // HOST_BASIC_INFO
                out[0] = ncpu; out[1] = ncpu;
                out[2] = (int32_t)(ms.ullTotalPhys > 0x80000000ull ? 0x80000000u : ms.ullTotalPhys);
                out[3] = 0x01000007; out[4] = 8; out[5] = 1;           // CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_H
                out[6] = ncpu; out[7] = ncpu; out[8] = ncpu; out[9] = ncpu;
                memcpy(&out[10], &ms.ullTotalPhys, 8);                  // max_mem
                cnt = 12;
            } else if (flavor == 3) {  // HOST_SCHED_INFO: min_timeout, min_quantum (ms)
                out[0] = 1; out[1] = 10; cnt = 2;
            } else if (flavor == 5) {  // HOST_PRIORITY_INFO
                int32_t pri[8] = { 95, 81, 81, 31, 0, 0, 0, 127 };   // kernel, system, server, user, depression, idle, min, max
                memcpy(out, pri, sizeof pri); cnt = 8;
            } else { r = reply_simple(id, KERN_INVALID_ARGUMENT); break; }
            if (cnt > maxcnt) cnt = maxcnt;
            r = reply_simple(id, KERN_SUCCESS);                         // NDR + RetCode, then count + data
            r->data = realloc(r->data, 40 + cnt * 4);
            *(uint32_t *)(r->data + 36) = cnt;
            memcpy(r->data + 40, out, cnt * 4);
            r->size = 40 + cnt * 4;
            ((mach_msg_header_t *)r->data)->msgh_size = r->size;
            break;
        }
        if (id == MIG_HOST_GET_CLOCK_SERVICE) {   // (host, clock_id) -> clock port
            int cid = m->size >= 36 ? *(const int32_t *)(m->data + 32) : 0;
            if (cid < 0 || cid > 1) { r = reply_simple(id, KERN_INVALID_ARGUMENT); break; }
            if (!clock_ports[cid]) { clock_ports[cid] = port_new(KO_CLOCK); clock_ports[cid]->clock_id = cid; }
            r = reply_port(id, (right){ clock_ports[cid], PORT_SEND });
            break;
        }
        if ((id == 216 || id == 219) && m->size >= 40) {   // host_statistics, host_statistics64(host, flavor, count) -> info[count]
            _Alignas(8) int32_t out[40] = { 0 };
            uint32_t cnt = 0, maxcnt = *(const uint32_t *)(m->data + 36);
            int kr = host_measure(id, *(const int32_t *)(m->data + 32), out, &cnt);
            r = reply_simple(id, kr);
            if (kr) break;
            if (cnt > maxcnt) cnt = maxcnt;
            r->data = realloc(r->data, 40 + cnt * 4);
            *(uint32_t *)(r->data + 36) = cnt;
            memcpy(r->data + 40, out, cnt * 4);
            r->size = 40 + cnt * 4;
            ((mach_msg_header_t *)r->data)->msgh_size = r->size;
            break;
        }
        if (id == 419 || id == 420) {  // host_processor_sets -> the names of the sets; host_processor_set_priv(name) -> it
            static port *pset;         // the one set there is; its name is it (who may use it is not checked here)
            if (!pset) pset = port_new(KO_PSET);
            if (id == 420) { r = reply_port(id, (right){ pset, PORT_SEND }); break; }
            r = reply_ports(id, 1);
            add_port(r, pset);
            break;
        }
        if (id == 205) { io_init(); r = reply_port(id, (right){ io_main_port, PORT_SEND }); break; }   // host_get_io_main
        if (id == 412) {               // host_get_special_port(host, node, which): HOST_PORT (1) is the host port; others none
            int which = m->size >= 40 ? *(const int32_t *)(m->data + 36) : 0;
            r = which == 1 ? reply_port(id, (right){ host_port, PORT_SEND }) : reply_port(id, (right){ NULL, 0 });
            break;
        }
        if (id == 413 || id == 217 || id == 225) { r = reply_simple(id, KERN_SUCCESS); break; }   // host_set_special_port,
                                       // host_request_notification, host_set_atm_diagnostic_flag: accepted
        if (id == 414) { r = reply_simple(id, KERN_SUCCESS); break; }   // host_set_exception_ports: accepted
        if (id == 415) { r = reply_no_exc_ports(id); break; }           // host_get_exception_ports: none set
        VLOG("pid %lu: MIG id %d to host port: not implemented\n", t->pid, id);
        r = reply_simple(id, MIG_BAD_ID);
        break;
    case KO_PSET:                      // processor_set_tasks, processor_set_tasks_with_flavor (control, read, ...: the same port)
        if (id == 4005 || id == 4010) { r = reply_tasks(id); break; }
        VLOG("pid %lu: MIG id %d to processor set: not implemented\n", t->pid, id);
        r = reply_simple(id, MIG_BAD_ID);
        break;
    case KO_EVENTLINK:
        if (id == 716201) {            // mach_eventlink_destroy
            port *o = kp->el_peer;
            port_kill(kp); if (o) port_kill(o);
            r = reply_simple(id, KERN_SUCCESS);
        } else if (id == 716202 || id == 716203) r = reply_simple(id, KERN_SUCCESS);   // (dis)associate a thread: any may wait here
        else r = reply_simple(id, MIG_BAD_ID);
        break;
    case KO_CLOCK:
        if (id == MIG_CLOCK_GET_TIME) {           // -> mach_timespec { u32 sec, i32 nsec }
            uint64_t ns;
            if (kp->clock_id == 0) {                // SYSTEM_CLOCK: time since boot
                LARGE_INTEGER q, f; QueryPerformanceCounter(&q); QueryPerformanceFrequency(&f);
                ns = (uint64_t)((double)q.QuadPart * 1e9 / (double)f.QuadPart);
            } else {                                // CALENDAR_CLOCK: wall time
                FILETIME ft; GetSystemTimePreciseAsFileTime(&ft);
                ns = ((((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ull) * 100;
            }
            r = reply_simple(id, KERN_SUCCESS);
            r->data = realloc(r->data, 44);
            *(uint32_t *)(r->data + 36) = (uint32_t)(ns / 1000000000ull);
            *(int32_t *)(r->data + 40) = (int32_t)(ns % 1000000000ull);
            r->size = 44;
            ((mach_msg_header_t *)r->data)->msgh_size = 44;
            break;
        }
        if (id == MIG_CLOCK_GET_ATTRIBUTES) {     // (flavor, count) -> attributes: resolution 1 ns
            r = reply_simple(id, KERN_SUCCESS);
            r->data = realloc(r->data, 44);
            *(uint32_t *)(r->data + 36) = 1;      // count
            *(int32_t *)(r->data + 40) = 1;       // value
            r->size = 44;
            ((mach_msg_header_t *)r->data)->msgh_size = 44;
            break;
        }
        r = reply_simple(id, MIG_BAD_ID);
        break;
    case KO_THREAD:                    // scheduling policy: Windows schedules
        if (id == 3612 && m->size >= 40) {   // thread_info(thread, flavor, count) -> thread_info_out[count]
            int32_t out[16] = { 0 };
            uint32_t cnt = 0, maxcnt = *(const uint32_t *)(m->data + 36);
            int kr = thread_measure(kp, *(const int32_t *)(m->data + 32), out, &cnt);
            r = reply_simple(id, kr);
            if (kr) break;
            if (cnt > maxcnt) cnt = maxcnt;
            r->data = realloc(r->data, 40 + cnt * 4);
            *(uint32_t *)(r->data + 36) = cnt;
            memcpy(r->data + 40, out, cnt * 4);
            r->size = 40 + cnt * 4;
            ((mach_msg_header_t *)r->data)->msgh_size = r->size;
            break;
        }
        if (id == 3617 && m->size >= 40) {   // thread_policy_set(thread, flavor, info[count]): real-time (2, THREAD_TIME_CONSTRAINT_POLICY) or
            uint32_t flavor = *(const uint32_t *)(m->data + 32), n = *(const uint32_t *)(m->data + 36);   // not any more (1, EXTENDED)
            int was = kp->rt[2] != 0;
            if (flavor == 2 && n >= 4 && m->size >= 56) { memcpy(kp->rt, m->data + 40, 16); if (!kp->rt[2]) kp->rt[2] = 1; }
            else if (flavor == 1) memset(kp->rt, 0, sizeof kp->rt);
            HANDLE h;
            if (was != (kp->rt[2] != 0) && kp->tid && (h = OpenThread(THREAD_SET_INFORMATION, FALSE, kp->tid))) {
                SetThreadPriority(h, was ? THREAD_PRIORITY_NORMAL : THREAD_PRIORITY_TIME_CRITICAL);
                CloseHandle(h);
            }
        }
        if (id == 3616 || id == 3617) { r = reply_simple(id, KERN_SUCCESS); break; }   // thread_policy, thread_policy_set
        if (id == 3618 && m->size >= 40) {   // thread_policy_get(thread, flavor, count, get_default) -> zeros, but for:
            // XNU says get_default for EXTENDED and PRECEDENCE only when the thread is real-time, and for TIME_CONSTRAINT when it
            // isn't. Core Audio tells a real-time thread by the first ("not allowed on the IO thread": it could play nothing).
            uint32_t flavor = *(const uint32_t *)(m->data + 32), info[16] = { 0 };
            int rt = kp->rt[2] != 0, dflt = m->size >= 44 && *(const uint32_t *)(m->data + 40);
            if (flavor == 1) { info[0] = !rt || dflt; dflt |= rt; }
            else if (flavor == 3) dflt |= rt;
            else if (flavor == 2) { if (rt && !dflt) memcpy(info, kp->rt, 16); else { info[1] = 50000; info[2] = 100000; info[3] = 1; dflt = 1; } }
            uint32_t cnt = *(const uint32_t *)(m->data + 36);
            if (cnt > 16) cnt = 16;
            r = reply_simple(id, KERN_SUCCESS);                     // NDR, RetCode, count, info[count], get_default
            r->data = realloc(r->data, 40 + cnt * 4 + 4);
            *(uint32_t *)(r->data + 36) = cnt;
            memcpy(r->data + 40, info, cnt * 4);
            *(uint32_t *)(r->data + 40 + cnt * 4) = (uint32_t)dflt;
            r->size = 44 + cnt * 4;
            ((mach_msg_header_t *)r->data)->msgh_size = r->size;
            break;
        }
        VLOG("pid %lu: MIG id %d to thread port: not implemented\n", t->pid, id);
        r = reply_simple(id, MIG_BAD_ID);
        break;
    case KO_TASKTOKEN:                 // task_identity_token_get_task_port(token, flavor) -> the task's port
        if (id == 3458 && kp->ko_task && !kp->ko_task->dead) r = reply_port(id, (right){ kp->ko_task->self, PORT_SEND });
        else {
            LOG("pid %lu: identity token of pid %lu (%s): no task port from it (request %d)\n", t->pid, kp->ko_task ? kp->ko_task->pid : 0, !kp->ko_task ? "none" : kp->ko_task->dead ? "ended" : "running", id);
            r = reply_simple(id, id == 3458 ? KERN_INVALID_ARGUMENT : MIG_BAD_ID);
        }
        break;
    case KO_IOMAIN: case KO_IOOBJECT: case KO_IOITER: case KO_IOCONNECT:
        r = iokit_server(t, kp, m);
        break;
    default:
        VLOG("pid %lu: MIG id %d to %s port: not implemented\n", t->pid, id, ko_name[kp->ko]);
        r = reply_simple(id, MIG_BAD_ID);
    }
    VLOG("pid %lu: kernel %s call id %d -> %s\n", t->pid, ko_name[kp->ko], id,
         r->nrights ? "port" : (*(int32_t *)(r->data + 32) ? "error" : "ok"));
    // deliver the reply through the request's reply right
    if (!m->reply.p || m->reply.p->dead) { kmsg_destroy(r); return; }
    r->local_type = m->reply.type;
    enqueue(m->reply.p, r);
    m->reply.p = NULL;
}

// ---- semaphores (L held) ---------------------------------------------------------------------
static port *sem_get(task *t, uint32_t name, int *kr) {
    entry *e = ent_get(t, name);
    if (!e || e->p->ko != KO_SEMAPHORE) { *kr = KERN_INVALID_ARGUMENT; return NULL; }
    if (e->p->dead) { *kr = KERN_TERMINATED; return NULL; }
    return e->p;
}
static int sem_wait(port *s, uint64_t us) {                // us: ~0 for ever
    uint64_t deadline = now_us() + us;
    s->sem_waiters++;
    while (s->sem_count <= 0 && !s->dead) {
        DWORD left = INFINITE;
        if (us != ~0ull) {
            uint64_t now = now_us();
            if (now >= deadline) break;
            left = (DWORD)((deadline - now + 999) / 1000);
        }
        l_sleep(&s->cv, left);
    }
    s->sem_waiters--;
    if (s->dead) return KERN_TERMINATED;
    if (s->sem_count <= 0) return KERN_OPERATION_TIMED_OUT;
    s->sem_count--;
    return KERN_SUCCESS;
}

// ---- advisory locks (OP_LOCK; L held) ----------------------------------------------------------------
// POSIX semantics: a lock conflicts with another owner's overlapping one when either is a write lock; setting a
// range first takes the owner's own locks off it (splitting them), so a lock is upgraded or downgraded in place.
typedef struct flk { uint64_t vol, idx, owner; int64_t start, end; int type; task *t; struct flk *next; } flk;
static flk *flocks;
static CONDITION_VARIABLE flock_cv = CONDITION_VARIABLE_INIT;
static flk *flock_conflict(uint64_t vol, uint64_t idx, uint64_t owner, int64_t start, int64_t end, int type) {
    for (flk *k = flocks; k; k = k->next)
        if (k->vol == vol && k->idx == idx && k->owner != owner && k->start < end && start < k->end && (k->type == 3 || type == 3))
            return k;
    return NULL;
}
static void flock_clear(uint64_t vol, uint64_t idx, uint64_t owner, int64_t start, int64_t end) {
    for (flk **pp = &flocks; *pp; ) {
        flk *k = *pp;
        if (k->vol != vol || k->idx != idx || k->owner != owner || k->end <= start || end <= k->start) { pp = &k->next; continue; }
        if (k->start < start && k->end > end) {          // the range is inside: two pieces remain
            flk *tail = malloc(sizeof *tail);
            *tail = *k; tail->start = end; k->end = start;
            tail->next = k->next; k->next = tail;
            pp = &tail->next;
        } else if (k->start < start) { k->end = start; pp = &k->next; }
        else if (k->end > end) { k->start = end; pp = &k->next; }
        else { *pp = k->next; free(k); }
    }
}
static int64_t lock_request(task *t, const uint64_t *a, xw_resp *r) {
    uint64_t vol = a[0], idx = a[1], owner = a[2];
    int64_t start = (int64_t)a[3], end = (int64_t)a[4];
    int type = (int)(a[5] & 0xff), what = (int)((a[5] >> 8) & 0xff);
    DWORD limit = (DWORD)(a[5] >> 16);
    if (what == 3) { flock_clear(vol, idx, owner, INT64_MIN, INT64_MAX); WakeAllConditionVariable(&flock_cv); return 0; }
    if (end <= start || (type != 1 && type != 2 && type != 3)) return 22;   // EINVAL
    if (what == 2) {
        flk *k = type == 2 ? NULL : flock_conflict(vol, idx, owner, start, end, type);
        r->o[0] = k ? (uint64_t)k->type : 2;
        if (k) { r->o[1] = (uint64_t)k->start; r->o[2] = (uint64_t)k->end; r->o[3] = k->t ? (k->t->mac_pid ? k->t->mac_pid : k->t->pid / 4) : 0; }
        return 0;
    }
    if (type != 2) {
        ULONGLONG deadline = GetTickCount64() + limit;
        while (flock_conflict(vol, idx, owner, start, end, type)) {
            if (what != 1) return 35;                     // EAGAIN
            if (t->dead) return 4;                        // EINTR
            DWORD left = 200;                             // look at t->dead now and then
            if (limit) {
                ULONGLONG now = GetTickCount64();
                if (now >= deadline) return 60;           // ETIMEDOUT
                if (deadline - now < left) left = (DWORD)(deadline - now);
            }
            l_sleep(&flock_cv, left);
        }
    }
    flock_clear(vol, idx, owner, start, end);
    if (type != 2) {
        flk *k = calloc(1, sizeof *k);
        k->vol = vol; k->idx = idx; k->owner = owner; k->start = start; k->end = end; k->type = type; k->t = t;
        k->next = flocks; flocks = k;
    }
    WakeAllConditionVariable(&flock_cv);
    return 0;
}

// ---- crash loops ---------------------------------------------------------------------------------
// A program that crashes again and again is held for the rest of the session (docs/on-demand-services-plan.md):
// launchd restarts a crashed job when it is asked for again, and some jobs crash here every time (NotificationCenter
// started over 2,600 times in an hour; each start costs a process). Held, its next exec fails with EBADARCH, as for a
// program with no x86_64 code: launchd then says the job "could not initialize" and stops starting it, and lookups
// of its services fail as for a missing one. XNUWIN_FULL_BOOT=1: none held.
#define SIG_EXIT_TAG 0x5EC00000u       // loader/signal.c: the exit code of a process killed by a signal (| sig)
#define HOLD_CRASHES 5                 // crashes...
#define HOLD_WINDOW_MS (10 * 60 * 1000)   // ...within 10 minutes
typedef struct { char path[512]; ULONGLONG at[HOLD_CRASHES]; int n, held; } crashrec;
static crashrec crashes[256];
static int ncrashes;
static void crash_note(const char *path, DWORD code) {   // under L
    uint32_t sig = code & 0xFF;
    if ((code & ~0xFFu) != SIG_EXIT_TAG || !path[0] || !ondemand_active()) return;
    // launchd starts every service through xpcproxy: when it crashes before its exec, the service is what is broken
    // (each one crashes there in its own way), and holding xpcproxy would stop every service from starting. On a new
    // root, five such crashes of different services in 40 s held it, and nothing started after that.
    { static const char xp[] = "/usr/libexec/xpcproxy"; size_t n = strlen(path), k = sizeof xp - 1;
      if (n >= k && !strcmp(path + n - k, xp)) return; }
    if (sig != 4 && sig != 5 && sig != 6 && sig != 7 && sig != 8 && sig != 10 && sig != 11 && sig != 12) return;
    crashrec *c = NULL;
    for (int i = 0; i < ncrashes && !c; i++) if (!strcmp(crashes[i].path, path)) c = &crashes[i];
    if (!c && ncrashes < 256) { c = &crashes[ncrashes++]; snprintf(c->path, sizeof c->path, "%s", path); }
    if (!c || c->held) return;
    ULONGLONG now = GetTickCount64();
    memmove(c->at + 1, c->at, (HOLD_CRASHES - 1) * sizeof *c->at);
    c->at[0] = now;
    if (c->n < HOLD_CRASHES) c->n++;
    if (c->n == HOLD_CRASHES && now - c->at[HOLD_CRASHES - 1] <= HOLD_WINDOW_MS) {
        c->held = 1;
        LOG("crash loop: %s crashed %d times in %llu s (signal %u): held for this session; its jobs no longer start\n",
            path, HOLD_CRASHES, (now - c->at[HOLD_CRASHES - 1]) / 1000, sig);
    }
}
static int program_held(const char *path) {   // under L
    for (int i = 0; i < ncrashes; i++) if (crashes[i].held && !strcmp(crashes[i].path, path)) return 1;
    return 0;
}

// ---- tasks ---------------------------------------------------------------------------------------
static void CALLBACK on_task_death(PVOID param, BOOLEAN timed_out) {
    (void)timed_out;
    task *t = param;
    l_lock();
    VLOG("pid %lu exited: destroying its IPC space\n", t->pid);
    if (t->proc) GetExitCodeProcess(t->proc, &t->exit_code);
    t->dead = 1;
    {   // an image that exec'd into a newer one (xpcproxy into the daemon) exits with the newer one's code: the
        // crash is the newer image's, already counted under its own program
        DWORD mp = t->mac_pid ? t->mac_pid : t->pid / 4;
        int newer = 0;
        for (task *o = tasks; o && !newer; o = o->next)
            newer = o != t && (o->mac_pid ? o->mac_pid : o->pid / 4) == mp && o->seq > t->seq;
        // (the newer image may be gone from the list already: execd, set when it said hello, says so too. Without
        // it, sandboxed services crashing at start were counted against /usr/libexec/xpcproxy, which was held, and
        // then no launchd service started at all: Safari's SandboxBroker, its History agent)
        if (!newer && !t->execd) crash_note(t->path, t->exit_code);
    }
    WakeAllConditionVariable(&proc_cv(t->mac_pid ? t->mac_pid : t->pid / 4));
    WakeAllConditionVariable(&t->pn_cv);
    for (flk **pp = &flocks; *pp; ) {        // its advisory locks go with it
        if ((*pp)->t == t) { flk *k = *pp; *pp = k->next; free(k); } else pp = &(*pp)->next;
    }
    WakeAllConditionVariable(&flock_cv);
    for (uint32_t i = 1; i < t->cap; i++) {   // replies it still owed: their ports hear none will come
        entry *e = &t->ents[i];
        for (uint32_t k = 0; e->p && k < e->sendonce; k++) send_once_notify(e->p);
        e->sendonce = 0;
    }
    for (uint32_t i = 1; i < t->cap; i++) {
        entry *e = &t->ents[i];
        if (e->p && e->recv) port_kill(e->p);
        if (e->p && e->send) sr_sub(e->p, (int)e->send);   // its send rights go with it (other holders may be told)
        e->p = NULL; e->name = 0;
    }
    free(t->ents); t->ents = NULL; t->cap = 0;
    free(t->hx); t->hx = NULL; t->hcap = t->hfill = 0;
    port_kill(t->self);
    ios_task_gone(t);
    if (t->mac_pid == 1 && bootstrap_port != lite_bootstrap) {   // launchd gone: launchd-lite again
        int other = 0;
        for (task *o = tasks; o; o = o->next) other |= !o->dead && o->mac_pid == 1;
        if (!other) {
            bootstrap_port = lite_bootstrap;
            ld_n = 0;
            for (int i = 0; i < 3; i++) default_registered[i] = NULL;
            LOG("launchd exited: xnuwin-server is the bootstrap server again\n");
        }
    }
    l_unlock();
}

// The launchd ports seen as a spawned daemon's bootstrap port, newest last. launchd gives some jobs a port of
// their own and destroys it when the job exits: a task started from Windows then gets a newer one still alive.
// (It got whichever was seen last; once that job was gone its lookups found nothing, as OpenCL's of cvmsServ.)
// Each with the number of spawns it was handed to: other domains' ports (softwareupdated's user/200, a user's GUI
// domain) are handed out too, to far fewer jobs than the system domain's.
static int ld_counts[32];
static int launchd_receives(port *p);
static int ld_count(port *p) { for (int i = 0; i < ld_n; i++) if (ld_ports[i] == p) return ld_counts[i]; return 0; }
static int ld_seen(port *p) {          // returns its count
    int c = 0;
    for (int i = 0; i < ld_n; i++)
        if (ld_ports[i] == p) {
            c = ld_counts[i];
            memmove(ld_ports + i, ld_ports + i + 1, (size_t)(ld_n - i - 1) * sizeof *ld_ports);
            memmove(ld_counts + i, ld_counts + i + 1, (size_t)(ld_n - i - 1) * sizeof *ld_counts);
            ld_n--;
            break;
        }
    if (ld_n == 32) { memmove(ld_ports, ld_ports + 1, 31 * sizeof *ld_ports); memmove(ld_counts, ld_counts + 1, 31 * sizeof *ld_counts); ld_n--; }
    ld_ports[ld_n] = p; ld_counts[ld_n++] = c + 1;
    return c + 1;
}
static port *live_bootstrap(void) {
    if (bootstrap_port == lite_bootstrap || (!bootstrap_port->dead && launchd_receives(bootstrap_port))) return bootstrap_port;
    int best = -1;                     // the live one handed out most
    for (int i = ld_n - 1; i >= 0; i--)
        if (!ld_ports[i]->dead && launchd_receives(ld_ports[i]) && (best < 0 || ld_counts[i] > ld_counts[best])) best = i;
    if (best >= 0) {
        LOG("bootstrap: the launchd port in use is gone, the most used live one instead\n");
        return bootstrap_port = ld_ports[best];
    }
    return bootstrap_port;
}

// Audit sessions, as XNU keeps them: an id, the audit user it was made for, and its port (audit_session_self).
// Everything starts in 100000, the console session of a Mac (LaunchServices aborts on id 0); a process makes a
// new one with setaudit_addr(AU_ASSIGN_ASID) (loginwindow does, for a login) and its children inherit it.
struct asess { uint32_t asid, auid; port *p; };
static struct asess asess_tab[256];
static int nasess;
static uint32_t last_asid = 100000;
static struct asess *audit_session(uint32_t asid, uint32_t auid, int create) {
    for (int i = 0; i < nasess; i++) if (asess_tab[i].asid == asid) return &asess_tab[i];
    if (!create || nasess >= 256) return NULL;
    struct asess *s = &asess_tab[nasess++];
    s->asid = asid; s->auid = auid;
    s->p = port_new(KO_SESSION); s->p->sess_asid = asid;
    return s;
}

static task *task_for_pid(DWORD pid) {
    for (task *t = tasks; t; t = t->next) if (t->pid == pid && !t->dead) return t;
    task *t = calloc(1, sizeof *t);
    t->pid = pid;
    t->uid = 501;
    t->asid = 100000;
    t->self = port_new(KO_TASK);
    t->self->ko_task = t;
    t->special[TASK_KERNEL_PORT] = t->self;
    t->special[TASK_HOST_PORT] = host_port;
    t->special[TASK_BOOTSTRAP_PORT] = live_bootstrap();
    if (getenv("XNUWIN_BOOTTRACE")) LOG("new task pid %lu: bootstrap %p (%s)\n", pid, (void *)t->special[TASK_BOOTSTRAP_PORT],
                                        t->special[TASK_BOOTSTRAP_PORT] == lite_bootstrap ? "launchd-lite" : "launchd");
    for (int i = 0; i < 3; i++) t->registered[i] = default_registered[i];
    // memory entries: sections both ways; mach_vm_map into another task: a view mapped there (VM_OPERATION)
    t->proc = OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE | PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!t->proc) t->proc = OpenProcess(SYNCHRONIZE | PROCESS_DUP_HANDLE, FALSE, pid);
    if (t->proc) RegisterWaitForSingleObject(&t->wait, t->proc, on_task_death, t, INFINITE, WT_EXECUTEONLYONCE);
    t->start = ft_now();
    t->seq = ++task_seq;
    t->next = tasks; tasks = t;
    VLOG("new task for pid %lu\n", pid);
    return t;
}

// The live task with this macOS pid; after an execve (one pid, two processes) the newer, the new image
static task *task_by_mac_pid(DWORD mac_pid) {
    for (task *t = tasks; t; t = t->next) if (!t->dead && (t->mac_pid ? t->mac_pid : t->pid / 4) == mac_pid) return t;
    return NULL;
}
static int launchd_receives(port *p) {     // launchd (pid 1) holds p's receive right
    task *l = task_by_mac_pid(1);
    if (!l || l->mac_pid != 1) return 0;
    entry *e = ent_find(l, p);
    return e && e->recv;
}

// ---- connections ------------------------------------------------------------------------------------
typedef struct { HANDLE pipe; task *t; uint32_t thread_name; port *thread_port; DWORD pid; int urgent; } conn;

static uint8_t *read_msg(HANDLE h, uint32_t *len) {
    uint32_t cap = 4096, n = 0;
    uint8_t *buf = malloc(cap);
    for (;;) {
        DWORD got = 0;
        if (ReadFile(h, buf + n, cap - n, &got, NULL)) { n += got; break; }
        if (GetLastError() != ERROR_MORE_DATA) { free(buf); return NULL; }
        n += got;
        cap *= 2; buf = realloc(buf, cap);
    }
    *len = n;
    return buf;
}

static int write_resp(HANDLE h, xw_resp *r, const void *payload, uint32_t len) {
    r->len = len;
    uint8_t *buf = malloc(sizeof *r + len);
    memcpy(buf, r, sizeof *r);
    if (len) memcpy(buf + sizeof *r, payload, len);
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, buf, sizeof *r + len, &wrote, NULL);
    free(buf);
    return ok && wrote == sizeof *r + len;
}

// XNUWIN_SERVER_STATS=<file> (Windows path; the server has no console): every 5 s, the busiest requests of the last 5 s, by client, operation and (for a Mach
// message sent) message id, with the time spent serving them. For finding who keeps the server busy.
typedef struct { DWORD pid; uint32_t op; int32_t msgid; uint32_t n; uint64_t ticks; char prog[40]; } statent;
static statent stats_tab[4096];
static SRWLOCK stats_lock = SRWLOCK_INIT;
static void stats_note(DWORD pid, const char *path, uint32_t op, int32_t msgid, uint64_t ticks) {
    uint32_t h = (pid * 2654435761u) ^ (op * 40503u) ^ (uint32_t)msgid * 2246822519u;
    AcquireSRWLockExclusive(&stats_lock);
    for (uint32_t i = 0; i < 64; i++) {
        statent *e = &stats_tab[(h + i) % 4096];
        if (e->n && (e->pid != pid || e->op != op || e->msgid != msgid)) continue;
        if (!e->n) {
            e->pid = pid; e->op = op; e->msgid = msgid;
            const char *s = path ? strrchr(path, '/') : NULL;
            snprintf(e->prog, sizeof e->prog, "%s", s ? s + 1 : path ? path : "");
        }
        e->n++; e->ticks += ticks;
        break;
    }
    ReleaseSRWLockExclusive(&stats_lock);
}
static int stats_cmp(const void *a, const void *b) {
    const statent *x = a, *y = b;
    return x->ticks < y->ticks ? 1 : x->ticks > y->ticks ? -1 : 0;
}
static DWORD WINAPI stats_main(LPVOID p) {
    (void)p;
    static statent snap[4096];
    LARGE_INTEGER f; QueryPerformanceFrequency(&f);
    for (;;) {
        Sleep(5000);
        AcquireSRWLockExclusive(&stats_lock);
        memcpy(snap, stats_tab, sizeof snap); memset(stats_tab, 0, sizeof stats_tab);
        ReleaseSRWLockExclusive(&stats_lock);
        uint64_t total = 0, tt = 0;
        for (int i = 0; i < 4096; i++) { total += snap[i].n; tt += snap[i].ticks; }
        qsort(snap, 4096, sizeof *snap, stats_cmp);
        fprintf(stats_f, "stats: %llu requests in 5 s, %.0f ms serving them\n", (unsigned long long)total, tt * 1000.0 / f.QuadPart);
        for (int i = 0; i < 15 && snap[i].n; i++)
            fprintf(stats_f, "  %7u x  %8.1f ms  pid %lu %-24s op %u%s%.0d\n", snap[i].n, snap[i].ticks * 1000.0 / f.QuadPart,
                snap[i].pid, snap[i].prog, snap[i].op, snap[i].msgid ? " msg " : "", snap[i].msgid);
        l_lock();       // and the biggest port tables: a leak shows here
        int ntasks = 0; task *big[5] = { 0 }; uint32_t used[5] = { 0 };
        for (task *t = tasks; t; t = t->next) {
            if (t->dead) continue;
            uint32_t n = 0; ntasks++;
            for (uint32_t i = 1; i < t->cap; i++) n += t->ents[i].p != NULL;
            for (int k = 0; k < 5; k++) if (n > used[k]) {
                memmove(used + k + 1, used + k, (size_t)(4 - k) * sizeof *used); memmove(big + k + 1, big + k, (size_t)(4 - k) * sizeof *big);
                used[k] = n; big[k] = t; break;
            }
        }
        fprintf(stats_f, "  %d live tasks, %llu ports made; most rights:", ntasks, (unsigned long long)nports);
        for (int k = 0; k < 5 && big[k]; k++) fprintf(stats_f, " %u pid %lu %s;", used[k], big[k]->pid, strrchr(big[k]->path, '/') ? strrchr(big[k]->path, '/') + 1 : big[k]->path);
        l_unlock();
        fprintf(stats_f, "\n");
        fflush(stats_f);
    }
}

static DWORD WINAPI conn_main(LPVOID param) {
    conn *c = param;
    ULONG pid = 0;
    GetNamedPipeClientProcessId(c->pipe, &pid);   // the real pid, not a claimed one
    c->pid = pid;
    for (;;) {
        uint32_t len;
        uint8_t *buf = read_msg(c->pipe, &len);
        if (!buf) break;
        if (len < sizeof(xw_req)) { free(buf); break; }
        xw_req *q = (xw_req *)buf;
        uint8_t *payload = buf + sizeof *q;
        uint32_t plen = len - sizeof *q;
        xw_resp r = { 0 };
        uint8_t *out = NULL; uint32_t outlen = 0;
        LARGE_INTEGER t0 = { 0 };
        if (stats_on) QueryPerformanceCounter(&t0);

        if (q->op >= OP_MOUNT) {            // file systems: outside the big lock (see vfs.c)
            vfs_request(pid, q, payload, plen, &r, &out, &outlen);
            if (stats_on) { LARGE_INTEGER t1; QueryPerformanceCounter(&t1); stats_note(pid, NULL, q->op, 0, (uint64_t)(t1.QuadPart - t0.QuadPart)); }
            free(buf);
            int ok = write_resp(c->pipe, &r, out, outlen);
            free(out);
            if (!ok) break;
            continue;
        }

        int rt = c->thread_port && c->thread_port->rt[2];  // a real-time thread's requests are answered as urgently
        if (rt != c->urgent) { c->urgent = rt; SetThreadPriority(GetCurrentThread(), rt ? THREAD_PRIORITY_TIME_CRITICAL : THREAD_PRIORITY_NORMAL); }
        if (q->op == OP_MSG) picture_first(payload, plen);
        l_op = q->op; l_pid = pid;
        l_msg = q->op == OP_MSG && plen >= sizeof(mach_msg_header_t) ? ((mach_msg_header_t *)payload)->msgh_id : 0;
        l_lock();
        task *t = c->t;
        if (q->op != OP_HELLO && (!t || t->dead)) r.ret = KERN_TERMINATED;
        else switch (cur_op = q->op, cur_pid = t ? t->pid : 0, q->op) {
        case OP_HELLO: {
            t = c->t = task_for_pid(pid);
            if (q->a[1] && t->mac_pid != (DWORD)q->a[1]) {          // args: thread port, macOS pid (0: the Windows pid)
                // launchd, and the daemons it starts, are in the default audit session (AU_DEFAUDITSID, 0), as in
                // XNU; 100000 is the console's, the login's. launchd ties a session to the first domain it makes
                // for it: with its daemons in the console's, a daemon's (user/242, nsurlsessiond) could take it
                // before the login's GUI domain
                if (q->a[1] == 1 && t->mac_pid != 1) { t->asid = 0; t->auid_set = 0; }
                // an execve's new image (a new Windows process, the old one waiting with the same macOS pid): the
                // task's ports stay, as XNU keeps the task across exec. Not when its posix_spawn set them.
                task *old = q->a[1] != 1 ? task_by_mac_pid((DWORD)q->a[1]) : NULL;
                // the old image exec'd: its exit code will be this one's, and a crash this one's (crash loops)
                if (old && old != t) old->execd = 1;
                if (old && old != t) t->sid = old->sid;
                if (old && old != t && !t->inherited) {
                    t->special[TASK_BOOTSTRAP_PORT] = old->special[TASK_BOOTSTRAP_PORT];
                    for (int i = 0; i < 3; i++) t->registered[i] = old->registered[i];
                }
                WakeAllConditionVariable(&proc_cv(t->mac_pid ? t->mac_pid : t->pid / 4));   // who watched it by its first number
                t->mac_pid = (DWORD)q->a[1];
                WakeAllConditionVariable(&proc_cv(t->mac_pid));                  // an execve's new image: NOTE_EXEC
            }
            if (q->a[2] >> 32) t->uid = (uint32_t)q->a[2];         // and 1 << 32 | uid
            r.o[0] = insert_right(t, (right){ t->self, PORT_SEND });
            r.o[1] = insert_right(t, (right){ host_port, PORT_SEND });
            entry *te = q->a[0] ? ent_get(t, (uint32_t)q->a[0]) : NULL;
            if (te && te->p->ko == KO_THREAD) { r.o[2] = te->name; c->thread_port = te->p; }
            else { c->thread_port = port_new(KO_THREAD); r.o[2] = insert_right(t, (right){ c->thread_port, PORT_SEND }); }
            c->thread_name = (uint32_t)r.o[2];
            if (q->a[3]) {             // a macOS thread (a[3]: its Windows id), not a helper's connection: task_threads
                port *tp = c->thread_port;
                tp->tid = (DWORD)q->a[3]; tp->ko_task = t;
                if (t->nthreads == t->capthreads) t->threads = realloc(t->threads, sizeof *t->threads * (size_t)(t->capthreads = t->capthreads ? 2 * t->capthreads : 8));
                t->threads[t->nthreads++] = tp;
            }
            VLOG("pid %lu: thread connected (task 0x%llx, thread 0x%llx)\n", pid, r.o[0], r.o[2]);
            break;
        }
        case OP_PROC_DIRTY: {          // dirty tracking, kept here so that launchd sees a job's (it decides idle exits by it)
            task *d = q->a[1] ? task_by_mac_pid((DWORD)q->a[1]) : t;
            if (!d) { r.ret = 3; break; }                                  // ESRCH
            if (q->a[1] && d != t && q->a[0] != 3) { r.ret = 1; break; }   // EPERM: only its own, but anyone reads
            switch (q->a[0]) {
            case 1: d->dirty_track = (uint32_t)q->a[2]; break;             // TRACK(flags)
            case 2: d->dirty = q->a[2] != 0; break;                        // SET(dirty)
            case 3: r.o[0] = d->dirty_track ? 1 | ((d->dirty_track & 2) ? 2 : 0) | (d->dirty ? 4 : 0) : 0; break;   // GET
            case 4: d->dirty_track &= ~(uint32_t)q->a[2]; break;           // CLEAR(flags)
            default: r.ret = 22;
            }
            break;
        }
        case OP_AUDIT: {
            if (q->a[0] == 0) {        // setaudit_addr / setauid: this task's audit user and session (-1: a new one)
                t->auid = (uint32_t)q->a[1]; t->auid_set = 1;
                uint32_t asid = (uint32_t)q->a[2];
                if (asid == 0xffffffffu) asid = ++last_asid;                  // AU_ASSIGN_ASID
                else if (asid && asid > last_asid && asid < 0x7fffffff) last_asid = asid;
                if (audittrace) LOG("audit: pid %lu (mac %lu) sets auid %d asid %d -> %u\n", t->pid, t->mac_pid, (int)t->auid, (int)(uint32_t)q->a[2], asid ? asid : t->asid);
                if (asid) t->asid = asid;
                struct asess *s = audit_session(t->asid, t->auid, 1);
                if (s) s->auid = t->auid;                  // a login names its session's user (setaudit_addr)
                r.o[0] = t->asid;
            } else if (q->a[0] == 1) { // audit_session_self / audit_session_port(asid)
                uint32_t asid = q->a[1] ? (uint32_t)q->a[1] : t->asid;
                struct asess *s = audit_session(asid, t->auid_set ? t->auid : t->uid, asid == t->asid);
                if (!s) { r.ret = KERN_INVALID_ARGUMENT; break; }
                r.o[0] = insert_right(t, (right){ s->p, PORT_SEND });
            } else if (q->a[0] == 2) { // audit_session_join(port): its session, and the audit user that made it
                entry *e = ent_get(t, (uint32_t)q->a[1]);
                if (!e || e->p->ko != KO_SESSION) { r.ret = KERN_INVALID_ARGUMENT; break; }
                struct asess *s = audit_session(e->p->sess_asid, 0, 0);
                t->asid = e->p->sess_asid;
                if (audittrace) LOG("audit: pid %lu (mac %lu) joins asid %u\n", t->pid, t->mac_pid, t->asid);
                if (s) { t->auid = s->auid; t->auid_set = 1; }
                r.o[0] = t->asid; r.o[1] = t->auid_set ? t->auid : t->uid;
            } else if (q->a[0] == 4) { // a session by id (auditon A_GETSINFO_ADDR) -> o[1] its audit user
                struct asess *s = audit_session((uint32_t)q->a[1], 0, 0);
                if (!s && q->a[1] != 100000 && q->a[1] != 0) { r.ret = KERN_INVALID_ARGUMENT; break; }
                r.o[0] = q->a[1]; r.o[1] = s ? s->auid : 0xffffffffu;
            } else if (q->a[0] == 3) { // this task's, as its parent or launchd set it up (a process at its start)
                r.o[0] = t->asid; r.o[1] = t->auid; r.o[2] = (uint64_t)t->auid_set;
            } else if (q->a[0] == 5) { // the default session (a forked child of a process in it, at its start)
                t->asid = 0; t->auid_set = 0;
                r.o[0] = 0;
            } else if (q->a[0] == 6) { // a program started from Windows: its user's login, if there is one
                int k = 0;
                while (k < nlogins && (logins[k].uid != t->uid || !logins[k].p || logins[k].p->dead || !launchd_receives(logins[k].p))) k++;
                if (k == nlogins) {    // no login yet: launchd's session (0), as a daemon, not the console's
                    // launchd ties an audit session to the first domain it makes for it. A user's process in the
                    // console session (100000) talking to launchd before the login took it for a background
                    // domain (user/<uid>, "Background"), and the login's GUI domain then failed: 125, "Domain does
                    // not support specified action" (the session stand-in, now and then: whoever came first)
                    t->asid = 0; t->auid_set = 0;
                    r.o[0] = 0; r.o[1] = 0xffffffffu;
                    break;
                }
                t->special[TASK_BOOTSTRAP_PORT] = logins[k].p;
                t->asid = logins[k].asid; t->auid = logins[k].uid; t->auid_set = 1;
                r.o[0] = t->asid; r.o[1] = t->auid;
                VLOG("pid %lu, started from Windows, joins uid %u's login (audit session %u)\n", t->pid, t->uid, t->asid);
            } else r.ret = KERN_INVALID_ARGUMENT;
            break;
        }
        case OP_SELF_PORT: {           // task/host/thread_self_trap: a new send-right reference each time
            port *sp = q->a[0] == 4 ? audit_session(t->asid, t->auid_set ? t->auid : t->uid, 1)->p : NULL;   // audit_session_self
            port *p = q->a[0] == 1 ? t->self : q->a[0] == 2 ? host_port : q->a[0] == 4 ? sp : c->thread_port;
            if (!p) { r.ret = KERN_INVALID_ARGUMENT; break; }
            r.o[0] = insert_right(t, (right){ p, PORT_SEND });
            break;
        }
        case OP_PORT_ALLOCATE: {
            if (q->a[0] != MACH_PORT_RIGHT_RECEIVE && q->a[0] != MACH_PORT_RIGHT_PORT_SET) { r.ret = KERN_INVALID_VALUE; break; }
            port *p = port_new(KO_NONE);
            p->is_set = q->a[0] == MACH_PORT_RIGHT_PORT_SET;   // a set's right is kept as its receive right
            r.o[0] = insert_right(t, (right){ p, PORT_RECEIVE });
            break;
        }
        case OP_PROC_UID:              // the task changed its uid (setuid): audit tokens and security tokens follow
            t->uid = (uint32_t)q->a[0];
            t->ruid_diff = q->a[1] != 0; t->ruid = q->a[1] ? (uint32_t)(q->a[1] - 1) : t->uid;   // a[1]: its real uid + 1 when it differs
            break;
        case OP_PROGRAM_HELD: {
            char p[512];
            snprintf(p, sizeof p, "%.*s", (int)plen, (const char *)payload);
            r.ret = program_held(p);
            break;
        }
        case OP_PROC_SET: {
            t->ppid = (DWORD)q->a[0]; t->pgid = (DWORD)q->a[1]; t->tdev = (uint32_t)q->a[2];
            task *par = task_by_mac_pid(t->ppid);
            if (par == t) par = NULL;
            uint32_t pl = (uint32_t)strnlen((const char *)payload, plen);
            const uint8_t *args = payload + pl + 1;
            uint32_t argslen = plen > pl + 1 ? plen - pl - 1 : 0;
            if (plen) snprintf(t->path, sizeof t->path, "%.*s", (int)pl, (const char *)payload);
            else if (par) {            // a fork child: the parent's bootstrap and registered ports, as XNU's fork
                t->special[TASK_BOOTSTRAP_PORT] = par->special[TASK_BOOTSTRAP_PORT];
                for (int i = 0; i < 3; i++) t->registered[i] = par->registered[i];
                args = par->args; argslen = par->argslen;
            }
            proc_name(t, par);
            free(t->args); t->args = NULL; t->argslen = 0;
            if (argslen && (t->args = malloc(argslen))) memcpy(t->args, args, t->argslen = argslen);
            // the parent's session, unless posix_spawn made one or execve kept one; none known (started from Windows): its own
            if (!t->sid) t->sid = par && par->sid ? par->sid : MACPID(t);
            break;
        }
        case OP_PROC_GROUP:
            if (q->a[0] == 1) t->pgid = (DWORD)q->a[1];
            else if (q->a[0] == 2) { t->pgid = t->sid = MACPID(t); t->tdev = 0; }
            else if (q->a[0] == 3) t->tdev = (uint32_t)q->a[1];
            else r.ret = KERN_INVALID_ARGUMENT;
            break;
        case OP_PROC_LIST:
            out = proc_list((DWORD)q->a[0], &outlen);
            break;
        case OP_FIFO_OPEN: r.ret = fifo_open(t, q->a[0], q->a[1], (int)q->a[2], q->a[3] != 0, r.o); break;
        case OP_FIFO_PEER: r.ret = fifo_peer(q->a[0], q->a[1] != 0, q->a[2]); break;
        case OP_FIFO_WRITE: {
            fifo *f = fifo_by_id(q->a[0]);
            DWORD put = 0;
            if (!f || !WriteFile(f->end[1], payload, q->len, &put, NULL)) r.ret = 5;   // EIO
            r.o[0] = put;
            break;
        }
        case OP_SHM_KEEP: {
            static struct { char *name; HANDLE h; } *kept; static int nkept;
            if (!plen || payload[plen - 1]) { r.ret = KERN_INVALID_ARGUMENT; break; }
            int k = 0, slot = -1;
            for (; k < nkept && !(kept[k].name && !strcmp(kept[k].name, (const char *)payload)); k++) if (!kept[k].name) slot = k;
            if (k < nkept) { CloseHandle(kept[k].h); free(kept[k].name); kept[k].name = NULL; slot = k; }
            HANDLE h = q->a[0] ? OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, (const char *)payload) : NULL;
            if (!h) break;
            if (slot < 0) { kept = realloc(kept, (size_t)(nkept + 64) * sizeof *kept); memset(kept + nkept, 0, 64 * sizeof *kept); slot = nkept; nkept += 64; }
            kept[slot].h = h; kept[slot].name = _strdup((const char *)payload);
            break;
        }
        case OP_WORKINTERVAL: {
            if (!q->a[0]) {
                port *p = port_new(KO_WORKINTERVAL);
                p->el_count = q->a[1];                     // its flags
                r.o[0] = insert_right(t, (right){ p, PORT_SEND });
                break;
            }
            entry *e = ent_get(t, (uint32_t)q->a[1]);
            if (e && e->p && e->p->ko == KO_WORKINTERVAL) r.o[0] = e->p->el_count; else r.ret = KERN_INVALID_ARGUMENT;
            break;
        }
        case OP_OSVARIANT: {
            static uint64_t osvariant;
            if (q->a[0] && !osvariant) { osvariant = q->a[1]; LOG("osvariant_status 0x%llx\n", (unsigned long long)osvariant); }
            r.o[0] = osvariant;
            break;
        }
        case OP_LOADAVG:
            for (int k = 0; k < 3; k++) r.o[k] = (uint64_t)(loadavg[k] * 2048);
            break;
        case OP_PROC_ARGS: {
            task *p = task_by_mac_pid((DWORD)q->a[0]);
            if (!p) { r.ret = 3; break; }  // ESRCH
            if (p->argslen && (out = malloc(p->argslen))) memcpy(out, p->args, outlen = p->argslen);
            break;
        }
        case OP_TASK_FOR_PID: {        // no entitlement checks: every process here is the user's own
            task *p = task_by_mac_pid((DWORD)q->a[0]);
            if (!p) { r.ret = 5; break; }
            r.o[0] = insert_right(t, (right){ p->self, PORT_SEND });
            break;
        }
        case OP_PID_FOR_TASK: {
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            if (!e || !e->p || e->p->ko != KO_TASK || !e->p->ko_task) { r.ret = KERN_INVALID_ARGUMENT; break; }
            task *p = e->p->ko_task;
            r.o[0] = p->mac_pid ? p->mac_pid : p->pid / 4;
            break;
        }
        case OP_PROC_WATCH: {
            DWORD mp = (DWORD)q->a[0];
            uint32_t seen = (uint32_t)q->a[1];
            ULONGLONG deadline = GetTickCount64() + q->a[2];
            for (;;) {
                task *cur = task_by_mac_pid(mp);         // the newest live image
                if (cur && cur->seq != seen && (!seen || cur->seq > seen)) { r.ret = 1 | (int64_t)cur->seq << 8; break; }
                if (!cur) {                              // gone: the status of its last image
                    task *last = NULL;
                    for (task *o = tasks; o; o = o->next)
                        if ((o->mac_pid ? o->mac_pid : o->pid / 4) == mp && (!last || o->seq > last->seq)) last = o;
                    if (!last) { r.ret = 3; break; }
                    r.ret = 2 | (int64_t)((last->exit_code & 0xff) << 8) << 8;   // wait status: WEXITSTATUS << 8
                    break;
                }
                ULONGLONG now = GetTickCount64();
                if (now >= deadline) { r.ret = 0; break; }
                l_sleep(&proc_cv(mp), (DWORD)(deadline - now));
            }
            break;
        }
        case OP_PROC_INFO: {           // a[0] macOS pid -> o[0] ppid, o[1] uid, o[2] pgid, o[3] start; payload the path
            task *p = task_by_mac_pid((DWORD)q->a[0]);
            if (!p) { r.ret = 3; break; }  // ESRCH
            const char *path = p->path;
            for (task *a = p; !path[0] && a; ) {   // a fork child: its parent's program
                a = task_by_mac_pid(a->ppid);
                if (a && a != p) path = a->path; else break;
            }
            r.o[0] = parent_of(p); r.o[1] = p->uid; r.o[2] = p->pgid ? p->pgid : (p->mac_pid ? p->mac_pid : p->pid / 4); r.o[3] = p->start;
            outlen = (uint32_t)strlen(path);
            out = malloc(outlen + 1); memcpy(out, path, outlen + 1);
            break;
        }
        case OP_TIMER: {
            if (q->a[0] == 0) { port *p = port_new(KO_NONE); r.o[0] = insert_right(t, (right){ p, PORT_RECEIVE }); break; }
            entry *e = ent_get(t, (uint32_t)q->a[1]);
            if (!e || !e->recv) { r.ret = KERN_INVALID_ARGUMENT; break; }
            if (q->a[0] == 1) { timer_cancel(e->p); e->recv = 0; port_kill(e->p); ent_maybe_free(t, e); }
            else if (q->a[0] == 2) timer_arm(e->p, q->a[2]);
            else r.o[0] = timer_cancel(e->p);
            break;
        }
        case OP_PORT_MEMBER: {         // a[0] 0 insert / 1 extract / 2 move, a[1] member, a[2] set (move: 0 = none)
            entry *m = ent_get(t, (uint32_t)q->a[1]), *s = q->a[2] ? ent_get(t, (uint32_t)q->a[2]) : NULL;
            if (!m || (q->a[2] && !s)) { r.ret = KERN_INVALID_NAME; break; }
            if (!m->recv || m->p->is_set || (s && (!s->recv || !s->p->is_set))) { r.ret = KERN_INVALID_RIGHT; break; }
            if (q->a[0] == 0) {        // insert: a port can be in several sets, as in XNU
                r.ret = pset_add(m->p, s->p);
                if (!r.ret && m->p->head) { WakeAllConditionVariable(&s->p->cv); if (s->p->pn) pn_fire(s->p, 0); }
            } else if (q->a[0] == 1) { // extract
                r.ret = pset_del(m->p, s->p);
            } else {                   // move: out of every set, then into s (or none)
                pset_del(m->p, NULL);
                if (s) { pset_add(m->p, s->p); if (m->p->head) { WakeAllConditionVariable(&s->p->cv); if (s->p->pn) pn_fire(s->p, 0); } }
            }
            break;
        }
        case OP_REPLY_PORT:
            r.o[0] = insert_right(t, (right){ port_new(KO_NONE), PORT_RECEIVE });
            break;
        case OP_THREAD_PORT_NEW:
            r.o[0] = insert_right(t, (right){ port_new(KO_THREAD), PORT_SEND });
            break;
        case OP_PORT_DEALLOCATE: {
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            if (!e) r.ret = KERN_INVALID_NAME;
            else if (e->send) { e->send--; sr_sub(e->p, 1); }
            else if (e->sendonce) { e->sendonce--; send_once_notify(e->p); }
            else r.ret = KERN_INVALID_RIGHT;
            if (e) ent_maybe_free(t, e);
            break;
        }
        case OP_PORT_REQUEST_NOTIFY: {  // port-destroyed (0x45) or dead-name (0x48); see port_kill
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            uint32_t msgid = (uint32_t)q->a[1], nname = (uint32_t)q->a[3], poly = (uint32_t)q->a[4];
            if (!e) { r.ret = KERN_INVALID_NAME; break; }
            port *notify = NULL;
            if (nname) {
                entry *ne = ent_get(t, nname);
                if (!ne) { r.ret = KERN_INVALID_NAME; break; }
                if (poly == 21 && ne->recv) notify = ne->p;                               // MAKE_SEND_ONCE
                else if (poly == 18 && ne->sendonce) { ne->sendonce--; notify = ne->p; ent_maybe_free(t, ne); }   // MOVE_SEND_ONCE
                else { r.ret = 17; break; }                                             // KERN_INVALID_RIGHT
            }
            if (msgid == MACH_NOTIFY_PORT_DESTROYED) {
                if (!e->recv) { r.ret = 17; break; }
                e->p->pd_notify = notify;
            } else if (msgid == MACH_NOTIFY_NO_SENDERS) {                               // a[2]: the make-send count to wait for
                if (!e->recv || e->p->is_set) { r.ret = 17; break; }
                port *old = e->p->ns_notify;
                e->p->ns_notify = notify; e->p->ns_sync = (uint32_t)q->a[2];
                if (old && old != notify) send_once_notify(old);                        // the previous request's right, released
                ns_check(e->p);                                                         // no senders already: at once
            } else {                                                                    // dead-name
                port *p = e->p;
                for (dnreq **pp = &p->dn; *pp; ) {                                      // a new request replaces this name's
                    if ((*pp)->t == t && (*pp)->name == e->name) { dnreq *d = *pp; *pp = d->next; free(d); }
                    else pp = &(*pp)->next;
                }
                if (notify && p->dead) { e->send++; dead_name_notify(notify, e->name); }   // dead already: at once
                else if (notify) {
                    dnreq *d = calloc(1, sizeof *d);
                    d->t = t; d->name = e->name; d->notify = notify; d->next = p->dn; p->dn = d;
                }
            }
            r.o[0] = 0;                                                                 // no previous right returned
            break;
        }
        case OP_PORT_SET_CONTEXT: {
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            if (!e) r.ret = KERN_INVALID_NAME;
            else if (!e->recv) r.ret = 17;                                 // KERN_INVALID_RIGHT
            else e->p->context = q->a[1];
            break;
        }
        case OP_PORT_MOD_REFS: {
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            int64_t d = (int32_t)q->a[2];
            if (!e) { r.ret = KERN_INVALID_NAME; break; }
            if (q->a[1] == MACH_PORT_RIGHT_SEND) {
                if ((int64_t)e->send + d < 0) r.ret = KERN_INVALID_VALUE;
                else { e->send += (uint32_t)d; if (d > 0) sr_add(e->p, (int)d); else if (d < 0) sr_sub(e->p, (int)-d); }
            }
            else if (q->a[1] == MACH_PORT_RIGHT_SEND_ONCE) {
                if ((int64_t)e->sendonce + d < 0) r.ret = KERN_INVALID_VALUE;
                else { e->sendonce += (uint32_t)d; for (int64_t k = d; k < 0; k++) send_once_notify(e->p); }
            }
            else if (q->a[1] == MACH_PORT_RIGHT_RECEIVE || (q->a[1] == MACH_PORT_RIGHT_PORT_SET && e->p->is_set)) {
                if (d == -1 && e->recv) { e->recv = 0; port_kill(e->p); }   // a set: its members are in none now
                else if (d) r.ret = KERN_INVALID_VALUE;
            } else r.ret = KERN_INVALID_VALUE;
            ent_maybe_free(t, e);
            break;
        }
        case OP_PORT_INSERT_RIGHT: {
            uint32_t name = (uint32_t)q->a[0], poly = (uint32_t)q->a[1];
            right got;
            if (name != poly) { r.ret = KERN_INVALID_ARGUMENT; LOG("insert_right under a different name: not supported yet\n"); break; }
            r.ret = copyin(t, poly, (int)q->a[2], &got);
            if (r.ret) break;
            entry *e = ent_get(t, poly);
            if (!e) { r.ret = KERN_INVALID_RIGHT; break; }   // moved the last right out (MOVE_*): not supported yet
            if (got.type == PORT_SEND) e->send++;
            else if (got.type == PORT_SEND_ONCE) e->sendonce++;
            else e->recv = 1;
            if (ent_rights(e)) hx_add(t, e);
            break;
        }
        case OP_MSG: {
            uint32_t option = (uint32_t)q->a[0], send_size = (uint32_t)q->a[1];
            tr_want = q->a[5] != 0;
            if (tr_want) { trace_names = 1; tr_holder = tr_sender = 0; tr_svc[0] = tr_rsvc[0] = 0; }
            if (option & MACH_SEND_MSG) {
                if (send_size > plen) { r.ret = MACH_SEND_MSG_TOO_SMALL; tr_want = 0; break; }
                r.ret = msg_send(t, payload, send_size, payload + send_size, plen - send_size);
            }
            if ((option & MACH_RCV_MSG) && !r.ret) {
                uint32_t msglen = 0;
                r.ret = msg_receive(t, (uint32_t)q->a[3], option, (uint32_t)q->a[2], (uint32_t)q->a[4], &out, &outlen, &msglen);
                r.o[0] = msglen;
            }
            if (tr_want) {             // after the reply payload: "send service\0receive service\0"; o[1], o[2]: the pids
                size_t l1 = strlen(tr_svc) + 1, l2 = strlen(tr_rsvc) + 1;
                out = realloc(out, outlen + l1 + l2);
                memcpy(out + outlen, tr_svc, l1); memcpy(out + outlen + l1, tr_rsvc, l2);
                outlen += (uint32_t)(l1 + l2);
                r.o[1] = (uint64_t)(int64_t)tr_holder; r.o[2] = (uint64_t)(int64_t)tr_sender; r.o[3] = l1 + l2;
                tr_want = 0;
            }
            break;
        }
        case OP_LOCK:
            r.ret = lock_request(t, q->a, &r);
            break;
        case OP_TASK_INHERIT: {        // posix_spawn: the child's task, before it runs (see proto.h)
            task *child = task_for_pid((DWORD)q->a[0]);
            child->special[TASK_BOOTSTRAP_PORT] = t->special[TASK_BOOTSTRAP_PORT];
            child->inherited = 1;
            if (q->a[1]) child->sid = child->pid / 4;       // POSIX_SPAWN_SETSID
            child->asid = t->asid; child->auid = t->auid; child->auid_set = t->auid_set;   // its audit session
            for (int i = 0; i < 3; i++) child->registered[i] = t->registered[i];
            port *sys = NULL;          // a launchd port given as its bootstrap port: the default for tasks from Windows?
            for (uint32_t k = 0; k + 8 <= plen; k += 8) {
                uint32_t which = *(const uint32_t *)(payload + k), name = *(const uint32_t *)(payload + k + 4);
                port *p = NULL;
                entry *e = name ? ent_get(t, name) : NULL;
                if (e && (e->send || e->recv)) p = e->p;   // a send right for the child (as COPY_SEND / MAKE_SEND)
                if (which < TASK_SPECIAL_MAX) child->special[which] = p;
                // launchd holds no bootstrap port itself; xpcproxy hands each system daemon the system
                // domain's (a port launchd receives on). Tasks started from Windows get that one from now
                // on, as a descendant of a system job (an ssh session, say) would; until then launchd-lite.
                // Only the system domain's (decided below): the last one seen was taken, and a job of another
                // domain (softwareupdated's user/200) made its port everyone's; the session stand-in, started next
                // from Windows, could not make the user's login in it ("Domain cannot create LoginWindow
                // session"): Finder then ran outside the user's session, and its sidebar stayed empty.
                if (which == TASK_BOOTSTRAP_PORT && p && bootstrap_port != p && launchd_receives(p)) sys = p;
                else if (which >= 100 && which < 103) child->registered[which - 100] = p;
                else if (which == 200 && p && p->ko == KO_SESSION) {   // PSPA_AU_SESSION: it starts in that session
                    struct asess *s = audit_session(p->sess_asid, 0, 0);
                    child->asid = p->sess_asid;
                    if (audittrace) LOG("audit: pid %lu (mac %lu) starts pid %lu in asid %u\n", t->pid, t->mac_pid, child->pid, p->sess_asid);
                    if (s) { child->auid = s->auid; child->auid_set = 1; }
                }
            }
            // the system domain's jobs stay in launchd's audit session (0); other domains' get sessions of their own
            // the system domain's port is the one most jobs get (every system daemon's xpcproxy): the default is
            // the launchd port handed out most, not the last one
            // The first one launchd hands out is kept while it lives: launchd bootstraps the system domain before any
            // user domain. Counts no longer move it: the background domains (user/0, user/88, user/501, "Background")
            // hand their own ports out too, and with the lean profile's daemons off one of them was handed out more
            // now and then. Tasks from Windows then got it: the session stand-in's login request went to that
            // domain, launchd made no login domain, and the GUI domain failed (125) for the whole boot.
            if (sys) {
                ld_seen(sys);
                if (bootstrap_port == lite_bootstrap || bootstrap_port->dead || !launchd_receives(bootstrap_port)) {
                    if (bootstrap_port == lite_bootstrap) LOG("launchd is the bootstrap server now (its system domain, from pid %lu's spawn)\n", t->pid);
                    bootstrap_port = sys;
                }
            }
            VLOG("pid %lu spawns pid %llu\n", t->pid, (unsigned long long)q->a[0]);
            if (getenv("XNUWIN_BOOTTRACE")) LOG("pid %lu (mac %lu) spawns %llu: %u port actions, bootstrap %p (%s)\n", t->pid, t->mac_pid,
                                               (unsigned long long)q->a[0], plen / 8, (void *)child->special[TASK_BOOTSTRAP_PORT],
                                               child->special[TASK_BOOTSTRAP_PORT] ? ko_name[child->special[TASK_BOOTSTRAP_PORT]->ko] : "-");
            break;
        }
        case OP_PORT_TYPE: {           // MACH_PORT_TYPE(right) = 1 << (right + 16); a dead port's send right: DEAD_NAME
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            if (!e) { r.ret = KERN_INVALID_NAME; break; }
            uint32_t ty = 0;
            if (e->recv) ty |= e->p->is_set ? 0x80000 : 0x20000;   // MACH_PORT_TYPE_PORT_SET / _RECEIVE
            if (e->send) ty |= e->p->dead ? 0x100000 : 0x10000;
            if (e->sendonce) ty |= e->p->dead ? 0x100000 : 0x40000;
            r.o[0] = ty;
            break;
        }
        case OP_PORT_WAIT: {
            uint32_t name = (uint32_t)q->a[0];
            entry *e = ent_get(t, name);
            if (!e || !e->recv) { r.ret = MACH_RCV_INVALID_NAME; break; }
            port *p = e->p;
            if (verbose > 1) LOG("pid %lu: waits on port %p (0x%x)%s\n", t->pid, (void *)p, name, p->is_set ? " (a set)" : "");
            ULONGLONG deadline = GetTickCount64() + q->a[1];
            if (p->is_set) {           // a set: until a member has a message
                entry *m = set_wait(t, p, name, deadline, 0);
                r.ret = m ? 0 : p->dead || !ent_get(t, name) ? MACH_RCV_PORT_DIED : MACH_RCV_TIMED_OUT;
                break;
            }
            while (!p->head && !p->dead && !t->dead) {
                ULONGLONG now = GetTickCount64();
                if (now >= deadline) break;
                l_sleep(&p->cv, (DWORD)(deadline - now));
            }
            e = ent_get(t, name);
            r.ret = !e || !e->recv || e->p != p || p->dead ? MACH_RCV_PORT_DIED : p->head ? 0 : MACH_RCV_TIMED_OUT;
            break;
        }
        case OP_PORT_NOTIFY: {         // a[0]: 0 arm (a[1] name, a[2] cookie), 1 cancel (same), 2 wait (a[1] ms, 0: for ever)
            if (q->a[0] == 2) {
                ULONGLONG deadline = GetTickCount64() + q->a[1];
                while (!t->pn_n && !t->dead) {
                    DWORD left = INFINITE;
                    if (q->a[1]) { ULONGLONG now = GetTickCount64(); if (now >= deadline) break; left = (DWORD)(deadline - now); }
                    l_sleep(&t->pn_cv, left);
                }
                if (t->dead) { r.ret = MACH_RCV_PORT_DIED; break; }
                outlen = t->pn_n * 8;
                out = malloc(outlen ? outlen : 1);
                memcpy(out, t->pn_q, outlen);
                r.o[0] = t->pn_n; t->pn_n = 0;
                break;
            }
            uint32_t name = (uint32_t)q->a[1];
            entry *e = ent_get(t, name);
            if (!e || !e->p) { r.ret = MACH_RCV_INVALID_NAME; break; }
            port *p = e->p;
            pnreg **pp = &p->pn;
            while (*pp && !((*pp)->t == t && (*pp)->cookie == q->a[2])) pp = &(*pp)->next;
            if (q->a[0] == 1) { if (*pp) { pnreg *x = *pp; *pp = x->next; free(x); } break; }
            if (!e->recv || p->dead) { r.ret = MACH_RCV_PORT_DIED; break; }
            if (*pp) break;            // armed already
            if (p->is_set ? set_ready(t, p) != NULL : p->head != NULL) { pn_push(t, q->a[2]); break; }   // has one now
            pnreg *x = calloc(1, sizeof *x);
            x->t = t; x->name = name; x->cookie = q->a[2];
            x->next = p->pn; p->pn = x;
            break;
        }
        case OP_MEMENTRY_NEW: {
            HANDLE h = NULL;
            if (!DuplicateHandle(t->proc, (HANDLE)(uintptr_t)q->a[0], GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                r.ret = KERN_INVALID_ARGUMENT; break;
            }
            port *p = port_new(KO_MEMENTRY);
            p->section = h; p->me_size = q->a[1]; p->me_offset = q->a[2]; p->me_prot = (int)q->a[3];
            r.o[0] = insert_right(t, (right){ p, PORT_SEND });
            break;
        }
        case OP_FILEPORT_NEW: {        // fileport_makeport: the fd's object, kept here (a duplicate of the caller's)
            extern uint32_t fileport_sock_infolen(void);
            extern uint64_t fileport_sock_claim(const void *info);
            HANDLE h = NULL; uint64_t s = 0;
            int file = (uint32_t)q->a[3] == ~0u;                   // payload: its position and path
            if (plen && !file) {
                if (plen != fileport_sock_infolen() || !(s = fileport_sock_claim(payload))) { r.ret = KERN_INVALID_ARGUMENT; break; }
            } else if (q->a[0] ? !DuplicateHandle(t->proc, (HANDLE)(uintptr_t)q->a[0], GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS) : !file) {
                r.ret = KERN_INVALID_ARGUMENT; break;
            }
            port *p = port_new(KO_FILEPORT);
            if (file && plen) { p->fp_path = malloc(plen); memcpy(p->fp_path, payload, plen); p->fp_pathlen = plen; }
            p->section = h; p->fp_sock = s; p->fp_kind = (int)q->a[1]; p->fp_flags = (int)q->a[2]; p->fp_famtype = (uint32_t)q->a[3];
            r.o[0] = insert_right(t, (right){ p, PORT_SEND });
            VLOG("pid %lu: fileport 0x%llx (kind %d%s)\n", t->pid, (unsigned long long)r.o[0], p->fp_kind, s ? ", a socket" : "");
            break;
        }
        case OP_FILEPORT_GET: {        // fileport_makefd: a copy of it for the caller
            extern uint32_t fileport_sock_infolen(void);
            extern int fileport_sock_dup(uint64_t s, DWORD pid, void *info);
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            if (!e || !e->p || e->p->ko != KO_FILEPORT || (!e->p->section && !e->p->fp_sock && !e->p->fp_path)) { r.ret = KERN_INVALID_ARGUMENT; break; }
            port *p = e->p;
            if (p->fp_sock) {
                out = malloc(fileport_sock_infolen());
                if (fileport_sock_dup(p->fp_sock, t->pid, out)) { free(out); out = NULL; r.ret = 5; break; }
                outlen = fileport_sock_infolen();
            } else {
                HANDLE h = NULL;
                if (p->section && !DuplicateHandle(GetCurrentProcess(), p->section, t->proc, &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) { r.ret = 5; break; }
                r.o[0] = (uint64_t)(uintptr_t)h;
                if (p->fp_path) { out = malloc(p->fp_pathlen); memcpy(out, p->fp_path, p->fp_pathlen); outlen = p->fp_pathlen; }
            }
            r.o[1] = (uint64_t)p->fp_kind; r.o[2] = (uint64_t)(uint32_t)p->fp_flags; r.o[3] = p->fp_famtype;
            break;
        }
        case OP_MEMENTRY_MAP: {
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            if (!e || !e->p || e->p->ko != KO_MEMENTRY) { r.ret = KERN_INVALID_ARGUMENT; break; }
            HANDLE h = NULL;
            if (!e->p->section) LOG("pid %lu maps a memory entry whose memory was let go (its send rights were counted 0)\n", t->pid);
            if (!DuplicateHandle(GetCurrentProcess(), e->p->section, t->proc, &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                r.ret = 5; break;      // KERN_FAILURE

            }
            r.o[0] = (uint64_t)(uintptr_t)h; r.o[1] = e->p->me_size; r.o[2] = e->p->me_offset; r.o[3] = (uint64_t)e->p->me_prot;
            break;
        }
        case OP_IOCONNECT_MAP: {       // a user client's shared memory (iokit.c), for the caller to map
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            HANDLE sec = NULL, h = NULL;
            uint64_t size = 0, off = 0;
            r.ret = e && e->p ? io_connect_memory(e->p, (uint32_t)q->a[1], &sec, &size, &off) : kIOReturnBadArgument;
            if (r.ret) break;
            if (!DuplicateHandle(GetCurrentProcess(), sec, t->proc, &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) { r.ret = 5; break; }
            r.o[0] = (uint64_t)(uintptr_t)h; r.o[1] = size; r.o[2] = off;
            break;
        }
        case OP_IOCONNECT_TRAP: {      // a user client's trap (iokit.c)
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            uint64_t p[6] = { q->a[2], q->a[3], q->a[4], q->a[5], 0, 0 };
            if (plen >= 16) memcpy(p + 4, payload, 16);
            r.ret = e && e->p && e->p->ko == KO_IOCONNECT ? io_connect_trap(t, e->p, (uint32_t)q->a[1], p) : kIOReturnBadArgument;
            break;
        }
        case OP_SEM_SIGNAL: case OP_SEM_SIGNAL_ALL: case OP_SEM_WAIT: case OP_SEM_TIMEDWAIT: {
            int kr = 0;
            port *s = sem_get(t, (uint32_t)q->a[0], &kr);
            if (!s) { r.ret = kr; break; }
            if (q->op == OP_SEM_SIGNAL) { s->sem_count++; WakeAllConditionVariable(&s->cv); }
            else if (q->op == OP_SEM_SIGNAL_ALL) { s->sem_count += s->sem_waiters; WakeAllConditionVariable(&s->cv); }
            else if (q->op == OP_SEM_WAIT) r.ret = sem_wait(s, ~0ull);
            else r.ret = sem_wait(s, (uint32_t)q->a[1] * 1000000ull + (uint32_t)q->a[2] / 1000);
            break;
        }
        case OP_SEM_WAIT_SIGNAL: {
            int kr = 0;
            port *w = sem_get(t, (uint32_t)q->a[0], &kr), *s = w ? sem_get(t, (uint32_t)q->a[1], &kr) : NULL;
            if (!s) { r.ret = kr; break; }
            s->sem_count++; WakeAllConditionVariable(&s->cv);
            r.ret = sem_wait(w, q->a[2] ? q->a[3] * 1000000ull + (q->a[4] + 999) / 1000 : ~0ull);
            break;
        }
        case OP_EVENTLINK: {           // an end's count goes up at each signal of the other; a wait ends when it is past a[2]
            entry *e = ent_get(t, (uint32_t)q->a[0]);
            port *p = e ? e->p : NULL;
            if (!p || p->ko != KO_EVENTLINK) { r.ret = KERN_INVALID_ARGUMENT; break; }
            if ((q->a[1] & 1) && !p->dead && p->el_peer && !p->el_peer->dead) {
                port *o = p->el_peer;
                if (!q->a[3]) o->el_count++; else if (q->a[3] > o->el_count) o->el_count = q->a[3];
                WakeAllConditionVariable(&o->cv);
            }
            if (q->a[1] & 2) {
                uint64_t until = now_us() + (q->a[4] + 999) / 1000;
                while (!p->dead && p->el_count <= q->a[2]) {
                    uint64_t now = now_us();
                    if (q->a[5] & 1 || (q->a[4] && now >= until)) { r.ret = KERN_OPERATION_TIMED_OUT; break; }
                    l_sleep(&p->cv, q->a[4] ? (DWORD)((until - now + 999) / 1000) : INFINITE);
                }
            }
            if (p->dead) r.ret = KERN_TERMINATED;
            r.o[0] = p->el_count;
            break;
        }
        default:
            r.ret = KERN_INVALID_ARGUMENT;
        }
        if (stats_on) {
            LARGE_INTEGER t1; QueryPerformanceCounter(&t1);
            int32_t id = q->op == OP_MSG && (q->a[0] & MACH_SEND_MSG) && plen >= 24 ? *(const int32_t *)(payload + 20)
                       : q->op == OP_PORT_REQUEST_NOTIFY ? (int32_t)q->a[1] : 0;   // which notification
            stats_note(pid, t ? t->path : NULL, q->op, id, (uint64_t)(t1.QuadPart - t0.QuadPart));
        }
        l_unlock();

        free(buf);
        int ok = write_resp(c->pipe, &r, out, outlen);
        free(out);
        if (!ok) break;
    }
    DisconnectNamedPipe(c->pipe);
    CloseHandle(c->pipe);
    l_lock();
    nconns--;
    for (int i = 0; c->t && c->thread_port && i < c->t->nthreads; i++)      // its thread is gone
        if (c->t->threads[i] == c->thread_port) { c->t->threads[i] = c->t->threads[--c->t->nthreads]; c->thread_port->tid = 0; break; }
    l_unlock();
    free(c);
    return 0;
}

// ---- startup ------------------------------------------------------------------------------------------
static SECURITY_ATTRIBUTES *user_only_sa(void) {
    static SECURITY_ATTRIBUTES sa;
    HANDLE tok; char tu[256]; DWORD n; char *sid = NULL, sddl[512];
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return NULL;
    if (!GetTokenInformation(tok, TokenUser, tu, sizeof tu, &n)) { CloseHandle(tok); return NULL; }
    CloseHandle(tok);
    if (!ConvertSidToStringSidA(((TOKEN_USER *)tu)->User.Sid, &sid)) return NULL;
    snprintf(sddl, sizeof sddl, "D:P(A;;GA;;;%s)(A;;GA;;;SY)", sid);   // this user + SYSTEM only
    LocalFree(sid);
    PSECURITY_DESCRIPTOR sd;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL)) return NULL;
    sa.nLength = sizeof sa; sa.lpSecurityDescriptor = sd; sa.bInheritHandle = FALSE;
    return &sa;
}

static HANDLE make_pipe(const char *name, SECURITY_ATTRIBUTES *sa, int first) {
    return CreateNamedPipeA(name,
        PIPE_ACCESS_DUPLEX | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_UNLIMITED_INSTANCES, 1 << 16, 1 << 16, 0, sa);
}

// Exit once no macOS process has been alive for a few seconds.
static int idle_mounted_ms = 600000;
static DWORD WINAPI watchdog(LPVOID p) {
    (void)p;
    int idle_ms = 0;
    for (int n = 0;; n++) {
        Sleep(500);
        l_lock();
        if (n % 10 == 0) load_sample();
        fifo_sweep();
        int live = 0;                  // the decoder helper does not count
        DWORD helper = vfs_helper_pid();
        for (task *t = tasks; t; t = t->next) live += !t->dead && (!helper || t->pid != helper);
        if (!helper) live += nconns;
        l_unlock();
        idle_ms = live ? 0 : idle_ms + 500;
        // with mounts (and the shared region, slow to build again) it waits longer: XNUWIN_SERVER_IDLE seconds
        int limit = !ever_connected ? 15000 : vfs_mounted() ? idle_mounted_ms : 3000;
        if (idle_ms >= limit) { VLOG("idle, exiting\n"); ExitProcess(0); }
    }
}

int main(int argc, char **argv) {
    audittrace = getenv("XNUWIN_AUDITTRACE") != NULL;
    timer_resolution_1ms();            // mk_timers (threadpool timers) to the millisecond: common/timeres.h
    const char *root = NULL;           // --root: the macOS root of the loader that started us
    if (getenv("XNUWIN_TRACE_DIR")) trace_names = 1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v")) verbose = 1;
        else if (!strcmp(argv[i], "-vv")) verbose = 2;     // and every port wait (kevent's port watchers)
        else if (!strcmp(argv[i], "--root") && i + 1 < argc) root = argv[++i];
    }
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    char name[128];
    snprintf(name, sizeof name, XNUWIN_PIPE_FMT, session);

    SECURITY_ATTRIBUTES *sa = user_only_sa();
    if (!sa) { LOG("cannot build the pipe security descriptor\n"); return 1; }
    HANDLE h = make_pipe(name, sa, 1);
    if (h == INVALID_HANDLE_VALUE) {
        if (GetLastError() == ERROR_ACCESS_DENIED) { VLOG("already running\n"); return 0; }
        LOG("CreateNamedPipe failed: %lu\n", GetLastError());
        return 1;
    }
    vfs_init(session);
    server_root = root;
    if (root) ondemand_init(root);     // launchd's job files: services on demand (ondemand.c)
    extern void dnssd_start(const char *root, int verbose);
    if (root) dnssd_start(root, verbose);   // host names: /var/run/mDNSResponder, answered by Windows (dnssd.c)
    if (root) vfs_automount(root);     // before the first client is served: its dyld finds the cache
    host_port = port_new(KO_HOST);
    bootstrap_port = lite_bootstrap = port_new(KO_BOOTSTRAP);
    { char v[16] = ""; if (GetEnvironmentVariableA("XNUWIN_SERVER_IDLE", v, sizeof v)) idle_mounted_ms = atoi(v) * 1000; }
    // Above the programs it serves: a thread that lost its processor to one of them while it held the big lock kept everyone
    // waiting for a whole time slice (15-20 ms). Its requests take microseconds; its children do not inherit this class.
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    { char sp[MAX_PATH] = ""; if (GetEnvironmentVariableA("XNUWIN_SERVER_STATS", sp, sizeof sp) && sp[0]) stats_f = fopen(sp, "a"); stats_on = stats_f != NULL; if (stats_on) CloseHandle(CreateThread(NULL, 0, l_watch, NULL, 0, NULL)); }
    if (stats_on) CloseHandle(CreateThread(NULL, 0, stats_main, NULL, 0, NULL));
    CloseHandle(CreateThread(NULL, 0, watchdog, NULL, 0, NULL));
    VLOG("listening on %s\n", name);

    for (;;) {
        BOOL ok = ConnectNamedPipe(h, NULL) || GetLastError() == ERROR_PIPE_CONNECTED;
        if (ok) {
            conn *c = calloc(1, sizeof *c);
            c->pipe = h;
            l_lock();
            nconns++;
            ever_connected = 1;
            l_unlock();
            CloseHandle(CreateThread(NULL, 0, conn_main, c, 0, NULL));
        } else CloseHandle(h);
        h = make_pipe(name, sa, 0);
        if (h == INVALID_HANDLE_VALUE) { LOG("CreateNamedPipe failed: %lu\n", GetLastError()); return 1; }
    }
}
