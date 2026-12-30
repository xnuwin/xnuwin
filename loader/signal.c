// POSIX signals for macOS code.
//
// Delivery, as XNU's sendsig (bsd/dev/i386/unix_signal.c) does it: when a thread
// leaves a syscall and a signal it does not block is pending, a ucontext,
// siginfo and mcontext are written to its stack below the red zone, and the
// thread resumes in the trampoline libc registered with sigaction (Apple's
// _sigtramp) with rdi = handler, rsi = infostyle, rdx = sig, rcx = siginfo,
// r8 = ucontext. _sigtramp calls the handler, then sigreturn(ucontext), which
// resumes the saved state. The saved state is "the syscall just returned", so
// no FP state needs saving: at a call boundary the vector registers are dead.
// An interrupted syscall returns EINTR, or starts over (SA_RESTART).
//
// Signals only arrive at syscall exit; a thread that makes no syscalls takes
// them later. Default actions apply at once, from any thread: Ctrl-C ends a
// process that has no SIGINT handler even in a busy loop.
//
// Sources: the console (Ctrl-C -> SIGINT, Ctrl-Break -> SIGQUIT, close ->
// SIGHUP), kill() from this or another xnuwin process (each process has a
// named mailbox: a bit set plus an event), child exit (SIGCHLD, fork.c),
// window size changes (SIGWINCH), writes to a closed pipe (SIGPIPE).
//
// A blocked syscall is cut short: waits include the thread's wake event, and
// a pipe or console ReadFile is cancelled (CancelSynchronousIo).
#include "bsd.h"
#include <immintrin.h>
#include <stdarg.h>

#define NSIG 32
#define SIG_DFL 0
#define SIG_IGN 1
#define SA_RESTART   0x0002
#define SA_RESETHAND 0x0004
#define SA_NODEFER   0x0010
#define SA_SIGINFO   0x0040
#define UC_TRAD   1
#define UC_FLAVOR 30
#define BIT(s) (1u << ((s) - 1))           // Darwin's sigset_t: sigmask(s)
#define LOWEST(set) (__builtin_ctz(set) + 1)
#define UNBLOCKABLE (BIT(9) | BIT(17))     // SIGKILL, SIGSTOP
#define SIG_EXIT_TAG 0x5EC00000u           // exit code of an xnuwin process killed by a signal (| sig)

int32_t xnuwin_pid, xnuwin_pgid;

typedef struct { uint64_t handler, tramp; uint32_t mask; int32_t flags; } kaction;   // struct __sigaction
static kaction acts[NSIG];
static volatile LONG pending;              // process-directed, not yet taken by a thread

// what SIG_DFL does: ignore, stop, or (neither) terminate
static int dfl_ignores(int s) { return s == 16 || s == 19 || s == 20 || s == 23 || s == 28 || s == 29; }
static int dfl_stops(int s) { return s == 17 || s == 18 || s == 21 || s == 22; }   // SIGSTOP SIGTSTP SIGTTIN SIGTTOU
#define D_SIGCONT 19
#define JOB_NEWS 32                        // in a mailbox only: a child stopped or went on (SIGCHLD, unless SA_NOCLDSTOP)
static int dfl_dumps(int s) { return s == 3 || s == 4 || s == 5 || s == 6 || s == 7 || s == 8 || s == 10 || s == 11 || s == 12; }

static const char *const names[NSIG] = { "", "SIGHUP", "SIGINT", "SIGQUIT", "SIGILL", "SIGTRAP", "SIGABRT", "SIGEMT",
    "SIGFPE", "SIGKILL", "SIGBUS", "SIGSEGV", "SIGSYS", "SIGPIPE", "SIGALRM", "SIGTERM", "SIGURG", "SIGSTOP",
    "SIGTSTP", "SIGCONT", "SIGCHLD", "SIGTTIN", "SIGTTOU", "SIGIO", "SIGXCPU", "SIGXFSZ", "SIGVTALRM", "SIGPROF",
    "SIGWINCH", "SIGINFO", "SIGUSR1", "SIGUSR2" };

// ---- exit codes ------------------------------------------------------------------
// Between xnuwin processes a signal death is SIG_EXIT_TAG | sig, so exit(130)
// stays an exit. The process Windows started (no xnuwin parent) uses the
// shell convention 128 + sig instead. (Not "ppid 1": launchd's children have that too, and launchd must see
// their crashes as signals, as must xnuwin-server's crash-loop hold.)
int sig_exit_code(int sig) {
    extern int xnuwin_from_windows(void);
    return xnuwin_from_windows() ? 128 + sig : (int)(SIG_EXIT_TAG | (unsigned)sig);
}
int sig_status_from_code(DWORD code) {
    if ((code & 0xFFFFFF00u) == SIG_EXIT_TAG) return (int)(code & 0x7F);    // WIFSIGNALED
    if (code == 0xC000013Au) return D_SIGINT;                               // STATUS_CONTROL_C_EXIT
    if (code >= 0xC0000000u) return 6;                                      // crashed: as SIGABRT
    return (int)((code & 0xFF) << 8);                                       // WIFEXITED
}

static void die(int sig) __attribute__((noreturn));
static void die(int sig) {
    if (dfl_dumps(sig)) LOG("macOS process terminated by %s\n", names[sig]);
    else VLOG("terminated by %s\n", names[sig]);
    { extern void bsd_exiting(void); bsd_exiting(); }
    xnuwin_at_exit();
    ExitProcess((UINT)sig_exit_code(sig));
}

// ---- threads ---------------------------------------------------------------------
static swapblk *threads[256];
static int nthreads;
static SRWLOCK reg_lock = SRWLOCK_INIT;

void sig_thread_attach(swapblk *b) {
    b->wake = CreateEventA(NULL, FALSE, FALSE, NULL);
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &b->thread, 0, FALSE, DUPLICATE_SAME_ACCESS);
    InitializeSRWLock(&b->io_lock);
    AcquireSRWLockExclusive(&reg_lock);
    if (nthreads < 256) threads[nthreads++] = b;
    ReleaseSRWLockExclusive(&reg_lock);
}
void sig_thread_detach(swapblk *b) {
    AcquireSRWLockExclusive(&reg_lock);
    for (int i = 0; i < nthreads; i++) if (threads[i] == b) { threads[i] = threads[--nthreads]; break; }
    ReleaseSRWLockExclusive(&reg_lock);
    CloseHandle(b->wake); CloseHandle(b->thread);
}

static void kick(swapblk *b);

// thread_suspend / thread_resume (kern.c) of one of this process's threads, by its thread port: Windows' own,
// counted as Mach counts them. 0, or -1 if the port is none of ours. A suspend waits until the thread is stopped
// (GetThreadContext), as XNU's returns once it is. libpas (WebKit's allocator) suspends each thread so to stop
// its allocator cache, and asserts the call succeeds.
int sig_thread_suspend(uint32_t port, int resume) {   // resume 2: only whether port is one of ours (0)
    int r = -1;
    AcquireSRWLockShared(&reg_lock);
    for (int i = 0; i < nthreads; i++) {
        swapblk *b = threads[i];
        if (b->thread_port != port || !b->thread) continue;
        if (resume == 2) { r = 0; break; }
        if (resume) r = ResumeThread(b->thread) == (DWORD)-1 ? 5 : 0;
        else if (b == blk()) r = 4;                        // itself: not here (it would never come back)
        else if (SuspendThread(b->thread) == (DWORD)-1) r = 5;
        else { CONTEXT c; c.ContextFlags = CONTEXT_CONTROL; GetThreadContext(b->thread, &c); r = 0; }
        break;
    }
    ReleaseSRWLockShared(&reg_lock);
    return r;
}

// wake every thread that would take sig: its waits end, its pipe read is
// cancelled, and one running macOS code is stopped and sent to the handler
static void wake_thread(swapblk *b);
static void wake_threads(int sig) {
    AcquireSRWLockShared(&reg_lock);
    for (int i = 0; i < nthreads; i++) {
        swapblk *b = threads[i];
        if (!(b->sigmask & BIT(sig))) wake_thread(b);
    }
    ReleaseSRWLockShared(&reg_lock);
}
static void wake_thread(swapblk *b) {
    SetEvent(b->wake);
    kick(b);
    // the reader may not have reached ReadFile yet: retry until it is out of it
    for (int k = 0; k < 200 && b->in_io; k++) {
        AcquireSRWLockExclusive(&b->io_lock);
        int still = b->in_io;
        if (still) CancelSynchronousIo(b->thread);
        ReleaseSRWLockExclusive(&b->io_lock);
        if (!still) break;
        Sleep(1);
    }
}

// ---- the mailbox: kill() from other processes (see post) ----
typedef struct {
    volatile LONG pending, pgid, winpid;
    volatile LONG stopped;                 // the signal that stopped the process, while it is (server/procs.c reads this)
    volatile LONG news;                    // 1 it stopped, 2 it went on: not yet told to its parent's wait4
    proc_tables tab;
} sigbox;
_Static_assert(__builtin_offsetof(sigbox, stopped) == 12, "server/procs.c reads it there");
static sigbox *box;

// ---- jobs: a stopped process ----
// Its threads stop where they hold nothing others wait for: at the gate's exit, in sig_wait and sig_read, and those
// running macOS code are sent there (kick). So a terminal's lock, or the heap's, is never held by a stopped one.
volatile LONG sig_stopped;
static volatile LONG stops;                // how often it stopped
static LONG held;                          // what came meanwhile: it takes effect when it goes on, as on XNU
static HANDLE go;                          // set while it runs
static SRWLOCK job_lock = SRWLOCK_INIT;
static int post(int32_t pid, int sig);

void sig_park(void) { while (sig_stopped) WaitForSingleObject(go, INFINITE); }
static void job_stop(int sig) {
    extern DWORD xnuwin_ppid(void);
    AcquireSRWLockExclusive(&job_lock);
    int now = !sig_stopped && go && box;
    if (now) {
        InterlockedAnd(&pending, ~(LONG)BIT(D_SIGCONT));
        ResetEvent(go);
        InterlockedIncrement(&stops);
        sig_stopped = sig;
        box->stopped = sig; box->news = 1;
    }
    ReleaseSRWLockExclusive(&job_lock);
    if (!now) return;
    VLOG("stopped by %s\n", names[sig]);
    for (int k = 0; k < 3; k++) {                  // more than once: one may just have been on its way out of the gate
        AcquireSRWLockShared(&reg_lock);
        for (int i = 0; i < nthreads; i++) wake_thread(threads[i]);
        ReleaseSRWLockShared(&reg_lock);
        if (!k) post((int32_t)xnuwin_ppid(), JOB_NEWS);
        Sleep(1);
    }
}
static void job_cont(void) {
    extern DWORD xnuwin_ppid(void);
    InterlockedAnd(&pending, ~(LONG)(BIT(17) | BIT(18) | BIT(21) | BIT(22)));
    AcquireSRWLockExclusive(&job_lock);
    int was = sig_stopped;
    LONG h = held;
    if (was) { held = 0; box->stopped = 0; box->news = 2; sig_stopped = 0; }
    ReleaseSRWLockExclusive(&job_lock);
    if (!was) return;
    for (int s = 1; s < NSIG; s++) if (h & (LONG)BIT(s)) sig_raise(s);
    SetEvent(go);
    post((int32_t)xnuwin_ppid(), JOB_NEWS);
}
static int job_hold(int sig) {                 // stopped: sig waits (1)
    AcquireSRWLockExclusive(&job_lock);
    int h = sig_stopped != 0;
    if (h && sig != 17) held |= (LONG)BIT(sig);
    ReleaseSRWLockExclusive(&job_lock);
    return h;
}

static int blocked_everywhere(int sig) {
    int all = nthreads > 0;
    AcquireSRWLockShared(&reg_lock);
    for (int i = 0; i < nthreads; i++) if (!(threads[i]->sigmask & BIT(sig))) { all = 0; break; }
    ReleaseSRWLockShared(&reg_lock);
    return all;
}

// EVFILT_SIGNAL: a kqueue hears of every signal sent to the process, ignored ones too (that is how Apple's programs take
// SIGTERM: ignored, and a dispatch source for it. The Dock could not be ended.)
volatile LONG sig_sent[NSIG];                          // how many of each, for the plain kqueues (bsd.c)
static void sig_events(int sig) {
    extern void workq_signal(int sig);
    InterlockedIncrement(&sig_sent[sig]);
    workq_signal(sig);
}

void sig_raise(int sig) {
    if (sig <= 0 || sig >= NSIG) return;
    if (sig == D_SIGKILL) die(sig);
    sig_events(sig);
    if (sig == D_SIGCONT) job_cont();                  // whatever its handler
    else if (sig_stopped && job_hold(sig)) return;
    uint64_t h = acts[sig].handler;
    if (h == SIG_IGN) return;
    if (h == SIG_DFL) {
        if (dfl_ignores(sig)) return;
        if (dfl_stops(sig) && !blocked_everywhere(sig)) { job_stop(sig); return; }
        if (!blocked_everywhere(sig)) die(sig);        // terminate now, wherever the threads are
    }
    InterlockedOr(&pending, (LONG)BIT(sig));
    wake_threads(sig);
}

// pthread_kill: to the thread with this port, and to no other (Ruby's timer thread interrupts the main thread's system
// calls so: given to whichever thread came first, the timer thread took it itself). 0, or a Darwin errno
static int raise_thread(uint32_t port, int sig) {
    int r = 3;                                         // ESRCH
    if (sig > 0 && sig < NSIG) sig_events(sig);
    AcquireSRWLockShared(&reg_lock);
    for (int i = 0; i < nthreads && r; i++) {
        swapblk *b = threads[i];
        if (b->thread_port != port) continue;
        r = 0;
        uint64_t h = acts[sig].handler;
        if (!sig || h == SIG_IGN || (h == SIG_DFL && dfl_ignores(sig))) break;
        if (h == SIG_DFL && dfl_stops(sig) && !(b->sigmask & BIT(sig))) { ReleaseSRWLockShared(&reg_lock); job_stop(sig); return 0; }
        if (sig == D_SIGKILL || (h == SIG_DFL && !(b->sigmask & BIT(sig)))) { ReleaseSRWLockShared(&reg_lock); die(sig); }   // the default action is the whole process's
        InterlockedOr(&b->sig_pending, (LONG)BIT(sig));
        if (!(b->sigmask & BIT(sig))) wake_thread(b);
    }
    ReleaseSRWLockShared(&reg_lock);
    return r;
}

uint32_t sig_deliverable(swapblk *b) { return (uint32_t)(pending | b->sig_pending) & ~b->sigmask; }
// take one signal: the thread's own first, else the process's. 0: another thread was quicker
static int claim(swapblk *b, int s) {
    return (InterlockedAnd(&b->sig_pending, ~(LONG)BIT(s)) & (LONG)BIT(s)) || (InterlockedAnd(&pending, ~(LONG)BIT(s)) & (LONG)BIT(s));
}

int sig_wait(swapblk *b, int n, const HANDLE *hs, DWORD ms) {
    HANDLE w[MAXIMUM_WAIT_OBJECTS];
    if (n > MAXIMUM_WAIT_OBJECTS - 1) n = MAXIMUM_WAIT_OBJECTS - 1;
    for (int i = 0; i < n; i++) w[i] = hs[i];
    w[n] = b->wake;
    DWORD start = GetTickCount();
    for (;;) {
        if (sig_stopped) sig_park();
        if (sig_deliverable(b)) { b->interrupted = 1; return -2; }
        DWORD left = ms;
        if (ms != INFINITE) { DWORD el = GetTickCount() - start; left = el >= ms ? 0 : ms - el; }
        DWORD r = WaitForMultipleObjects((DWORD)n + 1, w, FALSE, left);
        if (r == WAIT_TIMEOUT) return -1;
        if (r < WAIT_OBJECT_0 + (DWORD)n) return (int)(r - WAIT_OBJECT_0);
        if (r != WAIT_OBJECT_0 + (DWORD)n) return -1;      // failed: as a timeout
        // the wake event: loop to check (it can be a signal another thread took)
    }
}

int sig_read(swapblk *b, HANDLE h, void *buf, DWORD n, DWORD *got, BOOL *ok) {
    LONG at;
again:
    *got = 0; *ok = FALSE;
    at = stops;
    if (sig_stopped) sig_park();
    if (sig_deliverable(b)) { b->interrupted = 1; return D_EINTR; }
    AcquireSRWLockExclusive(&b->io_lock); b->in_io = 1; ReleaseSRWLockExclusive(&b->io_lock);
    if (sig_deliverable(b) || sig_stopped) {           // raised just before in_io was visible
        AcquireSRWLockExclusive(&b->io_lock); b->in_io = 0; ReleaseSRWLockExclusive(&b->io_lock);
        if (!sig_deliverable(b)) goto again;
        b->interrupted = 1; return D_EINTR;
    }
    *ok = ReadFile(h, buf, n, got, NULL);
    DWORD le = GetLastError();
    AcquireSRWLockExclusive(&b->io_lock); b->in_io = 0; ReleaseSRWLockExclusive(&b->io_lock);
    if (!*ok && le == ERROR_OPERATION_ABORTED && stops != at && !sig_deliverable(b)) goto again;   // only a stop: it reads on
    if (!*ok && le == ERROR_OPERATION_ABORTED) { b->interrupted = 1; return D_EINTR; }
    SetLastError(le);
    return 0;
}

// ---- the mailbox's listener ---------------------------------------------------------
static HANDLE box_map, box_event, box_quit, box_thread;
static volatile LONG exec_waiting;         // after execve: the new image owns signals; we only wait

static void box_names(int32_t pid, char *m, char *e, size_t n) {
    snprintf(m, n, "Local\\xnuwin-sig-%ld", (long)pid);
    snprintf(e, n, "Local\\xnuwin-sigev-%ld", (long)pid);
}

// The event Local\\xnuwin-dump-<windows pid>, set from outside (tools: dump.ps1): what every thread is doing right now,
// with its macOS callers, appended to logs\\dump-<windows pid>.log beside xnuwin.exe. For a program that hangs as it runs.
static char wbuf[64 * 1024];
static int wlen;
static void wout(const char *fmt, ...);
static void watch_once(HANDLE err, int bt);
static void dump_now(void) {
    char fn[MAX_PATH + 64];
    DWORD n = GetModuleFileNameA(NULL, fn, MAX_PATH);
    while (n && fn[n - 1] != '\\') n--;
    snprintf(fn + n, sizeof fn - n, "logs\\dump-%lu.log", (unsigned long)GetCurrentProcessId());
    HANDLE f = CreateFileA(fn, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    watch_once(f, 1);
    extern void wq_dump(void (*out)(const char *fmt, ...));
    wlen = 0; wq_dump(wout);
    DWORD w; WriteFile(f, wbuf, (DWORD)wlen, &w, NULL);
    CloseHandle(f);
}
static DWORD WINAPI box_listener(LPVOID p) {
    (void)p;
    char dn[64]; snprintf(dn, sizeof dn, "Local\\xnuwin-dump-%lu", (unsigned long)GetCurrentProcessId());
    HANDLE w[3] = { box_event, box_quit, CreateEventA(NULL, FALSE, FALSE, dn) };
    DWORD k;
    while ((k = WaitForMultipleObjects(w[2] ? 3 : 2, w, FALSE, INFINITE)) == WAIT_OBJECT_0 || k == WAIT_OBJECT_0 + 2) {
        if (k == WAIT_OBJECT_0 + 2) { dump_now(); continue; }
        LONG bits = InterlockedExchange(&box->pending, 0);
        for (int s = 1; s < NSIG; s++) if (bits & (LONG)BIT(s)) sig_raise(s);
        if ((bits & (LONG)BIT(JOB_NEWS)) && !(acts[D_SIGCHLD].flags & 0x8)) sig_raise(D_SIGCHLD);   // SA_NOCLDSTOP
    }
    return 0;
}

// Console events reach every process on the console; a tty sends its signal
// keys only to the foreground process group (bsd.c keeps it, per console).
static BOOL WINAPI on_ctrl(DWORD ev) {
    extern int bsd_tty_foreground(void);
    extern void bsd_tty_intr(void);
    if (exec_waiting) return TRUE;                 // the new image (same console) gets its own
    switch (ev) {
    case CTRL_C_EVENT: case CTRL_BREAK_EVENT:
        if (!bsd_tty_foreground()) return TRUE;    // a background job: not for us
        bsd_tty_intr();                            // the line being typed goes
        sig_raise(ev == CTRL_C_EVENT ? D_SIGINT : 3);   // SIGINT, SIGQUIT
        return TRUE;
    case CTRL_CLOSE_EVENT: case CTRL_LOGOFF_EVENT: case CTRL_SHUTDOWN_EVENT:
        sig_raise(1); return TRUE;                              // SIGHUP
    }
    return FALSE;
}

static uint32_t exec_mask;

// abort(): a process sending itself SIGABRT says where from, as a crash would (once per process)
static void abort_report(swapblk *b) {
    static LONG done;
    if (!b || !b->gate_frame || InterlockedExchange(&done, 1)) return;
    extern void xnuwin_backtrace(uint64_t pc, uint64_t fp);
    LOG("abort() in pid %ld thread %lu:\n", (long)xnuwin_pid, GetCurrentThreadId());
    extern void xnuwin_crash_info(void);
    xnuwin_crash_info();
    xnuwin_backtrace(b->gate_frame[1], b->gate_frame[0]);
}
// XNUWIN_WATCH=<seconds>: every that many seconds, each thread's state: the
// syscall it is in (name and first arguments), or where it runs macOS code.
// For finding what a hanging program waits on.
// XNUWIN_WATCH_BT=1: also the macOS frames above that syscall (frame pointers from the gate's frame;
// the thread stays blocked in the call, so its stack holds still, and each frame is checked readable)
// The watcher takes no lock a stuck thread may hold: each snapshot is formatted into its own buffer and
// written straight to the stderr handle (not through the C runtime's stream lock), the thread list is
// read even when its lock stays busy, and a mapping lookup that would wait is skipped.
static void wout(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (wlen < (int)sizeof wbuf - 1) {
        int n = vsnprintf(wbuf + wlen, sizeof wbuf - wlen, fmt, ap);
        if (n > 0) wlen = wlen + n < (int)sizeof wbuf ? wlen + n : (int)sizeof wbuf - 1;
    }
    va_end(ap);
}
static const char *watch_mapping(uint64_t pc, uint64_t *off) {
    extern const char *bsd_mapping_try(uint64_t addr, uint64_t *off, int *busy);
    int busy = 0;
    const char *f = bsd_mapping_try(pc, off, &busy);
    return busy ? "(mapping table busy)" : f;
}
static int peek(uint64_t at, void *to, size_t n) {
    SIZE_T got;
    return ReadProcessMemory(GetCurrentProcess(), (void *)(uintptr_t)at, to, n, &got) && got == n;
}
static void watch_stack(uint64_t at) {     // gate_frame: rbp, return address
    uint64_t gf[2];
    if (!peek(at, gf, sizeof gf)) return;
    extern const char *shreg_symbolize(uint64_t pc, char *out, size_t n);
    uint64_t pc = gf[1], fp = gf[0];
    for (int depth = 0; depth < 40 && pc; depth++) {
        uint64_t off = 0;
        char sym[256];
        const char *f = watch_mapping(pc, &off);
        if (f) wout("      %s+0x%llx\n", strrchr(f, '/') ? strrchr(f, '/') + 1 : f, (unsigned long long)off);
        else if (shreg_symbolize(pc, sym, sizeof sym)) wout("      %s\n", sym);
        else wout("      0x%llx\n", (unsigned long long)pc);
        uint64_t f2[2];                    // (the thread may run on, and its stack go, while this reads)
        if (!fp || (fp & 7) || !peek(fp, f2, sizeof f2)) break;
        fp = f2[0]; pc = f2[1];
    }
}
// a thread outside macOS code: its Windows frames (unwind data of xnuwin.exe and the system DLLs), as module+offset
static void watch_win_stack(CONTEXT *c) {
    for (int depth = 0; depth < 12 && c->Rip; depth++) {
        HMODULE mod = NULL;
        char path[MAX_PATH] = "?";
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)(uintptr_t)c->Rip, &mod)) GetModuleFileNameA(mod, path, sizeof path);
        const char *base = strrchr(path, '\\') ? strrchr(path, '\\') + 1 : path;
        wout("      %s+0x%llx\n", base, (unsigned long long)(c->Rip - (uint64_t)(uintptr_t)mod));
        DWORD64 img = 0;
        PRUNTIME_FUNCTION fn = RtlLookupFunctionEntry(c->Rip, &img, NULL);
        if (!fn) {                                 // a leaf: its return address is on top of the stack
            uint64_t ra;
            if (!peek(c->Rsp, &ra, 8)) break;
            c->Rip = ra; c->Rsp += 8;
            continue;
        }
        PVOID hd; DWORD64 ef;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, img, c->Rip, fn, c, &hd, &ef, NULL);
    }
}

static void watch_once(HANDLE err, int bt) {
    extern const char *bsd_syscall_name(int n);
    extern const char *mach_trap_name(int n);
    wlen = 0;
    int locked = 0;
    for (int k = 0; k < 200 && !(locked = TryAcquireSRWLockShared(&reg_lock)); k++) Sleep(10);
    wout("[watch pid %ld] %d threads%s\n", (long)xnuwin_pid, nthreads, locked ? "" : " (thread list lock busy)");
    for (int i = 0; i < nthreads && i < 256; i++) {
        swapblk *b = threads[i];
        if (!b) continue;
        uint32_t s = b->sys_num, word = 0;
        if (s) {
            uint32_t cls = s >> 24, n = s & 0xFFFFFF;
            const char *name = cls == 2 ? bsd_syscall_name((int)n) : cls == 1 ? mach_trap_name((int)n) : NULL;
            char num[16]; if (!name) { snprintf(num, sizeof num, "#%u", n); name = num; }
            wout("  thread %lu (port 0x%x): in %s %s(0x%llx, 0x%llx, 0x%llx, 0x%llx)\n", GetThreadId(b->thread), b->thread_port,
                 cls == 2 ? "bsd" : cls == 1 ? "mach" : "mdep", name, (unsigned long long)b->sys_args[0],
                 (unsigned long long)b->sys_args[1], (unsigned long long)b->sys_args[2], (unsigned long long)b->sys_args[3]);
            if (cls == 1 && n == 47 && (b->sys_args[1] & 2))   // mach_msg2 receiving: on which name
                wout("    receives on 0x%x\n", (unsigned)((uint64_t)b->a6_trace >> 32));
            if (cls == 2 && (n == 515 || n == 544) && b->sys_args[1])   // ulock_wait(2): the word as it is now
                wout("    word at 0x%llx is now 0x%x\n", (unsigned long long)b->sys_args[1], peek(b->sys_args[1], &word, 4) ? word : 0);
            if (bt && b->gate_frame) watch_stack((uint64_t)(uintptr_t)b->gate_frame);
        } else if (SuspendThread(b->thread) != (DWORD)-1) {
            CONTEXT c; c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            uint64_t off = 0;
            if (!GetThreadContext(b->thread, &c)) c.Rip = 0;
            ResumeThread(b->thread);       // first: the lookups take locks the stopped thread may hold
            const char *f = c.Rip ? watch_mapping(c.Rip, &off) : NULL;
            extern const char *shreg_symbolize(uint64_t pc, char *out, size_t n);
            char sym[256];
            if (!f && c.Rip && shreg_symbolize(c.Rip, sym, sizeof sym)) {   // in the shared cache: its frames
                wout("  thread %lu (port 0x%x): running macOS code\n", GetThreadId(b->thread), b->thread_port);
                uint64_t gf[2] = { c.Rbp, c.Rip };
                    watch_stack((uint64_t)(uintptr_t)gf);
            } else if (f) wout("  thread %lu (port 0x%x): running %s @file+0x%llx\n", GetThreadId(b->thread), b->thread_port, f,
                        (unsigned long long)off);
            else {                                     // the loader, or Windows: rip as an xnuwin.exe RVA (tools/dev/exesym.sh)
                uint64_t exe = (uint64_t)GetModuleHandleA(NULL);
                wout("  thread %lu (port 0x%x): not in macOS code, rip 0x%llx (xnuwin.exe+0x%llx)\n", GetThreadId(b->thread),
                     b->thread_port, (unsigned long long)c.Rip, (unsigned long long)(c.Rip - exe));
                if (bt && c.Rip) watch_win_stack(&c);  // (the thread may have moved on: a best effort)
            }
        }
    }
    if (locked) ReleaseSRWLockShared(&reg_lock);
    DWORD w;
    WriteFile(err, wbuf, (DWORD)wlen, &w, NULL);
}
static DWORD WINAPI watcher(LPVOID p) {
    DWORD every = (DWORD)(uintptr_t)p;
    int bt = getenv("XNUWIN_WATCH_BT") != NULL;
    HANDLE err = GetStdHandle(STD_ERROR_HANDLE);
    char dir[MAX_PATH];                    // XNUWIN_WATCH_DIR: a file per process there (stderr may be a pty)
    if (GetEnvironmentVariableA("XNUWIN_WATCH_DIR", dir, sizeof dir)) {
        char fn[MAX_PATH + 64];
        snprintf(fn, sizeof fn, "%s\\watch-%lu.log", dir, (unsigned long)GetCurrentProcessId());
        HANDLE f = CreateFileA(fn, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) err = f;
    }
    for (;;) { Sleep(every * 1000); watch_once(err, bt); }
}

// XNUWIN_PROFILE=<ms>: a sampling profiler. Every that many ms, each thread running macOS code (not in a syscall)
// is stopped for its rip, and the function there counted (the shared cache's symbols); every 5 s the 30 commonest
// per thread, with their share of the samples, go to XNUWIN_WATCH_DIR's profile-<pid>.log (else stderr).
// XNUWIN_WATCH_ONLY picks the processes, as for XNUWIN_WATCH.
#define PROF_SLOTS 4096
static struct { uint32_t port; char name[96]; uint32_t n; } prof_tab[PROF_SLOTS];
static DWORD WINAPI profiler(LPVOID p) {
    DWORD every = (DWORD)(uintptr_t)p;
    extern const char *shreg_symbolize(uint64_t pc, char *out, size_t n);
    HANDLE out = GetStdHandle(STD_ERROR_HANDLE);
    char dir[MAX_PATH];
    if (GetEnvironmentVariableA("XNUWIN_WATCH_DIR", dir, sizeof dir)) {
        char fn[MAX_PATH + 64];
        snprintf(fn, sizeof fn, "%s\\profile-%lu.log", dir, (unsigned long)GetCurrentProcessId());
        HANDLE f = CreateFileA(fn, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) out = f;
    }
    uint64_t samples = 0, idle = 0; DWORD last = GetTickCount();
    for (;;) {
        Sleep(every);
        for (int i = 0; i < nthreads && i < 256; i++) {
            swapblk *b = threads[i];
            if (!b || b->sys_num || SuspendThread(b->thread) == (DWORD)-1) continue;
            CONTEXT c; c.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(b->thread, &c)) c.Rip = 0;
            ResumeThread(b->thread);
            char sym[160] = "?";
            if (!c.Rip || !shreg_symbolize(c.Rip, sym, sizeof sym)) { idle++; continue; }   // Windows code, or not in the cache
            char *plus = strrchr(sym, '+'); if (plus) *plus = 0;
            uint32_t h = (uint32_t)b->thread_port * 2654435761u;
            for (const char *s = sym; *s; s++) h = h * 31 + (unsigned char)*s;
            for (int k = 0; k < PROF_SLOTS; k++) {
                int j = (int)((h + (uint32_t)k) % PROF_SLOTS);
                if (!prof_tab[j].n) { prof_tab[j].port = b->thread_port; snprintf(prof_tab[j].name, sizeof prof_tab[j].name, "%s", sym); }
                if (prof_tab[j].port == b->thread_port && !strcmp(prof_tab[j].name, prof_tab[j].n ? sym : prof_tab[j].name)) { prof_tab[j].n++; break; }
            }
            samples++;
        }
        if (GetTickCount() - last < 5000) continue;
        last = GetTickCount();
        char buf[8192]; int l = snprintf(buf, sizeof buf, "[profile pid %ld] %llu samples in macOS code (%llu elsewhere)\n",
                                         (long)xnuwin_pid, (unsigned long long)samples, (unsigned long long)idle);
        for (int top = 0; top < 30 && l < (int)sizeof buf - 160; top++) {
            int best = -1;
            for (int j = 0; j < PROF_SLOTS; j++) if (prof_tab[j].n && (best < 0 || prof_tab[j].n > prof_tab[best].n)) best = j;
            if (best < 0) break;
            l += snprintf(buf + l, sizeof buf - l, "  %5.1f%%  thread 0x%x  %s\n", 100.0 * prof_tab[best].n / (samples ? samples : 1),
                          prof_tab[best].port, prof_tab[best].name);
            prof_tab[best].n = 0;                          // taken: the table starts again for the next 5 s
        }
        memset(prof_tab, 0, sizeof prof_tab);
        samples = idle = 0;
        DWORD w; WriteFile(out, buf, (DWORD)l, &w, NULL);
    }
}

void sig_init(void) {
    // XNUWIN_WATCH_ONLY=a|b: only processes whose command line has one of them (watching all of a boot slows it several times)
    const char *wo = getenv("XNUWIN_WATCH_ONLY");
    int watch = getenv("XNUWIN_WATCH") != NULL || getenv("XNUWIN_PROFILE") != NULL;
    if (watch && wo) {
        char w[256], *ctx = NULL;
        snprintf(w, sizeof w, "%s", wo);
        watch = 0;
        for (char *t = strtok_s(w, "|", &ctx); t && !watch; t = strtok_s(NULL, "|", &ctx)) watch = strstr(GetCommandLineA(), t) != NULL;
    }
    if (watch && getenv("XNUWIN_WATCH")) CloseHandle(CreateThread(NULL, 64 * 1024, watcher, (LPVOID)(uintptr_t)atoi(getenv("XNUWIN_WATCH")), 0, NULL));
    if (watch && getenv("XNUWIN_PROFILE")) CloseHandle(CreateThread(NULL, 64 * 1024, profiler, (LPVOID)(uintptr_t)atoi(getenv("XNUWIN_PROFILE")), 0, NULL));
    if (!xnuwin_pid) xnuwin_pid = (int32_t)(GetCurrentProcessId() / 4);   // macOS pids stay under PID_MAX (99999): see fork.c
    if (!xnuwin_pgid) xnuwin_pgid = xnuwin_pid;
    swapblk *b = blk();
    if (b) b->sigmask = exec_mask;         // execve keeps the mask (fork: sig_import, later)
    char mn[64], en[64];
    box_names(xnuwin_pid, mn, en, sizeof mn);
    // after execve the mapping already exists (the waiting process holds it): same mailbox
    box_map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(sigbox), mn);
    go = CreateEventA(NULL, TRUE, TRUE, NULL);
    if (box_map) box = MapViewOfFile(box_map, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(sigbox));
    box_event = CreateEventA(NULL, FALSE, FALSE, en);
    box_quit = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (box && box_event) {
        box->pgid = xnuwin_pgid;
        bsd_tables(&box->tab);
        box->winpid = (LONG)GetCurrentProcessId();
        box_thread = CreateThread(NULL, 64 * 1024, box_listener, NULL, 0, NULL);
    }
    SetConsoleCtrlHandler(on_ctrl, TRUE);
}

void sig_exec_handoff(void) {
    exec_waiting = 1;
    if (box_thread) { SetEvent(box_quit); WaitForSingleObject(box_thread, 2000); }
}

int sig_pid_alive(int32_t pid) {               // an xnuwin process with this macOS pid exists
    if (pid == xnuwin_pid) return 1;
    char mn[64], en[64];
    box_names(pid, mn, en, sizeof mn);
    HANDLE m = OpenFileMappingA(FILE_MAP_READ, FALSE, mn);
    if (m) CloseHandle(m);
    return m != NULL;
}

DWORD sig_box_tables(int32_t pid, proc_tables *t) {
    char mn[64], en[64];
    DWORD w = 0;
    box_names(pid, mn, en, sizeof mn);
    HANDLE m = OpenFileMappingA(FILE_MAP_READ, FALSE, mn);
    const sigbox *b = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, sizeof(sigbox)) : NULL;
    if (b) { w = (DWORD)b->winpid; *t = b->tab; UnmapViewOfFile(b); }
    if (m) CloseHandle(m);
    return w;
}

static sigbox *other_box(int32_t pid, DWORD access) {   // UnmapViewOfFile it
    char mn[64], en[64];
    box_names(pid, mn, en, sizeof mn);
    HANDLE m = OpenFileMappingA(access, FALSE, mn);
    sigbox *t = m ? MapViewOfFile(m, access, 0, 0, sizeof(sigbox)) : NULL;
    if (m) CloseHandle(m);
    return t;
}
int sig_job_news(int32_t pid, int options) {
    sigbox *t = other_box(pid, FILE_MAP_ALL_ACCESS);
    int st = 0;
    if (!t) return 0;
    if ((options & 2) && InterlockedCompareExchange(&t->news, 0, 1) == 1) st = t->stopped ? (t->stopped << 8 | 0177) : 0;   // WUNTRACED
    else if ((options & 0x10) && InterlockedCompareExchange(&t->news, 0, 2) == 2) st = D_SIGCONT << 8 | 0177;               // WCONTINUED
    UnmapViewOfFile(t);
    return st;
}
int sig_job_stopped(int32_t pid) {
    sigbox *t = other_box(pid, FILE_MAP_READ);
    int s = t ? t->stopped != 0 : 0;
    if (t) UnmapViewOfFile(t);
    return s;
}

// post sig to another process; 0 or a Darwin errno
static int post(int32_t pid, int sig) {
    if (pid == xnuwin_pid) { if (sig) sig_raise(sig); return 0; }
    char mn[64], en[64];
    box_names(pid, mn, en, sizeof mn);
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, mn);
    if (!m) {                                      // not an xnuwin process (or gone): a child we can end?
        extern int xnuwin_kill_child(int32_t pid, int sig);
        return xnuwin_kill_child(pid, sig) ? 0 : 3;            // ESRCH
    }
    sigbox *t = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(sigbox));
    int r = 0;
    if (!t) r = 3;
    else if (sig == D_SIGKILL) {                   // not catchable: end it from here, wherever it is
        HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)t->winpid);
        if (p) { TerminateProcess(p, SIG_EXIT_TAG | D_SIGKILL); CloseHandle(p); } else r = 1;   // EPERM
    } else if (sig) {
        InterlockedOr(&t->pending, (LONG)BIT(sig));
        HANDLE e = OpenEventA(EVENT_MODIFY_STATE, FALSE, en);
        if (e) { SetEvent(e); CloseHandle(e); } else r = 3;
    }
    if (t) UnmapViewOfFile(t);
    CloseHandle(m);
    return r;
}

static int do_kill(int32_t pid, int sig) {
    if (sig < 0 || sig >= NSIG) return 22;         // EINVAL
    extern int xnuwin_each_child(int (*fn)(int32_t pid, int sig), int sig);
    if (pid > 0) return post(pid, sig);
    // a process group: xnuwin-server knows who is in it
    int32_t pg = pid == 0 ? xnuwin_pgid : -pid, who[512];
    if (pid != -1) {
        int orphaned, us = 0, any = 0, k = procs_members(pg, who, 512, &orphaned);
        // no shell looks after the group: the terminal's stop signals do nothing, as on XNU (it could never go on)
        if (k && orphaned && (sig == 18 || sig == 21 || sig == 22)) return 0;
        for (int i = 0; i < k; i++) { if (who[i] == xnuwin_pid) us = 1; else if (!post(who[i], sig)) any = 1; }
        if (us) post(xnuwin_pid, sig);                 // us last
        if (us || any) return 0;
    }
    // (none known: this process and its children, or the group's leader)
    if (pid == -1 || pg == xnuwin_pgid) {
        xnuwin_each_child(post, sig);
        if (pid != -1) post(xnuwin_pid, sig);      // kill(-1) spares the caller, as on XNU
        return 0;
    }
    return post(pg, sig);                          // the group leader
}

int sig_kill(int32_t pid, int sig) { return do_kill(pid, sig); }   // pty.c: the foreground group
int sig_takes(swapblk *b, int sig) { return acts[sig].handler != SIG_IGN && !(b->sigmask & BIT(sig)); }   // neither ignored nor blocked

// ---- delivery --------------------------------------------------------------------
// The interrupted state is x86_thread_state64 order (rax rbx rcx rdx rdi rsi rbp
// rsp r8..r15 rip rflags cs fs gs) plus an fxsave image, as mcontext64 holds them.
extern void xnuwin_sig_enter(void *dst, const void *src, uint64_t len, void *regs) __attribute__((noreturn));
extern void xnuwin_resume_full(void *regs, const void *fx) __attribute__((noreturn));
enum { RAX, RBX, RCX, RDX, RDI, RSI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15, RIP, RFLAGS, CS };

// claim a pending signal this thread takes; 0 if none is left (default actions apply here)
static int take_signal(swapblk *b) {
    uint32_t want;
    while ((want = sig_deliverable(b))) {
        int s = LOWEST(want);
        if (!claim(b, s)) continue;                    // another thread took it
        if (acts[s].handler == SIG_DFL) {
            if (dfl_stops(s)) { job_stop(s); sig_park(); } else if (!dfl_ignores(s)) die(s);
            continue;
        }
        if (acts[s].handler == SIG_IGN) continue;
        return s;
    }
    return 0;
}

static void enter_handler(swapblk *b, int sig, const uint64_t ss[21], const uint8_t *fx) __attribute__((noreturn));

void sig_at_exit(swapblk *b, uint32_t num, const int64_t a[6], int64_t val, int err) {
    int sig = take_signal(b);
    if (!sig) return;
    // the interrupted state: the stub's call to the gate just returned (gate frame, kern.c)
    uint64_t *f = b->gate_frame;
    uint64_t ss[21] = { 0 };
    ss[RAX] = (uint64_t)val; ss[RDX] = (uint64_t)b->sys_second & ~(1ull << 63);
    ss[RBX] = f[-6]; ss[RDI] = f[-1]; ss[RSI] = f[-2]; ss[RBP] = f[0]; ss[RSP] = (uint64_t)(f + 2);
    ss[R8] = f[-3]; ss[R9] = f[-4]; ss[R10] = f[-5];
    ss[R12] = f[-7]; ss[R13] = f[-8]; ss[R14] = f[-9]; ss[R15] = f[-10];
    ss[RIP] = f[1]; ss[RFLAGS] = 0x202 | (err ? 1 : 0); ss[CS] = 0x2b;
    if (b->interrupted && (acts[sig].flags & SA_RESTART)) {
        // start the syscall over: back to the stub's call (5 bytes, both stub shapes, patch.c)
        // with the number and the arguments (the 7-byte stubs' thunk takes argument 4 from r10)
        ss[RIP] = f[1] - 5; ss[RAX] = num; ss[RFLAGS] = 0x202;
        ss[RDI] = (uint64_t)a[0]; ss[RSI] = (uint64_t)a[1]; ss[RDX] = (uint64_t)a[2];
        ss[RCX] = ss[R10] = (uint64_t)a[3]; ss[R8] = (uint64_t)a[4]; ss[R9] = (uint64_t)a[5];
    }
    _fxsave64(b->sig_fx);              // x87/SSE control state as it is (the vector registers are dead here)
    enter_handler(b, sig, ss, b->sig_fx);
}

// ---- asynchronous delivery: a thread running macOS code that makes no syscalls --------
// The raising thread suspends it; if it is in macOS code (not in the gate or any
// Windows code), its full context is saved and it is pointed at
// xnuwin_async_entry on its own stack, below the red zone. That enters
// sig_async_entry like a syscall would enter the gate.
void xnuwin_async_entry(void);
__asm__(
    ".text\n"
    ".globl xnuwin_async_entry\n"
    "xnuwin_async_entry:\n"            // rsp as interrupted, TEB macOS-shaped
    "  leaq -192(%rsp), %rsp\n"        // below the red zone (lea: the flags stay as they were)
    "  andq $-16, %rsp\n"
    "  subq $32, %rsp\n"
    "  callq sig_async_entry\n"
    "  ud2\n");

static int in_macos_code(uint64_t rip) {
    uint64_t off;
    return bsd_mapping_at(rip, &off) != NULL;      // a mapped Mach-O (never our exe, ntdll, trampolines)
}

// sidt/sgdt/smsw & co. (0F 00, 0F 01): with UMIP they fault and Windows
// emulates them in the kernel. libmalloc's nano allocator runs sidt for the
// CPU number. A thread stopped there is mid-emulation: redirecting it then makes
// the kernel raise the fault at our entry instead.
static int at_emulated_insn(uint64_t rip) {
    const uint8_t *p = (const uint8_t *)rip;
    int i = 0;
    while (i < 4 && ((p[i] & 0xF0) == 0x40 || p[i] == 0x66 || p[i] == 0xF2 || p[i] == 0xF3)) i++;   // REX, prefixes
    return p[i] == 0x0F && (p[i + 1] == 0x00 || p[i + 1] == 0x01);
}

static void kick(swapblk *b) {
    for (int tries = 0; tries < 50; tries++) {
        if (!b->in_mac || b->async_armed || b == blk()) return;
        if (SuspendThread(b->thread) == (DWORD)-1) return;
        CONTEXT *c = &b->async_ctx;
        c->ContextFlags = CONTEXT_FULL | CONTEXT_FLOATING_POINT;
        int retry = 0;
        if (b->in_mac && !b->async_armed && GetThreadContext(b->thread, c) && in_macos_code(c->Rip)) {
            if (at_emulated_insn(c->Rip)) retry = 1;
            else {
                b->async_armed = 1;
                // only rip changes (rsp stays): the stub steps below the red zone itself
                CONTEXT n = *c;
                n.Rip = (DWORD64)xnuwin_async_entry;
                n.ContextFlags = CONTEXT_CONTROL;
                if (!SetThreadContext(b->thread, &n)) b->async_armed = 0;
            }
        }
        ResumeThread(b->thread);
        if (!retry) return;
        Sleep(0);                      // let it get past that instruction
    }
}

void sig_async_entry(void) __attribute__((used, noreturn));
void sig_async_entry(void) {
    swapblk *b = blk();
    swap_to_windows(b);
    CONTEXT *c = &b->async_ctx;
    uint64_t ss[21] = { c->Rax, c->Rbx, c->Rcx, c->Rdx, c->Rdi, c->Rsi, c->Rbp, c->Rsp, c->R8, c->R9, c->R10, c->R11,
                        c->R12, c->R13, c->R14, c->R15, c->Rip, c->EFlags, 0x2b, 0, 0 };
    memcpy(b->sig_fx, &c->FltSave, 512);
    b->async_armed = 0;
    if (sig_stopped) sig_park();
    int sig = take_signal(b);
    if (sig) enter_handler(b, sig, ss, b->sig_fx);
    // another thread took it meanwhile: carry on where it was
    gregs *g = (gregs *)&b->sig_regs;
    *g = (gregs){ ss[RAX], ss[RBX], ss[RCX], ss[RDX], ss[RSI], ss[RDI], ss[RBP], ss[RSP], ss[R8], ss[R9], ss[R10], ss[R11],
                  ss[R12], ss[R13], ss[R14], ss[R15], ss[RIP], ss[RFLAGS] };
    swap_to_mac(b);
    xnuwin_resume_full(g, b->sig_fx);
}

// all registers, flags and the fxsave state (ms_abi: rcx = gregs*, rdx = fxsave image).
// rip, r11 and rflags go just below the target's red zone, which is free.
__asm__(
    ".text\n"
    ".globl xnuwin_resume_full\n"
    "xnuwin_resume_full:\n"
    "  movq %rcx, %r11\n"
    "  fxrstor64 (%rdx)\n"
    "  movq 56(%r11), %rax\n"          // the target rsp T
    "  movq 136(%r11), %rdx\n"
    "  movq %rdx, -152(%rax)\n"        // rflags
    "  movq 128(%r11), %rdx\n"
    "  movq %rdx, -144(%rax)\n"        // rip
    "  movq 88(%r11), %rdx\n"
    "  movq %rdx, -136(%rax)\n"        // r11
    "  leaq -152(%rax), %rsp\n"
    "  movq 0(%r11), %rax\n"
    "  movq 8(%r11), %rbx\n"
    "  movq 16(%r11), %rcx\n"
    "  movq 24(%r11), %rdx\n"
    "  movq 32(%r11), %rsi\n"
    "  movq 40(%r11), %rdi\n"
    "  movq 48(%r11), %rbp\n"
    "  movq 64(%r11), %r8\n"
    "  movq 72(%r11), %r9\n"
    "  movq 80(%r11), %r10\n"
    "  movq 96(%r11), %r12\n"
    "  movq 104(%r11), %r13\n"
    "  movq 112(%r11), %r14\n"
    "  movq 120(%r11), %r15\n"
    "  popfq\n"                        // rsp = T - 144
    "  leaq 144(%rsp), %rsp\n"         // T (lea leaves the flags alone)
    "  movq -136(%rsp), %r11\n"
    "  jmpq *-144(%rsp)\n");

// Build XNU's signal frame on the interrupted stack and enter _sigtramp.
static void enter_handler(swapblk *b, int sig, const uint64_t ss[21], const uint8_t *fx) {
    kaction act = acts[sig];
    if (act.flags & SA_RESETHAND) { acts[sig].handler = SIG_DFL; acts[sig].flags &= ~SA_SIGINFO; }
    if (!act.tramp) { LOG("%s handler without a trampoline\n", names[sig]); die(sig); }

    uint32_t oldmask = b->sig_use_saved ? b->sig_saved_mask : b->sigmask;
    b->sig_use_saved = 0;
    b->sigmask = (oldmask | act.mask | ((act.flags & SA_NODEFER) ? 0 : BIT(sig))) & ~UNBLOCKABLE;

    // the frame, top down from below the red zone: ucontext, siginfo, mcontext, return address
    enum { UCTX = 56, SINFO = 104, MCTX = 712 };            // user_ucontext64, siginfo (64-bit), mcontext64 (es, ss, fs)
    uint64_t top = (ss[RSP] - 128) & ~15ull;
    uint64_t uctx = top - UCTX, sinfo = (uctx - SINFO) & ~7ull, mctx = (sinfo - MCTX) & ~15ull;
    uint64_t sp = ((mctx - 8) & ~15ull) - 8;                // as at a function's entry: rsp = 8 mod 16
    uint64_t len = top - sp;
    if (len > sizeof b->sig_frame) die(sig);
    uint8_t *img = b->sig_frame;
    memset(img, 0, len);
#define AT(addr) (img + ((addr) - sp))
    *(uint64_t *)AT(sp) = 0;                                // _sigtramp never returns
    memcpy(AT(mctx) + 16, ss, 21 * 8);                      // __es (16 bytes), then __ss
    memcpy(AT(mctx) + 16 + 168 + 8, fx, 512);               // __fs: 8 reserved bytes, then the fxsave image
    int32_t *si = (int32_t *)AT(sinfo);
    si[0] = sig; si[1] = 0; si[2] = 0x10001;                // si_signo, si_errno, si_code = SI_USER
    si[4] = 501;                                            // si_uid
    uint8_t *uc = AT(uctx);
    *(uint32_t *)(uc + 4) = oldmask;                        // uc_sigmask: restored by sigreturn
    *(uint64_t *)(uc + 8) = ss[RSP];                        // uc_stack.ss_sp
    *(uint64_t *)(uc + 40) = MCTX;                          // uc_mcsize
    *(uint64_t *)(uc + 48) = mctx;                          // uc_mcontext
#undef AT
    memset(&b->sig_regs, 0, sizeof b->sig_regs);
    b->sig_regs.rdi = act.handler;
    b->sig_regs.rsi = (act.flags & SA_SIGINFO) ? UC_FLAVOR : UC_TRAD;
    b->sig_regs.rdx = (uint64_t)sig;
    b->sig_regs.rcx = sinfo;
    b->sig_regs.r8 = uctx;
    b->sig_regs.r9 = 0;                                     // token: sigreturn does not check it
    b->sig_regs.rsp = sp;
    b->sig_regs.rip = act.tramp;
    b->sig_regs.rflags = 0x202;
    b->interrupted = 0;
    VLOG("delivering %s to thread %lu (handler %p)\n", names[sig], GetCurrentThreadId(), (void *)act.handler);
    swap_to_mac(b);                                         // no Windows calls after this
    xnuwin_sig_enter((void *)sp, img, len, &b->sig_regs);
}

// sigreturn(uctx, infostyle, token): resume the state saved in the frame (the
// handler may have changed it, as XNU allows), registers, flags and FP state
static void sig_return(swapblk *b, uint64_t uctx) __attribute__((noreturn));
static void sig_return(swapblk *b, uint64_t uctx) {
    const uint8_t *uc = (const uint8_t *)uctx;
    const uint8_t *mc = (const uint8_t *)*(const uint64_t *)(uc + 48);
    const uint64_t *ss = (const uint64_t *)(mc + 16);
    b->sigmask = *(const uint32_t *)(uc + 4) & ~UNBLOCKABLE;
    gregs *g = (gregs *)&b->sig_regs;
    *g = (gregs){ ss[RAX], ss[RBX], ss[RCX], ss[RDX], ss[RSI], ss[RDI], ss[RBP], ss[RSP], ss[R8], ss[R9], ss[R10], ss[R11],
                  ss[R12], ss[R13], ss[R14], ss[R15], ss[RIP], (ss[RFLAGS] & 0xCD5) | 0x202 };   // user flags only
    memcpy(b->sig_fx, mc + 16 + 168 + 8, 512);
    swap_to_mac(b);
    xnuwin_resume_full(g, b->sig_fx);
}

// ---- SIGWINCH: watch the console size while someone has a handler -------------------
static DWORD WINAPI winch_watcher(LPVOID p) {
    (void)p;
    HANDLE out = CreateFileA("CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (out == INVALID_HANDLE_VALUE) return 0;
    SHORT w = 0, h = 0;
    for (;;) {
        CONSOLE_SCREEN_BUFFER_INFO ci;
        if (GetConsoleScreenBufferInfo(out, &ci)) {
            SHORT nw = (SHORT)(ci.srWindow.Right - ci.srWindow.Left + 1), nh = (SHORT)(ci.srWindow.Bottom - ci.srWindow.Top + 1);
            if (w && (nw != w || nh != h)) sig_raise(D_SIGWINCH);
            w = nw; h = nh;
        }
        Sleep(200);
    }
}

// ---- ITIMER_REAL: SIGALRM (alarm, setitimer; bash's read -t) -------------------------
// struct itimerval: it_interval, it_value; each a Darwin timeval (i64 sec, i32 usec + pad)
static HANDLE itimer;
static uint64_t itimer_interval_us, itimer_due;     // due: GetTickCount64 ms
static SRWLOCK itimer_lock = SRWLOCK_INIT;
static void CALLBACK itimer_fire(PVOID p, BOOLEAN f) {
    (void)p; (void)f;
    AcquireSRWLockExclusive(&itimer_lock);
    itimer_due = itimer_interval_us ? GetTickCount64() + itimer_interval_us / 1000 : 0;
    ReleaseSRWLockExclusive(&itimer_lock);
    sig_raise(14);                                  // SIGALRM
}
static uint64_t tv_us(const int64_t *tv) { return (uint64_t)tv[0] * 1000000 + (uint32_t)tv[1]; }
static void us_tv(uint64_t us, int64_t *tv) { tv[0] = (int64_t)(us / 1000000); tv[1] = (int64_t)(us % 1000000); }
static void itimer_get(int64_t *out) {             // 4 words: interval sec/usec, value sec/usec
    uint64_t now = GetTickCount64();
    us_tv(itimer_interval_us, out);
    us_tv(itimer_due > now ? (itimer_due - now) * 1000 : 0, out + 2);
}
static void itimer_set(const int64_t *in) {
    AcquireSRWLockExclusive(&itimer_lock);
    if (itimer) { DeleteTimerQueueTimer(NULL, itimer, NULL); itimer = NULL; }
    uint64_t value = tv_us(in + 2);
    itimer_interval_us = tv_us(in);
    itimer_due = 0;
    if (value) {
        DWORD ms = (DWORD)((value + 999) / 1000), period = (DWORD)((itimer_interval_us + 999) / 1000);
        if (CreateTimerQueueTimer(&itimer, NULL, itimer_fire, NULL, ms ? ms : 1, period, WT_EXECUTEDEFAULT))
            itimer_due = GetTickCount64() + ms;
    }
    ReleaseSRWLockExclusive(&itimer_lock);
}

// ---- syscalls ----------------------------------------------------------------------
int sig_syscall(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t *val, int *err) {
    switch (n) {
    case 46: {                                     // sigaction(sig, struct __sigaction *nsa, struct sigaction *osa)
        int s = (int)a1;
        if (s <= 0 || s >= NSIG || (a2 && (BIT(s) & UNBLOCKABLE))) { *err = 22; return 1; }
        if (a3) { uint64_t *o = (uint64_t *)a3; o[0] = acts[s].handler; ((uint32_t *)o)[2] = acts[s].mask; ((int32_t *)o)[3] = acts[s].flags; }
        if (a2) {
            memcpy(&acts[s], (void *)a2, sizeof acts[s]);
            acts[s].mask &= ~UNBLOCKABLE;
            if (getenv("XNUWIN_SIGTRACE")) LOG("sigaction(%s): handler %p flags 0x%x mask 0x%x\n", names[s], (void *)acts[s].handler, acts[s].flags, acts[s].mask);
            if (acts[s].handler == SIG_IGN || (acts[s].handler == SIG_DFL && dfl_ignores(s)))
                InterlockedAnd(&pending, ~(LONG)BIT(s));       // discarded, as POSIX says
            static int winch_started;
            if (s == D_SIGWINCH && acts[s].handler > SIG_IGN && !winch_started) {
                winch_started = 1;
                CloseHandle(CreateThread(NULL, 64 * 1024, winch_watcher, NULL, 0, NULL));
            }
        }
        return 1;
    }
    case 48: case 329: {                           // sigprocmask / __pthread_sigmask(how, set*, oset*): per thread
        uint32_t old = b->sigmask;
        if (a2) {
            uint32_t set = *(uint32_t *)a2;
            if (a1 == 1) b->sigmask |= set;                     // SIG_BLOCK
            else if (a1 == 2) b->sigmask &= ~set;               // SIG_UNBLOCK
            else if (a1 == 3) b->sigmask = set;                 // SIG_SETMASK
            else { *err = 22; return 1; }
            b->sigmask &= ~UNBLOCKABLE;
        }
        if (a3) *(uint32_t *)a3 = old;
        return 1;                                  // a newly unblocked signal is delivered on the way out
    }
    case 52:                                       // sigpending(set*)
        if (a1) *(uint32_t *)a1 = (uint32_t)(pending | b->sig_pending) & b->sigmask;
        return 1;
    case 111: case 410: {                          // sigsuspend(mask) (by value) / _nocancel
        b->sig_saved_mask = b->sigmask; b->sig_use_saved = 1;
        b->sigmask = (uint32_t)a1 & ~UNBLOCKABLE;
        while (sig_wait(b, 0, NULL, INFINITE) != -2) {}
        b->interrupted = 0;                        // never restarted
        *err = D_EINTR;
        return 1;
    }
    case 330: {                                    // __sigwait(set*, sig*)
        uint32_t set = a1 ? *(uint32_t *)a1 : 0;
        for (;;) {
            uint32_t p = (uint32_t)(pending | b->sig_pending) & set;
            if (p) {
                int s = LOWEST(p);
                if (claim(b, s)) { if (a2) *(int32_t *)a2 = s; return 1; }
                continue;
            }
            uint32_t m = b->sigmask;               // wait with the set unblocked, so raises reach us
            b->sigmask &= ~set;
            int r = sig_wait(b, 0, NULL, INFINITE);
            b->sigmask = m;
            b->interrupted = 0;
            if (r == -2 && !((uint32_t)pending & set)) { *err = D_EINTR; return 1; }
        }
    }
    case 37:                                       // kill(pid, sig, posix)
        if (a2 == 6 && ((int32_t)a1 == xnuwin_pid || !a1)) abort_report(b);
        *err = do_kill((int32_t)a1, (int)a2);
        return 1;
    case 328:                                      // __pthread_kill(thread_port, sig)
        if (a2 < 0 || a2 >= NSIG) { *err = 22; return 1; }
        if (a2 == 6) abort_report(b);
        *err = raise_thread((uint32_t)a1, (int)a2);
        return 1;
    case 184:                                      // sigreturn(uctx, infostyle, token)
        if (!a1) return 1;                         // libsystem_kernel registering its token
        sig_return(b, (uint64_t)a1);
    case 83: case 86: {                            // setitimer(which, new, old) / getitimer(which, cur)
        if (a1 != 0) { *err = 22; return 1; }      // ITIMER_REAL only (VIRTUAL/PROF: EINVAL)
        int64_t *cur = (int64_t *)(n == 86 ? a2 : a3);
        if (cur) itimer_get(cur);
        if (n == 83 && a2) itimer_set((const int64_t *)a2);
        return 1;
    }
    case 53:                                       // sigaltstack: none (handlers run on the thread's stack)
        if (a2) { memset((void *)a2, 0, 24); ((int32_t *)a2)[4] = 4; }   // ss_flags = SS_DISABLE
        return 1;
    }
    (void)val;
    return 0;
}

// ---- fork and execve ------------------------------------------------------------------
void sig_export(swapblk *b, sig_forkstate *s) {
    memcpy(s->acts, acts, sizeof acts);
    s->mask = b->sigmask;
    s->pgid = xnuwin_pgid;
    { extern int bsd_umask_get(void); s->umask = bsd_umask_get(); }
}
void sig_import(swapblk *b, const sig_forkstate *s) {
    memcpy(acts, s->acts, sizeof acts);
    b->sigmask = s->mask;
    xnuwin_pgid = s->pgid;
    { extern void bsd_umask_set(int); bsd_umask_set(s->umask); }
    if (box) box->pgid = xnuwin_pgid;
}
// execve keeps ignored signals ignored and the mask; caught ones go back to SIG_DFL
void sig_exec_state(char *out, size_t n) {
    uint32_t ign = 0;
    for (int s = 1; s < NSIG; s++) if (acts[s].handler == SIG_IGN) ign |= BIT(s);
    swapblk *b = blk();
    extern DWORD xnuwin_ppid(void);
    extern int bsd_umask_get(void);
    snprintf(out, n, "%u,%u,%ld,%ld,%lu,%d", ign, b ? b->sigmask : 0, (long)xnuwin_pid, (long)xnuwin_pgid, xnuwin_ppid(), bsd_umask_get());
}
// (called before the first thread_attach, which tells xnuwin-server our pid; sig_init applies the mask)
void sig_set_exec_state(const char *s) {
    unsigned ign = 0, mask = 0; long pid = 0, pgid = 0; unsigned long ppid = 1; int um = 022;
    if (sscanf(s, "%u,%u,%ld,%ld,%lu,%d", &ign, &mask, &pid, &pgid, &ppid, &um) < 5) return;
    { extern void bsd_umask_set(int); bsd_umask_set(um); }
    for (int i = 1; i < NSIG; i++) if (ign & BIT(i)) acts[i].handler = SIG_IGN;
    xnuwin_pid = (int32_t)pid; xnuwin_pgid = (int32_t)pgid;
    extern void xnuwin_set_ppid(DWORD);
    xnuwin_set_ppid((DWORD)ppid);
    exec_mask = mask & ~UNBLOCKABLE;
}
