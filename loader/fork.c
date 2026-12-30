// fork(), Cygwin-style, plus wait4().
//
// Windows has no fork. The parent (inside the fork syscall, with the macOS
// registers from the trap site) writes a "fork blob" into an inheritable
// section: registers, TSD slots, the macOS stack range, every tracked memory
// region (mem.c: everything dyld mapped, Mach VM, stacks, syscall trampolines),
// the fd table (handles made inheritable), cwd, and the pthread registration.
// Then it starts a new xnuwin.exe with --fork and waits for it to say "ready".
//
// The child reserves the parent's regions at the same addresses before
// anything else can take them, copies them from the parent with
// ReadProcessMemory, installs the fd table and TSD, switches to the copied
// macOS stack and resumes the macOS code right after the fork trap with
// rax = 0, rdx = 1 (Darwin's "child" convention).
//
// Only the pages the parent has written are copied: tracked memory is allocated
// with MEM_WRITE_WATCH, and the parent hands the child the list (plus any page
// in its working set, for writes the kernel made). The rest stays demand-zero:
// libmalloc's nano zone alone is 512 MB committed and almost all untouched.
//
// Only the forking thread exists in the child, as POSIX requires. The child is
// a new task for xnuwin-server (its own Mach ports), as on macOS.

#include "xnuwin.h"
#include "mem.h"
#include "../common/proto.h"
#include <psapi.h>

#define FORK_MAGIC 0x4B524F46u          // "FORK"
#define MAX_FORK_FDS 2560               // MAX_FDS (bsd.h)

typedef struct {
    int fd, kind, flags, cloexec, sfam, stype, connected, made;
    uint64_t handle, dir_pos, ofd;
    char mac_path[512];
} fork_fd;

typedef struct {
    uint32_t magic;
    DWORD parent_pid;                   // the parent's macOS pid (getppid)
    sig_forkstate sig;                  // dispositions, the forking thread's mask, process group
    uint64_t parent_proc;               // inheritable handle (VM read) to the parent
    uint64_t ready_event;               // inheritable
    CONTEXT ctx;                        // macOS registers at the fork trap
    uint64_t stack_lo, stack_hi;        // macOS main stack
    uint64_t tsd_ptr;
    uint64_t tsd[TSD_SLOTS];
    uint8_t preg[256];
    uint64_t preg_size;
    int nmaps;
    fork_fmap maps[2048];               // which file is mapped where (crash reports)
    int nfviews;
    fork_fview fviews[512];             // read-only file views: mapped again in the child, first
    char cwd[1024];
    int nregions;
    mregion regions[MEM_MAX_REGIONS];
    int nfds;
    fork_fd fds[MAX_FORK_FDS];
    uint64_t shreg_base;                // the shared region is mapped (shreg.c): the child maps it too
    uint64_t runs, nruns;               // in the parent: frun[nruns], the pages to copy, sorted
    uint8_t listed[MEM_MAX_REGIONS];    // region k: 1 = only its runs, 0 = all of it (no write watch)
} fork_blob;

typedef struct { uint64_t addr, len; } frun;

// The written (or resident) pages of each tracked region, as runs; listed[k] = 0 where
// Windows keeps no write list (then the child copies all that is committed).
static int run_cmp(const void *x, const void *y) {
    uint64_t a = ((const frun *)x)->addr, b = ((const frun *)y)->addr;
    return a < b ? -1 : a > b;
}
static frun *dirty_runs(const mregion *r, int n, uint8_t *listed, uint64_t *nruns) {
    uint64_t cap = 1024, cnt = 0;
    frun *runs = malloc(sizeof *runs * cap);
    for (int k = 0; k < n; k++) {
        listed[k] = 0;
        uint64_t pages = r[k].size >> 12;
        if (!pages || r[k].kind == MR_CODE) continue;
        uint8_t *bits = calloc(pages, 1);
        void **ww = malloc(sizeof *ww * pages);
        ULONG_PTR c = pages;
        DWORD gran = 0;
        if (GetWriteWatch(0, (void *)r[k].addr, r[k].size, ww, &c, &gran) == 0 && gran == 0x1000) {
            listed[k] = 1;
            for (ULONG_PTR i = 0; i < c; i++) bits[((uint64_t)ww[i] - r[k].addr) >> 12] = 1;
            PSAPI_WORKING_SET_EX_INFORMATION *ws = malloc(sizeof *ws * pages);
            for (uint64_t i = 0; i < pages; i++) ws[i].VirtualAddress = (void *)(r[k].addr + (i << 12));
            if (QueryWorkingSetEx(GetCurrentProcess(), ws, (DWORD)(sizeof *ws * pages))) {
                for (uint64_t i = 0; i < pages; i++) if (ws[i].VirtualAttributes.Valid) bits[i] = 1;
            } else listed[k] = 0;
            free(ws);
            for (uint64_t i = 0; listed[k] && i < pages;) {
                if (!bits[i]) { i++; continue; }
                uint64_t j = i;
                while (j < pages && bits[j]) j++;
                if (cnt == cap) { cap *= 2; runs = realloc(runs, sizeof *runs * cap); }
                runs[cnt++] = (frun){ r[k].addr + (i << 12), (j - i) << 12 };
                i = j;
            }
        }
        free(ww); free(bits);
    }
    qsort(runs, cnt, sizeof *runs, run_cmp);                   // regions come in tracking order
    *nruns = cnt;
    return runs;
}

// ---- shared with the rest of the loader -----------------------------------------
extern void xnuwin_child_cmdline(char *out, size_t n);
extern void *kern_preg(size_t *size);
int bsd_export_fds(fork_fd *out, int max);
void bsd_import_fds(const fork_fd *in, int n);
uint64_t xnuwin_stack_lo, xnuwin_stack_hi;     // the macOS main stack (set by main)

static DWORD ppid = 1;                  // 1: no xnuwin parent (launchd's pid)
static int has_parent;                  // an xnuwin parent passed --sig (launchd's children have ppid 1 too)
DWORD xnuwin_ppid(void) { return ppid; }
void xnuwin_set_ppid(DWORD p) { ppid = p; has_parent = 1; }
int xnuwin_from_windows(void) { return !has_parent; }   // the process Windows started

// ---- children (for wait4 and SIGCHLD) ----------------------------------------------
// A child's pid is its Windows pid: a fork child's macOS pid (execve keeps it).
static struct { DWORD pid; HANDLE h; int noted, given; } children[256];   // given: by the image before an execve
static int nchildren;
static SRWLOCK child_lock = SRWLOCK_INIT;
static HANDLE children_changed;

// A child that exec'd: its new image is another Windows process, and the old one ended when that ran, with the handle it
// put into this process for the new one in its exit code (bsd.c, exec_wait_finish). Under child_lock. 1: it goes on.
static int exec_moved(int k) {
    DWORD code = 0;
    if (!GetExitCodeProcess(children[k].h, &code) || (code & 0xFF000000u) != EXEC_MOVED_TAG) return 0;
    CloseHandle(children[k].h);
    children[k].h = (HANDLE)(uintptr_t)((uint64_t)(code & 0x00FFFFFFu) << 2);
    if (children[k].given) {           // (that handle may be in the image before us)
        extern DWORD sig_box_winpid(int32_t pid);
        DWORD w = sig_box_winpid((int32_t)children[k].pid);
        children[k].h = w ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, FALSE, w) : NULL;
        if (!children[k].h) children[k].h = CreateEventA(NULL, TRUE, TRUE, NULL);      // ended just now: no exit code to be had
    }
    return 1;
}

// SIGCHLD: one thread waits for any child not yet reported to exit
static DWORD WINAPI child_watcher(LPVOID p) {
    (void)p;
    for (;;) {
        HANDLE hs[MAXIMUM_WAIT_OBJECTS]; int idx[MAXIMUM_WAIT_OBJECTS], n = 0;
        hs[n++] = children_changed;
        AcquireSRWLockShared(&child_lock);
        for (int i = 0; i < nchildren && n < MAXIMUM_WAIT_OBJECTS; i++)
            if (!children[i].noted) { idx[n] = i; hs[n++] = children[i].h; }
        ReleaseSRWLockShared(&child_lock);
        DWORD r = WaitForMultipleObjects((DWORD)n, hs, FALSE, INFINITE);
        if (r == WAIT_OBJECT_0 || r >= WAIT_OBJECT_0 + (DWORD)n) continue;
        AcquireSRWLockExclusive(&child_lock);
        int k = idx[r - WAIT_OBJECT_0], ended = 1;
        if (k < nchildren && children[k].h == hs[r - WAIT_OBJECT_0]) { if (exec_moved(k)) ended = 0; else children[k].noted = 1; }
        else ended = 0;                // reaped, or already taken up as its new image: looked at again
        ReleaseSRWLockExclusive(&child_lock);
        if (ended) sig_raise(D_SIGCHLD);
    }
}

// A process's macOS pid is its Windows pid / 4 (Windows pids are multiples of 4, so they stay distinct):
// libxpc aborts on a peer pid above PID_MAX (99999), which Windows pids pass. pid: the Windows one.
void xnuwin_add_child(DWORD pid, HANDLE h) {
    AcquireSRWLockExclusive(&child_lock);
    if (!children_changed) {
        children_changed = CreateEventA(NULL, FALSE, FALSE, NULL);
        CloseHandle(CreateThread(NULL, 64 * 1024, child_watcher, NULL, 0, NULL));
    }
    if (nchildren < 256) { children[nchildren].pid = pid / 4; children[nchildren].h = h; children[nchildren].noted = children[nchildren].given = 0; nchildren++; }
    else CloseHandle(h);
    ReleaseSRWLockExclusive(&child_lock);
    SetEvent(children_changed);
}

// An execve: the new image has the same children (a shell's `job & exec program`). 0: no more, -1: not passed
int xnuwin_child_give(int i, char *spec, size_t n) {
    int r = 0;
    AcquireSRWLockExclusive(&child_lock);
    if (i < nchildren) {
        r = SetHandleInformation(children[i].h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) ? 1 : -1;
        snprintf(spec, n, "%lu:%llu", children[i].pid, (unsigned long long)(uintptr_t)children[i].h);
    }
    ReleaseSRWLockExclusive(&child_lock);
    return r;
}
void xnuwin_child_take(const char *spec) {
    unsigned long pid; unsigned long long h;
    if (sscanf(spec, "%lu:%llu", &pid, &h) != 2) return;
    SetHandleInformation((HANDLE)(uintptr_t)h, HANDLE_FLAG_INHERIT, 0);
    xnuwin_add_child(pid * 4, (HANDLE)(uintptr_t)h);
    AcquireSRWLockExclusive(&child_lock);
    for (int i = 0; i < nchildren; i++) if (children[i].pid == pid) children[i].given = 1;
    ReleaseSRWLockExclusive(&child_lock);
}

// a child that is not an xnuwin process any more (or not yet): end it, as the signal would
int xnuwin_kill_child(int32_t pid, int sig) {
    int found = 0;
    AcquireSRWLockExclusive(&child_lock);
    for (int i = 0; i < nchildren; i++)
        if (children[i].pid == (DWORD)pid) {
            found = 1;
            while (exec_moved(i)) ;
            if (sig) TerminateProcess(children[i].h, 0x5EC00000u | (UINT)sig);
        }
    ReleaseSRWLockExclusive(&child_lock);
    return found;
}

int xnuwin_each_child(int (*fn)(int32_t pid, int sig), int sig) {
    DWORD pids[256]; int n = 0;
    AcquireSRWLockShared(&child_lock);
    for (int i = 0; i < nchildren; i++) if (!children[i].noted) pids[n++] = children[i].pid;
    ReleaseSRWLockShared(&child_lock);
    for (int i = 0; i < n; i++) fn((int32_t)pids[i], sig);
    return n;
}

// ---- parent ---------------------------------------------------------------------------
int64_t xnuwin_fork(swapblk *b, int *err) {
    tmark("fork called");
    // The caller's state, from the gate's frame (kern.c): [0] its rbp, [1] the return
    // address in the stub, [-1..-10] rdi rsi r8 r9 r10 rbx r12 r13 r14 r15.
    uint64_t *f = b->gate_frame;
    if (!f) { LOG("fork: no gate frame\n"); *err = 78; return -1; }
    CONTEXT cx, *c = &cx;
    memset(c, 0, sizeof cx);
    c->Rbp = f[0]; c->Rip = f[1]; c->Rsp = (DWORD64)(f + 2);
    c->Rdi = f[-1]; c->Rsi = f[-2]; c->R8 = f[-3]; c->R9 = f[-4]; c->R10 = f[-5];
    c->Rbx = f[-6]; c->R12 = f[-7]; c->R13 = f[-8]; c->R14 = f[-9]; c->R15 = f[-10];
    c->EFlags = 0x202;
    if (b->is_mac_thread) LOG("fork from a secondary thread: the child continues on that thread's stack\n");

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof(fork_blob), NULL);
    if (!sec) { *err = 12; return -1; }
    fork_blob *fb = MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(fork_blob));
    fb->magic = FORK_MAGIC;
    fb->parent_pid = (DWORD)xnuwin_pid;
    sig_export(b, &fb->sig);
    HANDLE self = NULL, ready = CreateEventA(&sa, TRUE, FALSE, NULL);
    DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &self,
                    PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | SYNCHRONIZE, TRUE, 0);
    fb->parent_proc = (uint64_t)self;
    fb->ready_event = (uint64_t)ready;
    fb->ctx = *c;
    fb->stack_lo = xnuwin_stack_lo; fb->stack_hi = xnuwin_stack_hi;
    fb->tsd_ptr = (uint64_t)b->mac;
    memcpy(fb->tsd, b->mac, sizeof fb->tsd);   // TEB is Windows-shaped here: b->mac holds the macOS slots
    size_t psz;
    void *pr = kern_preg(&psz);
    fb->preg_size = psz < sizeof fb->preg ? psz : sizeof fb->preg;
    fb->nmaps = bsd_export_maps(fb->maps, 2048);
    fb->nfviews = bsd_fview_export(fb->fviews, 512);   // their handles inheritable until the child has started
    memcpy(fb->preg, pr, fb->preg_size);
    GetCurrentDirectoryA(sizeof fb->cwd, fb->cwd);
    { extern uint64_t shreg_base(void); fb->shreg_base = shreg_base(); }
    fb->nregions = mem_snapshot(fb->regions, MEM_MAX_REGIONS);
    uint64_t tf = prof_now();
    frun *runs = dirty_runs(fb->regions, fb->nregions, fb->listed, &fb->nruns);
    fb->runs = (uint64_t)runs;
    { LARGE_INTEGER f; QueryPerformanceFrequency(&f);
      VLOG("fork: %llu runs of written pages listed in %llu us\n", (unsigned long long)fb->nruns,
           (unsigned long long)((prof_now() - tf) * 1000000 / (uint64_t)f.QuadPart)); }
    fb->nfds = bsd_export_fds(fb->fds, MAX_FORK_FDS);   // handles made inheritable

    size_t cap = 65536;
    char *cmd = malloc(cap);
    xnuwin_child_cmdline(cmd, cap);
    size_t o = strlen(cmd);
    snprintf(cmd + o, cap - o, " --fork %llu", (unsigned long long)(uint64_t)sec);

    STARTUPINFOA si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si); si.cb = sizeof si;
    fflush(stdout); fflush(stderr);
    tmark("fork: starting the child");
    BOOL ok = xnuwin_start(NULL, cmd, 0, NULL, NULL, &si, &pi);
    tmark("fork: child created");
    bsd_fview_uninherit();
    free(cmd);
    int64_t pid = -1;
    if (ok) {
        CloseHandle(pi.hThread);
        HANDLE w[2] = { ready, pi.hProcess };
        DWORD r = WaitForMultipleObjects(2, w, FALSE, 60000);
        if (r == WAIT_OBJECT_0) { pid = pi.dwProcessId / 4; xnuwin_add_child(pi.dwProcessId, pi.hProcess); }
        else {
            DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
            LOG("fork: child did not start (wait %lu, exit 0x%lx)\n", r, code);
            CloseHandle(pi.hProcess);
        }
    }
    for (int i = 0; i < fb->nfds; i++)           // our inheritable duplicates: the child has its own now
        CloseHandle((HANDLE)fb->fds[i].handle);
    UnmapViewOfFile(fb);
    free(runs);
    CloseHandle(sec); CloseHandle(ready); CloseHandle(self);
    tmark("fork: back in the parent");
    if (pid < 0) { *err = 35; return -1; }       // EAGAIN
    b->sys_second = 0;                            // rdx = 0: parent
    return pid;
}

// ---- wait4 --------------------------------------------------------------------------------
// options: WNOHANG (1), WUNTRACED (2), WCONTINUED (0x10)
int64_t xnuwin_wait4(swapblk *b, int64_t pid, int32_t *status, int options, void *rusage, int *err) {
    if (rusage) memset(rusage, 0, 144);
    for (;;) {
        HANDLE hs[63]; int idx[63], n = 0, jobs = options & (2 | 0x10);
        AcquireSRWLockShared(&child_lock);
        for (int i = 0; jobs && i < nchildren; i++) {     // a child that stopped, or went on
            DWORD cpid = children[i].pid;
            int st = (pid <= 0 || cpid == (DWORD)pid) && WaitForSingleObject(children[i].h, 0) == WAIT_TIMEOUT ? sig_job_news((int32_t)cpid, options) : 0;
            if (!st) continue;
            ReleaseSRWLockShared(&child_lock);
            if (status) *status = st;
            return cpid;
        }
        for (int i = 0; i < nchildren && n < 63; i++)
            if (pid <= 0 || children[i].pid == (DWORD)pid) { hs[n] = children[i].h; idx[n] = i; n++; }
        ReleaseSRWLockShared(&child_lock);
        if (!n) { *err = 10; return -1; }         // ECHILD
        int r = (options & 1) ? (int)WaitForMultipleObjects((DWORD)n, hs, FALSE, 0) : sig_wait(b, n, hs, jobs ? 50 : INFINITE);
        if (jobs && !(options & 1) && r == -1) continue;  // look at the jobs again: no handle tells of a stop
        if (options & 1) { if (r == WAIT_TIMEOUT) return 0; if (r >= n) { *err = D_EINTR; return -1; } }
        else if (r < 0) { *err = D_EINTR; return -1; }   // a signal (SA_RESTART starts it over)
        AcquireSRWLockExclusive(&child_lock);
        int k = idx[r];
        if (k >= nchildren || children[k].h != hs[r]) { ReleaseSRWLockExclusive(&child_lock); continue; }   // reaped meanwhile
        if (exec_moved(k)) { ReleaseSRWLockExclusive(&child_lock); continue; }
        DWORD cpid = children[k].pid, code = 0;
        GetExitCodeProcess(children[k].h, &code);
        CloseHandle(children[k].h);
        children[k] = children[--nchildren];
        ReleaseSRWLockExclusive(&child_lock);
        if (children_changed) SetEvent(children_changed);
        if (status) *status = sig_status_from_code(code);    // Darwin wait status
        VLOG("wait4: child %lu exit code 0x%lx -> status 0x%x\n", cpid, code, sig_status_from_code(code));
        return cpid;
    }
}

// ---- child --------------------------------------------------------------------------------
static fork_blob *child_blob;
static HANDLE parent;

// Called first thing in a fork child: hold the parent's addresses.
int fork_child_reserve(uint64_t section) {
    child_blob = MapViewOfFile((HANDLE)section, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(fork_blob));
    if (!child_blob || child_blob->magic != FORK_MAGIC) return 0;
    parent = (HANDLE)child_blob->parent_proc;
    ppid = child_blob->parent_pid;
    int bad = 0;
    for (int i = 0; i < child_blob->nregions; i++) {
        mregion *r = &child_blob->regions[i];
        if (!VirtualAlloc((void *)r->addr, r->size, MEM_RESERVE | MEM_WRITE_WATCH, PAGE_NOACCESS)) bad++;
    }
    if (bad) LOG("fork child: %d regions were not free at the parent's addresses\n", bad);
    if ((bad = bsd_fview_import(child_blob->fviews, child_blob->nfviews))) LOG("fork child: %d file views not at the parent's addresses\n", bad);
    return 1;
}

static uint64_t fork_copied;                // bytes (XNUWIN_FORKPROF)
static frun *pruns;                         // the parent's list, read over
static uint64_t npruns;

// [a, b) of the parent: all of it, or (listed) only the parts in the parent's runs
// The parent's [s, e) into ours. Through a bounce buffer: ReadProcessMemory cannot write
// into write-watched pages (error 998), and ours are, for our own forks.
static uint8_t *bounce;
#define BOUNCE (1u << 20)
static int copy_bytes(uint64_t s, uint64_t e) {
    if (!bounce) bounce = VirtualAlloc(NULL, BOUNCE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (uint64_t a = s; a < e;) {
        uint64_t n = e - a < BOUNCE ? e - a : BOUNCE;
        SIZE_T got = 0;
        if (!ReadProcessMemory(parent, (void *)a, bounce, n, &got) || got != n) return 0;
        memcpy((void *)a, bounce, n);
        a += n;
    }
    fork_copied += e - s;
    return 1;
}

// [a, b) of the parent: all of it, or (listed) only the parts in the parent's runs
static int copy_part(uint64_t a, uint64_t b, int listed) {
    if (!listed) return copy_bytes(a, b);
    uint64_t lo = 0, hi = npruns;                       // the first run ending after a
    while (lo < hi) { uint64_t mid = (lo + hi) / 2; if (pruns[mid].addr + pruns[mid].len <= a) lo = mid + 1; else hi = mid; }
    for (uint64_t i = lo; i < npruns && pruns[i].addr < b; i++) {
        uint64_t s = pruns[i].addr > a ? pruns[i].addr : a, e = pruns[i].addr + pruns[i].len < b ? pruns[i].addr + pruns[i].len : b;
        if (!copy_bytes(s, e)) return 0;
    }
    return 1;
}

static int copy_range(uint64_t addr, uint64_t size, int listed) {
    // commit what the parent has committed in [addr, addr+size), and copy its contents
    uint64_t end = addr + size;
    while (addr < end) {
        MEMORY_BASIC_INFORMATION m;
        if (!VirtualQueryEx(parent, (void *)addr, &m, sizeof m)) return 0;
        uint64_t rend = (uint64_t)m.BaseAddress + m.RegionSize;
        if (rend > end) rend = end;
        if (m.State == MEM_COMMIT && !(m.Protect & PAGE_GUARD) && m.Protect != PAGE_NOACCESS) {
            void *p = VirtualAlloc((void *)addr, rend - addr, MEM_COMMIT, PAGE_READWRITE);
            if (!p || !copy_part(addr, rend, listed)) {
                LOG("fork child: cannot copy 0x%llx..0x%llx (%s, error %lu, protect 0x%lx)\n", (unsigned long long)addr,
                    (unsigned long long)rend, p ? "read" : "commit", GetLastError(), m.Protect);
                return 0;
            }
            DWORD old;
            VirtualProtect((void *)addr, rend - addr, m.Protect, &old);
        }
        addr = rend;
    }
    return 1;
}

__asm__(
    ".text\n"
    ".globl xnuwin_resume_mac\n"
    "xnuwin_resume_mac:\n"                 // ms_abi: rcx = gregs*; r11 is dead after `syscall` anyway
    "  movq %rcx, %r11\n"
    "  pushq 136(%r11)\n"
    "  popfq\n"                            // flags first: mov does not touch them
    "  movq 0(%r11), %rax\n"
    "  movq 8(%r11), %rbx\n"
    "  movq 16(%r11), %rcx\n"              // a restarted syscall needs it (argument 4)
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
    "  movq 56(%r11), %rsp\n"
    "  jmpq *128(%r11)\n"                  // rip (the gregs must stay valid: never on the target stack)
    // Signal delivery (signal.c): copy the prepared frame to the macOS stack, then
    // resume as above. ms_abi: rcx = dst, rdx = src, r8 = len, r9 = gregs*.
    ".globl xnuwin_sig_enter\n"
    "xnuwin_sig_enter:\n"
    "  movq %rcx, %rdi\n"
    "  movq %rdx, %rsi\n"
    "  movq %r8, %rcx\n"
    "  cld\n"
    "  rep movsb\n"
    "  movq %r9, %rcx\n"
    "  jmp xnuwin_resume_mac\n");

void fork_child_finish(swapblk *b) {
    fork_blob *fb = child_blob;
    {   // for proc_info: our parent and group; no path, the parent's program is ours
        extern DWORD xnuwin_ppid(void);
        procs_announce(b, xnuwin_ppid(), NULL, 0, NULL);
    }
    VLOG("fork child: copying %d regions of the parent's memory\n", fb->nregions);
    uint64_t t0 = prof_now();
    int failed = 0;
    npruns = fb->nruns;
    pruns = malloc(sizeof *pruns * (npruns ? npruns : 1));
    SIZE_T got = 0;
    if (npruns && (!ReadProcessMemory(parent, (void *)fb->runs, pruns, sizeof *pruns * npruns, &got) || got != sizeof *pruns * npruns)) {
        LOG("fork child: cannot read the parent's list of written pages: copying everything\n");
        memset(fb->listed, 0, sizeof fb->listed);
    }
    for (int k = 0; k < fb->nregions; k++) {
        mregion *r = &fb->regions[k];
        uint64_t tr = prof_now(), before = fork_copied;
        if (!copy_range(r->addr, r->size, fb->listed[k])) failed++;
        if (getenv("XNUWIN_FORKPROF") && fork_copied - before >= (1u << 20)) {
            LARGE_INTEGER f; QueryPerformanceFrequency(&f);
            LOG("fork child: region %p kind %d size %llu KB: %llu KB committed, %llu us\n", (void *)r->addr, r->kind,
                (unsigned long long)(r->size >> 10), (unsigned long long)((fork_copied - before) >> 10),
                (unsigned long long)((prof_now() - tr) * 1000000 / (uint64_t)f.QuadPart));
        }
        if (r->lazy) mem_track_lazy(r->addr, r->size, r->lazy);   // still committed as it is touched (mem.c)
        else mem_track(r->addr, r->size, r->kind);
    }
    free(pruns);
    if (failed) LOG("fork child: %d regions could not be copied\n", failed);
    prof_fork_copy = prof_now() - t0;
    VLOG("fork child: memory copied\n");
    tmark("child: memory copied");
    bsd_import_fds(fb->fds, fb->nfds);
    sig_import(b, &fb->sig);
    size_t psz;
    void *pr = kern_preg(&psz);
    memcpy(pr, fb->preg, fb->preg_size < psz ? fb->preg_size : psz);
    bsd_import_maps(fb->maps, fb->nmaps);
    if (fb->shreg_base) { extern void shreg_fork_child(HANDLE); shreg_fork_child(parent); }
    SetCurrentDirectoryA(fb->cwd);
    tmark("child: files, shared region");
    xnuwin_stack_lo = fb->stack_lo; xnuwin_stack_hi = fb->stack_hi;

    // TSD: the parent's slots; slot 3 is our own thread port. The array itself, when the child
    // has it at the same address: copied memory, or the shared region's data (the main thread's
    // pthread is libpthread's static data, which in a shared cache is there).
    extern int shreg_writable(uint64_t addr);
    int in_region = shreg_writable(fb->tsd_ptr);
    for (int k = 0; k < fb->nregions; k++)
        if (fb->tsd_ptr >= fb->regions[k].addr && fb->tsd_ptr < fb->regions[k].addr + fb->regions[k].size &&
            fb->regions[k].kind != MR_CODE) in_region = 1;
    b->mac = in_region ? (uint64_t *)fb->tsd_ptr : b->own_tsd;
    memcpy(b->mac, fb->tsd, sizeof fb->tsd);
    b->mac[3] = b->thread_port;
    swap_track_mac(b);

    gregs g;
    CONTEXT *c = &fb->ctx;
    g = (gregs){ 0, c->Rbx, 0, 1 /* rdx = 1: child */, c->Rsi, c->Rdi, c->Rbp, c->Rsp, c->R8, c->R9, c->R10, 0,
                 c->R12, c->R13, c->R14, c->R15, c->Rip /* back in the stub, after its call */, (c->EFlags & ~1ull) | 0x2 };
    SetEvent((HANDLE)fb->ready_event);
    CloseHandle((HANDLE)fb->ready_event);
    // fiber-style stack switch, then no Windows calls until we are in macOS code
    uint64_t *t = teb64();
    t[TEB_STACK_BASE] = fb->stack_hi;
    t[TEB_STACK_LIMIT] = fb->stack_lo;
    swap_to_mac(b);
    xnuwin_resume_mac(&g);
}
