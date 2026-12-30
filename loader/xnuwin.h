// Shared definitions for the xnuwin loader (xnuwin.c) and kernel (kern.c).
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LD_PATH 1024                   // macOS frameworks nest deep; Windows paths beyond MAX_PATH use \\?\ internally

extern int verbose;
#include "../common/logline.h"
#define LOG(...)  log_line("[xnuwin] " __VA_ARGS__)
#define VLOG(...) do { if (verbose) LOG(__VA_ARGS__); } while (0)
#define DIE(...)  do { LOG(__VA_ARGS__); fflush(stderr); ExitProcess(3); } while (0)

// ---- TEB swap ---------------------------------------------------------------
// GS always points at the TEB. While macOS code runs, TEB[0..0x1800) holds the
// thread's macOS TSD slots 0..767 (Apple's pthread: 256 internal + 512 dynamic
// pthread keys, all reached as gs:[key*8]); while Windows code runs it holds
// Windows' own fields. Every crossing swaps them (see spike1/RESULTS.md).
// A few slots keep Windows' values even while macOS code runs (SLOT_KEEP_*,
// our TLS slot).
//
// Only the slots in use are swapped: the set S of slots where either side has
// ever had a nonzero value. Outside S both sides are 0, so nothing to copy.
// Each crossing checks, in one read-only pass, whether the side that just ran
// wrote a slot outside S; such a slot joins S. A new TSD array (thread start,
// thread_set_tsd_base, fork) is scanned with swap_track_mac().
#define TSD_SLOTS 768
#define SLOT_KEEP_SELF 6               // TEB+0x30: NT Self (ntdll's NtCurrentTeb)
#define SLOT_PEB 12                    // TEB+0x60: NT PEB; also libc's localtime key, so NOT kept (see peb_stand_in)
#define SLOT_KEEP_DEALLOC 655          // TEB+0x1478: DeallocationStack (kernel stack growth)
#define SLOT_TLS_BASE 656              // TEB+0x1480: TlsSlots[]; ours finds the swap block
#define TEB_STACK_BASE 1               // TEB+0x08 NT_TIB.StackBase
#define XNUWIN_GS_TAIL 0x1FD0          // TEB tail: shadow of the pthread fields at %gs:-0x30..-0x8 (patch.c)
#define TEB_STACK_LIMIT 2              // TEB+0x10 NT_TIB.StackLimit

typedef struct swapblk {
    // Where the macOS slots live while Windows code runs. Initially own_tsd;
    // once libpthread sets a TSD base, the pthread's own tsd[] array, so
    // memory reads of self->tsd[] see current values at every crossing.
    uint64_t *mac;
    uint64_t win[TSD_SLOTS];           // Windows view while macOS runs
    uint64_t loaded[TSD_SLOTS];        // what swap_to_mac put in the TEB (see swap_to_windows)
    uint64_t own_tsd[TSD_SLOTS];
    uint64_t outside[TSD_SLOTS];       // ~0: slot not in S (0 on both sides); 0: in S, or kept
    uint16_t in_s[TSD_SLOTS];          // S as a list
    int ns;
    uint64_t *gs_shadow;               // TEB+XNUWIN_GS_TAIL: struct _pthread fields read as %gs:-0x30..-0x8 (or NULL)
    int in_mac;
    int is_mac_thread;                 // created by bsdthread_create (runs on a macOS stack)
    unsigned char *fallback_pthread;
    uint64_t peb_copy;                 // this thread's PEB copy, lent to slot 12 when macOS leaves it empty
    int peb_lent;
    uint32_t thread_port;
    uint64_t orig_stack_base, orig_stack_limit;  // Windows stack, restored before exit
    uint64_t exit_rsp;                 // Windows stack position to finish thread exit on
    uint64_t free_addr, free_size;     // macOS stack to release at exit
    HANDLE pipe;                       // this thread's connection to xnuwin-server
    // Per-thread syscall state. Kept here, not in __thread variables: MinGW's
    // thread-locals go through TEB+0x58, which holds a macOS TSD slot whenever
    // the TEB is macOS-shaped (e.g. inside the exception handler before the swap).
    uint64_t *gate_frame;              // the gate's frame for the current call: caller registers (fork)
    int64_t sys_second;                // second result register (rdx): fork, pipe
    int64_t a5_trace, a6_trace;
    // signals (signal.c)
    uint32_t sigmask;                  // blocked signals (per thread, as on macOS)
    volatile LONG sig_pending;         // signals for this thread alone (pthread_kill), not yet taken
    uint32_t sig_saved_mask;           // sigsuspend: the mask to restore after the handler
    int sig_use_saved;
    int interrupted;                   // this syscall was cut short by a signal (EINTR, or restart with SA_RESTART)
    volatile LONG in_io;               // in an interruptible ReadFile (CancelSynchronousIo ends it)
    SRWLOCK io_lock;
    HANDLE wake;                       // set when a signal this thread may take arrives
    HANDLE thread;                     // real handle to this thread (for CancelSynchronousIo)
    struct {                           // the registers to enter the handler (or resume) with, then the frame image
        uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8, r9, r10, r11, r12, r13, r14, r15, rip, rflags;
    } sig_regs;
    uint8_t sig_frame[1280];
    uint8_t sig_fx[512] __attribute__((aligned(16)));    // fxsave image: into the frame, back at sigreturn
    CONTEXT async_ctx;                 // asynchronous delivery: where the thread was stopped
    volatile LONG async_armed;         // redirected to the signal entry, not there yet
    // XNUWIN_WATCH (signal.c): the syscall this thread is in, if any
    volatile uint32_t sys_num;         // class << 24 | number; 0: not in a syscall
    int64_t sys_args[4];
    // workqueue threads (workq.c): their pthread_t (0: not one), stack bottom, and the unit of work they run
    uint64_t wq_self, wq_bottom;
    int wq_used, wq_kind;
    int wq_pp_fresh;                   // a new workqueue thread: its first thread_selfid sets tsd[4] = wq_pp (workq.c)
    uint64_t wq_pp;
    void *wq_wl;                       // the workloop it serves (W_WORKLOOP)
    // XNUWIN_TRACE_DIR (kern.c): what the current call adds to its record (a Mach message's ids, peers, XPC keys)
    char tr_detail[384];
    int tr_dlen;
} swapblk;

// inject.c's hooks write loaded[] by its offset: what they write to a slot is then what the TEB "was loaded with",
// so a later write through %gs of the slot's old value is not taken for "unchanged" at the next swap_to_windows
#define SWAPBLK_LOADED_OFF 0x1808
_Static_assert(__builtin_offsetof(swapblk, loaded) == SWAPBLK_LOADED_OFF, "swapblk layout: inject.c's hooks know it");

// kern.c: entering macOS code, and leaving a macOS stack
typedef struct { uint64_t rsp, rdi, rsi, rdx, rcx, r8, r9, target; } jumpregs;
void xnuwin_jump_mac(jumpregs *r) __attribute__((noreturn));
void xnuwin_call_on_stack(uint64_t rsp, void (*fn)(void *), void *arg) __attribute__((noreturn));
// what libpthread registered (bsdthread_register)
typedef struct {
    int registered;
    uint64_t threadstart, wqthread;
    uint32_t tsd_offset, mach_thread_self_offset, pthsize;
} kern_preg_t;
extern kern_preg_t preg;
// workq.c: workq_open, workq_kernreturn, kevent*, kqueue
int workq_syscall(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6,
                  int64_t *val, int *err);
#define WQ_FEATURES 0x400000DFu        // DISPATCHFUNC FINEPRIO BSDTHREADCTL SETSELF QOS_MAINTENANCE KEVENT WORKLOOP QOS_DEFAULT

extern DWORD tls_idx;                  // TlsAlloc index; TEB+0x1480+8*idx, outside the swap region

static inline uint64_t *teb64(void) { uint64_t *t; __asm__ volatile("movq %%gs:0x30, %0" : "=r"(t)); return t; }
static inline swapblk *blk(void) {
    swapblk *b;
    __asm__ volatile("movq %%gs:(%1), %0" : "=r"(b) : "r"((uint64_t)0x1480 + (uint64_t)tls_idx * 8));
    return b;
}
// Slot 12 (NT PEB) while macOS code runs: the thread's own macOS value if it has
// one, else its PEB copy is lent, so Windows exception dispatch still finds a
// PEB. The loan never reaches the macOS TSD array, so libc's localtime key
// destructor never sees (or frees) it.
//
// Slots are written two ways while macOS code runs: through %gs (the TEB) and,
// by libpthread's pthread_setspecific for dynamic keys, straight into the
// pthread's tsd[] in memory. So on the way out only slots whose TEB value
// changed since swap_to_mac are copied back; a memory write survives.
static inline void swap_add(swapblk *b, int i) {       // slot i joins S: 0 on both sides until now
    b->outside[i] = 0;
    b->in_s[b->ns++] = (uint16_t)i;
    b->win[i] = 0; b->loaded[i] = 0;
}
// does any slot outside S hold a nonzero value in v (or w)? (vectorized: no branches)
static inline uint64_t swap_strays(const swapblk *b, const uint64_t *v) {
    uint64_t any = 0;
    for (int i = 0; i < TSD_SLOTS; i++) any |= v[i] & b->outside[i];
    return any;
}
static inline uint64_t swap_strays2(const swapblk *b, const uint64_t *v, const uint64_t *w) {
    uint64_t any = 0;
    for (int i = 0; i < TSD_SLOTS; i++) any |= (v[i] | w[i]) & b->outside[i];
    return any;
}
void swap_init(swapblk *b);                        // kern.c: S empty, kept slots marked
void swap_track_mac(swapblk *b);                   // kern.c: b->mac is a new TSD array: its nonzero slots join S

static inline void swap_to_windows(swapblk *b) {
    uint64_t *t = teb64(), *m = b->mac, *l = b->loaded;
    if (swap_strays(b, t))                         // macOS wrote a new slot through %gs
        for (int i = 0; i < TSD_SLOTS; i++) if (t[i] & b->outside[i]) swap_add(b, i);
    for (int k = 0; k < b->ns; k++) {
        int i = b->in_s[k];
        if (t[i] != l[i]) m[i] = t[i];             // changed in the TEB; else a memory write survives
        t[i] = b->win[i];
    }
    if (b->peb_lent && m[SLOT_PEB] == b->peb_copy) m[SLOT_PEB] = 0;
    b->in_mac = 0;
}
static inline void swap_to_mac(swapblk *b) {
    uint64_t *t = teb64(), *m = b->mac, *l = b->loaded;
    // Windows wrote a new TEB field, or macOS code wrote a new slot straight into
    // its tsd[] in memory (libpthread does: the pointer-munge token in slot 7)
    if (swap_strays2(b, t, m))
        for (int i = 0; i < TSD_SLOTS; i++) if ((t[i] | m[i]) & b->outside[i]) swap_add(b, i);
    for (int k = 0; k < b->ns; k++) {
        int i = b->in_s[k];
        b->win[i] = t[i];
        t[i] = l[i] = m[i];
    }
    // On XNU the gs base is &pthread->tsd[0], and Apple's code reads the fields
    // just before it as %gs:-8 (thread id), -0x28 and -0x30 (stack bounds, in
    // ___chkstk_darwin). Here they come from the shadow before the TEB.
    if (b->gs_shadow && m != b->own_tsd)
        for (int i = 1; i <= 6; i++) b->gs_shadow[6 - i] = m[-i];
    b->peb_lent = !t[SLOT_PEB] && b->peb_copy;
    if (b->peb_lent) t[SLOT_PEB] = l[SLOT_PEB] = b->peb_copy;
    b->in_mac = 1;
}

// kern.c
swapblk *thread_attach(uint32_t thread_port);   // 0: let the server make one
void kern_init(void);
void xnuwin_gate(void);
// one request to xnuwin-server on this thread's connection; *outp (if given) must be freed
int64_t server_call(swapblk *b, uint32_t op, const uint64_t *args, int nargs, const void *payload, uint32_t plen,
                    uint64_t o[4], uint8_t **outp, uint32_t *outlen);

// fork.c: load all general registers and jump (ms_abi: rcx = gregs*); TEB must already be macOS-shaped
typedef struct { uint64_t rax, rbx, rcx, rdx, rsi, rdi, rbp, rsp, r8, r9, r10, r11, r12, r13, r14, r15, rip, rflags; } gregs;
void xnuwin_resume_mac(gregs *g) __attribute__((noreturn));

// inject.c: the only code that changes Apple's code (common/inject.h). inject_init
// reads the root's index (xnuwin-prep); inject_mapping applies the sites inside a
// mapping that holds the file's bytes [file_off, file_off + len) at p.
void inject_init(const char *root);
// whole: the file's bytes when it is not a Windows file (win_path NULL), else NULL
void inject_mapping(const char *mac_path, const char *win_path, const uint8_t *whole, uint64_t whole_len,
                    uint64_t file_off, unsigned char *p, uint64_t len);
#include "../common/inject.h"
// sites (file offsets) inside [file_off, file_off + len) of a file whose bytes there are at p
void inject_apply(const char *name, const char *from, const inject_site *sites, int n, uint64_t file_off, unsigned char *p, uint64_t len);
// a shared cache's sites per file: from its index under the root, or scanned now and saved
int inject_cache_sites(const uint8_t uuid[16], int nfiles, const inject_map *const *fmaps, const int *fnmaps,
                       int nimages, const int *img_file, const uint64_t *img_off, inject_site **sites, int *counts);

// bsd.c: file mappings (dyld maps every dylib with mmap)
int bsd_mmap_file(int64_t fd, uint64_t addr, uint64_t len, int prot, int flags, int64_t off, uint64_t *out);
void bsd_note_mapping(uint64_t base, uint64_t size, uint64_t off, const char *path);
const char *bsd_mapping_at(uint64_t addr, uint64_t *off);
typedef struct { uint64_t base, size, off; char path[160]; } fork_fmap;   // fork hands the table to the child
int bsd_export_maps(fork_fmap *out, int max);
void bsd_import_maps(const fork_fmap *in, int n);
typedef struct { uint64_t addr, len, base, secoff, sec; uint32_t shared, prot; } fork_fview;   // file views (bsd.c)
int bsd_fview_export(fork_fview *out, int max);
void bsd_fview_uninherit(void);
int bsd_fview_import(const fork_fview *in, int n);
int bsd_fview_free(uint64_t addr, uint64_t len);
int bsd_fview_writable(uint64_t addr, uint64_t len);
int bsd_fview_private(uint64_t addr, uint64_t len);
HANDLE bsd_fview_section(uint64_t addr, uint64_t size, int copy, uint64_t *off);

// xnuwin.c
void xnuwin_backtrace(uint64_t pc, uint64_t fp);
void xnuwin_at_exit(void);             // runs on every exit path (reports, flushing)
// where start-up time goes (-v prints it at exit): QueryPerformanceCounter ticks
void tmark(const char *what);                // XNUWIN_TIMES=1: "[t] microseconds pid what" on stderr
static inline uint64_t prof_now(void) { LARGE_INTEGER q; QueryPerformanceCounter(&q); return (uint64_t)q.QuadPart; }
extern uint64_t prof_start, prof_mmap, prof_patch, prof_fork_copy, prof_mmap_bytes;
extern int prof_maps;

// procs.c: tells xnuwin-server who this process is, at its start (path NULL: a fork child, its parent's program)
void procs_announce(swapblk *b, DWORD ppid, const char *path, int argc, char **argv);

// signal.c: POSIX signals. Delivered when a thread leaves a syscall (the gate),
// through the trampoline libc registered (Apple's _sigtramp), as XNU's sendsig does.
#define D_EINTR 4
#define D_SIGINT 2
#define D_SIGKILL 9
#define D_SIGPIPE 13
#define D_SIGCHLD 20
#define D_SIGWINCH 28
extern int32_t xnuwin_pid, xnuwin_pgid; // the macOS pid (kept across execve) and process group
void sig_init(void);                   // this process's signal mailbox and console control handler
void sig_thread_attach(swapblk *b);
void sig_thread_detach(swapblk *b);
void sig_raise(int sig);               // a signal for this process, from any thread
extern volatile LONG sig_stopped;      // the process is stopped (Ctrl-Z, SIGSTOP): each thread waits in sig_park
void sig_park(void);                   // until SIGCONT, if it is; the threads come here from the gate's exit and from waits
int sig_job_news(int32_t pid, int options);   // wait4: the status of a child that stopped or went on, not told yet; else 0
int sig_job_stopped(int32_t pid);      // is that process stopped (ps)
int sig_syscall(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t *val, int *err);
// at the end of every syscall: deliver a pending signal (does not return if it does)
void sig_at_exit(swapblk *b, uint32_t num, const int64_t a[6], int64_t val, int err);
uint32_t sig_deliverable(swapblk *b);  // pending signals this thread would take now
// interruptible blocking: wait for one of hs (or a signal); returns the index, -1 on timeout, -2 if a signal came
int sig_wait(swapblk *b, int n, const HANDLE *hs, DWORD ms);
// interruptible ReadFile (pipes, console); returns 0, or D_EINTR if a signal cut it short
int sig_read(swapblk *b, HANDLE h, void *buf, DWORD n, DWORD *got, BOOL *ok);
void sig_exec_handoff(void);           // execve: the new process takes over our mailbox
int sig_exit_code(int sig);            // the exit code of a process killed by sig
int sig_status_from_code(DWORD code);  // wait4: Darwin status from a child's exit code
typedef struct { uint64_t acts[32][3]; uint32_t mask; int32_t pgid, umask; } sig_forkstate;
void sig_export(swapblk *b, sig_forkstate *s);
void sig_import(swapblk *b, const sig_forkstate *s);
void sig_exec_state(char *out, size_t n);   // execve: dispositions and mask for the new image (--sig)
void sig_set_exec_state(const char *s);


const char *xnuwin_exe(void);          // ...\xnuwin.exe (xnuwin.c)
// a Windows process for macOS's program prog (NULL: a fork's child), under its name, run\<its name>.exe; it inherits handles
BOOL xnuwin_start(const char *prog, char *cmd, DWORD flags, void *env, const char *cwd, STARTUPINFOA *si, PROCESS_INFORMATION *pi);
#define EXEC_MOVED_TAG 0xE7000000u     // exit code of a process whose image an execve started anew: | its handle in the parent >> 2 (fork.c)
void bsd_exec_ready(DWORD from);       // the new image of an execve runs: the old one may go (bsd.c)
