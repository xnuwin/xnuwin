// xnuwin "kernel": what macOS userspace expects below libsystem_kernel.
//
//   - the gate: every syscall / Mach trap from Apple's libsystem_kernel (and dyld) enters here
//   - BSD syscalls (class 2): exit, read, write, getpid, mmap/munmap,
//     bsdthread_register/create/terminate, thread_selfid
//   - Mach traps (class 1): ports, mach_msg and semaphores are forwarded to
//     xnuwin-server, which owns all IPC; VM traps and thread_switch are local
//   - machdep traps (class 3): thread_fast_set_cthread_self64 (TSD base)
//
// Threads: bsdthread_create starts a Windows thread that runs macOS code on the
// libpthread-provided stack. Like a Windows fiber, the TEB's StackBase/StackLimit
// point at that stack while it runs, so Windows code entered through the gate
// sees a consistent stack. Exit returns to the Windows stack to free the macOS one.
// Each macOS thread has its own connection to the server.

#include "xnuwin.h"
#include "mem.h"
#include "../common/proto.h"

// ---- Darwin constants --------------------------------------------------------
#define SYSCALL_CLASS_MACH    1
#define SYSCALL_CLASS_UNIX    2
#define SYSCALL_CLASS_MDEP    3

#define D_EBADF   9
#define D_ENOMEM  12
#define D_EFAULT  14
#define D_EINVAL  22
#define D_ENOTSUP 45
#define D_ENOSYS  78

#define KERN_SUCCESS            0
#define KERN_INVALID_ADDRESS    1
#define KERN_NO_SPACE           3
#define KERN_INVALID_ARGUMENT   4

#define MACH_SEND_MSG      0x00000001
#define MACH_RCV_MSG       0x00000002

#define VM_FLAGS_ANYWHERE 1
#define VM_PROT_READ 1
#define VM_PROT_WRITE 2
#define VM_PROT_EXECUTE 4

#define D_MAP_FIXED 0x0010
#define D_MAP_ANON  0x1000

#define PTHREAD_START_CUSTOM 0x01000000

// ---- the gate ----------------------------------------------------------------
typedef struct { int64_t val; int64_t err; } sysret;   // rax:rdx (SysV)
__attribute__((sysv_abi)) sysret darwin_syscall(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t,
                                               int64_t num, uint64_t *stack_args, uint64_t *gate_frame);

// Callers (the exchanged stubs, patch.c) do `mov $num,%eax; call gate` with SysV arguments in rdi,rsi,rdx,rcx,r8,r9
// and any further arguments on their stack (mach_msg has 7). We pass num and a
// pointer to those stack arguments as arguments 7 and 8, and return like the
// Darwin kernel after `syscall`: rax = result, rdx = second result (fork, pipe),
// CF = error. darwin_syscall returns the error
// flag in bit 63 of rdx; `btr` moves it into CF and clears it.
//   at gate entry: [rsp] -> stub, [rsp+8] -> caller of stub, [rsp+16] = 7th arg
__asm__(
    ".text\n"
    ".globl xnuwin_gate\n"
    "xnuwin_gate:\n"
    "  pushq %rbp\n"
    "  movq %rsp, %rbp\n"
    // XNU's syscall path clobbers only rax, rdx, rcx, r11 and flags; Apple's
    // stubs rely on that (pipe() stores both fds through rdi afterwards).
    "  pushq %rdi\n"
    "  pushq %rsi\n"
    "  pushq %r8\n"
    "  pushq %r9\n"
    "  pushq %r10\n"
    // callee-saved registers too, so fork can rebuild the caller's whole state
    // from this frame (gate_frame[-6..-10]); darwin_syscall preserves them anyway
    "  pushq %rbx\n"
    "  pushq %r12\n"
    "  pushq %r13\n"
    "  pushq %r14\n"
    "  pushq %r15\n"
    "  andq $-16, %rsp\n"
    "  subq $32, %rsp\n"
    "  movl %eax, %eax\n"
    "  movq %rax, (%rsp)\n"            // arg 7: number
    "  leaq 24(%rbp), %r11\n"
    "  movq %r11, 8(%rsp)\n"           // arg 8: caller's stack arguments
    "  movq %rbp, 16(%rsp)\n"          // arg 9: this frame
    "  callq darwin_syscall\n"
    "  movq -8(%rbp), %rdi\n"
    "  movq -16(%rbp), %rsi\n"
    "  movq -24(%rbp), %r8\n"
    "  movq -32(%rbp), %r9\n"
    "  movq -40(%rbp), %r10\n"
    "  leave\n"
    "  btrq $63, %rdx\n"               // CF = error flag; rdx = second result
    "  ret\n");

// Enter macOS code on a new thread: load rsp and the six SysV argument registers
// from a struct, then jump. (ms_abi: rcx = struct)
__asm__(
    ".text\n"
    ".globl xnuwin_jump_mac\n"
    "xnuwin_jump_mac:\n"
    "  movq 0(%rcx), %rsp\n"
    "  movq 8(%rcx), %rdi\n"
    "  movq 16(%rcx), %rsi\n"
    "  movq 24(%rcx), %rdx\n"
    "  movq 40(%rcx), %r8\n"
    "  movq 48(%rcx), %r9\n"
    "  movq 56(%rcx), %rax\n"
    "  movq 32(%rcx), %rcx\n"
    "  jmpq *%rax\n");

// Switch to another stack and call fn(arg) there; never returns. (ms_abi)
__asm__(
    ".text\n"
    ".globl xnuwin_call_on_stack\n"
    "xnuwin_call_on_stack:\n"
    "  movq %rcx, %rsp\n"
    "  andq $-16, %rsp\n"
    "  subq $32, %rsp\n"               // shadow space
    "  movq %r8, %rcx\n"
    "  callq *%rdx\n"
    "  ud2\n");

// ---- connection to xnuwin-server ------------------------------------------------
static char pipe_name[128], server_exe[MAX_PATH];
static uint32_t task_port_name, host_port_name;
static volatile LONG64 last_server_start;

static void start_server(void) {
    LONG64 now = (LONG64)GetTickCount64(), last = last_server_start;
    if (last && now - last < 2000) return;            // one start attempt at a time
    if (InterlockedCompareExchange64(&last_server_start, now, last) != last) return;
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    char cmd[3 * MAX_PATH];
    extern const char *xnuwin_root(void);
    snprintf(cmd, sizeof cmd, "\"%s\" --root \"%s\"", server_exe, xnuwin_root());   // it mounts the root's OS cryptex
    // detached, inherits no handles: it outlives us and never holds our console or pipes
    if (CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, NULL, NULL, &si, &pi)) {
        VLOG("started %s (pid %lu)\n", server_exe, pi.dwProcessId);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    } else LOG("cannot start %s (error %lu)\n", server_exe, GetLastError());
}

static HANDLE connect_server(void) {
    for (int i = 0; i < 200; i++) {
        HANDLE h = CreateFileA(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD mode = PIPE_READMODE_MESSAGE;
            SetNamedPipeHandleState(h, &mode, NULL, NULL);
            return h;
        }
        DWORD e = GetLastError();
        if (e == ERROR_PIPE_BUSY) WaitNamedPipeA(pipe_name, 100);
        else { if (e == ERROR_FILE_NOT_FOUND) start_server(); Sleep(25); }
    }
    DIE("cannot reach xnuwin-server on %s\n", pipe_name);
}

static uint8_t *pipe_read(HANDLE h, uint32_t *len) {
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

// One synchronous request. *outp (if given) receives the reply payload (free it). cancelable: a failed read (the
// call cancelled with CancelSynchronousIo, or the connection gone) returns -1 instead of ending the process.
static int64_t rpc_hx(HANDLE pipe, uint32_t op, const uint64_t *args, int nargs, const void *payload, uint32_t plen,
                      xw_resp *resp, uint8_t **outp, uint32_t *outlen, int cancelable);
static int64_t rpc_h(HANDLE pipe, uint32_t op, const uint64_t *args, int nargs, const void *payload, uint32_t plen,
                     xw_resp *resp, uint8_t **outp, uint32_t *outlen) {
    return rpc_hx(pipe, op, args, nargs, payload, plen, resp, outp, outlen, 0);
}
static int64_t rpc(swapblk *b, uint32_t op, const uint64_t *args, int nargs, const void *payload, uint32_t plen,
                   xw_resp *resp, uint8_t **outp, uint32_t *outlen) {
    return rpc_h(b->pipe, op, args, nargs, payload, plen, resp, outp, outlen);
}
// A connection of its own for a helper thread that runs no macOS code (workq.c's port watchers)
HANDLE kern_connect(void) {
    HANDLE h = connect_server();
    char uv[16];
    uint64_t uid = GetEnvironmentVariableA("XNUWIN_UID", uv, sizeof uv) ? (uint64_t)atoi(uv) : 501;
    uint64_t a[3] = { 0, (uint64_t)(uint32_t)xnuwin_pid, 1ull << 32 | uid };
    xw_resp r;
    if (rpc_h(h, OP_HELLO, a, 3, NULL, 0, &r, NULL, NULL)) { CloseHandle(h); return NULL; }
    return h;
}
int64_t kern_call(HANDLE pipe, uint32_t op, uint64_t a0, uint64_t a1, uint64_t a2) {
    uint64_t a[3] = { a0, a1, a2 };
    xw_resp r;
    return rpc_h(pipe, op, a, 3, NULL, 0, &r, NULL, NULL);
}
// the same on a helper's connection that another thread may cancel (CancelSynchronousIo): -1 when it was cancelled
// or the connection failed, instead of ending the process. The connection is unusable after that: close it.
int64_t kern_call_cancelable(HANDLE pipe, uint32_t op, uint64_t a0, uint64_t a1, uint64_t a2) {
    uint64_t a[3] = { a0, a1, a2 };
    xw_resp r;
    return rpc_hx(pipe, op, a, 3, NULL, 0, &r, NULL, NULL, 1);
}
// the same, with the reply's payload (malloc'd; the caller frees it)
int64_t kern_call_out(HANDLE pipe, uint32_t op, uint64_t a0, uint64_t a1, uint64_t a2, uint8_t **out, uint32_t *outlen) {
    uint64_t a[3] = { a0, a1, a2 };
    xw_resp r;
    return rpc_h(pipe, op, a, 3, NULL, 0, &r, out, outlen);
}
static int64_t rpc_hx(HANDLE pipe, uint32_t op, const uint64_t *args, int nargs, const void *payload, uint32_t plen,
                      xw_resp *resp, uint8_t **outp, uint32_t *outlen, int cancelable) {
    uint32_t total = sizeof(xw_req) + plen;
    uint8_t *buf = malloc(total);
    xw_req *q = (xw_req *)buf;
    memset(q, 0, sizeof *q);
    q->op = op; q->len = plen;
    for (int i = 0; i < nargs; i++) q->a[i] = args[i];
    if (plen) memcpy(buf + sizeof *q, payload, plen);
    DWORD wrote = 0;
    BOOL ok = WriteFile(pipe, buf, total, &wrote, NULL);
    free(buf);
    uint32_t n = 0;
    uint8_t *in = ok ? pipe_read(pipe, &n) : NULL;
    if ((!in || n < sizeof(xw_resp)) && cancelable) { free(in); return -1; }
    if (!in || n < sizeof(xw_resp)) DIE("lost connection to xnuwin-server\n");
    memcpy(resp, in, sizeof *resp);
    if (outp) {
        *outlen = n - sizeof *resp;
        *outp = malloc(*outlen ? *outlen : 1);
        memcpy(*outp, in + sizeof *resp, *outlen);
    }
    free(in);
    return resp->ret;
}

int64_t server_call(swapblk *b, uint32_t op, const uint64_t *args, int nargs, const void *payload, uint32_t plen,
                    uint64_t o[4], uint8_t **outp, uint32_t *outlen) {
    xw_resp r;
    int64_t kr = rpc(b, op, args, nargs, payload, plen, &r, outp, outlen);
    if (o) memcpy(o, r.o, sizeof r.o);
    return kr;
}

static int64_t rpc_simple(swapblk *b, uint32_t op, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t *o0) {
    uint64_t a[3] = { a0, a1, a2 };
    xw_resp r;
    int64_t kr = rpc(b, op, a, 3, NULL, 0, &r, NULL, NULL);
    if (o0) *o0 = r.o[0];
    return kr;
}

// ---- SIP ------------------------------------------------------------------------------
// What System Integrity Protection keeps from writes (rootless.conf's main entries): the
// system volume's /System (not the data volume under /System/Volumes), /bin, /sbin, /usr
// (not /usr/local). The overlay's copies under /System are included: they stand for the
// sealed volume's files (tools/dev/launchd-ondemand.sh edits launchd's plists that way).
static int under(const char *p, const char *dir) {
    size_t n = strlen(dir);
    return !strncmp(p, dir, n) && (p[n] == '/' || !p[n]);
}
static int sip_denies_write(const char *p) {
    return (under(p, "/System") && !under(p, "/System/Volumes")) || under(p, "/bin") || under(p, "/sbin") ||
           (under(p, "/usr") && !under(p, "/usr/local"));
}
static int readable_mem(const void *p, size_t n) {
    MEMORY_BASIC_INFORMATION m;
    if (p) mem_prepare((uint64_t)p, n ? n : 1, 0);        // a lazy page not touched yet is readable (zeros): mem.c
    if (!p || !VirtualQuery(p, &m, sizeof m) || m.State != MEM_COMMIT || (m.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return 0;
    return (const uint8_t *)p + n <= (const uint8_t *)m.BaseAddress + m.RegionSize;
}
// [p, p+n) readable, across as many regions as it spans
static int readable_range(const void *p, size_t n) {
    const uint8_t *a = p, *end = a + n;
    while (a < end) {
        MEMORY_BASIC_INFORMATION m;
        if (!readable_mem(a, 1) || !VirtualQuery(a, &m, sizeof m)) return 0;
        a = (const uint8_t *)m.BaseAddress + m.RegionSize;
    }
    return 1;
}
// sandbox_check's arguments (libsystem_sandbox): u64 *result, pid, const char *operation,
// filter type (1: a path, 0xf0: an fd), path or fd, flags, ... *result: 1 denied, 0 allowed.
// Only "file-write-data" on a path or fd is answered; everything else stays allowed.
// No operation asks "is this process sandboxed?": yes once it was given a profile (calls 0 and 1; a child has its
// parent's). An XPC service that asks for a sandbox stops at once when told no (libxpc: "XPC service requested sandbox,
// but is not sandboxed!": every wallpaper extension). Nothing is enforced: it is what the program is told. About another
// process (a[1] is the pid asked about): no, as before; WindowServer refuses a sandboxed login window.
// Only extensions and XPC services are told so: with the sandboxed daemons told too (coreservicesd, trustd, cfprefsd,
// distnoted, ...) the desktop came up without a window; which of them, and what it then asks for, is not known yet.
static int sandboxed(void) {
    static int svc = -1;
    if (svc < 0) { const char *c = GetCommandLineA(); svc = strstr(c, ".appex/Contents/MacOS/") || strstr(c, ".xpc/Contents/MacOS/"); }
    char v[4];
    return svc && GetEnvironmentVariableA("XNUWIN_SANDBOXED", v, sizeof v) > 0;
}
static void sip_check(uint64_t *a) {
    if (readable_mem(a, 0x18) && !a[2] && readable_mem((void *)a[0], 8)) { *(uint64_t *)a[0] = (uint64_t)(a[1] == (uint64_t)xnuwin_pid && sandboxed()); return; }
    if (!readable_mem(a, 0x30) || !readable_mem((void *)a[0], 8) || !readable_mem((void *)a[2], 16) ||
        strcmp((const char *)a[2], "file-write-data")) return;
    extern const char *bsd_fd_mac_path(int64_t fd);
    extern const char *vfs_realpath(const char *, char *, size_t);
    char buf[LD_PATH];
    const char *p = a[3] == 1 && readable_mem((void *)a[4], 1) ? (const char *)a[4] : a[3] == 0xf0 ? bsd_fd_mac_path((int64_t)a[4]) : NULL;
    if (p) p = vfs_realpath(p, buf, sizeof buf);
    *(uint64_t *)a[0] = p && sip_denies_write(p);
}

// ---- virtual memory ------------------------------------------------------------------
static DWORD vm_prot_to_win(int p) {
    int r = p & VM_PROT_READ, w = p & VM_PROT_WRITE, x = p & VM_PROT_EXECUTE;
    if (x) return w ? PAGE_EXECUTE_READWRITE : (r ? PAGE_EXECUTE_READ : PAGE_EXECUTE);
    if (w) return PAGE_READWRITE;
    if (r) return PAGE_READONLY;
    return PAGE_NOACCESS;
}

// lazy: only reserved, committed as it is touched (mem.c); not for stacks, nor for memory filled at once
#define VM_MEMORY_STACK 30
// The cost of lazy memory: the red zone. macOS code may keep data in the 128 bytes below rsp (leaf functions do,
// without moving rsp), and a Windows exception writes its record and CONTEXT right there, before any handler runs.
// So the first touch of a lazy page, resumed by mem_fault, can overwrite a function's locals: vImage's
// vPremultipliedAlphaBlendWithPermute_RGBA8888_CV_avx2 (drawing a layer into a new buffer) then reads its row
// pointer as pixels (Terminal crashed reading 0x2c002c002c002c) or loops on a row count gone huge (Terminal hung).
// The WindowServer failures below are the same. Until lazy memory takes no faults, apps (run from an .app bundle:
// they draw) commit at once; daemons stay lazy for the commit they save. So do the others that draw: extensions
// (wallpaper, widgets), Quick Look, sips, and iconservicesagent, which crashed in that function at every icon (held after
// five crashes: no icons, and System Settings waited for it with no window). And the video decoder's and encoder's
// services: VCPHEVC, decoding a HEIC picture, crashed at a different place each time.
// Which tags: 52 and up (CGImage, CoreGraphics' data and shared memory, dyld, libdispatch, IOSurface, ...). Below
// that, lazy memory breaks WindowServer (the red zone): with 51 (VM_MEMORY_LAYERKIT, CoreAnimation's)
// its software compositor reads a NULL (vAlpha_Blend, address 0x88) on every run; with 0-49 (malloc's, untagged,
// Foundation's...) it now and then waits for good on a dispatch group in CompositorSW::CompositeLayersToDestination,
// its worker threads idle. XNUWIN_LAZY_TAGS=lo-hi picks the lazy tags instead (debugging); XNUWIN_EAGER_MEMORY: none.
// Any other process: from when it has vImage loaded (draws(): dyld's list of images, looked at again when it grew).
// secinitd draws an icon for an app's container, and crashed the same way: no sandboxed app started after that.
static int draws(void) {
    extern uint64_t xnuwin_dyld_info_addr;
    extern void mem_commit_lazy(uint64_t below);
    static volatile LONG yes, seen;
    if (yes) return 1;
    const uint8_t *ai = (const uint8_t *)(uintptr_t)xnuwin_dyld_info_addr;
    if (!ai) return 0;
    LONG n = *(const volatile LONG *)(ai + 4), i = seen;
    const uint64_t *arr = *(const uint64_t *const volatile *)(ai + 8);
    if (n == i || !arr) return 0;                  // (dyld clears the pointer while it changes the list)
    if (n < i) i = 0;
    for (; i < n; i++) {
        char p[256]; SIZE_T got = 0; uint64_t e[3];
        if (!ReadProcessMemory(GetCurrentProcess(), arr + 3 * i, e, sizeof e, &got) || !e[1]) return 0;
        for (size_t k = 0; k < sizeof p - 1; k += got) {      // the path may end near an unreadable page
            size_t room = 0x1000 - ((e[1] + k) & 0xFFF); if (room > sizeof p - 1 - k) room = sizeof p - 1 - k;
            if (!ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)(e[1] + k), p + k, room, &got) || !got) { p[k] = 0; break; }
            p[k + got] = 0;
            if (memchr(p + k, 0, got)) break;
        }
        if (strstr(p, "/vImage.framework/")) {
            if (!InterlockedExchange(&yes, 1)) mem_commit_lazy(64ull << 20);
            return 1;
        }
    }
    seen = n;
    return 0;
}
static int lazy_tag(uint32_t flags) {
    uint32_t tag = flags >> 24;
    if (tag == VM_MEMORY_STACK || getenv("XNUWIN_EAGER_MEMORY")) return 0;
    static int app = -1;
    if (app < 0) {
        const char *c = GetCommandLineA();
        app = (strstr(c, ".app/Contents/MacOS/") || strstr(c, ".appex/Contents/MacOS/") || strstr(c, "/iconservicesagent") ||
               strstr(c, "/usr/bin/sips") || strstr(c, "/usr/bin/qlmanage") || strstr(c, "QuickLook") ||
               strstr(c, "/VTDecoderXPCService") || strstr(c, "/VTEncoderXPCService")) && !getenv("XNUWIN_LAZY_TAGS");
    }
    if (app) return 0;
    const char *only = getenv("XNUWIN_LAZY_TAGS");
    if (!only && draws()) return 0;
    if (only) { int lo = atoi(only), hi = strchr(only, '-') ? atoi(strchr(only, '-') + 1) : lo; return (int)tag >= lo && (int)tag <= hi; }
    // malloc's regions (tiny 1 MB, small 8 MB) too, in every process but WindowServer, which breaks with the tags
    // below 52 lazy (malloc's, CoreAnimation's): about 9 MB of commit a process
    // (WebKit's GPU process composites pages with the same software renderer: vAlpha_Blend read 0x40 in it, and
    // Safari showed loaded pages blank)
    static int ws = -1;
    if (ws < 0) ws = strstr(GetCommandLineA(), "/WindowServer\"") != NULL || strstr(GetCommandLineA(), "/com.apple.WebKit.GPU\"") != NULL;
    return ws ? tag >= 52 : 1;
}
// debugging: XNUWIN_BIGALLOC=1, each allocation of 256 MB or more on stderr, with who asked (two frames up)
static void big_alloc_log(const char *how, uint64_t size, DWORD prot, int lazy, uint64_t flags) {
    static int on = -1;
    if (on < 0) on = getenv("XNUWIN_BIGALLOC") != NULL;
    if (!on || size < (256ull << 20)) return;
    uint64_t *gf = blk() ? blk()->gate_frame : NULL;
    fprintf(stderr, "[xnuwin] big alloc %s: %llu MB, prot 0x%lx, %s, flags 0x%llx, caller %p\n", how, (unsigned long long)(size >> 20),
            prot, lazy ? "reserved" : "committed", (unsigned long long)flags, gf ? (void *)gf[0] : NULL);
}
static void *vm_alloc(void *want, uint64_t size, DWORD prot, int lazy) {
    big_alloc_log("vm_alloc", size, prot, lazy, 0);
    void *p = place_alloc(want, size, lazy ? MEM_RESERVE | MEM_WRITE_WATCH : MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, lazy ? PAGE_NOACCESS : prot);
    if (p && lazy) mem_track_lazy((uint64_t)p, size, prot);
    else if (p) mem_track((uint64_t)p, size, MR_ANON);    // fork copies it (the pages written: write watch)
    return p;
}

// MAP_FIXED: replaces whatever is there with zero pages (inside one of our own
// allocations: committed and cleared; Windows cannot split an allocation).
static void *vm_alloc_over(void *want, uint64_t size, DWORD prot, int lazy) {
    MEMORY_BASIC_INFORMATION m;
    size = (size + 0xFFF) & ~0xFFFull;
    vm_late_wait((uint64_t)want, size);
    if (!VirtualQuery(want, &m, sizeof m) || m.State == MEM_FREE) return vm_alloc(want, size, prot, lazy);
    if (m.Type == MEM_MAPPED && bsd_fview_private((uint64_t)want, size) < 0) return NULL;   // over a file's view: not into the file
    void *p = VirtualAlloc(want, size, MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0, size);
    DWORD old;
    VirtualProtect(p, size, prot, &old);
    return p;
}

// ---- shared memory: memory entries -----------------------------------------------------
// Windows shares memory only through sections. Memory that is made to be shared, os_log's
// firehose buffers (mapped with the VM_MEMORY_GENEALOGY tag, then handed to logd as a memory
// entry), is a view of a pagefile section from the start; mach_make_memory_entry_64 on it makes
// a memory entry port (xnuwin-server keeps the section), and mach_vm_map of such a port maps
// a view of the same section. Other memory is private: no memory entry for it.
#define VM_MEMORY_GENEALOGY 78
#define SHARED_MAX 1024
static struct { uint64_t addr, size, secoff; HANDLE sec; } shared_views[SHARED_MAX];   // secoff: the view's offset in the section
static SRWLOCK shared_lock = SRWLOCK_INIT;

static void shared_add_at(uint64_t addr, uint64_t size, HANDLE sec, uint64_t secoff) {
    int i;
    AcquireSRWLockExclusive(&shared_lock);
    for (i = 0; i < SHARED_MAX; i++)
        if (!shared_views[i].addr) {
            shared_views[i].addr = addr; shared_views[i].size = size; shared_views[i].sec = sec; shared_views[i].secoff = secoff;
            break;
        }
    ReleaseSRWLockExclusive(&shared_lock);
    if (i == SHARED_MAX) {             // no memory entry can be made of it now
        LOG("shared memory: more than %d views; 0x%llx is not kept\n", SHARED_MAX, (unsigned long long)addr);
        CloseHandle(sec);
    }
}
static void shared_add(uint64_t addr, uint64_t size, HANDLE sec) { shared_add_at(addr, size, sec, 0); }
static void shared_remove(uint64_t addr) {             // its view is being unmapped
    AcquireSRWLockExclusive(&shared_lock);
    for (int i = 0; i < SHARED_MAX; i++)
        if (shared_views[i].addr == addr) { CloseHandle(shared_views[i].sec); shared_views[i].addr = 0; }
    ReleaseSRWLockExclusive(&shared_lock);
}
static int shared_starts(uint64_t addr) {              // a view kept here begins there (inside its Windows view: map_section)
    int y = 0;
    AcquireSRWLockShared(&shared_lock);
    for (int i = 0; i < SHARED_MAX && !y; i++) y = shared_views[i].addr == addr;
    ReleaseSRWLockShared(&shared_lock);
    return y;
}
static HANDLE shared_find(uint64_t addr, uint64_t *off) {   // the section under addr, and addr's offset in it
    HANDLE h = NULL;
    AcquireSRWLockShared(&shared_lock);
    for (int i = 0; i < SHARED_MAX; i++)
        if (shared_views[i].addr && addr >= shared_views[i].addr && addr < shared_views[i].addr + shared_views[i].size) {
            h = shared_views[i].sec; *off = addr - shared_views[i].addr + shared_views[i].secoff; break;
        }
    ReleaseSRWLockShared(&shared_lock);
    return h;
}

// A view of section sec (offset off, size bytes) at *addrp, or anywhere (64 KB aligned). Code is shared so too: OpenGL's software renderer gets
// what it runs from CVMServer (Chess crashed at its first glEnd), so memory made to be shared may be mapped to run
static int64_t map_section(HANDLE sec, uint64_t off, uint64_t size, uint64_t *addrp, int anywhere, int prot) {
    DWORD access = (prot & VM_PROT_WRITE) ? FILE_MAP_WRITE : FILE_MAP_READ;
    uint64_t in = anywhere ? off & 0xFFFF : 0;             // Windows maps from a multiple of 64 KB: from the one before
    off -= in;
    void *at = anywhere ? NULL : (void *)*addrp, *p = NULL;
    if (prot & VM_PROT_EXECUTE) p = place_map(sec, access | FILE_MAP_EXECUTE, off, (SIZE_T)(size + in), at);
    if (!p) p = place_map(sec, access, off, (SIZE_T)(size + in), at);        // (a file's section may not allow it)
    if (!p) return KERN_NO_SPACE;
    *addrp = (uint64_t)p + in;
    return KERN_SUCCESS;
}

// A page-file section is charged to Windows' commit limit whole, when it is made: a big one is worth a line
static void big_section(const char *what, uint64_t sz) {
    static volatile LONG64 total;      // and this process's, at every 64 MB
    LONG64 was = InterlockedExchangeAdd64(&total, (LONG64)sz);
    if (sz >= (32ull << 20)) LOG("%s: a %llu MB section (charged to the commit limit whole)\n", what, (unsigned long long)(sz >> 20));
    else if ((was >> 26) != ((was + (LONG64)sz) >> 26)) LOG("%s: %lld MB of sections made so far\n", what, (long long)((was + (LONG64)sz) >> 20));
}
// mach_vm_map of anonymous memory (no memory object) in this task: the trap, and the MIG routine
static int64_t vm_map_anon(uint64_t *addrp, uint64_t size, uint64_t mask, int flags, int cur_prot) {
    DWORD prot = vm_prot_to_win(cur_prot ? cur_prot : 3);
    void *p = NULL;
    // 256 MB or more: a reservation, committed as touched also in an app, whose eager commit is for the memory it
    // draws with. JavaScriptCore asks for its 4 GB structure heap so (4 GB aligned, read-write), and Safari took
    // 4 GB of Windows commit for it at start. (cur_prot 0 is not "none" here: callers pass it for the default,
    // read-write; CoreAnimation's image buffers, made shared memory at once, broke when they were only reserved.)
    int none = size >= (256ull << 20);
    if (!(flags & VM_FLAGS_ANYWHERE)) vm_late_wait(*addrp, size);
    if (((uint32_t)flags >> 24) == VM_MEMORY_GENEALOGY && mask <= 0xFFFF) {   // to be shared: a section (see above)
        uint64_t sz = (size + 0xFFF) & ~0xFFFull;
        big_section("mach_vm_map (to be shared)", sz);
        HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, (DWORD)(sz >> 32), (DWORD)sz, NULL);
        if (!sec) return KERN_NO_SPACE;
        int64_t kr = map_section(sec, 0, sz, addrp, (flags & VM_FLAGS_ANYWHERE) != 0, VM_PROT_READ | VM_PROT_WRITE);
        if (kr) { CloseHandle(sec); return kr; }
        shared_add(*addrp, sz, sec);
        return KERN_SUCCESS;
    }
    // VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE (0x4000) over memory we have: XNU puts fresh zero-filled memory there. Done
    // in place (a part of a view can't be unmapped on Windows): made writable, zeroed, given the asked protection.
    // JavaScriptCore remaps its config page so (WTF::setPermissionsOfConfigPage, in the shared cache's data) and
    // crashes when it fails: Safari, every WebKit client.
    if (!(flags & VM_FLAGS_ANYWHERE) && (flags & 0x4000) && *addrp && size) {
        uint64_t a = *addrp & ~0xFFFull, end = (*addrp + size + 0xFFF) & ~0xFFFull;
        int all = 1;
        for (uint64_t q = a; q < end && all;) {
            MEMORY_BASIC_INFORMATION mbi;
            if (!VirtualQuery((void *)q, &mbi, sizeof mbi) || mbi.State == MEM_FREE) all = 0;
            else q = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
        }
        // no access asked for: a guard page. libmalloc's guarded mode, which every process has a small chance of starting
        // in (MallocProbGuard=1: always), puts them in a region that is still only reserved: that failed (no space), and
        // the program stopped at its start, now and then (QuickLookUIService: "Failed to mprotect guard page")
        if (all && !cur_prot) {
            for (uint64_t q = a; q < end;) {
                MEMORY_BASIC_INFORMATION mbi;
                DWORD old;
                if (!VirtualQuery((void *)q, &mbi, sizeof mbi)) return KERN_NO_SPACE;
                uint64_t e = (uint64_t)mbi.BaseAddress + mbi.RegionSize;
                if (e > end) e = end;
                if (mbi.State == MEM_COMMIT) {                 // used before: zeroed, as fresh memory is once it is opened
                    if (!VirtualProtect((void *)q, e - q, PAGE_READWRITE, &old) && !VirtualProtect((void *)q, e - q, PAGE_WRITECOPY, &old)) return 2;
                    memset((void *)q, 0, e - q);
                }
                q = e;
            }
            return mem_protect_none(a, end - a) ? 2 : KERN_SUCCESS;
        }
        if (all) {
            DWORD old;
            mem_prepare(a, end - a, 1);                    // lazy pages committed (for writing)
            if (!VirtualProtect((void *)a, end - a, PAGE_READWRITE, &old) && !VirtualProtect((void *)a, end - a, PAGE_WRITECOPY, &old))
                return 2;                              // KERN_PROTECTION_FAILURE
            memset((void *)a, 0, end - a);
            if (prot != PAGE_READWRITE) VirtualProtect((void *)a, end - a, prot, &old);
            return KERN_SUCCESS;
        }
    }
    if (!(flags & VM_FLAGS_ANYWHERE)) p = vm_alloc((void *)*addrp, size, prot, none || lazy_tag((uint32_t)flags));
    else if (mask <= 0xFFFF) p = vm_alloc(NULL, size, prot, none || lazy_tag((uint32_t)flags));   // Windows allocations are 64 KB aligned anyway
    else {                             // larger alignment
        int lazy = none || lazy_tag((uint32_t)flags);       // malloc's regions come this way (1 MB aligned)
        big_alloc_log("aligned", size, prot, lazy, (uint64_t)flags | mask << 32);
        p = place_alloc_aligned(NULL, size, lazy ? MEM_RESERVE | MEM_WRITE_WATCH : MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH,
                                lazy ? PAGE_NOACCESS : prot, mask + 1);
        if (p && lazy) mem_track_lazy((uint64_t)p, size, prot);
        else if (p) mem_track((uint64_t)p, size, MR_ANON);
    }
    if (!p) return KERN_NO_SPACE;
    *addrp = (uint64_t)p;
    return KERN_SUCCESS;
}

// The mach_vm routines that touch our own memory, sent as MIG messages to our own task port: done
// here (xnuwin-server can't map memory into us). Returns 1 if handled (the reply is in rcv).
//   4811 mach_vm_map. Request (pack 4): header, body, object port descriptor at 28, NDR 40,
//        address 48, size 56, mask 64, flags 72, offset 76, copy 84, cur 88, max 92, inheritance 96
//        (100 bytes). Reply 4911: header, NDR 24, RetCode 32, address 36 (44 bytes).
//        No object: anonymous memory, as the trap. A memory entry: a view of its section.
//   4817 _mach_make_memory_entry. Request: header, body, parent port descriptor at 28, NDR 40,
//        size 48, offset 56, permission 64 (68 bytes). Reply 4917: header, body, object port
//        descriptor 28, NDR 40, size 48 (56 bytes); on error header, NDR 24, RetCode 32 (36 bytes).
#define MAP_MEM_NAMED_CREATE 0x020000
#define MAP_MEM_VM_COPY 0x200000
#define MAP_MEM_VM_SHARE 0x400000
// Private memory (one whole Windows allocation) as a section, for a memory entry. share: the
// section takes the memory's place (same address, same bytes: a view now), so the entry and
// this task see one memory; else a copy of it as it is now (MAP_MEM_VM_COPY). NULL if the
// memory is not a whole allocation of ours.
static HANDLE make_shareable(uint64_t addr, int share, int reuse, uint64_t *off) {   // reuse: a read-only copy may be an earlier one
    MEMORY_BASIC_INFORMATION m;
    if (VirtualQuery((void *)addr, &m, sizeof m) && m.Type == MEM_PRIVATE) {   // a lazy allocation: all of it committed
        uint64_t ab = (uint64_t)m.AllocationBase, ae = ab;                     // first, as it moves whole (mem.c)
        while (VirtualQuery((void *)ae, &m, sizeof m) && (uint64_t)m.AllocationBase == ab && m.State != MEM_FREE) ae += m.RegionSize;
        mem_commit_range(ab, ae - ab);
    }
    if (!VirtualQuery((void *)addr, &m, sizeof m) || m.State != MEM_COMMIT || m.Type != MEM_PRIVATE) return NULL;
    uint64_t base = (uint64_t)m.AllocationBase, end = base;
    DWORD prot = m.Protect;
    while (VirtualQuery((void *)end, &m, sizeof m) && (uint64_t)m.AllocationBase == base && m.State == MEM_COMMIT) end += m.RegionSize;
    if (VirtualQuery((void *)end, &m, sizeof m) && (uint64_t)m.AllocationBase == base) return NULL;   // partly reserved: not ours to move
    uint64_t sz = end - base;
    *off = addr - base;
    // A copy (MAP_MEM_VM_COPY) of memory that hasn't changed since the last copy: that copy again. XNU's copies are
    // copy-on-write and cost nothing until written; these are whole, and lsd hands its database out so, to every
    // client that asks: almost 1 GB of identical copies in a few seconds, each charged to the commit limit.
    static struct { uint64_t base, sz; HANDLE sec; uint8_t *view; } last[8];
    static SRWLOCK last_lk = SRWLOCK_INIT;
    if (!share && reuse) {
        AcquireSRWLockExclusive(&last_lk);
        for (int i = 0; i < 8; i++) {
            HANDLE d = NULL;
            if (last[i].base == base && last[i].sz == sz && !memcmp(last[i].view, (void *)base, (size_t)sz) &&
                DuplicateHandle(GetCurrentProcess(), last[i].sec, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                ReleaseSRWLockExclusive(&last_lk);
                return d;
            }
        }
        ReleaseSRWLockExclusive(&last_lk);
    }
    big_section("memory made shareable", sz);
    HANDLE sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, (DWORD)(sz >> 32), (DWORD)sz, NULL);
    uint8_t *tmp = sec ? place_map(sec, FILE_MAP_WRITE, 0, (SIZE_T)sz, NULL) : NULL;
    if (!tmp) { if (sec) CloseHandle(sec); return NULL; }
    if (!share) memcpy(tmp, (void *)base, (size_t)sz);
    if (!share && !reuse) { UnmapViewOfFile(tmp); return sec; }   // a writable copy: its own, always
    if (!share) {                      // kept as the latest copy of its range (the oldest of 8 goes)
        AcquireSRWLockExclusive(&last_lk);
        static int next;
        int i = 0;
        while (i < 8 && !(last[i].base == base && last[i].sz == sz)) i++;
        if (i == 8) i = next++ % 8;
        if (last[i].view) { UnmapViewOfFile(last[i].view); CloseHandle(last[i].sec); }
        HANDLE keep = NULL;
        DuplicateHandle(GetCurrentProcess(), sec, GetCurrentProcess(), &keep, 0, FALSE, DUPLICATE_SAME_ACCESS);
        if (keep) { last[i].base = base; last[i].sz = sz; last[i].sec = keep; last[i].view = tmp; }
        else { memset(&last[i], 0, sizeof last[i]); UnmapViewOfFile(tmp); }
        ReleaseSRWLockExclusive(&last_lk);
        return sec;
    }
    // the swap: free the private memory, map the section in its place (place_swap: in one step). Memory not made of a
    // placeholder is away for a moment; nothing of xnuwin's allocates in between (place_lk): another thread's small
    // allocation once took the hole, in coreservicesd, and the desktop never came. Nor does Windows' own heap.
    // Another thread that touches the memory meanwhile waits in place_fault; read-only first, so no write is missed.
    AcquireSRWLockExclusive(&place_lk);
    mem_untrack(base);                     // before the heap is held: mem.c allocates under its own lock
    HeapLock(GetProcessHeap());
    int slot = place_begin(base, sz);
    DWORD was;
    VirtualProtect((void *)base, (SIZE_T)sz, PAGE_READONLY, &was);
    memcpy(tmp, (void *)base, (size_t)sz);
    int done = place_swap(base, sz, sec);
    if (!done) VLOG("shared memory: 0x%llx (0x%llx bytes) is not made of a placeholder\n", (unsigned long long)base, (unsigned long long)sz);
    int freed = done || VirtualFree((void *)base, 0, MEM_RELEASE);
    DWORD ferr = freed ? 0 : GetLastError(), merr = done < 0 ? GetLastError() : 0;
    if (!freed || done < 0 || (!done && MapViewOfFileEx(sec, FILE_MAP_WRITE, 0, 0, (SIZE_T)sz, (void *)base) != (void *)base)) {
        if (freed && !done) merr = GetLastError();
        void *back = done < 0 ? (void *)base : VirtualAlloc((void *)base, (SIZE_T)sz, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);   // put it back
        HeapUnlock(GetProcessHeap());
        if (back) memcpy(back, tmp, (size_t)sz);
        if (back || !freed) mem_track(base, sz, MR_ANON);
        if (!freed || (back && prot != PAGE_READWRITE)) VirtualProtect((void *)base, (SIZE_T)sz, prot, &was);
        place_end(slot);
        ReleaseSRWLockExclusive(&place_lk);
        UnmapViewOfFile(tmp); CloseHandle(sec);
        LOG("mach_make_memory_entry_64: cannot turn 0x%llx (0x%llx bytes) into shared memory: %s error %lu%s\n",
            (unsigned long long)base, (unsigned long long)sz, freed ? "mapping" : "freeing", freed ? merr : ferr,
            back ? "" : "; the memory is lost");
        return NULL;
    }
    if (prot != PAGE_READWRITE) VirtualProtect((void *)base, (SIZE_T)sz, prot, &was);
    place_end(slot);
    HeapUnlock(GetProcessHeap());
    ReleaseSRWLockExclusive(&place_lk);
    UnmapViewOfFile(tmp);
    shared_add(base, sz, sec);
    return sec;
}
static void mig_error_reply(uint8_t *rcv, uint32_t reply_port, int id, int64_t kr) {
    static const uint8_t ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };   // NDR_record: little-endian ints
    memset(rcv, 0, 44);
    mach_msg_header_t *r = (void *)rcv;
    r->msgh_bits = 0x12;               // the reply port's send-once right, used up
    r->msgh_size = 36;
    r->msgh_local_port = reply_port;
    r->msgh_id = id + 100;
    memcpy(rcv + 24, ndr, 8);
    *(int32_t *)(rcv + 32) = (int32_t)kr;
}
static int64_t map_section(HANDLE sec, uint64_t off, uint64_t size, uint64_t *addrp, int anywhere, int prot);
// io_connect_map_memory_into_task (IOKit, 2863): a user client's shared memory, mapped here. xnuwin-server
// keeps it as a section (OP_IOCONNECT_MAP hands it over); the reply is made here, as XNU's would be.
static int local_iokit_map(swapblk *b, const uint8_t *msg, uint32_t send_size, uint8_t *rcv, uint32_t rcv_size, uint32_t option) {
    const mach_msg_header_t *h = (const void *)msg;
    if (h->msgh_id != 2863 || !(option & MACH_SEND_MSG) || !(option & MACH_RCV_MSG) || rcv_size < 52 || send_size < 72) return 0;
    // complex: into_task's descriptor, then NDR, memory_type, address, size, flags (packed to 4)
    uint32_t type = *(const uint32_t *)(msg + 48), flags = *(const uint32_t *)(msg + 68), reply_port = h->msgh_local_port;
    uint64_t addr = *(const uint64_t *)(msg + 52);
    uint64_t a[2] = { h->msgh_remote_port, type };
    xw_resp r;
    int64_t kr = rpc(b, OP_IOCONNECT_MAP, a, 2, NULL, 0, &r, NULL, NULL);
    uint64_t size = 0;
    if (!kr) {
        HANDLE sec = (HANDLE)(uintptr_t)r.o[0];
        size = r.o[1];
        kr = map_section(sec, r.o[2], size, &addr, (flags & 1) != 0 || !addr, VM_PROT_READ | VM_PROT_WRITE);   // kIOMapAnywhere
        if (!kr) shared_add_at(addr, size, sec, r.o[2]);   // a memory entry can be made of it (WindowServer shares the cursor memory)
        else CloseHandle(sec);
    }
    if (kr) { mig_error_reply(rcv, reply_port, 2863, kr); return 1; }
    static const uint8_t ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };
    memset(rcv, 0, 52);
    mach_msg_header_t *rh = (void *)rcv;
    rh->msgh_bits = 0x12; rh->msgh_size = 52; rh->msgh_local_port = reply_port; rh->msgh_id = 2963;
    memcpy(rcv + 24, ndr, 8);
    memcpy(rcv + 36, &addr, 8);
    memcpy(rcv + 44, &size, 8);
    return 1;
}
// mach_vm_remap with copy = FALSE of writable memory: one memory at two addresses. AttributeGraph (SwiftUI's engine)
// grows its table so: it maps four times the size, remaps the old table over its start, and goes on writing through
// pointers into the old one. With a copy those writes were lost (System Settings: "attribute failed to set an initial
// value"; Calculator: a free list that led to itself, 100 % CPU, no window).
// Windows shares only sections: the source's memory becomes one in place (make_shareable), and the target is a row of
// views of it, then private memory for what is left of the target's allocation (placeholders let one range hold both).
// Growing again finds the source made of such pieces. 1: done, *at the address; 0: not possible here.
static int share_piece(uint64_t a, uint64_t *left, uint64_t *off, HANDLE *dup) {     // the section view at a: bytes from a to its end
    int ok = 0;
    AcquireSRWLockShared(&shared_lock);
    for (int i = 0; i < SHARED_MAX && !ok; i++)
        if (shared_views[i].addr && a >= shared_views[i].addr && a < shared_views[i].addr + shared_views[i].size) {
            *left = shared_views[i].addr + shared_views[i].size - a;
            *off = a - shared_views[i].addr + shared_views[i].secoff;
            ok = DuplicateHandle(GetCurrentProcess(), shared_views[i].sec, GetCurrentProcess(), dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
        }
    ReleaseSRWLockShared(&shared_lock);
    return ok;
}
typedef PVOID (WINAPI *remap_va2_t)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
typedef PVOID (WINAPI *remap_mv3_t)(HANDLE, HANDLE, PVOID, ULONG64, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER *, ULONG);
static int remap_shared(uint64_t src, uint64_t size, uint64_t *at, int anywhere) {
    static remap_va2_t va2; static remap_mv3_t mv3;
    if (!mv3) {
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        va2 = (remap_va2_t)(void *)GetProcAddress(kb, "VirtualAlloc2"); mv3 = (remap_mv3_t)(void *)GetProcAddress(kb, "MapViewOfFile3");
    }
    if (anywhere && (size & 0xFFFF) && !((src | size) & 0xFFF)) {
        // A view must start on a 64 KB boundary, but may be of any number of pages. launchservicesd hands out a read-only
        // twin of its page (60 KB) so. It was a copy: every program saw the front application's number as it was at the
        // start, so the one asked to come forward when another quit took it for changed, and stayed behind.
        uint64_t left = 0, off = 0, o;
        HANDLE sec = NULL;
        if (!share_piece(src, &left, &off, &sec) && (!make_shareable(src, 1, 0, &o) || !share_piece(src, &left, &off, &sec))) return 0;
        void *v = left >= size && !(off & 0xFFFF) ? place_map(sec, FILE_MAP_WRITE, off, (SIZE_T)size, NULL) : NULL;
        if (!v) { CloseHandle(sec); return 0; }
        shared_add_at((uint64_t)(uintptr_t)v, size, sec, off);
        *at = (uint64_t)(uintptr_t)v;
        return 1;
    }
    uint64_t dst = anywhere ? 0 : *at, total = size;
    if (!va2 || !mv3 || ((src | size | dst) & 0xFFFF)) return 0;
    struct { uint64_t len, off; HANDLE sec; } pc[32];
    int n = 0;
    uint8_t *rest = NULL;
    for (uint64_t a = src; a < src + size; n++) {              // the source, as sections
        uint64_t left, off;
        if (n == 32) goto fail;
        if (!share_piece(a, &left, &off, &pc[n].sec)) {
            uint64_t o;
            if (!make_shareable(a, 1, 0, &o) || !share_piece(a, &left, &off, &pc[n].sec)) goto fail;
        }
        if (left > src + size - a) left = src + size - a;
        if ((left | off) & 0xFFFF) { n++; goto fail; }
        pc[n].len = left; pc[n].off = off;
        a += left;
    }
    if (!anywhere) {                                           // the target's allocation gives way (its tail is kept)
        MEMORY_BASIC_INFORMATION m;
        if (!VirtualQuery((void *)dst, &m, sizeof m)) goto fail;
        if (m.State != MEM_FREE) {
            if (m.Type != MEM_PRIVATE || (uint64_t)m.AllocationBase != dst) goto fail;
            uint64_t e = dst;
            while (VirtualQuery((void *)e, &m, sizeof m) && (uint64_t)m.AllocationBase == dst && m.State != MEM_FREE) e += m.RegionSize;
            total = e - dst;
            if (total < size || (total & 0xFFFF)) goto fail;
            if (total > size) {
                mem_commit_range(dst + size, total - size);
                SIZE_T got = 0;
                rest = malloc((size_t)(total - size));
                if (!rest || !ReadProcessMemory(GetCurrentProcess(), (void *)(dst + size), rest, (SIZE_T)(total - size), &got)) { free(rest); goto fail; }
            }
            mem_untrack(dst);
            VirtualFree((void *)dst, 0, MEM_RELEASE);
        }
    }
    uint64_t base = (uint64_t)(uintptr_t)va2(GetCurrentProcess(), (void *)dst, (SIZE_T)total, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, NULL, 0);
    if (!base) { LOG("mach_vm_remap: no room at 0x%llx (error %lu)\n", (unsigned long long)dst, GetLastError()); free(rest); goto fail; }
    uint64_t a = base;
    for (int i = 0; i < n; i++) {
        if (a + pc[i].len < base + total) VirtualFree((void *)a, (SIZE_T)pc[i].len, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER);   // split off
        if (mv3(pc[i].sec, GetCurrentProcess(), (void *)a, pc[i].off, (SIZE_T)pc[i].len, MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0) != (void *)a)
            LOG("mach_vm_remap: no view at 0x%llx + 0x%llx (error %lu)\n", (unsigned long long)a, (unsigned long long)pc[i].len, GetLastError());
        shared_add_at(a, pc[i].len, pc[i].sec, pc[i].off);
        a += pc[i].len;
    }
    if (total > size) {
        if (va2(GetCurrentProcess(), (void *)a, (SIZE_T)(total - size), MEM_RESERVE | MEM_COMMIT | MEM_REPLACE_PLACEHOLDER, PAGE_READWRITE, NULL, 0) == (void *)a) {
            memcpy((void *)a, rest, (size_t)(total - size));
            mem_track(a, total - size, MR_ANON);
        } else LOG("mach_vm_remap: no memory at 0x%llx (error %lu)\n", (unsigned long long)a, GetLastError());
        free(rest);
    }
    *at = base;
    return 1;
fail:
    while (n-- > 0) CloseHandle(pc[n].sec);
    return 0;
}
// mach_vm_remap (4813) within this task: the source pages copied to the target (fixed, overwriting, or anywhere),
// with the source's protection (writable memory with copy = FALSE is shared instead: remap_shared). libobjc places a copy of its trampoline code page next to a data page so
// (imp_implementationWithBlock); for read-only code a copy means the same as a shared mapping.
static int local_vm_remap(const uint8_t *msg, uint32_t send_size, uint8_t *rcv, uint32_t rcv_size, uint32_t option) {
    const mach_msg_header_t *h = (const void *)msg;
    uint32_t self = task_port_name ? task_port_name : 0x103;
    if (h->msgh_id != 4813 || !(option & MACH_SEND_MSG) || !(option & MACH_RCV_MSG) || rcv_size < 52 || send_size < 92 ||
        h->msgh_remote_port != self || *(const uint32_t *)(msg + 28) != self) return 0;
    // complex: src_task's descriptor, then NDR, target_address, size, mask, flags, src_address, copy, inheritance
    uint64_t addr = *(const uint64_t *)(msg + 48), size = *(const uint64_t *)(msg + 56), src = *(const uint64_t *)(msg + 76);
    int flags = *(const int32_t *)(msg + 72);
    uint32_t reply_port = h->msgh_local_port;
    MEMORY_BASIC_INFORMATION mi;
    mem_prepare(src, size, 0);                                 // lazy pages: committed first (mem.c)
    if (!(flags & 1)) mem_prepare(addr, size, 1);
    if (!size || !VirtualQuery((void *)src, &mi, sizeof mi) || mi.State != MEM_COMMIT) { mig_error_reply(rcv, reply_port, 4813, 1); return 1; }
    DWORD sprot = mi.Protect & 0xff, old;
    uint8_t *tmp = NULL;
    void *dst;
    if (sprot == PAGE_READWRITE && !*(const uint32_t *)(msg + 84)) {
        if (remap_shared(src, size, &addr, flags & 1)) { dst = (void *)(uintptr_t)addr; goto done; }
        LOG("mach_vm_remap: 0x%llx (0x%llx bytes) copied, not shared\n", (unsigned long long)src, (unsigned long long)size);
    }
    tmp = malloc((size_t)size);
    memcpy(tmp, (void *)src, (size_t)size);
    if (flags & 1) dst = place_alloc(NULL, (SIZE_T)size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);             // VM_FLAGS_ANYWHERE
    else {
        dst = (void *)addr;
        if (!VirtualQuery(dst, &mi, sizeof mi) || mi.State != MEM_COMMIT) dst = VirtualAlloc(dst, (SIZE_T)size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        else if (!VirtualProtect(dst, (SIZE_T)size, PAGE_READWRITE, &old)) dst = NULL;
    }
    if (!dst) { free(tmp); mig_error_reply(rcv, reply_port, 4813, 3); return 1; }                                  // KERN_NO_SPACE
    memcpy(dst, tmp, (size_t)size);
    free(tmp);
    VirtualProtect(dst, (SIZE_T)size, sprot, &old);
    FlushInstructionCache(GetCurrentProcess(), dst, (SIZE_T)size);
done:;
    int cur = sprot == PAGE_EXECUTE_READ ? 5 : sprot == PAGE_EXECUTE_READWRITE ? 7 : sprot == PAGE_READONLY ? 1 : 3;
    static const uint8_t ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };
    memset(rcv, 0, 52);
    mach_msg_header_t *rh = (void *)rcv;
    rh->msgh_bits = 0x12; rh->msgh_size = 52; rh->msgh_local_port = reply_port; rh->msgh_id = 4913;
    memcpy(rcv + 24, ndr, 8);
    uint64_t got = (uint64_t)(uintptr_t)dst;
    memcpy(rcv + 36, &got, 8);
    *(int32_t *)(rcv + 44) = cur;                      // cur_protection
    *(int32_t *)(rcv + 48) = 7;                        // max_protection
    return 1;
}
// mach_vm_copy (4807) and mach_vm_inherit (4803) within this task. mach_vm_copy(task, source, size, dest) copies
// the bytes into memory that must be mapped writable (XNU copies on write; a plain copy reads the same). OpenCL's CPU
// device fills each buffer so (clCreateBuffer with CL_MEM_COPY_HOST_PTR failed with CL_OUT_OF_HOST_MEMORY without it).
// mach_vm_inherit only matters to fork, which copies every mapping here: accepted.
// The older vm_map interface's vm_copy (3808) and vm_inherit (3804) are the same calls with the same 64-bit layout
// here: LaunchServices' store copies itself with vm_copy (CSStore2::VM::Copy), and without an answer Finder's sidebar
// waited for ever.
static int local_vm_copy(const uint8_t *msg, uint32_t send_size, uint8_t *rcv, uint32_t rcv_size, uint32_t option) {
    const mach_msg_header_t *h = (const void *)msg;
    uint32_t self = task_port_name ? task_port_name : 0x103;
    int id = h->msgh_id, copy = id == 4807 || id == 3808;
    if ((!copy && id != 4803 && id != 3804) || !(option & MACH_SEND_MSG) || !(option & MACH_RCV_MSG) || rcv_size < 44 ||
        send_size < (copy ? 56u : 52u) || h->msgh_remote_port != self || (h->msgh_bits & MACH_MSGH_BITS_COMPLEX)) return 0;
    uint32_t reply_port = h->msgh_local_port;
    if (!copy) { mig_error_reply(rcv, reply_port, id, 0); return 1; }
    uint64_t src = *(const uint64_t *)(msg + 32), size = *(const uint64_t *)(msg + 40), dst = *(const uint64_t *)(msg + 48);
    int64_t kr = 0;
    mem_prepare(dst, size, 1);         // ReadProcessMemory: lazy pages and the shared cache's data, before Windows
    mem_prepare(src, size, 0);         // writes the one and reads the other (mem.c)
    for (uint64_t a = dst & ~0xFFFull; a < dst + size && !kr; ) {   // the destination: mapped and writable throughout
        MEMORY_BASIC_INFORMATION mi;
        if (!VirtualQuery((void *)(uintptr_t)a, &mi, sizeof mi) || mi.State != MEM_COMMIT) kr = 1;   // KERN_INVALID_ADDRESS
        else if (!(mi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ||
                 (mi.Protect & PAGE_GUARD)) kr = 2;                                               // KERN_PROTECTION_FAILURE
        else a = (uint64_t)(uintptr_t)mi.BaseAddress + mi.RegionSize;
    }
    SIZE_T n = 0;                      // the source may be unreadable: ReadProcessMemory fails instead of faulting
    if (!kr && size && (!ReadProcessMemory(GetCurrentProcess(), (void *)(uintptr_t)src, (void *)(uintptr_t)dst, (SIZE_T)size, &n) || n != size))
        kr = 1;
    mig_error_reply(rcv, reply_port, id, kr);
    return 1;
}
// mach_vm_region (4816, and vm_region_64, 3824: the same layout here) of this task, VM_REGION_BASIC_INFO_64 (9): the
// region at the address or the next one after it. CoreAnimation asks it of an image's memory before it shares that with
// WindowServer (CA::Render::Shmem::new_shmem), and shares nothing when it fails: the wallpaper stayed empty. A lazy
// region (mem.c) is its protection whether touched yet or not. Read-only for good is what Windows won't make writable:
// a view of a file or a section made without write access.
extern uint32_t mem_lazy_prot(uint64_t a);
static int win_to_vm_prot(DWORD p) {
    if (p & PAGE_GUARD) return 0;
    switch (p & 0xff) {
    case PAGE_READONLY: return 1;
    case PAGE_READWRITE: case PAGE_WRITECOPY: return 3;
    case PAGE_EXECUTE: return 4;
    case PAGE_EXECUTE_READ: return 5;
    case PAGE_EXECUTE_READWRITE: case PAGE_EXECUTE_WRITECOPY: return 7;
    }
    return 0;
}
static int region_at(uint64_t a, MEMORY_BASIC_INFORMATION *m, int *prot) {   // 0: nothing is mapped there (m says how far)
    if (!VirtualQuery((void *)(uintptr_t)a, m, sizeof *m)) { m->RegionSize = 0; return 0; }
    uint32_t lz = m->State == MEM_FREE ? 0 : m->State == MEM_RESERVE ? mem_lazy_prot(a) : 0;
    *prot = win_to_vm_prot(m->State == MEM_RESERVE ? lz : m->Protect);
    return m->State != MEM_FREE;
}
static int local_vm_region(const uint8_t *msg, uint32_t send_size, uint8_t *rcv, uint32_t rcv_size, uint32_t option) {
    const mach_msg_header_t *h = (const void *)msg;
    int id = h->msgh_id;
    if ((id != 4816 && id != 3824) || !(option & MACH_SEND_MSG) || !(option & MACH_RCV_MSG) || send_size < 48 || rcv_size < 104 ||
        h->msgh_remote_port != (task_port_name ? task_port_name : 0x103)) return 0;
    uint64_t a = *(const uint64_t *)(msg + 32) & ~0xFFFull;
    if (*(const int32_t *)(msg + 40) != 9 || *(const uint32_t *)(msg + 44) < 9) { mig_error_reply(rcv, h->msgh_local_port, id, 4); return 1; }
    uint32_t reply_port = h->msgh_local_port;
    MEMORY_BASIC_INFORMATION m;
    int prot = 0, p2;
    while (!region_at(a, &m, &prot)) {
        if (!m.RegionSize) { mig_error_reply(rcv, reply_port, id, 1); return 1; }     // KERN_INVALID_ADDRESS: none left
        a = (uint64_t)(uintptr_t)m.BaseAddress + m.RegionSize;
    }
    uint64_t base = (uint64_t)(uintptr_t)m.BaseAddress, end = base + m.RegionSize;
    void *ab = m.AllocationBase; DWORD ap = m.AllocationProtect, type = m.Type;
    while (region_at(end, &m, &p2) && m.AllocationBase == ab && p2 == prot) end = (uint64_t)(uintptr_t)m.BaseAddress + m.RegionSize;
    uint64_t size = end - base;
    memset(rcv, 0, 104);
    mach_msg_header_t *r = (void *)rcv;
    r->msgh_bits = MACH_MSGH_BITS_COMPLEX | 0x12; r->msgh_size = 104; r->msgh_local_port = reply_port; r->msgh_id = id + 100;
    *(uint32_t *)(rcv + 24) = 1;                                   // one descriptor: the object's name, none
    rcv[28 + 10] = 17; rcv[28 + 11] = MACH_MSG_PORT_DESCRIPTOR;
    *(uint32_t *)(rcv + 44) = 1;                                   // NDR
    memcpy(rcv + 48, &base, 8); memcpy(rcv + 56, &size, 8);
    *(uint32_t *)(rcv + 64) = 9;
    int32_t *i = (int32_t *)(rcv + 68);                            // vm_region_basic_info_64, packed to 4
    i[0] = prot;
    i[1] = type == MEM_MAPPED && (win_to_vm_prot(ap) & 3) == 1 ? win_to_vm_prot(ap) : 7;
    i[2] = 1;                                                      // VM_INHERIT_COPY
    i[3] = type == MEM_MAPPED;                                     // shared
    return 1;
}
// task_info(mach_task_self(), TASK_DYLD_INFO (17)): dyld's all_image_infos, which dyld gave the kernel at its start
// (proc_info PROC_INFO_CALL_SET_DYLD_IMAGES: bsd.c keeps it). Answered here: {u64 address, u64 size, int format}.
// libpas (WebKit's allocator) asserts it succeeds, to see whether libSystem is up (all_image_infos+0x19).
uint64_t xnuwin_dyld_info_addr, xnuwin_dyld_info_size;
static int local_task_dyld_info(const uint8_t *msg, uint32_t send_size, uint8_t *rcv, uint32_t rcv_size, uint32_t option) {
    const mach_msg_header_t *h = (const void *)msg;
    if (h->msgh_id != 3405 || send_size < 40 || !(option & MACH_SEND_MSG) || !(option & MACH_RCV_MSG) || rcv_size < 60 ||
        h->msgh_remote_port != (task_port_name ? task_port_name : 0x103) || *(const int32_t *)(msg + 32) != 17 || !xnuwin_dyld_info_addr)
        return 0;
    uint32_t maxcnt = *(const uint32_t *)(msg + 36);
    if (maxcnt < 5) { mig_error_reply(rcv, h->msgh_local_port, 3405, 4); return 1; }   // KERN_INVALID_ARGUMENT
    mig_error_reply(rcv, h->msgh_local_port, 3405, 0);
    mach_msg_header_t *r = (void *)rcv;
    *(uint32_t *)(rcv + 36) = 5;                                   // count, then task_dyld_info (20 bytes)
    memcpy(rcv + 40, &xnuwin_dyld_info_addr, 8);
    memcpy(rcv + 48, &xnuwin_dyld_info_size, 8);
    *(int32_t *)(rcv + 56) = 1;                                    // TASK_DYLD_ALL_IMAGE_INFO_64
    r->msgh_size = 60;
    return 1;
}
static int local_vm_msg(swapblk *b, const uint8_t *msg, uint32_t send_size, uint8_t *rcv, uint32_t rcv_size, uint32_t option) {
    const mach_msg_header_t *h = (const void *)msg;
    if (local_task_dyld_info(msg, send_size, rcv, rcv_size, option)) return 1;
    // thread_suspend (3605) / thread_resume (3606) of one of our own threads: Windows suspends it (signal.c)
    if ((h->msgh_id == 3605 || h->msgh_id == 3606) && (option & MACH_SEND_MSG) && (option & MACH_RCV_MSG) && rcv_size >= 36) {
        extern int sig_thread_suspend(uint32_t port, int resume);
        int kr = sig_thread_suspend(h->msgh_remote_port, h->msgh_id == 3606);
        if (kr >= 0) { mig_error_reply(rcv, h->msgh_local_port, h->msgh_id, kr); return 1; }
    }
    // thread_set_exception_ports (3613) on one of our own threads: accepted, as task_set_exception_ports is by the
    // server (exceptions aren't delivered as Mach messages here; signals are). JavaScriptCore registers each thread
    // that runs JavaScript (WTF::registerThreadForMachExceptionHandling) and crashes when it fails: WebContent.
    if (h->msgh_id == 3613 && (option & MACH_SEND_MSG) && (option & MACH_RCV_MSG) && rcv_size >= 36) {
        extern int sig_thread_suspend(uint32_t port, int resume);
        if (sig_thread_suspend(h->msgh_remote_port, 2) == 0) { mig_error_reply(rcv, h->msgh_local_port, 3613, 0); return 1; }
    }
    if (local_iokit_map(b, msg, send_size, rcv, rcv_size, option)) return 1;
    if (local_vm_remap(msg, send_size, rcv, rcv_size, option)) return 1;
    if (local_vm_copy(msg, send_size, rcv, rcv_size, option)) return 1;
    if (local_vm_region(msg, send_size, rcv, rcv_size, option)) return 1;
    if ((h->msgh_id != 4811 && h->msgh_id != 4817) || !(option & MACH_SEND_MSG) || !(option & MACH_RCV_MSG) ||
        rcv_size < (h->msgh_id == 4811 ? 44u : 56u) ||
        h->msgh_remote_port != (task_port_name ? task_port_name : 0x103)) return 0;
    uint32_t reply_port = h->msgh_local_port, object = *(const uint32_t *)(msg + 28);
    static const uint8_t ndr[8] = { 0, 0, 0, 0, 1, 0, 0, 0 };
    if (h->msgh_id == 4811) {
        if (send_size < 100) return 0;
        uint64_t addr = *(const uint64_t *)(msg + 48), size = *(const uint64_t *)(msg + 56), mask = *(const uint64_t *)(msg + 64);
        uint64_t off = *(const uint64_t *)(msg + 76);
        int flags = *(const int32_t *)(msg + 72), cur = *(const int32_t *)(msg + 88);
        int64_t kr;
        if (!object) kr = vm_map_anon(&addr, size, mask, flags, cur);
        else {                         // a memory entry: its section, from xnuwin-server
            uint64_t a[1] = { object };
            xw_resp r;
            kr = rpc(b, OP_MEMENTRY_MAP, a, 1, NULL, 0, &r, NULL, NULL);
            if (!kr) {
                HANDLE sec = (HANDLE)(uintptr_t)r.o[0];
                if (!size) size = r.o[1];
                kr = off + size > r.o[1] ? KERN_INVALID_ARGUMENT
                   : map_section(sec, r.o[2] + off, size, &addr, (flags & VM_FLAGS_ANYWHERE) != 0, cur & (int)r.o[3]);
                // kept with the view: a memory entry can be made of it in turn (CVMServer hands a client's
                // memory on to CVMCompiler so; it was "not shareable here", and CVMServer crashed on the NULL)
                if (!kr) shared_add_at(addr, size, sec, r.o[2] + off);
                else CloseHandle(sec);
                if (kr) LOG("mach_vm_map: memory entry 0x%x (size 0x%llx, offset 0x%llx): asked for 0x%llx at +0x%llx, flags 0x%x, protection %d: 0x%llx\n",
                            object, (unsigned long long)r.o[1], (unsigned long long)r.o[2], (unsigned long long)size, (unsigned long long)off,
                            flags, cur, (unsigned long long)kr);
            } else LOG("mach_vm_map: port 0x%x is no memory entry here (0x%llx)\n", object, (unsigned long long)kr);
        }
        if (kr) { mig_error_reply(rcv, reply_port, 4811, kr); return 1; }
        memset(rcv, 0, 44);
        mach_msg_header_t *r = (void *)rcv;
        r->msgh_bits = 0x12; r->msgh_size = 44; r->msgh_local_port = reply_port; r->msgh_id = 4911;
        memcpy(rcv + 24, ndr, 8);
        memcpy(rcv + 36, &addr, 8);
        return 1;
    }
    if (send_size < 68) return 0;
    uint64_t size = *(const uint64_t *)(msg + 48), addr = *(const uint64_t *)(msg + 56), off = 0;
    int perm = *(const int32_t *)(msg + 64);
    if (object) {                      // a parent entry: not yet
        LOG("mach_make_memory_entry_64 of a parent entry: not supported yet\n");
        mig_error_reply(rcv, reply_port, 4817, KERN_INVALID_ARGUMENT); return 1;
    }
    HANDLE sec;
    uint64_t sz = (size + 0xFFF) & ~0xFFFull;
    if (perm & MAP_MEM_NAMED_CREATE) {  // new memory, not mapped yet
        big_section("mach_make_memory_entry_64 (new)", sz);
        sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, (DWORD)(sz >> 32), (DWORD)sz, NULL);
    } else {                           // memory we have: a section's view (see "shared memory"), or made one
        HANDLE mine = shared_find(addr, &off), fv = NULL;
        // memory mapped from a file (iconservicesagent's finished icon, copied to the program that asked)
        if (!mine) mine = fv = bsd_fview_section(addr, size, (perm & MAP_MEM_VM_COPY) != 0, &off);
        // without MAP_MEM_VM_COPY the entry shares the memory, as XNU's default named entry does (coreservicesd
        // shares a page with each client so: no flag at all)
        if (!mine) mine = make_shareable(addr, !(perm & MAP_MEM_VM_COPY), !(perm & 2), &off);        if (!mine || !DuplicateHandle(GetCurrentProcess(), mine, GetCurrentProcess(), &sec, 0, FALSE, DUPLICATE_SAME_ACCESS)) sec = NULL;
        if (!mine) LOG("mach_make_memory_entry_64: 0x%llx (size 0x%llx, permission 0x%x): not shareable here\n",
                       (unsigned long long)addr, (unsigned long long)size, perm);
        if (fv) CloseHandle(fv);
        else if (mine && (perm & MAP_MEM_VM_COPY) && !shared_find(addr, &(uint64_t){ 0 })) CloseHandle(mine);   // a copy's own section
    }
    if (!sec) { mig_error_reply(rcv, reply_port, 4817, KERN_INVALID_ARGUMENT); return 1; }
    uint64_t a[4] = { (uint64_t)(uintptr_t)sec, sz, off, (uint64_t)(perm & 7) }, o = 0;
    xw_resp r;
    int64_t kr = rpc(b, OP_MEMENTRY_NEW, a, 4, NULL, 0, &r, NULL, NULL);
    o = r.o[0];
    CloseHandle(sec);                  // the server has its own
    if (kr) { mig_error_reply(rcv, reply_port, 4817, kr); return 1; }
    memset(rcv, 0, 56);
    mach_msg_header_t *rh = (void *)rcv;
    rh->msgh_bits = MACH_MSGH_BITS_COMPLEX | 0x12; rh->msgh_size = 56; rh->msgh_local_port = reply_port; rh->msgh_id = 4917;
    *(uint32_t *)(rcv + 24) = 1;       // one descriptor: the entry's send right
    *(uint32_t *)(rcv + 28) = (uint32_t)o;
    rcv[28 + 10] = 17;                 // MACH_MSG_TYPE_PORT_SEND (moved to us)
    rcv[28 + 11] = MACH_MSG_PORT_DESCRIPTOR;
    memcpy(rcv + 40, ndr, 8);
    memcpy(rcv + 48, &sz, 8);
    return 1;
}

// A thread that ends wakes the one that joins it (ulock_wake), and that one frees its pthread, TSD and all, while the first
// is still on its way back from that call or in its last one, bsdthread_terminate. XNU touches a TSD no more then, but we
// swap it at every call. So the pages of a living thread's TSD are freed when that thread is gone, what is around them at once.
// One word for each thread: its TSD's address, and in the low bits which of the TSD's pages are to go. No lock: threads get suspended.
typedef struct lates { volatile LONG64 w[1022]; volatile LONG top; struct lates *volatile next; } lates;
static lates late;
static int vm_free_now(uint64_t addr, uint64_t size);
static int vm_free(uint64_t addr, uint64_t size);
static volatile LONG64 *late_add(uint64_t tsd) {
    for (lates *c = &late;; c = c->next) {
        for (int i = 0; i < 1022; i++)
            if (!c->w[i] && !InterlockedCompareExchange64(&c->w[i], (LONG64)tsd, 0)) {
                for (LONG t = c->top; t <= i; t = c->top) InterlockedCompareExchange(&c->top, i + 1, t);
                return &c->w[i];
            }
        if (c->next) continue;
        lates *n = VirtualAlloc(NULL, sizeof *n, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!n) return NULL;
        if (InterlockedCompareExchangePointer((void *volatile *)&c->next, n, NULL)) VirtualFree(n, 0, MEM_RELEASE);
    }
}
#define LATE_FIRST(t) ((t) & ~0xFFFull)
#define LATE_END(t) ((((t) & ~7ull) + TSD_SLOTS * 8 + 0xFFF) & ~0xFFFull)      // three pages at most
static LONG64 late_bits(uint64_t t, uint64_t addr, uint64_t end) {
    LONG64 m = 0;
    for (uint64_t p = LATE_FIRST(t), k = 0; p < LATE_END(t); p += 0x1000, k++) if (p + 0x1000 > addr && p < end) m |= 1 << k;
    return m;
}
static int late_free(uint64_t addr, uint64_t size) {   // 1: done, but for the pages a living thread's TSD is in: they go with it
    uint64_t end = addr + size;
    for (lates *c = &late; c; c = c->next)
        for (int i = 0; i < c->top; i++)
            for (;;) {
                LONG64 w = c->w[i], m = w ? late_bits((uint64_t)w, addr, end) : 0;
                if (!m) break;
                if (InterlockedCompareExchange64(&c->w[i], w | m, w) != w) continue;
                MEMORY_BASIC_INFORMATION q;
                if (VirtualQuery((void *)addr, &q, sizeof q) && q.Type == MEM_MAPPED) return 1;    // a view goes only whole: it stays
                if (addr < LATE_FIRST((uint64_t)w)) vm_free(addr, LATE_FIRST((uint64_t)w) - addr);
                if (end > LATE_END((uint64_t)w)) vm_free(LATE_END((uint64_t)w), end - LATE_END((uint64_t)w));
                return 1;
            }
    return 0;
}
static void late_end(volatile LONG64 *at) {            // the thread is off its macOS stack and TSD
    for (LONG64 done = 0;;) {
        LONG64 w = *at, m = w & 7 & ~done;
        if (m == late_bits((uint64_t)w, 0, ~0ull)) vm_free_now(LATE_FIRST((uint64_t)w), LATE_END((uint64_t)w) - LATE_FIRST((uint64_t)w));
        else for (int k = 0; k < 3; k++) if (m & (1 << k)) vm_free_now(LATE_FIRST((uint64_t)w) + k * 0x1000, 0x1000);
        done |= m;
        if (InterlockedCompareExchange64(at, 0, w) == w) return;
    }
}
// something new is put at a fixed address where such pages may wait: their thread is as good as gone, so for a moment we
// wait for it. If it stays (100 ms), the pages are the new owner's: not freed later. A fork's child has no such list: it is a
// new process, and only the forking thread is in it.
void vm_late_wait(uint64_t addr, uint64_t size) {
    uint64_t since = 0;
    for (lates *c = &late; c; c = c->next)
        for (int i = 0; i < c->top; i++)
            for (int n = 0;; n++) {
                LONG64 w = c->w[i];
                if (!(w & 7) || !(w & 7 & late_bits((uint64_t)w, addr, addr + size))) break;
                if (!since) since = GetTickCount64();
                if (blk()->late != &c->w[i] && GetTickCount64() - since < 100) { Sleep(n < 100 ? 0 : 1); continue; }
                if (InterlockedCompareExchange64(&c->w[i], w & ~7ll, w) == w) break;
            }
}
// Windows can only release whole allocations; anything else is decommitted.
// (Later: placeholders via VirtualAlloc2 for exact Mach VM semantics.)
static int vm_free_now(uint64_t addr, uint64_t size) {
    // nothing to free, as in XNU. (VirtualFree with size 0 decommits the whole region: WindowServer's reply with an
    // empty out-of-line datagram buffer, sent with "deallocate", took its live buffer away and it aborted.)
    if (!size) return 1;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((void *)addr, &mbi, sizeof mbi) || mbi.State == MEM_FREE) return 0;
    if (mbi.Type == MEM_MAPPED && bsd_fview_free(addr, size)) return 1;   // a read-only file mapping (bsd.c)
    if (mbi.Type == MEM_MAPPED && (addr == (uint64_t)mbi.AllocationBase || shared_starts(addr))) {  // a view (shm_open's mmap, shared
        shared_remove(addr);                               // memory): all of it
        return UnmapViewOfFile(mbi.AllocationBase);
    }
    size = (size + 0xFFF) & ~0xFFFull;
    uint64_t base = (uint64_t)mbi.AllocationBase, end = base;
    while (VirtualQuery((void *)end, &mbi, sizeof mbi) && (uint64_t)mbi.AllocationBase == base && mbi.State != MEM_FREE)
        end = (uint64_t)mbi.BaseAddress + mbi.RegionSize;           // the whole allocation
    // all of it: release. Part of it (libpthread frees a thread's stack but keeps
    // its pthread struct for the joiner, in the same allocation): decommit just that.
    if (addr == base && addr + size >= end) { mem_untrack(addr); return VirtualFree((void *)addr, 0, MEM_RELEASE); }
    return VirtualFree((void *)addr, size, MEM_DECOMMIT);
}
static int vm_free(uint64_t addr, uint64_t size) { return (size && late_free(addr, size)) || vm_free_now(addr, size); }

// debugging: XNUWIN_MSGDUMP=1, every message sent and received, as hex and text (XPC: the keys show);
// XNUWIN_MSGDUMP=<text>: only in processes whose command line holds the text
static int msgdump_on(void) {
    static int on = -1;
    if (on < 0) {
        const char *v = getenv("XNUWIN_MSGDUMP");
        on = v && (!strcmp(v, "1") || strstr(GetCommandLineA(), v));
    }
    return on;
}
static void msg_dump(const char *what, const uint8_t *msg, uint32_t len) {
    const mach_msg_header_t *h = (const void *)msg;
    fprintf(stderr, "[xnuwin] %s id %d, %u bytes, remote 0x%x local 0x%x:\n", what, h->msgh_id, len, h->msgh_remote_port, h->msgh_local_port);
    for (uint32_t k = 0; k < len && k < 1024; k += 16) {
        fprintf(stderr, "  %04x ", k);
        for (uint32_t j = k; j < k + 16; j++) { if (j < len) fprintf(stderr, " %02x", msg[j]); else fprintf(stderr, "   "); }
        fprintf(stderr, "  ");
        for (uint32_t j = k; j < k + 16 && j < len; j++) fputc(msg[j] >= 32 && msg[j] < 127 ? msg[j] : '.', stderr);
        fputc('\n', stderr);
    }
}

// ---- XNUWIN_TRACE_DIR: what a Mach message adds to its trace record ----------------------
static HANDLE trace_h;                 // this process's trace file (NULL: not tracing)
static void tr_add(swapblk *b, const char *fmt, ...) {
    int room = (int)sizeof b->tr_detail - b->tr_dlen;
    if (room <= 1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->tr_detail + b->tr_dlen, room, fmt, ap);
    va_end(ap);
    if (n > 0) b->tr_dlen += n < room ? n : room - 1;
}
// An XPC message's top-level keys, with string, integer and boolean values: "key=value key2=..."
// (the wire format: "@XPC", version, then the root dictionary: type 0xf000, byte length, count, entries;
// an entry is its key, NUL-padded to 4, then a value: its type, then its bytes)
static void tr_xpc(swapblk *b, const uint8_t *msg, uint32_t size) {
    const mach_msg_header_t *h = (const void *)msg;
    uint32_t off = 24;
    if ((h->msgh_bits & MACH_MSGH_BITS_COMPLEX) && size >= 28) {
        uint32_t count = *(const uint32_t *)(msg + 24);
        off = 28;
        for (uint32_t i = 0; i < count && off + PORT_DESC_SIZE <= size; i++)
            off += DESC_TYPE(msg + off) == MACH_MSG_PORT_DESCRIPTOR ? PORT_DESC_SIZE : OOL_DESC_SIZE;
    }
    if (off + 20 > size || *(const uint32_t *)(msg + off) != 0x43505840) return;   // "@XPC"
    off += 8;
    if (*(const uint32_t *)(msg + off) != 0xf000) return;
    uint32_t count = *(const uint32_t *)(msg + off + 8);
    off += 12;
    tr_add(b, " xpc{");
    for (uint32_t i = 0; i < count && i < 12 && off < size; i++) {
        const char *key = (const char *)msg + off;
        uint32_t kl = (uint32_t)strnlen(key, size - off);
        if (off + kl >= size) break;
        off = (off + kl + 4) & ~3u;
        if (off + 4 > size) break;
        uint32_t type = *(const uint32_t *)(msg + off), adv;
        off += 4;
        const uint8_t *v = msg + off;
        uint32_t left = size - off;
        switch (type) {
        case 0x1000: case 0xb000: case 0xd000: case 0x15000: case 0x11000: case 0x12000:   // null, ports
            tr_add(b, "%s%s=%s", i ? " " : "", key, type == 0x1000 ? "null" : "port"); adv = 0; break;
        case 0x2000: if (left < 4) goto out; tr_add(b, "%s%s=%s", i ? " " : "", key, *(const uint32_t *)v ? "true" : "false"); adv = 4; break;
        case 0x3000: if (left < 8) goto out; tr_add(b, "%s%s=%lld", i ? " " : "", key, *(const long long *)v); adv = 8; break;
        case 0x4000: if (left < 8) goto out; tr_add(b, "%s%s=%llu", i ? " " : "", key, *(const unsigned long long *)v); adv = 8; break;
        case 0x5000: case 0x7000: if (left < 8) goto out; tr_add(b, "%s%s=#", i ? " " : "", key); adv = 8; break;
        case 0xa000: if (left < 16) goto out; tr_add(b, "%s%s=uuid", i ? " " : "", key); adv = 16; break;
        case 0x9000: {
            if (left < 4) goto out;
            uint32_t l = *(const uint32_t *)v;
            if (l > left - 4) goto out;
            tr_add(b, "%s%s=\"%.48s\"", i ? " " : "", key, (const char *)v + 4);
            adv = 4 + ((l + 3) & ~3u);
            break;
        }
        case 0x8000: case 0xe000: case 0xf000: {   // data, array, dictionary: their byte length, then the bytes
            if (left < 4) goto out;
            uint32_t l = *(const uint32_t *)v;
            if (l > left - 4) goto out;
            tr_add(b, "%s%s=%s", i ? " " : "", key, type == 0x8000 ? "data" : type == 0xe000 ? "[..]" : "{..}");
            adv = 4 + ((l + 3) & ~3u);
            break;
        }
        default: tr_add(b, "%s%s=type%x", i ? " " : "", key, type); goto out;   // its size unknown: stop here
        }
        off += adv;
    }
out:
    tr_add(b, "}");
}

// ---- mach_msg: OOL memory travels inline over the pipe ---------------------------------
static int is_send_error(int64_t kr) { return kr >= 0x10000000 && kr < 0x10004000; }

static int64_t client_mach_msg(swapblk *b, uint8_t *msg, uint32_t option, uint32_t send_size, uint32_t rcv_size,
                               uint32_t rcv_name, uint32_t timeout) {
    uint8_t *payload = NULL;
    uint32_t plen = 0;
    int complex_send = 0;
    if (option & MACH_SEND_MSG) {
        mach_msg_header_t *h = (void *)msg;
        plen = send_size;
        complex_send = (h->msgh_bits & MACH_MSGH_BITS_COMPLEX) && send_size >= 28;
        uint32_t count = complex_send ? *(uint32_t *)(msg + 24) : 0, off = 28;
        for (uint32_t i = 0; i < count && off + PORT_DESC_SIZE <= send_size; i++) {
            int t = DESC_TYPE(msg + off);
            if (DESC_IS_OOL(t)) { plen += DESC_OOL_BYTES(msg + off); off += OOL_DESC_SIZE; }
            else if (t == MACH_MSG_PORT_DESCRIPTOR) off += PORT_DESC_SIZE;
            else off += OOL_DESC_SIZE;
        }
        payload = malloc(plen ? plen : 1);
        memcpy(payload, msg, send_size);
        uint32_t pos = send_size; off = 28;
        for (uint32_t i = 0; i < count && off + PORT_DESC_SIZE <= send_size; i++) {
            int t = DESC_TYPE(msg + off);
            if (DESC_IS_OOL(t)) {                              // memory, or a port array's names
                uint32_t sz = DESC_OOL_BYTES(msg + off);
                void *src = *(void **)(msg + off);
                if (sz && !readable_range(src, sz)) {          // as XNU: the send fails, MACH_SEND_INVALID_MEMORY
                    LOG("mach_msg: message id %d, descriptor %u (type %d): %u bytes at %p, not readable\n",
                        ((mach_msg_header_t *)msg)->msgh_id, i, t, sz, src);
                    free(payload);
                    return 0x1000000c;
                }
                if (sz) memcpy(payload + pos, src, sz);
                pos += sz; off += OOL_DESC_SIZE;
            } else off += t == MACH_MSG_PORT_DESCRIPTOR ? PORT_DESC_SIZE : OOL_DESC_SIZE;
        }
    }
    if ((option & MACH_SEND_MSG) && msgdump_on()) msg_dump("sent", msg, send_size);
    if (trace_h && (option & MACH_SEND_MSG)) {
        mach_msg_header_t *h = (void *)msg;
        tr_add(b, "%ssend id %d to 0x%x", b->tr_dlen ? "; " : "", h->msgh_id, h->msgh_remote_port);
        tr_xpc(b, msg, send_size);
    }
    uint64_t a[6] = { option, send_size, rcv_size, rcv_name, timeout, trace_h != NULL };
    xw_resp r;
    uint8_t *out = NULL; uint32_t outlen = 0;
    int64_t kr = rpc(b, OP_MSG, a, 6, payload, plen, &r, &out, &outlen);
    if (trace_h && r.o[3] && r.o[3] <= outlen) {   // the server's part: who received it, which service; who sent what came
        const char *ssvc = (const char *)out + outlen - r.o[3], *rsvc = ssvc + strlen(ssvc) + 1;
        outlen -= (uint32_t)r.o[3];
        if (option & MACH_SEND_MSG) {
            if ((int64_t)r.o[1] == -1) tr_add(b, " (kernel %s)", ssvc);
            else tr_add(b, " (pid %lld%s%s)", (long long)(int64_t)r.o[1], ssvc[0] ? " " : "", ssvc);
        }
        if ((option & MACH_RCV_MSG) && kr == 0)
            tr_add(b, "%srecv id %d on 0x%x from pid %lld%s%s", b->tr_dlen ? "; " : "", ((mach_msg_header_t *)out)->msgh_id,
                   rcv_name, (long long)(int64_t)r.o[2], rsvc[0] ? " via " : "", rsvc);
        else if (option & MACH_RCV_MSG)
            tr_add(b, "%srecv on 0x%x: 0x%llx", b->tr_dlen ? "; " : "", rcv_name, (unsigned long long)kr);
    }

    // sent: release OOL regions the sender asked to deallocate
    if (complex_send && !is_send_error(kr)) {
        uint32_t count = *(uint32_t *)(payload + 24), off = 28;
        for (uint32_t i = 0; i < count && off + PORT_DESC_SIZE <= send_size; i++) {
            int t = DESC_TYPE(payload + off);
            if (t == MACH_MSG_PORT_DESCRIPTOR) { off += PORT_DESC_SIZE; continue; }
            if (payload[off + 8]) {
                static int ooldbg = -1;
                if (ooldbg < 0) ooldbg = getenv("XNUWIN_OOLDEBUG") != NULL;
                uint64_t oa = *(uint64_t *)(payload + off), os = DESC_OOL_BYTES(payload + off);
                MEMORY_BASIC_INFORMATION mb = { 0 };
                if (ooldbg) VirtualQuery((void *)oa, &mb, sizeof mb);
                int ok = vm_free(oa, os);
                if (ooldbg) LOG("ooldebug: send id %d frees out-of-line %p + 0x%llx (allocation %p): %s\n", ((mach_msg_header_t *)payload)->msgh_id,
                                (void *)oa, (unsigned long long)os, mb.AllocationBase, ok ? "done" : "failed");
            }
            off += OOL_DESC_SIZE;
        }
    }
    free(payload);

    // received: copy out, then map each OOL region and fill in its address
    if ((option & MACH_RCV_MSG) && kr == 0) {
        uint32_t msglen = (uint32_t)r.o[0];
        memcpy(msg, out, msglen);
        mach_msg_header_t *h = (void *)msg;
        if (msgdump_on()) msg_dump("received", msg, msglen);
        if (h->msgh_bits & MACH_MSGH_BITS_COMPLEX) {
            uint32_t count = *(uint32_t *)(msg + 24), off = 28, pos = msglen;
            for (uint32_t i = 0; i < count; i++) {
                int t = DESC_TYPE(msg + off);
                if (t == MACH_MSG_PORT_DESCRIPTOR) { off += PORT_DESC_SIZE; continue; }
                uint32_t sz = DESC_OOL_BYTES(msg + off);       // memory, or a port array's names
                void *p = sz ? vm_alloc(NULL, sz, PAGE_READWRITE, 0) : NULL;   // filled at once
                if (sz) memcpy(p, out + pos, sz);
                *(uint64_t *)(msg + off) = (uint64_t)p;
                pos += sz; off += OOL_DESC_SIZE;
            }
        }
    }
    // MACH_RCV_LARGE and too large: the message stays queued; the header says how big it is (XNU)
    if ((option & MACH_RCV_MSG) && kr == 0x10004004 && (option & 4) && rcv_size >= 8)
        ((mach_msg_header_t *)msg)->msgh_size = (uint32_t)r.o[0];
    if (trace_h && (option & MACH_RCV_MSG) && kr == 0) tr_xpc(b, msg, (uint32_t)r.o[0]);   // what was received (a request: its keys)
    free(out);
    return kr;
}
int64_t kern_mach_msg(swapblk *b, uint8_t *msg, uint32_t option, uint32_t send_size, uint32_t rcv_size,
                      uint32_t rcv_name, uint32_t timeout) {
    return client_mach_msg(b, msg, option, send_size, rcv_size, rcv_name, timeout);
}

// ---- threads ----------------------------------------------------------------------------
kern_preg_t preg;

void *kern_preg(size_t *size) { *size = sizeof preg; return &preg; }   // fork hands it to the child

uint64_t peb_stand_in(void);

void swap_init(swapblk *b) {
    int tls = SLOT_TLS_BASE + (int)tls_idx;
    for (int i = 0; i < TSD_SLOTS; i++) b->outside[i] = ~0ull;
    b->outside[SLOT_KEEP_SELF] = b->outside[SLOT_KEEP_DEALLOC] = b->outside[tls] = 0;   // kept: never swapped
    b->ns = 0;
}
void swap_track_mac(swapblk *b) {
    for (int i = 0; i < TSD_SLOTS; i++) if (b->mac[i] & b->outside[i]) swap_add(b, i);
}

// TEB+0x1FD0..0x1FFF: the shadow of struct _pthread's fields read as
// %gs:-0x30..-0x8, which patch.c moves to the TEB's unused tail (a TEB takes two
// pages; the struct ends near 0x1878). Checked to be unused (zero) before use.
static uint64_t *gs_shadow_for_teb(void) {
    uint64_t *tail = (uint64_t *)((unsigned char *)teb64() + XNUWIN_GS_TAIL);
    for (int i = 0; i < 6; i++)
        if (tail[i]) { LOG("TEB+0x%X is in use on this Windows version: no %%gs shadow\n", XNUWIN_GS_TAIL); return NULL; }
    return tail;
}

swapblk *thread_attach(uint32_t thread_port) {
    swapblk *b = place_alloc(NULL, sizeof(swapblk), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    b->fallback_pthread = place_alloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    mem_track((uint64_t)b->fallback_pthread, 0x2000, MR_ANON);   // fork copies it (it can be pthread_self)
    b->mac = b->own_tsd;
    b->own_tsd[0] = (uint64_t)b->fallback_pthread;            // pthread_self
    b->own_tsd[1] = (uint64_t)(b->fallback_pthread + 0x100);  // errno pointer (Libc: slot 1 -> &errno)
    b->own_tsd[SLOT_KEEP_SELF] = (uint64_t)teb64();           // ptr-munge token: any per-thread value works
    if (!thread_port) b->own_tsd[SLOT_PEB] = peb_stand_in();  // main thread (see peb_stand_in)
    else {                                                    // other threads: a copy to lend (swap_to_mac)
        b->peb_copy = (uint64_t)place_alloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (b->peb_copy) memcpy((void *)b->peb_copy, (void *)teb64()[SLOT_PEB], 0x800);
    }
    TlsSetValue(tls_idx, b);
    sig_thread_attach(b);

    if (!thread_port) tmark("  connecting");
    b->pipe = connect_server();
    if (!thread_port) tmark("  pipe open");
    // pid: set before the first thread after execve; uid (XNUWIN_UID, launchd-lite's daemons: 0) for audit tokens
    char uv[16];
    uint64_t uid = GetEnvironmentVariableA("XNUWIN_UID", uv, sizeof uv) ? (uint64_t)atoi(uv) : 501;
    uint64_t a[4] = { thread_port, (uint64_t)(uint32_t)xnuwin_pid, 1ull << 32 | uid, GetCurrentThreadId() };
    xw_resp r;
    if (rpc(b, OP_HELLO, a, 4, NULL, 0, &r, NULL, NULL)) DIE("xnuwin-server refused this thread\n");
    if (!thread_port) tmark("  hello");
    // its audit session: one it inherited from a parent started from Windows (XNUWIN_AUDIT "auid:asid") goes to
    // xnuwin-server; otherwise the one xnuwin-server set up (its parent's, or launchd's PSPA_AU_SESSION)
    // A program started from Windows as a user (not root) joins that user's login, when there is one: its audit
    // session and launchd domain (gui/<uid>), as an app the user opens. Else it would be in launchd's system domain,
    // and frameworks that ask (AppSSO: vproc_swap_string's manager name, "System") take it for a system daemon.
    // With no login yet it goes in launchd's audit session (0), out of the console's, which the login will take.
    extern int xnuwin_windows_start;   // xnuwin.c: at its start (xnuwin_from_windows() is known later in a fork child)
    static int joined;
    xw_resp jr;
    uint64_t ja[3] = { 6, 0, 0 };
    if (!thread_port && !joined && xnuwin_windows_start && uid && !rpc(b, OP_AUDIT, ja, 3, NULL, 0, &jr, NULL, NULL)) {
        extern void bsd_audit_set(uint32_t auid, uint32_t asid);
        bsd_audit_set((uint32_t)jr.o[1], (uint32_t)jr.o[0]);
        VLOG("started from Windows: audit session %llu (%s)\n", (unsigned long long)jr.o[0], jr.o[0] ? "the user's login" : "no login yet: launchd's");
    } else if (!thread_port && !joined) {
        char av[32];
        unsigned auid = 0, asid = 0;
        xw_resp ar;
        if (GetEnvironmentVariableA("XNUWIN_AUDIT", av, sizeof av) && sscanf(av, "%u:%u", &auid, &asid) == 2 && asid) {
            uint64_t aa[3] = { 0, auid, asid };
            rpc(b, OP_AUDIT, aa, 3, NULL, 0, &ar, NULL, NULL);
        } else {
            extern void bsd_audit_set(uint32_t auid, uint32_t asid);
            int in_default = GetEnvironmentVariableA("XNUWIN_AUDIT", av, sizeof av) && sscanf(av, "%u:%u", &auid, &asid) == 2;
            uint64_t aa[3] = { 3, 0, 0 };
            if (!rpc(b, OP_AUDIT, aa, 3, NULL, 0, &ar, NULL, NULL)) {
                // launchd's (session 0, see OP_HELLO), a session launchd started it in (PSPA_AU_SESSION), or one set
                if (ar.o[2] || ar.o[0] != 100000) bsd_audit_set(ar.o[2] ? (uint32_t)ar.o[1] : 0xffffffffu, (uint32_t)ar.o[0]);
                else if (in_default) {     // a child of a process in session 0 that xnuwin-server didn't set up (fork)
                    uint64_t da[3] = { 5, 0, 0 };
                    rpc(b, OP_AUDIT, da, 3, NULL, 0, &ar, NULL, NULL);
                }
            }
        }
    }
    if (!thread_port) joined = 1;
    task_port_name = (uint32_t)r.o[0];
    host_port_name = (uint32_t)r.o[1];
    b->thread_port = (uint32_t)r.o[2];
    b->own_tsd[3] = b->thread_port;                           // mach thread self
    swap_init(b);
    swap_track_mac(b);
    b->gs_shadow = gs_shadow_for_teb();
    return b;
}

typedef struct {
    uint64_t func, arg, stack, pthread, flags;
    uint32_t kport, sigmask;
} newthread;

static DWORD WINAPI mac_thread_main(LPVOID param) {
    newthread c = *(newthread *)param;
    free(param);
    swapblk *b = thread_attach(c.kport);
    b->is_mac_thread = 1;
    b->sigmask = c.sigmask;                            // a new thread starts with its creator's mask
    if (preg.tsd_offset) {
        b->mac = (uint64_t *)(c.pthread + preg.tsd_offset);
        // pthread->thread_id (the word before tsd[], %gs:-8), as XNU's bsdthread_create fills it before the thread
        // runs: libpthread reads it as the rwlock owner id, and a new thread that saw 0 there took a write lock
        // granted by the kernel (owner 0) for its own: EDEADLK, then an unlock of a lock it never held
        b->mac[-1] = GetCurrentThreadId();             // what thread_selfid returns
        b->late = late_add((uint64_t)b->mac);          // not freed before this thread is gone (vm_free)
    }
    swap_track_mac(b);                                 // libpthread filled the new thread's tsd[]

    // the macOS stack: [allocation base, stack top). (AllocationBase, not
    // BaseAddress: BaseAddress is only the start of the queried page's run.)
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQuery((void *)(c.stack - 1), &mbi, sizeof mbi);
    uint64_t stack_bottom = (uint64_t)mbi.AllocationBase;

    volatile char here;
    b->exit_rsp = ((uint64_t)&here - 1024) & ~15ull;   // below this frame; this frame never returns

    // as XNU's bsdthread_create: rsp = stack - C_64_REDZONE_LEN, 16-aligned. libpthread's
    // thread_start pushes two words itself before its call. (8 bytes off, code using
    // movaps on stack slots faults: libParallelCompression's worker threads did.)
    uint64_t rsp = (c.stack & ~15ull) - 128;
    // flags as XNU passes them: plus PTHREAD_START_TSD_BASE_SET (the TSD base is the pthread's tsd[])
    jumpregs r = { rsp, c.pthread, c.kport, c.func, c.arg, c.stack - stack_bottom,
                   c.flags | (preg.tsd_offset ? 0x10000000u : 0), preg.threadstart };

    VLOG("thread %lu: macOS stack 0x%llX-0x%llX, pthread 0x%llX, port 0x%X\n", GetCurrentThreadId(),
         (unsigned long long)stack_bottom, (unsigned long long)c.stack, (unsigned long long)c.pthread, c.kport);

    // Fiber-style: make the TEB describe the macOS stack while this thread runs
    // on it. From here until the jump, NO Windows calls: we are still on the
    // Windows stack, and Windows code would see stack limits that do not match
    // rsp (stack probes and exception dispatch fail).
    uint64_t *t = teb64();
    b->orig_stack_base = t[TEB_STACK_BASE];
    b->orig_stack_limit = t[TEB_STACK_LIMIT];
    t[TEB_STACK_BASE] = c.stack;
    t[TEB_STACK_LIMIT] = stack_bottom;
    swap_to_mac(b);
    xnuwin_jump_mac(&r);
}

static void thread_exit_finish(void *arg) {
    swapblk *b = arg;                  // now on the Windows stack, TEB is Windows-shaped
    if (b->late) late_end(b->late);    // its TSD may go now
    if (b->free_size) vm_free(b->free_addr, b->free_size);
    sig_thread_detach(b);
    CloseHandle(b->pipe);
    TlsSetValue(tls_idx, NULL);
    mem_untrack((uint64_t)b->fallback_pthread);
    VirtualFree(b->fallback_pthread, 0, MEM_RELEASE);
    if (b->peb_copy) VirtualFree((void *)b->peb_copy, 0, MEM_RELEASE);
    VirtualFree(b, 0, MEM_RELEASE);
    ExitThread(0);
}

static int64_t bsdthread_create(swapblk *b, uint64_t func, uint64_t arg, uint64_t stack, uint64_t pthread, uint64_t flags, int *err) {
    if (!preg.registered) { *err = D_EINVAL; return 0; }
    if (!(flags & PTHREAD_START_CUSTOM)) { LOG("bsdthread_create without PTHREAD_START_CUSTOM not supported\n"); *err = D_ENOTSUP; return 0; }
    uint64_t kport = 0;
    if (rpc_simple(b, OP_THREAD_PORT_NEW, 0, 0, 0, &kport)) { *err = D_ENOMEM; return 0; }
    newthread *c = malloc(sizeof *c);
    *c = (newthread){ func, arg, stack, pthread, flags, (uint32_t)kport, b->sigmask };
    // the thread port goes into the new thread's TSD (as XNU's pthread support does):
    // mach_thread_self_offset is relative to the TSD base, i.e. slot __TSD_MACH_THREAD_SELF
    if (preg.tsd_offset) *(uint64_t *)(pthread + preg.tsd_offset + (preg.mach_thread_self_offset ? preg.mach_thread_self_offset : 3 * 8)) = c->kport;
    HANDLE h = place_thread(mac_thread_main, c);
    if (!h) { free(c); *err = D_ENOMEM; return 0; }
    CloseHandle(h);
    return (int64_t)pthread;
}

// ---- syscall dispatch ----------------------------------------------------------------
static HANDLE fd_handle(int64_t fd) {
    switch (fd) {
    case 0: return GetStdHandle(STD_INPUT_HANDLE);
    case 1: return GetStdHandle(STD_OUTPUT_HANDLE);
    case 2: return GetStdHandle(STD_ERROR_HANDLE);
    default: return NULL;
    }
}

#define FAIL(e) do { r.val = (e); r.err = 1; goto out; } while (0)

int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
int hostcall_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t *val, int *err);   // hostcall.c

static sysret unix_syscall(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6) {
    sysret r = { 0, 0 };
    {   // signals: signal.c; files, identity, limits, sysctl: bsd.c
        int64_t v = 0; int e = 0;
        extern int psynch_syscall(swapblk *, uint32_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t *, int *);
        if (sig_syscall(b, n, a1, a2, a3, &v, &e) || psynch_syscall(b, n, a1, a2, a3, a4, a5, a6, &v, &e) ||
            workq_syscall(b, n, a1, a2, a3, a4, a5, a6, &v, &e) || hostcall_syscall(n, a1, a2, a3, &v, &e) ||
            bsd_syscall(n, a1, a2, a3, a4, a5, a6, &v, &e)) {
            r.val = e ? e : v; r.err = e != 0; return r;
        }
    }
    switch (n) {
    case 1: {                          // exit
        { extern void bsd_made_done_all(void), bsd_exiting(void); bsd_made_done_all(); bsd_exiting(); }
        extern void watch_flush(void);
        watch_flush();                 // XNUWIN_BREAK: what ran, before it is gone
        xnuwin_at_exit();
        fflush(stdout); fflush(stderr);
        ExitProcess((UINT)a1);
    }
    case 3: case 4: {                  // read, write
        HANDLE h = fd_handle(a1);
        if (!h || h == INVALID_HANDLE_VALUE) FAIL(D_EBADF);
        DWORD cnt = 0;
        mem_prepare((uint64_t)a2, (uint64_t)a3, n == 3);   // Windows reads or writes it itself: lazy pages fail, not fault (mem.c)
        BOOL ok = n == 3 ? ReadFile(h, (void *)a2, (DWORD)a3, &cnt, NULL)
                         : WriteFile(h, (const void *)a2, (DWORD)a3, &cnt, NULL);
        if (!ok) FAIL(D_EFAULT);
        r.val = cnt;
        break;
    }
    case 20:                           // getpid (kept across execve)
        r.val = xnuwin_pid;
        break;
    case 2: {                          // fork (fork.c): rax = pid, rdx = 0 in the parent; the child resumes with rdx = 1
        extern int64_t xnuwin_fork(swapblk *, int *);
        int e = 0;
        r.val = xnuwin_fork(b, &e);
        if (e) FAIL(e);
        break;
    }
    case 7: case 400: {                // wait4(pid, status, options, rusage)
        extern int64_t xnuwin_wait4(swapblk *, int64_t, int32_t *, int, void *, int *);
        int e = 0;
        r.val = xnuwin_wait4(b, (int32_t)a1, (int32_t *)a2, (int)a3, (void *)a4, &e);
        if (e) FAIL(e);
        break;
    }
    case 116: {                        // gettimeofday(tv, tz, mach_absolute_time_out)
        FILETIME ft;
        GetSystemTimePreciseAsFileTime(&ft);
        uint64_t t = (((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime) - 116444736000000000ull;  // 100ns since 1970
        if (a1) { *(int64_t *)a1 = (int64_t)(t / 10000000); *(int32_t *)(a1 + 8) = (int32_t)(t % 10000000 / 10); }
        if (a2) memset((void *)a2, 0, 8);
        // mach_absolute_time as this process reads it: mach_get_times() takes it from here, and libdispatch's
        // timers count from mach_get_times. From the performance counter directly it was ahead of the process's
        // clock by up to tens of ms, and a repeating timer skipped one or two intervals at every fire.
        if (a3) { extern uint64_t commpage_mach_time(void); *(uint64_t *)a3 = commpage_mach_time(); }
        r.val = 0;
        break;
    }
    case 520:                          // terminate_with_payload(pid, ns, code, payload, size, reason, flags)
    case 521: {                        // abort_with_payload(ns, code, payload, size, reason, flags)
        int64_t ns = n == 521 ? a1 : a2, code = n == 521 ? a2 : a3;
        const char *why = (const char *)(n == 521 ? a5 : a6);
        LOG("macOS process aborted: reason namespace %lld, code 0x%llx%s%s\n", (long long)ns, (unsigned long long)code,
            why ? ": " : "", why ? why : "");
        uint64_t *gf = blk()->gate_frame;          // the gate's frame: caller's rbp, the stub, the stub's caller
        if (gf) xnuwin_backtrace(gf[2], gf[0]);
        // debugging: XNUWIN_ABORT_SCAN=<hex u32> with XNUWIN_CRASH_CODE=<dir>: each buffer a pointer on the
        // aborting stack leads to whose first u32 is that value, saved as <dir>\abortbuf-<address>.bin
        char sv[32], dir[MAX_PATH];
        if (gf && GetEnvironmentVariableA("XNUWIN_ABORT_SCAN", sv, sizeof sv) &&
            GetEnvironmentVariableA("XNUWIN_CRASH_CODE", dir, sizeof dir)) {
            uint32_t want = (uint32_t)strtoul(sv, NULL, 16);
            const char *ex = why ? strstr(why, "expected = ") : NULL;   // "auto": the size the message names
            if (!strcmp(sv, "auto") && ex) want = (uint32_t)strtoul(ex + 11, NULL, 10);
            LOG("abort scan: buffers starting with 0x%x, into %s\n", want, dir);
            // reads go through ReadProcessMemory: a fault here would reach our own exception handler
            HANDLE self = GetCurrentProcess();
            static uint8_t copy[0x10000];
            for (uint64_t *q = gf; q < gf + 4096; q++) {
                uint64_t p; uint32_t head; SIZE_T got;
                if (!ReadProcessMemory(self, q, &p, 8, &got)) break;
                // "auto": launchd's "expected" is the job's base size; the buffer also holds ports and environment
                int fuzzy = !strcmp(sv, "auto");
                if (p < 0x10000 || (p & 3) || !ReadProcessMemory(self, (void *)p, &head, 4, &got) ||
                    (fuzzy ? head < want || head >= want + 0x1000 : head != want)) continue;
                SIZE_T n = head <= sizeof copy ? head : 64;
                if (!ReadProcessMemory(self, (void *)p, copy, n, &got)) n = 4, memcpy(copy, &head, 4);
                char fn[MAX_PATH + 64];
                snprintf(fn, sizeof fn, "%s\\abortbuf-%llx.bin", dir, (unsigned long long)p);
                FILE *f = fopen(fn, "wb");
                if (f) { fwrite(copy, 1, n, f); fclose(f); }
            }
        }
        xnuwin_at_exit();
        fflush(stdout); fflush(stderr);
        ExitProcess(134);              // 128 + SIGABRT
    }
    case 73:                           // munmap
        if (!vm_free(a1, a2)) FAIL(D_EINVAL);
        break;
    case 197: {                        // mmap(addr, len, prot, flags, fd, off)
        if (!(a4 & D_MAP_ANON)) {      // a file (dyld mapping a dylib's segments)
            uint64_t at = 0;
            int e = bsd_mmap_file(a5, (uint64_t)a1, (uint64_t)a2, (int)a3, (int)a4, a6, &at);
            if (e) FAIL(e);
            r.val = (int64_t)at;
            break;
        }
        // MAP_ANON's fd is its tag (VM_MAKE_TAG), or -1
        // PROT_NONE: address space only, never touched before an mprotect, which commits what it opens (mem.c): only
        // reserved, apps included (their eager commit is for memory used at once). JavaScriptCore reserves its
        // gigacage and JIT regions so: Safari committed 5.5 GB at start, and the session ran Windows out of commit.
        int lazy = (a3 & 7) == 0 || (uint64_t)a2 >= (256ull << 20) ? 1 : lazy_tag(a5 == -1 ? 0u : (uint32_t)a5);
        void *p = (a4 & D_MAP_FIXED) ? vm_alloc_over((void *)a1, a2, vm_prot_to_win((int)a3), lazy)
                                     : vm_alloc(NULL, a2, vm_prot_to_win((int)a3), lazy);
        if (!p) FAIL(D_ENOMEM);
        r.val = (int64_t)p;
        break;
    }
    case 360: {                        // bsdthread_create
        int err = 0;
        r.val = bsdthread_create(b, a1, a2, a3, a4, a5, &err);
        if (err) FAIL(err);
        break;
    }
    case 361:                          // bsdthread_terminate(stackaddr, freesize, kport, sem)
        if (a4) rpc_simple(b, OP_SEM_SIGNAL, a4, 0, 0, NULL);
        if (a3) rpc_simple(b, OP_PORT_DEALLOCATE, a3, 0, 0, NULL);
        if (!b->is_mac_thread) { fflush(stdout); ExitThread(0); }
        b->free_addr = a1; b->free_size = a2;
        {
            uint64_t *t = teb64();     // give Windows its own stack back, then leave the macOS one
            t[TEB_STACK_BASE] = b->orig_stack_base;
            t[TEB_STACK_LIMIT] = b->orig_stack_limit;
        }
        xnuwin_call_on_stack(b->exit_rsp, thread_exit_finish, b);
    case 366: {                        // bsdthread_register(threadstart, wqthread, flags, data, datasize, dqoff)
        preg.registered = 1;
        preg.threadstart = a1; preg.wqthread = a2; preg.pthsize = (uint32_t)a3;
        // struct _pthread_registration_data: u64 version, u64 dispatch_queue_offset,
        // u64 main_qos, u32 tsd_offset, u32 return_to_kernel_offset, u32 mach_thread_self_offset
        // (layout to be verified against Apple's libpthread)
        if (a4 && a5 >= 28) preg.tsd_offset = *(uint32_t *)(a4 + 24);
        // copy-out: main_qos, the main thread's pthread_priority_t, as XNU gives it (task_set_main_thread_qos): user
        // interactive for an app, else legacy (default). Left 0, qos_class_main() said "unspecified", and BoardServices
        // refused that ("unknown qos=0"): chronod, which draws the widgets, crashed at every start.
        if (a4 && a5 >= 24) *(uint64_t *)(a4 + 16) = strstr(GetCommandLineA(), ".app/Contents/MacOS/") ? 0x20ff : 0x8ff;
        if (a4 && a5 >= 36) preg.mach_thread_self_offset = *(uint32_t *)(a4 + 32);
        // copy-out (the struct is packed): u64 stack_addr_hint at 36, then u32 mutex_default_policy
        // at 44. Like XNU's kern.pthread_mutex_default_policy, we ask for first-fit mutexes on
        // ulocks (_PTHREAD_REG_DEFAULT_USE_ULOCK 0x100 | FIRSTFIT 2): normal mutexes and their
        // condition variables then use ulock_wait/ulock_wake instead of the psynch protocol.
        if (a4 && a5 >= 48) *(uint32_t *)(a4 + 44) = 0x100 | 2;
        VLOG("bsdthread_register: threadstart %p, tsd_offset 0x%X, registration data %lld bytes\n", (void *)a1,
             preg.tsd_offset, (long long)a5);
        // feature flags: the workqueue with kevent delivery and workloops (workq.c); libpthread
        // checks FINEPRIO, BSDTHREADCTL, SETSELF, QOS_MAINTENANCE and QOS_DEFAULT
        r.val = WQ_FEATURES;
        break;
    }
    case 428: case 432: {              // audit_session_self() / audit_session_port(asid, *port): a session's port
        uint64_t o = 0;
        if (rpc_simple(b, OP_AUDIT, 1, n == 428 ? 0 : (uint64_t)(uint32_t)a1, 0, &o)) FAIL(D_EINVAL);
        if (n == 428) r.val = (int64_t)o;
        else if (a2) *(uint32_t *)a2 = (uint32_t)o;
        break;
    }
    case 429: {                        // audit_session_join(port): this process joins that session -> its id
        uint64_t a[3] = { 2, (uint64_t)(uint32_t)a1, 0 };
        xw_resp ar;
        if (rpc(b, OP_AUDIT, a, 3, NULL, 0, &ar, NULL, NULL)) FAIL(D_EINVAL);
        extern void bsd_audit_set(uint32_t auid, uint32_t asid);
        bsd_audit_set((uint32_t)ar.o[1], (uint32_t)ar.o[0]);
        r.val = (int64_t)ar.o[0];
        break;
    }
    case 538: case 539: {              // task_inspect_for_pid / task_read_for_pid(target_task, pid, *task): the task port
        uint64_t o = 0;
        int64_t kr = rpc_simple(b, OP_TASK_FOR_PID, (uint64_t)a2, 0, 0, &o);
        if (a3) *(uint32_t *)a3 = kr ? 0 : (uint32_t)o;
        if (kr) FAIL((int)kr);
        break;
    }
    case 372:                          // thread_selfid
        r.val = GetCurrentThreadId();
        break;
    case 515: case 544: {              // ulock_wait(op, addr, value, timeout_us) / ulock_wait2(op, addr, value, timeout_ns, value2)
        uint32_t op = (uint32_t)a1, kind = op & 0xFF;
        int no_errno = (op & 0x01000000) != 0;          // ULF_NO_ERRNO: return -errno, no CF
        int wide = kind == 5 || kind == 6;              // UL_COMPARE_AND_WAIT64 (_SHARED)
        int64_t e = 0;
        uint64_t cur = wide ? *(volatile uint64_t *)a2 : *(volatile uint32_t *)a2;
        uint64_t expect = wide ? (uint64_t)a3 : (uint32_t)a3;
        if (kind == 2 && ((uint32_t)expect | 3) == (b->thread_port | 3)) {        // UL_UNFAIR_LOCK owned by us: EDEADLK
            e = 11;
            LOG("ulock: thread waits on a lock it owns (word 0x%llx, thread port 0x%x, TSD[3] 0x%llx, TSD[0] 0x%llx, tsd at %p)\n",
                (unsigned long long)cur, b->thread_port, (unsigned long long)b->mac[3], (unsigned long long)b->mac[0], (void *)b->mac);
        }
        else if (cur == expect) {
            DWORD ms = INFINITE;
            if (a4) ms = n == 544 ? (DWORD)((uint64_t)a4 / 1000000) : (DWORD)((uint64_t)a4 / 1000);
            extern int psynch_ulock_waiters(uint64_t addr, int delta);
            psynch_ulock_waiters((uint64_t)a2, 1);
            if (!WaitOnAddress((volatile void *)a2, &expect, wide ? 8 : 4, ms) && GetLastError() == ERROR_TIMEOUT) e = 60;
            r.val = psynch_ulock_waiters((uint64_t)a2, -1);   // as XNU: how many others still wait (psynch.c)
        }
        if (e && no_errno) { r.val = -e; r.err = 0; }
        else if (e) FAIL(e);
        break;
    }
    case 516: {                        // ulock_wake(op, addr, wake_value)
        uint32_t op = (uint32_t)a1;
        if (op & 0x100) WakeByAddressAll((void *)a2);   // ULF_WAKE_ALL
        else WakeByAddressSingle((void *)a2);
        break;
    }
    case 220: case 228: case 476:      // getattrlist / fgetattrlist / getattrlistat: not yet
        FAIL(D_ENOTSUP);
    case 381:                          // __mac_syscall(policy, call, arg): MAC policy calls
        // the Sandbox policy: there is none to enforce here, so sandbox_init and sandbox_check
        // succeed (allowed), as with no sandbox. Other policies (AMFI, Quarantine): not there.
        // One exception: SIP. libsystem's rootless_check_trusted asks the Sandbox policy
        // (sandbox_check, call 2) whether "file-write-data" to a file is denied; launchd takes
        // a daemon for a system service only if its plist is (sip_denies_write).
        if (trace_h && readable_mem((void *)a1, 8)) {      // the trace: policy, call, its first arguments
            const uint64_t *x = readable_mem((void *)a3, 24) ? (const uint64_t *)a3 : NULL;
            const char *op = x && a2 == 2 && x[2] && readable_mem((void *)x[2], 24) ? (const char *)x[2] : "";
            b->tr_dlen = snprintf(b->tr_detail, sizeof b->tr_detail, "%.12s call %lld (%llx, %llx, %llx) %.60s", (const char *)a1, (long long)a2,
                                  x ? (unsigned long long)x[0] : 0, x ? (unsigned long long)x[1] : 0, x ? (unsigned long long)x[2] : 0, op);
        }
        if (a1 && !strcmp((const char *)a1, "Sandbox")) {
            if (a2 == 2 && a3) sip_check((uint64_t *)a3);
            if (a2 == 0 || a2 == 1) SetEnvironmentVariableA("XNUWIN_SANDBOXED", "1");
            // call 4, a process's container path (sandbox_container_path_for_audit_token/pid): nobody has a
            // container. Success would leave the caller's buffer as it was, and dirhelper then takes the daemon
            // for an app with a container and makes its temp folder under that (garbage) path.
            if (a2 == 4) FAIL(3);                      // ESRCH
            // call 5, sandbox_extension_issue_*: {class, type, path, flags, out (2 KB), ...}. The token is a string
            // the holder consumes later (call 6, which succeeds here). Empty, a sandboxed app's start-up refused its
            // container's ("Reply message: invalid container extension": Safari, QuickLook). Written in the
            // Sandbox kext's form: a hash, flags, the class (its length first), a file's device and inode, its path.
            if (a2 == 5 && a3) {
                const uint64_t *x = (const uint64_t *)a3;
                const char *cls = x[0] ? (const char *)x[0] : "", *path = x[2] ? (const char *)x[2] : "";
                char *out = (char *)x[4];
                if (out) {
                    uint64_t h = 0xcbf29ce484222325ull;
                    for (const char *c = path; *c; c++) { h ^= (uint8_t)*c; h *= 0x100000001b3ull; }
                    for (const char *c = cls; *c; c++) { h ^= (uint8_t)*c; h *= 0x100000001b3ull; }
                    snprintf(out, 0x800, "%016llx%016llx%016llx%016llx;00;00000000;00000000;00000000;%016llx;%s;01;01000004;%016llx;01;%s",
                             (unsigned long long)h, (unsigned long long)(h * 3), (unsigned long long)(h * 5), (unsigned long long)(h * 7),
                             (unsigned long long)strlen(cls), cls, (unsigned long long)(h & 0xffffffff), path);
                }
            }
            r.val = 0; break;
        }
        // Quarantine: nothing is quarantined, so its calls (cfprefsd turning quarantine off for
        // itself, and exiting if that fails) succeed and change nothing
        if (a1 && !strcmp((const char *)a1, "Quarantine")) { r.val = 0; break; }        FAIL(D_ENOSYS);
    default:
        { static unsigned char seen[600]; if (n >= 600 || !seen[n]++) VLOG("unimplemented BSD syscall %u\n", n); }
        FAIL(D_ENOSYS);
    }
out:
    (void)a5; (void)a6;
    return r;
}

static int64_t mach_trap(swapblk *b, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5,
                         int64_t a6, uint64_t *sargs) {
    (void)sargs;
    uint64_t o = 0;
    int64_t kr;
    switch (n) {
    case 10: {                         // _kernelrpc_mach_vm_allocate_trap(task, *addr, size, flags)
        uint64_t *addrp = (uint64_t *)a2;
        if (!a3) { *addrp = 0; return KERN_SUCCESS; }      // as XNU: nothing asked, nothing given (coreaudiod's empty names)
        void *p = vm_alloc((a4 & VM_FLAGS_ANYWHERE) ? NULL : (void *)*addrp, a3, PAGE_READWRITE, lazy_tag((uint32_t)a4));
        if (!p) return KERN_NO_SPACE;
        *addrp = (uint64_t)p;
        return KERN_SUCCESS;
    }
    case 15:                           // _kernelrpc_mach_vm_map_trap(task, *addr, size, mask, flags, cur_prot)
        return vm_map_anon((uint64_t *)a2, (uint64_t)a3, (uint64_t)a4, (int)a5, (int)a6);
    case 11: {                         // _kernelrpc_mach_vm_purgable_control_trap(task, addr, control, *state)
        // Purgeable memory is never purged here: a state set is kept as asked (its old state: nonvolatile, so never
        // emptied), and asked for is nonvolatile. Network.framework marks its I/O buffers so (nw_mem_region), and
        // stops at a VERIFY when the call fails: TLS crashed reading a server's first bytes.
        int *state = (int *)a4;
        if (a3 == 0 || a3 == 2) { if (state) *state = 0; return KERN_SUCCESS; }   // VM_PURGABLE_SET_STATE (_FROM_KERNEL)
        if (a3 == 1) { if (state) *state = 0; return KERN_SUCCESS; }               // VM_PURGABLE_GET_STATE: nonvolatile
        if (a3 == 3) return KERN_SUCCESS;                                          // VM_PURGABLE_PURGE_ALL
        return KERN_INVALID_ARGUMENT;
    }
    case 12:                           // _kernelrpc_mach_vm_deallocate_trap(task, addr, size)
        return a3 == 0 || vm_free(a2, a3) ? KERN_SUCCESS : KERN_INVALID_ADDRESS;
    case 14: {                         // _kernelrpc_mach_vm_protect_trap(task, addr, size, set_max, prot)
        DWORD old;
        if (a4) return KERN_SUCCESS;   // max protection: not modelled
        extern int shreg_protect(uint64_t, uint64_t, int);
        if (shreg_protect((uint64_t)a2, (uint64_t)a3, (int)a5)) return KERN_SUCCESS;   // the shared cache's data (shreg.c)
        if ((a5 & VM_PROT_WRITE) && bsd_fview_writable((uint64_t)a2, (uint64_t)a3) < 0) return KERN_NO_SPACE;   // a file view: private (bsd.c)
        if (!(a5 & 7)) return mem_protect_none((uint64_t)a2, (uint64_t)a3) ? KERN_INVALID_ADDRESS : KERN_SUCCESS;   // VM_PROT_NONE
        mem_commit_range((uint64_t)a2, (uint64_t)a3);   // reserved pages take no protection (mem.c)
        if (VirtualProtect((void *)a2, a3, vm_prot_to_win((int)a5), &old)) return KERN_SUCCESS;
        if ((a5 & VM_PROT_WRITE) &&                    // a copy-on-write view (the shared region's data)
            VirtualProtect((void *)a2, a3, (a5 & VM_PROT_EXECUTE) ? PAGE_EXECUTE_WRITECOPY : PAGE_WRITECOPY, &old)) return KERN_SUCCESS;
        return KERN_INVALID_ADDRESS;
    }
    case 16:                           // _kernelrpc_mach_port_allocate_trap(task, right, *name)
        kr = rpc_simple(b, OP_PORT_ALLOCATE, a2, 0, 0, &o);
        if (!kr) *(uint32_t *)a3 = (uint32_t)o;
        return kr;
    case 18:                           // _kernelrpc_mach_port_deallocate_trap(task, name)
        return rpc_simple(b, OP_PORT_DEALLOCATE, a2, 0, 0, NULL);
    case 19:                           // _kernelrpc_mach_port_mod_refs_trap(task, name, right, delta)
        return rpc_simple(b, OP_PORT_MOD_REFS, a2, a3, a4, NULL);
    case 21:                           // _kernelrpc_mach_port_insert_right_trap(task, name, poly, polyPoly)
        return rpc_simple(b, OP_PORT_INSERT_RIGHT, a2, a3, a4, NULL);
    case 44: case 45:                  // task_name_for_pid / task_for_pid(target_task, pid, *task)
        o = 0;
        kr = rpc_simple(b, OP_TASK_FOR_PID, a2, 0, 0, &o);
        if (a3) *(uint32_t *)a3 = kr ? 0 : (uint32_t)o;
        return kr;
    case 46:                           // pid_for_task(task, *pid)
        o = 0;
        kr = rpc_simple(b, OP_PID_FOR_TASK, a1, 0, 0, &o);
        if (a2) *(int32_t *)a2 = kr ? -1 : (int32_t)o;
        return kr;
    case 20:                           // _kernelrpc_mach_port_move_member_trap(task, member, after): after 0 = no set
        return rpc_simple(b, OP_PORT_MEMBER, 2, a2, a3, NULL);
    case 22:                           // _kernelrpc_mach_port_insert_member_trap(task, name, pset)
        return rpc_simple(b, OP_PORT_MEMBER, 0, a2, a3, NULL);
    case 23:                           // _kernelrpc_mach_port_extract_member_trap(task, name, pset)
        return rpc_simple(b, OP_PORT_MEMBER, 1, a2, a3, NULL);
    case 24: {                         // _kernelrpc_mach_port_construct_trap(task, options*, context, *name)
        uint32_t flags = a2 ? *(uint32_t *)a2 : 0;
        kr = rpc_simple(b, OP_PORT_ALLOCATE, 1 /* receive */, 0, 0, &o);
        if (kr) return kr;
        if (flags & 0x10)              // MPO_INSERT_SEND_RIGHT
            rpc_simple(b, OP_PORT_INSERT_RIGHT, o, o, 20 /* MAKE_SEND */, NULL);
        if ((flags & 0x1) && a3)       // MPO_CONTEXT_AS_GUARD: the guard is the port's context (libxpc reads it back)
            rpc_simple(b, OP_PORT_SET_CONTEXT, o, (uint64_t)a3, 0, NULL);
        *(uint32_t *)a4 = (uint32_t)o;
        return KERN_SUCCESS;
    }
    case 25:                           // _kernelrpc_mach_port_destruct_trap(task, name, srdelta, guard)
        if (a3) rpc_simple(b, OP_PORT_MOD_REFS, a2, 0 /* send */, (uint64_t)a3, NULL);
        return rpc_simple(b, OP_PORT_MOD_REFS, a2, 1 /* receive */, (uint64_t)-1, NULL);
    case 41: case 42:                  // mach_port_guard(task, name, guard, strict) / unguard(task, name, guard): not enforced,
        // but the guard is the port's context, as on XNU (libdispatch and libxpc find their objects by it)
        rpc_simple(b, OP_PORT_SET_CONTEXT, (uint64_t)a2, n == 41 ? (uint64_t)a3 : 0, 0, NULL);
        return KERN_SUCCESS;
    case 48: case 49: case 51:         // macx_swapon / macx_swapoff / macx_triggers: Windows manages memory (accepted)
        return KERN_SUCCESS;
    case 43: {                         // mach_generate_activity_id(task, count, *id): os_activity / voucher ids
        // XNU hands out ids from one counter; unique per process here, with the pid in the high bits
        static volatile LONG64 next = 1;
        if (a2 <= 0 || !a3) return KERN_INVALID_ARGUMENT;
        uint64_t first = (uint64_t)InterlockedExchangeAdd64(&next, a2);
        *(uint64_t *)a3 = ((uint64_t)(uint32_t)xnuwin_pid << 32 | (first & 0xFFFFFFFFull)) & 0x00FFFFFFFFFFFFFFull;
        return KERN_SUCCESS;
    }
    case 76:                           // _kernelrpc_mach_port_type_trap(task, name, *type)
        kr = rpc_simple(b, OP_PORT_TYPE, a2, 0, 0, &o);
        if (!kr && a3) *(uint32_t *)a3 = (uint32_t)o;
        return kr;
    case 77:                           // _kernelrpc_mach_port_request_notification_trap(task, name, msgid, sync, notify, poly, *previous)
        // port-destroyed, no-senders and dead-name requests are kept and delivered by xnuwin-server. A send-possible one
        // (0x42) hears dead-name when the port dies, as XNU's does; that a full queue has room again is never sent yet.
        // libdispatch's send-dead sources ask so: launchd waited for ever for a dead job's per-pid ports (every app's
        // com.apple.axserver), "service not yet quiesced", and never started it again
        if (a3 == 0x45 || a3 == 0x46 || a3 == 0x48 || a3 == 0x42) {
            uint64_t a[5] = { (uint64_t)a2, a3 == 0x42 ? 0x48 : (uint64_t)a3, (uint64_t)a4, (uint64_t)a5, (uint64_t)a6 };
            xw_resp r;
            kr = rpc(b, OP_PORT_REQUEST_NOTIFY, a, 5, NULL, 0, &r, NULL, NULL);
            if (sargs[0]) *(uint32_t *)sargs[0] = kr ? 0 : (uint32_t)r.o[0];
            return kr;
        }
        VLOG("mach_port_request_notification(0x%llx, msgid 0x%llx): accepted, not delivered yet\n", (unsigned long long)a2,
             (unsigned long long)a3);
        if (sargs[0]) *(uint32_t *)sargs[0] = 0;
        return KERN_SUCCESS;
    case 40: {                         // _kernelrpc_mach_port_get_attributes_trap(task, name, flavor, info*, *count)
        // the port must be one the task has; what xnuwin keeps no track of reads as XNU's defaults. IOKit's
        // IOHIDEventSystemClient gives up its reply port (and with it its connection) when the limits query fails.
        uint32_t *info = (uint32_t *)a4, *cnt = (uint32_t *)a5;
        if (!info || !cnt) return KERN_INVALID_ARGUMENT;
        uint64_t type = 0;
        kr = rpc_simple(b, OP_PORT_TYPE, a2, 0, 0, &type);
        if (kr) return kr;
        uint32_t want;
        switch (a3) {
        case 1: want = 1; break;       // MACH_PORT_LIMITS_INFO: mpl_qlimit
        case 2: want = 10; break;      // MACH_PORT_RECEIVE_STATUS: mach_port_status_t
        case 3: want = 1; break;       // MACH_PORT_DNREQUESTS_SIZE
        case 7: want = 17; break;      // MACH_PORT_INFO_EXT: status, boost count, reserved[6]
        default: return KERN_INVALID_ARGUMENT;
        }
        if (*cnt < want) return 5;     // KERN_FAILURE, as XNU for a short buffer
        memset(info, 0, want * 4);
        if (a3 == 1) info[0] = 5;      // MACH_PORT_QLIMIT_DEFAULT
        if (a3 == 2 || a3 == 7) info[3] = 5;   // mps_qlimit
        *cnt = want;
        return KERN_SUCCESS;
    }
    case 100: {                        // iokit_user_client_trap(connection, index, p1..p6): a user client's fast path
        // (IOSurface's lock, unlock and release go so); xnuwin-server runs it
        uint64_t a[6] = { (uint64_t)a1, (uint64_t)a2, (uint64_t)a3, (uint64_t)a4, (uint64_t)a5, (uint64_t)a6 };
        uint64_t more[2] = { sargs ? sargs[0] : 0, sargs ? sargs[1] : 0 };
        xw_resp r;
        return rpc(b, OP_IOCONNECT_TRAP, a, 6, more, sizeof more, &r, NULL, NULL);
    }
    case 26:                           // mach_reply_port
    case 50:                           // thread_get_special_reply_port: an ordinary reply port will do
        return rpc_simple(b, OP_REPLY_PORT, 0, 0, 0, &o) ? 0 : (int64_t)o;
    case 70:                           // host_create_mach_voucher_trap(host, recipes, size, &voucher)
        // No voucher attributes (importance, bank, ...) yet: MACH_VOUCHER_NULL is a valid voucher.
        if (a4) *(uint32_t *)a4 = 0;
        return KERN_SUCCESS;
    case 27: case 28: case 29:         // thread/task/host_self_trap: a new send-right reference each call, like XNU
        if (rpc_simple(b, OP_SELF_PORT, n == 28 ? 1 : n == 29 ? 2 : 3, 0, 0, &o)) return 0;
        return (int64_t)o;
    case 31:                           // mach_msg_trap(msg, option, send_size, rcv_size, rcv_name, timeout, notify)
        return client_mach_msg(b, (uint8_t *)a1, (uint32_t)a2, (uint32_t)a3, (uint32_t)a4, (uint32_t)a5, (uint32_t)a6);
    case 47: {                         // mach_msg2_trap: header fields packed into registers
        // (data, option64, bits|send_size<<32, remote|local<<32, voucher|id<<32,
        //  desc_count|rcv_name<<32, [stack] rcv_size|priority<<32, [stack] timeout)
        uint64_t option64 = (uint64_t)a2;
        uint32_t option = (uint32_t)option64, send_size = (uint32_t)((uint64_t)a3 >> 32);
        uint8_t *data = (uint8_t *)a1, *rcvbuf = data;
        uint32_t rcv_size = (uint32_t)sargs[0];
        if (option64 & 0x100000000ull) {   // MACH64_MSG_VECTOR: data is mach_msg_vector_t[count], count in the send_size slot
            // { u64 msgv_data, msgv_rcv_addr; u32 msgv_send_size, msgv_rcv_size }: [0] the message, [1] auxiliary data
            const uint64_t *v = (const uint64_t *)a1;
            data = (uint8_t *)v[0];
            rcvbuf = v[1] ? (uint8_t *)v[1] : data;
            send_size = (uint32_t)v[2];
            if ((uint32_t)(v[2] >> 32)) rcv_size = (uint32_t)(v[2] >> 32);
        }
        mach_msg_header_t *h = (mach_msg_header_t *)data;
        if (option & MACH_SEND_MSG) {
            h->msgh_bits = (uint32_t)a3;
            h->msgh_size = send_size;
            h->msgh_remote_port = (uint32_t)a4;
            h->msgh_local_port = (uint32_t)((uint64_t)a4 >> 32);
            h->msgh_voucher_port = (uint32_t)a5;
            h->msgh_id = (int32_t)((uint64_t)a5 >> 32);
        }
        uint32_t rcv_name = (uint32_t)((uint64_t)a6 >> 32);
        if (local_vm_msg(b, data, send_size, rcvbuf, rcv_size, option)) return KERN_SUCCESS;
        if (rcvbuf != data && (option & MACH_SEND_MSG) && (option & MACH_RCV_MSG)) {   // a separate receive buffer
            int64_t kr = client_mach_msg(b, data, option & ~MACH_RCV_MSG, send_size, 0, 0, (uint32_t)sargs[1]);
            if (kr) return kr;
            option &= ~MACH_SEND_MSG;
        }
        return client_mach_msg(b, (option & MACH_SEND_MSG) ? data : rcvbuf, option, send_size, rcv_size, rcv_name,
                               (uint32_t)sargs[1]);
    }
    case 33:                           // semaphore_signal_trap(sem)
        return rpc_simple(b, OP_SEM_SIGNAL, a1, 0, 0, NULL);
    case 34:                           // semaphore_signal_all_trap(sem)
        return rpc_simple(b, OP_SEM_SIGNAL_ALL, a1, 0, 0, NULL);
    case 35:                           // semaphore_signal_thread_trap(sem, thread): whichever thread waits
        return rpc_simple(b, OP_SEM_SIGNAL, a1, 0, 0, NULL);
    case 37: case 39: {                // semaphore_wait_signal_trap(wait, signal) / semaphore_timedwait_signal_trap(wait, signal, sec, nsec)
        uint64_t a[5] = { (uint32_t)a1, (uint32_t)a2, n == 39, (uint32_t)a3, (uint32_t)a4 }, ov[4];   // one step: Core Audio's IO messages
        return server_call(b, OP_SEM_WAIT_SIGNAL, a, 5, NULL, 0, ov, NULL, NULL);
    }
    case 36:                           // semaphore_wait_trap(sem)
        return rpc_simple(b, OP_SEM_WAIT, a1, 0, 0, NULL);
    case 38:                           // semaphore_timedwait_trap(sem, sec, nsec)
        return rpc_simple(b, OP_SEM_TIMEDWAIT, a1, a2, a3, NULL);
    case 90: {                         // mach_wait_until_trap(deadline): Core Audio's IO threads sleep to their next cycle so
        extern uint64_t commpage_mach_time(void);
        extern int sig_wait(swapblk *b, int n, const HANDLE *hs, DWORD ms);
        uint64_t now = commpage_mach_time();
        if ((uint64_t)a1 <= now) return KERN_SUCCESS;
        HANDLE h = CreateWaitableTimerExA(NULL, NULL, 0x2 /* CREATE_WAITABLE_TIMER_HIGH_RESOLUTION */, TIMER_ALL_ACCESS);
        if (!h) h = CreateWaitableTimerExA(NULL, NULL, 0, TIMER_ALL_ACCESS);
        LARGE_INTEGER due; due.QuadPart = -(LONGLONG)(((uint64_t)a1 - now + 99) / 100);
        int w = -1;
        if (h && SetWaitableTimer(h, &due, 0, NULL, NULL, FALSE)) w = sig_wait(b, 1, &h, INFINITE);
        if (h) CloseHandle(h);
        if (w == -2) { b->interrupted = 0; return 14; }    // KERN_ABORTED: a signal
        return KERN_SUCCESS;
    }
    // mk_timer: a port that gets a message at a mach_absolute_time() deadline (xnuwin-server times it)
    case 91: {                         // mk_timer_create() -> the port's name (MACH_PORT_NULL on failure)
        o = 0;
        return rpc_simple(b, OP_TIMER, 0, 0, 0, &o) ? 0 : (int64_t)o;
    }
    case 92:                           // mk_timer_destroy(name)
        return rpc_simple(b, OP_TIMER, 1, a1, 0, NULL);
    case 93: case 95: {                // mk_timer_arm(name, expire_time) / mk_timer_arm_leeway(name, flags, expire_time, leeway)
        extern uint64_t commpage_mach_time(void);
        uint64_t when = (uint64_t)(n == 93 ? a2 : a3), now = commpage_mach_time();
        return rpc_simple(b, OP_TIMER, 2, a1, when > now ? when - now : 0, NULL);
    }
    case 94: {                         // mk_timer_cancel(name, *result_time): the deadline it had, or 0
        extern uint64_t commpage_mach_time(void);
        o = 0;
        kr = rpc_simple(b, OP_TIMER, 3, a1, 0, &o);
        if (!kr && a2) *(uint64_t *)a2 = o ? commpage_mach_time() + o : 0;
        return kr;
    }
    case 89:                           // mach_timebase_info_trap(info): x86_64 time is in nanoseconds
        ((uint32_t *)a1)[0] = 1; ((uint32_t *)a1)[1] = 1;
        return KERN_SUCCESS;
    case 59: case 60:                  // swtch_pri, swtch
        return SwitchToThread();
    case 61:                           // thread_switch(name, option, time_ms)
        // Only the WAIT options wait (SWITCH_OPTION_WAIT 2, OSLOCK_WAIT 5). DEPRESS
        // (1, OSLOCK_DEPRESS 4: how locks spin) lowers priority for time_ms but runs
        // on at once if nothing else wants the CPU: a yield. Sleep(1) there costs
        // 1-15 ms per spin on Windows (contended pthread mutexes took ~4 ms each).
        if ((a2 == 2 || a2 == 5) && a3 > 0) Sleep((DWORD)a3); else SwitchToThread();
        return KERN_SUCCESS;
    default:
        { static unsigned char seen[128]; if (n >= 128 || !seen[n]++) VLOG("unimplemented Mach trap %u\n", n); }
        return KERN_INVALID_ARGUMENT;
    }
}

// ---- XNUWIN_STRACE ------------------------------------------------------------------
static int strace;
const char *bsd_syscall_name(int n);
const char *mach_trap_name(int n);

static FILE *strace_f;                 // stderr, or this process's file in XNUWIN_STRACE_DIR
static void strace_line(uint32_t cls, uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, sysret r) {
    const char *name = cls == SYSCALL_CLASS_UNIX ? bsd_syscall_name((int)n)
                     : cls == SYSCALL_CLASS_MACH ? mach_trap_name((int)n)
                     : cls == SYSCALL_CLASS_MDEP && n == 3 ? "thread_set_tsd_base" : NULL;
    const char *kind = cls == SYSCALL_CLASS_UNIX ? "bsd" : cls == SYSCALL_CLASS_MACH ? "mach" : "mdep";
    char nb[16];
    if (!name) { snprintf(nb, sizeof nb, "#%u", n); name = nb; }
    char s1[320] = "";
    if (cls == SYSCALL_CLASS_UNIX && (n == 5 || n == 33 || n == 338 || n == 340 || n == 12 || n == 398 || n == 381))   // paths; MAC policy names
        snprintf(s1, sizeof s1, " \"%.120s\"", (const char *)a1);
    if (cls == SYSCALL_CLASS_UNIX && (n == 463 || n == 470 || n == 466))
        snprintf(s1, sizeof s1, " \"%.120s\"", (const char *)a2);
    if (cls == SYSCALL_CLASS_UNIX && (n == 4 || n == 397) && (a1 == 1 || a1 == 2) && !r.err) {   // write to stdout/stderr: the text
        const char *p = (const char *)a2;
        size_t o = 2, m = (size_t)r.val < 200 ? (size_t)r.val : 200;
        s1[0] = ' '; s1[1] = '"';
        for (size_t i = 0; i < m && o < sizeof s1 - 6; i++)
            o += (p[i] >= 32 && p[i] < 127) ? (size_t)snprintf(s1 + o, 2, "%c", p[i]) : (size_t)snprintf(s1 + o, 5, "\\x%02x", (uint8_t)p[i]);
        snprintf(s1 + o, sizeof s1 - o, "\"");
    }
    if (cls == SYSCALL_CLASS_MACH && n == 47)                       // mach_msg2: the message id, receive port
        snprintf(s1, sizeof s1, " id %d rcv 0x%x", (int)((uint64_t)blk()->a5_trace >> 32), (unsigned)((uint64_t)blk()->a6_trace >> 32));
    if (strchr(getenv("XNUWIN_STRACE"), 'c') && blk()->gate_frame) {   // ...c: who called (two frames up, by file offset)
        uint64_t *f = blk()->gate_frame, o1 = 0, o2 = 0;
        uint64_t r1 = f[1], r2 = f[0] ? ((uint64_t *)f[0])[1] : 0;
        const char *m1 = bsd_mapping_at(r1, &o1), *m2 = r2 ? bsd_mapping_at(r2, &o2) : NULL;
        size_t l = strlen(s1);
        snprintf(s1 + l, sizeof s1 - l, " <- %s+0x%llx <- %s+0x%llx", m1 ? strrchr(m1, '/') + 1 : "?", (unsigned long long)o1,
                 m2 ? strrchr(m2, '/') + 1 : "?", (unsigned long long)o2);
    }
    if (cls == SYSCALL_CLASS_UNIX && r.err)
        fprintf(strace_f, "[strace %lu] %s %s(0x%llx, 0x%llx, 0x%llx, 0x%llx)%s = -1 errno %lld\n", GetCurrentThreadId(), kind,
                name, (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a3, (unsigned long long)a4, s1, (long long)r.val);
    else
        fprintf(strace_f, "[strace %lu] %s %s(0x%llx, 0x%llx, 0x%llx, 0x%llx)%s = 0x%llx\n", GetCurrentThreadId(), kind,
                name, (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a3, (unsigned long long)a4, s1,
                (unsigned long long)r.val);
}


// ---- XNUWIN_TRACE_DIR: a procmon-style trace ----------------------------------------
// XNUWIN_TRACE_DIR=<folder>: each process writes trace-<winpid>.log there, one tab-separated line per call:
//   start (us, the system-wide performance counter: lines of different processes sort together), Windows pid,
//   macOS pid, thread, class (bsd/mach/mdep), call, duration (us; -1: logged as it starts), result, detail, callers
// detail: a path call's path, else its first two arguments; a Mach message's id, destination port, the pid that
//   receives it and the service the port is (named from launchd's lookup replies), its XPC keys, what it received.
// XNUWIN_TRACE_MIN_US=n: only calls that took at least n us (default 0: every call)
// XNUWIN_TRACE_STACK_US=n: the macOS callers of calls that took at least n us (default 10000)
// XNUWIN_TRACE_DEPTH=n: how many callers (default 8)
// XNUWIN_TRACE_ONLY=a|b: only processes whose command line has one of these
// tools/dev/trace.ps1 merges a folder's files into one timeline and filters it.
static int64_t trace_min_us, trace_stack_us = 10000, trace_depth = 8;
static double trace_us_per_tick;
static int64_t tr_now_us(void) {
    LARGE_INTEGER c; QueryPerformanceCounter(&c);
    return (int64_t)((double)c.QuadPart * trace_us_per_tick);
}
// The name of an address in the dyld shared cache, remembered: finding one walks an image's whole symbol table (about
// 10 ms), which made a traced program too slow for the ones that wait for it
static int tr_symbol(uint64_t pc, char *out, size_t n) {
    extern const char *shreg_symbolize(uint64_t pc, char *out, size_t n);
    typedef struct { uint64_t pc; char name[120]; } ent;
    enum { SLOTS = 1 << 15 };
    static ent *tab;
    static SRWLOCK lk = SRWLOCK_INIT;
    ent *e = NULL;
    uint32_t h = (uint32_t)((pc * 0x9E3779B97F4A7C15ull) >> 49);
    AcquireSRWLockShared(&lk);
    int hit = tab && tab[h].pc == pc;
    if (hit) snprintf(out, n, "%s", tab[h].name);
    ReleaseSRWLockShared(&lk);
    if (hit) return 1;
    if (!shreg_symbolize(pc, out, n)) return 0;
    AcquireSRWLockExclusive(&lk);
    if (!tab) tab = calloc(SLOTS, sizeof *tab);
    if (tab) { e = &tab[h]; e->pc = pc; snprintf(e->name, sizeof e->name, "%s", out); }
    ReleaseSRWLockExclusive(&lk);
    return 1;
}
static void tr_callers(char *o, size_t n, const uint64_t *gf) {
    uint64_t pc = gf[1], fp = gf[0];
    size_t l = 0;
    o[0] = 0;
    for (int depth = 0; depth < trace_depth && pc && l + 2 < n; depth++) {
        uint64_t off = 0;
        char sym[160];
        const char *f = bsd_mapping_at(pc, &off);
        int k;
        if (f) k = snprintf(o + l, n - l, "%s%s+0x%llx", depth ? " < " : "", strrchr(f, '/') ? strrchr(f, '/') + 1 : f, (unsigned long long)off);
        else if (tr_symbol(pc, sym, sizeof sym)) k = snprintf(o + l, n - l, "%s%s", depth ? " < " : "", sym);
        else k = snprintf(o + l, n - l, "%s0x%llx", depth ? " < " : "", (unsigned long long)pc);
        if (k < 0) break;
        l += (size_t)k < n - l ? (size_t)k : n - l - 1;
        MEMORY_BASIC_INFORMATION mbi;
        if (!fp || (fp & 7) || !VirtualQuery((void *)fp, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT) break;
        pc = ((volatile uint64_t *)fp)[1];
        fp = ((volatile uint64_t *)fp)[0];
    }
}
static void trace_record(swapblk *b, uint32_t cls, uint32_t n, int64_t a1, int64_t a2, int64_t t0, int64_t dur, sysret r) {
    if (dur >= 0 && dur < trace_min_us) return;
    const char *name = cls == SYSCALL_CLASS_UNIX ? bsd_syscall_name((int)n)
                     : cls == SYSCALL_CLASS_MACH ? mach_trap_name((int)n)
                     : cls == SYSCALL_CLASS_MDEP && n == 3 ? "thread_set_tsd_base" : NULL;
    char nb[16];
    if (!name) { snprintf(nb, sizeof nb, "#%u", n); name = nb; }
    char det[512] = "";
    if (cls == SYSCALL_CLASS_UNIX && n == 381 && b->tr_dlen) snprintf(det, sizeof det, "%s", b->tr_detail);
    else if (cls == SYSCALL_CLASS_UNIX) {
        const char *path = NULL;
        switch (n) {
        case 5: case 33: case 338: case 340: case 12: case 398: case 10: case 136: case 137: case 15: case 16:
        case 128: case 58: case 59: case 190: case 220: case 34: case 56: case 57:
            path = (const char *)a1; break;
        case 463: case 464: case 466: case 469: case 470: case 472: case 476: case 462:
            path = (const char *)a2; break;
        }
        if (path && !IsBadStringPtrA(path, 256)) snprintf(det, sizeof det, "\"%.200s\"", path);
        else snprintf(det, sizeof det, "0x%llx 0x%llx", (unsigned long long)a1, (unsigned long long)a2);
        if (n == 220 && !IsBadReadPtr((const void *)a2, 24)) {      // getattrlist: which attributes
            const uint32_t *al = (const uint32_t *)a2; size_t k = strlen(det);
            snprintf(det + k, sizeof det - k, " %x %x %x %x %x", al[1], al[2], al[3], al[4], al[5]);
        }
    } else if (b->tr_dlen) snprintf(det, sizeof det, "%s", b->tr_detail);
    else snprintf(det, sizeof det, "0x%llx 0x%llx", (unsigned long long)a1, (unsigned long long)a2);
    for (char *c = det; *c; c++) if (*c == '\t' || *c == '\n' || *c == '\r') *c = ' ';
    char res[40];
    if (dur < 0) snprintf(res, sizeof res, "-");
    else if (cls == SYSCALL_CLASS_UNIX && r.err) snprintf(res, sizeof res, "errno %lld", (long long)r.val);
    else snprintf(res, sizeof res, "0x%llx", (unsigned long long)r.val);
    char callers[4096] = "";
    if ((dur < 0 || dur >= trace_stack_us) && b->gate_frame) tr_callers(callers, sizeof callers, b->gate_frame);
    char line[2048];
    int len = snprintf(line, sizeof line, "%lld\t%lu\t%d\t%lu\t%s\t%s\t%lld\t%s\t%s\t%s\n", (long long)t0,
                       (unsigned long)GetCurrentProcessId(), (int)xnuwin_pid, GetCurrentThreadId(),
                       cls == SYSCALL_CLASS_UNIX ? "bsd" : cls == SYSCALL_CLASS_MACH ? "mach" : "mdep", name, (long long)dur, res, det, callers);
    if (len > (int)sizeof line - 1) { len = (int)sizeof line - 1; line[len - 1] = '\n'; }
    DWORD w;
    WriteFile(trace_h, line, (DWORD)len, &w, NULL);   // an append-only handle: each line lands whole
}

// TSD slot 12 is libc's localtime() buffer key (__PTK_LIBC_LOCALTIME_KEY) and
// TEB+0x60, the PEB pointer, which Windows' exception dispatch reads even while
// the TEB is macOS-shaped. The main thread's macOS slot 12 therefore starts as a
// private copy of the PEB: dispatch can read it as the PEB (process flags such as
// ProcessUsingVEH), and localtime() can use its first 56 bytes as its struct tm.
// (localtime's key destructor would free() it on a secondary thread's exit, so
// those threads keep the usual NULL; a crash there dies without a report.)
uint64_t peb_stand_in(void) {
    static unsigned char *copy;
    if (!copy) {
        copy = place_alloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        memcpy(copy, (void *)teb64()[SLOT_PEB], 0x800);
        mem_track((uint64_t)copy, 0x1000, MR_ANON);      // fork children get it at the same address
    }
    return (uint64_t)copy;
}

__attribute__((sysv_abi, used))
sysret darwin_syscall(int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6,
                      int64_t num, uint64_t *sargs, uint64_t *gate_frame) {
    swapblk *b = blk();
    swap_to_windows(b);                // from here on, normal Windows code is safe
    b->gate_frame = gate_frame;
    sysret r = { 0, 0 };
    uint32_t cls = (uint32_t)num >> 24, n = (uint32_t)num & 0xFFFFFF;
    if (cls == SYSCALL_CLASS_UNIX && (n == 0 || n == 198)) {   // syscall(n, ...), __syscall(n, ...): the number comes first
        n = (uint32_t)a1; a1 = a2; a2 = a3; a3 = a4; a4 = a5; a5 = a6; a6 = 0;
        num = ((int64_t)cls << 24) | n;
    }
    b->a5_trace = a5; b->a6_trace = a6;
    b->sys_second = 0;
    b->interrupted = 0;
    b->sys_args[0] = a1; b->sys_args[1] = a2; b->sys_args[2] = a3; b->sys_args[3] = a4;
    b->sys_num = (uint32_t)num;
    int64_t tr_t0 = 0;
    if (trace_h) {
        b->tr_dlen = 0; b->tr_detail[0] = 0;
        tr_t0 = tr_now_us();
        if (cls == SYSCALL_CLASS_UNIX && (n == 1 || n == 59 || n == 361 || n == 380))   // may never return: logged first
            trace_record(b, cls, n, a1, a2, tr_t0, -1, r);
    }
    if (strace && getenv("XNUWIN_STRACE")[0] == '2') {     // ...2: each call as it starts too (one that never returns shows)
        const char *p = cls == SYSCALL_CLASS_UNIX && (n == 5 || n == 398 || n == 338 || n == 340) ? (const char *)a1
                      : cls == SYSCALL_CLASS_UNIX && (n == 463 || n == 464 || n == 469 || n == 470) ? (const char *)a2 : "";
        fprintf(strace_f, "[strace %lu] enter %u.%u rsp %p (0x%llx, 0x%llx, 0x%llx) %.160s\n", GetCurrentThreadId(), cls, n, __builtin_frame_address(0),
                (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a3, p);
    }
    if (strace && cls == SYSCALL_CLASS_UNIX && (n == 1 || n == 361))   // these never return
        strace_line(cls, n, a1, a2, a3, a4, r);
    switch (cls) {
    case SYSCALL_CLASS_UNIX:
        // debugging: XNUWIN_BT_WRITE=<text>: a backtrace at each write to stderr holding the text (who logs a message)
        if ((n == 4 || n == 397 || n == 121 || n == 412) && a1 == 2 && a3 > 0 && gate_frame) {   // write, writev
            static int on = -1; static char want[128];
            if (on < 0) on = GetEnvironmentVariableA("XNUWIN_BT_WRITE", want, sizeof want) > 0;
            if (on) {
                struct { const char *p; uint64_t n; } one = { (const char *)a2, (uint64_t)a3 };
                const void *iov = (n == 121 || n == 412) ? (const void *)a2 : &one;
                int cnt = (n == 121 || n == 412) ? (int)(a3 < 16 ? a3 : 16) : 1, hit = 0;
                size_t wl = strlen(want);
                for (int k = 0; k < cnt && !hit; k++) {
                    const char *p = ((const char *const *)iov)[2 * k];
                    size_t len = ((const uint64_t *)iov)[2 * k + 1];
                    if (len > 4096) len = 4096;
                    for (size_t i = 0; p && i + wl <= len; i++) if (!memcmp(p + i, want, wl)) { hit = 1; break; }
                }
                if (hit) {
                    extern void xnuwin_backtrace(uint64_t pc, uint64_t fp);
                    LOG("write of \"%s\" from:\n", want);
                    xnuwin_backtrace(gate_frame[1], gate_frame[0]);
                }
            }
        }
        // debugging: XNUWIN_BT_EXIT=1|<dir>: a backtrace when the process calls exit (who decided to quit), on stderr
        // or in <dir>\exit-<pid>.log (for daemons whose stderr goes nowhere)
        if (n == 1 && gate_frame && getenv("XNUWIN_BT_EXIT")) {
            extern void xnuwin_backtrace(uint64_t pc, uint64_t fp);
            const char *d = getenv("XNUWIN_BT_EXIT");
            if (strcmp(d, "1")) {
                char fn[MAX_PATH];
                snprintf(fn, sizeof fn, "%s\\exit-%lu.log", d, (unsigned long)GetCurrentProcessId());
                freopen(fn, "a", stderr);
                const char *cl = GetCommandLineA(), *exe = strstr(cl, "--exec-path ");
                LOG("%.300s\n", exe ? exe : cl);
            }
            LOG("exit(%lld) from:\n", (long long)a1);
            xnuwin_backtrace(gate_frame[1], gate_frame[0]);
        }
        r = unix_syscall(b, n, a1, a2, a3, a4, a5, a6);
        break;
    case SYSCALL_CLASS_MACH: {
        // debugging: XNUWIN_BT_TRAP=n[:a3[:a4]]: a backtrace at each Mach trap n (whose 3rd and 4th arguments match,
        // if given), e.g. 19:1:-1 for mach_port_mod_refs destroying a receive right
        static int bt_n = -2; static int64_t bt_a3, bt_a4; static int bt_k;
        if (bt_n == -2) {
            const char *e = getenv("XNUWIN_BT_TRAP");
            bt_n = -1;
            if (e) { long long x = 0, y = 0; bt_k = sscanf(e, "%d:%lld:%lld", &bt_n, &x, &y); bt_a3 = x; bt_a4 = y; }
        }
        if ((int)n == bt_n && (bt_k < 2 || a3 == bt_a3) && (bt_k < 3 || (int32_t)a4 == (int32_t)bt_a4) && gate_frame) {
            LOG("trap %u (0x%llx, 0x%llx, 0x%llx, 0x%llx) from:\n", n, (unsigned long long)a1, (unsigned long long)a2,
                (unsigned long long)a3, (unsigned long long)a4);
            xnuwin_backtrace(gate_frame[1], gate_frame[0]);
        }
        r.val = mach_trap(b, n, a1, a2, a3, a4, a5, a6, sargs);
        break;
    }
    case SYSCALL_CLASS_MDEP:
        if (n == 3) {                  // thread_fast_set_cthread_self64: new TSD base
            b->mac = (uint64_t *)a1;   // swap_to_mac below loads the slots from there
            if (!b->is_mac_thread && !b->mac[SLOT_PEB]) b->mac[SLOT_PEB] = peb_stand_in();
            if (!b->mac[3]) b->mac[3] = b->thread_port;    // mach thread self: os_unfair_lock owner ids
            swap_track_mac(b);

            r.val = KERN_SUCCESS;
        } else { LOG("unimplemented machdep trap %u\n", n); r.val = KERN_INVALID_ARGUMENT; }
        break;
    default:
        LOG("unknown syscall class %u (number 0x%llX)\n", cls, (unsigned long long)num);
        r.val = D_ENOSYS; r.err = 1;
    }
    if (strace) strace_line(cls, n, a1, a2, a3, a4, r);
    if (trace_h) trace_record(b, cls, n, a1, a2, tr_t0, tr_now_us() - tr_t0, r);
    b->sys_num = 0;
    if (sig_stopped) sig_park();
    if (sig_deliverable(b)) {          // a signal for this thread: into its handler instead (no return then)
        int64_t args[6] = { a1, a2, a3, a4, a5, a6 };
        sig_at_exit(b, (uint32_t)num, args, r.val, (int)r.err);
    }
    swap_to_mac(b);
    // rax = result; rdx = second result, with the error flag in bit 63 (the gate moves it into CF)
    sysret out = { r.val, (int64_t)(((uint64_t)b->sys_second & ~(1ull << 63)) | (r.err ? (1ull << 63) : 0)) };
    return out;
}

void kern_init(void) {
    strace = getenv("XNUWIN_STRACE") != NULL;
    // XNUWIN_STRACE=f: only fork children (the command line says --fork)
    if (strace && getenv("XNUWIN_STRACE")[0] == 'f' && !strstr(GetCommandLineA(), " --fork ")) strace = 0;
    // XNUWIN_STRACE_ONLY=a|b: only processes whose command line has one of them (daemons under launchd)
    if (strace && getenv("XNUWIN_STRACE_ONLY")) {
        char only[512], *save = NULL;
        int hit = 0;
        snprintf(only, sizeof only, "%s", getenv("XNUWIN_STRACE_ONLY"));
        for (char *t = strtok_s(only, "|", &save); t && !hit; t = strtok_s(NULL, "|", &save)) hit = strstr(GetCommandLineA(), t) != NULL;
        if (!hit) strace = 0;
    }
    strace_f = stderr;
    if (strace && getenv("XNUWIN_STRACE_DIR")) {           // a file per process (its stderr may be a pty)
        char fn[MAX_PATH + 64];
        snprintf(fn, sizeof fn, "%s\\strace-%lu.log", getenv("XNUWIN_STRACE_DIR"), (unsigned long)GetCurrentProcessId());
        FILE *f = fopen(fn, "a");
        if (f) { setvbuf(f, NULL, _IONBF, 0); strace_f = f; }
    }
    const char *td = getenv("XNUWIN_TRACE_DIR"), *only = getenv("XNUWIN_TRACE_ONLY");
    int tr_on = td != NULL;
    if (tr_on && only && *only) {      // a|b: any of them in the command line
        char lst[512], *ctx = NULL;
        snprintf(lst, sizeof lst, "%s", only);
        tr_on = 0;
        for (char *w = strtok_s(lst, "|", &ctx); w && !tr_on; w = strtok_s(NULL, "|", &ctx)) tr_on = strstr(GetCommandLineA(), w) != NULL;
    }
    if (tr_on) {
        LARGE_INTEGER f; QueryPerformanceFrequency(&f);
        trace_us_per_tick = 1e6 / (double)f.QuadPart;
        if (getenv("XNUWIN_TRACE_MIN_US")) trace_min_us = atoll(getenv("XNUWIN_TRACE_MIN_US"));
        if (getenv("XNUWIN_TRACE_DEPTH")) trace_depth = atoll(getenv("XNUWIN_TRACE_DEPTH"));
        if (getenv("XNUWIN_TRACE_STACK_US")) trace_stack_us = atoll(getenv("XNUWIN_TRACE_STACK_US"));
        char fn[MAX_PATH + 64];
        snprintf(fn, sizeof fn, "%s\\trace-%lu.log", td, (unsigned long)GetCurrentProcessId());
        trace_h = CreateFileA(fn, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS, 0, NULL);
        if (trace_h == INVALID_HANDLE_VALUE) trace_h = NULL;
        if (trace_h) {                 // the header: start time, Windows pid, the command line (trace.ps1 names processes by it)
            char hdr[4096];
            int len = snprintf(hdr, sizeof hdr, "#process\t%lld\t%lu\t%s\n", (long long)tr_now_us(), (unsigned long)GetCurrentProcessId(), GetCommandLineA());
            if (len > (int)sizeof hdr - 1) { len = (int)sizeof hdr - 1; hdr[len - 1] = '\n'; }
            for (int i = 0; i < len - 1; i++) if (hdr[i] == '\n' || hdr[i] == '\r') hdr[i] = ' ';
            DWORD w; WriteFile(trace_h, hdr, (DWORD)len, &w, NULL);
        }
    }
    DWORD session = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &session);
    snprintf(pipe_name, sizeof pipe_name, XNUWIN_PIPE_FMT, session);
    GetModuleFileNameA(NULL, server_exe, MAX_PATH);
    char *s = strrchr(server_exe, '\\');
    if (s) s[1] = 0; else server_exe[0] = 0;
    strncat(server_exe, "xnuwin-server.exe", MAX_PATH - strlen(server_exe) - 1);
}
