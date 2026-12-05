// libvulkan.1.dylib for the plugin: the Vulkan loader metal2vulkan's runtime (the bridge, macOS code) opens, made
// of Windows' own. Every Vulkan function handed out (vkGetInstanceProcAddr, vkGetDeviceProcAddr) is a small stub
// that passes its System V arguments to the Windows function through xnuwin's host call 3 (system call 1000), which
// runs it in Microsoft's convention on the calling thread, in its Windows shape. Vulkan's structures have the same
// layout on both sides, and its handles and pointers are this process's.
//
// Arguments: up to 16, integer and pointer ones in order. The few functions with float arguments by value
// (vkCmdSetLineWidth, vkCmdSetDepthBias, vkCmdSetDepthBounds, vkCmdSetExtraPrimitiveOverestimationSizeEXT: a
// command buffer, then floats) get a stub that moves them from xmm0-2 to the slots Microsoft's convention reads.
// Not supported: callbacks from the driver into macOS code (allocation callbacks, debug messengers): the runtime
// passes none.
typedef unsigned long size_t;
typedef unsigned long long u64;
void *dlsym(void *, const char *);
#define RTLD_DEFAULT ((void *)-2)
void *mmap(void *, size_t, int, int, int, long);
int strcmp(const char *, const char *);

long long (*xw_syscall)(long long, ...);          // libsystem's __syscall (used by the stubs below)
static long long hc(long long op, long long a, long long b) { return xw_syscall(1000, op, a, b); }
static long long vk_dll;
static u64 win_instance_proc, win_device_proc;     // the Windows functions
static void (*lock)(void *), (*unlock)(void *);
static unsigned table_lock;

// the forwarders: r11 is the Windows function (set by the stub); System V arguments in, its result out
__asm__(
    ".text\n"
    ".p2align 4\n"
    "_vkfwd_int:\n"
    "    pushq %rbp\n"
    "    movq %rsp, %rbp\n"
    "    subq $128, %rsp\n"                // 16 argument slots, 16-aligned
    "    movq %rdi, 0(%rsp)\n"
    "    movq %rsi, 8(%rsp)\n"
    "1:  movq %rdx, 16(%rsp)\n"
    "    movq %rcx, 24(%rsp)\n"
    "    movq %r8, 32(%rsp)\n"
    "    movq %r9, 40(%rsp)\n"
    "2:  movq 16(%rbp), %rax\n  movq %rax, 48(%rsp)\n"    // the caller's stack arguments: slots 6-15
    "    movq 24(%rbp), %rax\n  movq %rax, 56(%rsp)\n"
    "    movq 32(%rbp), %rax\n  movq %rax, 64(%rsp)\n"
    "    movq 40(%rbp), %rax\n  movq %rax, 72(%rsp)\n"
    "    movq 48(%rbp), %rax\n  movq %rax, 80(%rsp)\n"
    "    movq 56(%rbp), %rax\n  movq %rax, 88(%rsp)\n"
    "    movq 64(%rbp), %rax\n  movq %rax, 96(%rsp)\n"
    "    movq 72(%rbp), %rax\n  movq %rax, 104(%rsp)\n"
    "    movq 80(%rbp), %rax\n  movq %rax, 112(%rsp)\n"
    "    movq 88(%rbp), %rax\n  movq %rax, 120(%rsp)\n"
    "    movq %r11, %rdx\n"                // __syscall(1000, 3, function, slots)
    "    movq %rsp, %rcx\n"
    "    movl $1000, %edi\n"
    "    movl $3, %esi\n"
    "    xorl %eax, %eax\n"
    "    callq *_xw_syscall(%rip)\n"
    "    leave\n"
    "    retq\n"
    ".p2align 4\n"
    "_vkfwd_float:\n"                     // (handle, float, float, float): floats to slots 1-3
    "    pushq %rbp\n"
    "    movq %rsp, %rbp\n"
    "    subq $128, %rsp\n"
    "    movq %rdi, 0(%rsp)\n"
    "    movq %xmm0, 8(%rsp)\n"
    "    movq %xmm1, 16(%rsp)\n"
    "    movq %xmm2, 24(%rsp)\n"
    "    movq %r11, %rdx\n"
    "    movq %rsp, %rcx\n"
    "    movl $1000, %edi\n"
    "    movl $3, %esi\n"
    "    xorl %eax, %eax\n"
    "    callq *_xw_syscall(%rip)\n"
    "    leave\n"
    "    retq\n");
void vkfwd_int(void), vkfwd_float(void);

// stubs: movabs $function, %r11; movabs $forwarder, %rax; jmp *%rax (22 bytes, in a 32-byte slot)
#define MAXFN 4096
static struct { u64 win; unsigned char *stub; } fns[MAXFN];
static int nfns;
static unsigned char *code, *code_end;

static int has_floats(const char *name) {
    static const char *const names[] = { "vkCmdSetLineWidth", "vkCmdSetDepthBias", "vkCmdSetDepthBounds",
                                         "vkCmdSetExtraPrimitiveOverestimationSizeEXT", 0 };
    for (int i = 0; names[i]; i++) if (!strcmp(name, names[i])) return 1;
    return 0;
}
static void *stub_for(u64 win, const char *name) {
    if (!win) return 0;
    lock(&table_lock);
    void *found = 0;
    for (int i = 0; i < nfns && !found; i++) if (fns[i].win == win) found = fns[i].stub;
    if (!found && nfns < MAXFN) {
        if (!code || code + 32 > code_end) {
            code = mmap(0, 1 << 16, 7, 0x1002, -1, 0);      // read, write, execute; MAP_PRIVATE | MAP_ANON
            code_end = code == (void *)-1 ? (code = 0) : code + (1 << 16);
        }
        if (code) {
            unsigned char *s = code;
            u64 fwd = (u64)(has_floats(name) ? vkfwd_float : vkfwd_int);
            s[0] = 0x49; s[1] = 0xbb; for (int b = 0; b < 8; b++) s[2 + b] = (unsigned char)(win >> 8 * b);
            s[10] = 0x48; s[11] = 0xb8; for (int b = 0; b < 8; b++) s[12 + b] = (unsigned char)(fwd >> 8 * b);
            s[20] = 0xff; s[21] = 0xe0;
            code += 32;
            fns[nfns].win = win; fns[nfns].stub = s; nfns++;
            found = s;
        }
    }
    unlock(&table_lock);
    return found;
}

static int open_loader(void) {
    if (vk_dll > 0) return 0;
    if (!(xw_syscall = dlsym(RTLD_DEFAULT, "__syscall"))) return -1;
    lock = dlsym(RTLD_DEFAULT, "os_unfair_lock_lock");
    unlock = dlsym(RTLD_DEFAULT, "os_unfair_lock_unlock");
    if ((vk_dll = hc(1, (long long)"vulkan-1.dll", 0)) <= 0) return -1;
    win_instance_proc = (u64)hc(2, vk_dll, (long long)"vkGetInstanceProcAddr");
    win_device_proc = (u64)hc(2, vk_dll, (long long)"vkGetDeviceProcAddr");
    return win_instance_proc ? 0 : -1;
}
static u64 win_call(u64 fn, u64 a0, u64 a1) {
    u64 args[16] = { a0, a1 };
    return (u64)hc(3, (long long)fn, (long long)args);
}

void *vkGetDeviceProcAddr(void *device, const char *name);
void *vkGetInstanceProcAddr(void *instance, const char *name) {
    if (!name || open_loader()) return 0;
    if (!strcmp(name, "vkGetInstanceProcAddr")) return (void *)vkGetInstanceProcAddr;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (void *)vkGetDeviceProcAddr;
    return stub_for(win_call(win_instance_proc, (u64)instance, (u64)name), name);
}
void *vkGetDeviceProcAddr(void *device, const char *name) {
    if (!name || open_loader()) return 0;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (void *)vkGetDeviceProcAddr;
    return stub_for(win_call(win_device_proc, (u64)device, (u64)name), name);
}
