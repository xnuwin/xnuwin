// Host calls: a macOS program calling a Windows DLL's function directly. A macOS process under xnuwin is a Windows
// process, so a Windows library (the GPU's Vulkan driver, say) can be loaded into it and called with the macOS
// program's own pointers: same address space, same memory. Only the calling convention differs (System V for macOS
// code, Microsoft x64 for Windows code), and the thread must be in its Windows shape, which the gate has already
// restored: this runs like any other system call, on the calling thread and its stack.
//
// System call 1000 (through syscall()/__syscall(), or directly):
//   (1, "name.dll")         LoadLibraryA: the module handle, or ENOENT
//   (2, module, "symbol")   GetProcAddress: the function's address, or ENOENT
//   (3, function, args)     calls it with args[0..15] (16 slots of 64 bits; unused ones are ignored by the callee):
//                           the first four go in both RCX/RDX/R8/R9 and XMM0-3, so integer, pointer and float
//                           arguments all land where Microsoft's convention puts them; the rest on the stack.
//                           Returns RAX. A callback from the Windows code into macOS code is not supported.
// It gives a macOS program no more than it has already: it runs as this Windows process, with its rights.
#include "xnuwin.h"

#define D_ENOENT 2
#define D_EFAULT 14
#define D_EINVAL 22

uint64_t hostcall_invoke(void *fn, const uint64_t *args);   // below: Microsoft x64, as the loader itself is
__asm__(
    ".text\n"
    ".globl hostcall_invoke\n"
    "hostcall_invoke:\n"
    "    pushq %rbp\n"
    "    movq %rsp, %rbp\n"
    "    pushq %rsi\n"
    "    pushq %rdi\n"                    // rsp is 16-aligned here (8 on entry, 3 pushes)
    "    subq $128, %rsp\n"               // 32 bytes of home space + 12 stack arguments
    "    movq %rcx, %r10\n"
    "    movq %rdx, %r11\n"
    "    leaq 32(%r11), %rsi\n"           // args[4..15] -> [rsp + 32 ...]
    "    leaq 32(%rsp), %rdi\n"
    "    movl $12, %ecx\n"
    "    cld\n"
    "    rep movsq\n"
    "    movq 0(%r11), %rcx\n"
    "    movq 8(%r11), %rdx\n"
    "    movq 16(%r11), %r8\n"
    "    movq 24(%r11), %r9\n"
    "    movq %rcx, %xmm0\n"
    "    movq %rdx, %xmm1\n"
    "    movq %r8, %xmm2\n"
    "    movq %r9, %xmm3\n"
    "    callq *%r10\n"
    "    addq $128, %rsp\n"
    "    popq %rdi\n"
    "    popq %rsi\n"
    "    popq %rbp\n"
    "    retq\n");

// 1: the call was ours (val or err set)
int hostcall_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t *val, int *err) {
    if (n != 1000) return 0;
    *val = 0; *err = 0;
    switch (a1) {
    case 1: {
        if (!a2) { *err = D_EFAULT; return 1; }
        HMODULE m = LoadLibraryA((const char *)a2);
        if (!m) { VLOG("hostcall: LoadLibrary %s: %lu\n", (const char *)a2, GetLastError()); *err = D_ENOENT; return 1; }
        *val = (int64_t)(uintptr_t)m;
        return 1;
    }
    case 2: {
        if (!a2 || !a3) { *err = D_EFAULT; return 1; }
        FARPROC f = GetProcAddress((HMODULE)(uintptr_t)a2, (const char *)a3);
        if (!f) { *err = D_ENOENT; return 1; }
        *val = (int64_t)(uintptr_t)f;
        return 1;
    }
    case 3:
        if (!a2 || !a3) { *err = D_EFAULT; return 1; }
        *val = (int64_t)hostcall_invoke((void *)(uintptr_t)a2, (const uint64_t *)(uintptr_t)a3);
        return 1;
    }
    *err = D_EINVAL;
    return 1;
}
