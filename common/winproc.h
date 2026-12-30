// What Windows knows of every process and thread (NtQuerySystemInformation), for ps, top and task_info:
// measured times, memory and thread states. Used by the loader and by xnuwin-server.
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {                       // SYSTEM_THREAD_INFORMATION (x64)
    uint64_t kernel, user, created;    // 100 ns units; created: FILETIME
    uint32_t wait_time, pad;           // the tick count when it last stopped running
    uint64_t start, pid, tid;
    int32_t prio, base_prio;
    uint32_t switches, state, reason, pad2;   // state 2: running, 5: waiting
} wp_thread;
_Static_assert(sizeof(wp_thread) == 80, "SYSTEM_THREAD_INFORMATION is 80 bytes");

typedef struct {                       // SYSTEM_PROCESS_INFORMATION (x64), its threads follow
    uint32_t next, nthreads;
    uint64_t r0[3];
    uint64_t created, user, kernel;    // 100 ns units; of its ended threads too
    uint64_t name[2];
    int32_t base_prio, pad;
    uint64_t pid, parent;
    uint32_t handles, session;
    uint64_t key, peak_vsize, vsize;
    uint32_t faults, pad2;
    uint64_t peak_rss, rss, quota[4], pagefile, peak_pagefile, private_bytes;
    uint64_t io_ops[3], io_bytes[3];   // read, written, other
    wp_thread th[];
} wp_proc;
_Static_assert(sizeof(wp_proc) == 256, "SYSTEM_PROCESS_INFORMATION is 256 bytes");

// A picture of all processes now (free() it); NULL if Windows gives none
static inline wp_proc *wp_snapshot(void) {
    typedef LONG (NTAPI *query_t)(ULONG, PVOID, ULONG, PULONG);
    static query_t query;
    if (!query) query = (query_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
    ULONG cap = 1 << 20;
    for (int k = 0; query && k < 8; k++) {
        void *p = malloc(cap);
        ULONG got = 0;
        LONG st = p ? query(5 /* SystemProcessInformation */, p, cap, &got) : -1;
        if (st >= 0 && p) return p;
        free(p);
        if (st != (LONG)0xC0000004) break;                 // STATUS_INFO_LENGTH_MISMATCH: it grew
        cap = got + (256 << 10) > cap * 2 ? got + (256 << 10) : cap * 2;
    }
    return NULL;
}
static inline const wp_proc *wp_find(const wp_proc *p, DWORD pid) {
    while (p) {
        if (p->pid == pid) return p;
        p = p->next ? (const wp_proc *)((const uint8_t *)p + p->next) : NULL;
    }
    return NULL;
}
static inline const wp_thread *wp_find_thread(const wp_proc *p, DWORD tid) {
    for (uint32_t i = 0; p && i < p->nthreads; i++) if (p->th[i].tid == tid) return &p->th[i];
    return NULL;
}
// A process's memory counters (VM_COUNTERS_EX2): the virtual size and the private working set (Task Manager's
// "Memory"), which GetProcessMemoryInfo leaves out. h: PROCESS_QUERY_LIMITED_INFORMATION. 0: none
typedef struct {
    uint64_t peak_vsize, vsize; uint32_t faults, pad; uint64_t peak_rss, rss, quota[4], pagefile, peak_pagefile;
    uint64_t private_bytes, private_rss, shared;           // private_rss: Windows 10 1709 and later, else 0
} wp_mem;
static inline int wp_memory(HANDLE h, wp_mem *m) {
    typedef LONG (NTAPI *query_t)(HANDLE, int, PVOID, ULONG, PULONG);
    static query_t query;
    if (!query) query = (query_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    memset(m, 0, sizeof *m);
    if (!query || !h) return 0;
    return query(h, 3 /* ProcessVmCounters */, m, sizeof *m, NULL) >= 0 || query(h, 3, m, 88, NULL) >= 0;
}
// Seconds a waiting thread has waited (its wait_time and the system's tick count, both in clock ticks)
static inline uint32_t wp_wait_seconds(const wp_thread *t) {
    DWORD adj, inc = 156250; BOOL off;
    GetSystemTimeAdjustment(&adj, &inc, &off);
    uint32_t now = *(volatile const uint32_t *)(uintptr_t)0x7FFE0320;   // KUSER_SHARED_DATA.TickCount
    return (uint32_t)((uint64_t)(uint32_t)(now - t->wait_time) * inc / 10000000);
}
// The share of one processor a time (100 ns) is of the time since start (FILETIME), in 1/scale
static inline uint32_t wp_share(uint64_t used, uint64_t start, uint32_t scale) {
    FILETIME ft; GetSystemTimeAsFileTime(&ft);
    uint64_t now = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    return now > start ? (uint32_t)(used * (uint64_t)scale / (now - start)) : 0;
}
