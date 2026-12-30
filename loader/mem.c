// Every region of macOS-visible memory, so fork can recreate the address space
// (the child copies them all, where committed):
//   MR_ANON   mmap (dyld's mappings of every image), mach_vm_allocate, mach_vm_map
//   MR_STACK  the macOS main-thread stack
//   MR_CODE   loader-made code: the syscall trampolines

#include "xnuwin.h"
#include "mem.h"

SRWLOCK place_lk = SRWLOCK_INIT;
void *place_alloc(void *want, SIZE_T size, DWORD type, DWORD prot) {
    AcquireSRWLockShared(&place_lk);
    void *p = VirtualAlloc(want, size, type, prot);
    DWORD e = GetLastError();
    ReleaseSRWLockShared(&place_lk);
    SetLastError(e);
    return p;
}
HANDLE place_thread(LPTHREAD_START_ROUTINE f, void *arg) {
    AcquireSRWLockShared(&place_lk);
    HANDLE h = CreateThread(NULL, 64 * 1024, f, arg, 0, NULL);
    DWORD e = GetLastError();
    ReleaseSRWLockShared(&place_lk);
    SetLastError(e);
    return h;
}
void *place_map(HANDLE sec, DWORD access, uint64_t off, SIZE_T size, void *want) {
    AcquireSRWLockShared(&place_lk);
    void *p = MapViewOfFileEx(sec, access, (DWORD)(off >> 32), (DWORD)off, size, want);
    DWORD e = GetLastError();
    ReleaseSRWLockShared(&place_lk);
    SetLastError(e);
    return p;
}

static mregion regs[MEM_MAX_REGIONS];
static int nregs;
// A spinlock, not an SRW lock: mem_fault takes it in the exception handler, maybe with macOS's TSD in the TEB, and a
// contended SRW lock waits through Windows code that reads and writes the TEB (its thread id, its wait state).
static volatile LONG lk;
static void lock(void) { while (InterlockedCompareExchange(&lk, 1, 0)) YieldProcessor(); }
static void unlock(void) { InterlockedExchange(&lk, 0); }

static void track(uint64_t addr, uint64_t size, int kind, uint32_t lazy) {
    lock();
    if (nregs < MEM_MAX_REGIONS) regs[nregs++] = (mregion){ addr, size, kind, lazy };
    else LOG("memory region table full: fork will miss 0x%llx\n", (unsigned long long)addr);
    unlock();
}
void mem_track(uint64_t addr, uint64_t size, int kind) { track(addr, size, kind, 0); }

// ---- lazy regions: committed as they are touched ------------------------------------------------
// XNU fills anonymous memory page by page; Windows commits an allocation whole, and a daemon's malloc regions held
// about 215 MB of commit of which about 40 MB was ever touched. So anonymous memory (the tags kern.c's lazy_tag
// picks: not stacks; in WindowServer not tags below 52 either, which break it) is only reserved,
// and the exception handler commits a 64 KB chunk at its first touch (read or write: an untouched page reads as
// zeros). Windows' own accesses (ReadFile into such a page, WriteFile from it) fail instead of faulting: those paths
// call mem_prepare first. Stacks stay committed: a fault pushes its record onto the thread's own stack.
// The handler may run with macOS's TSD in the TEB: the NT calls themselves, which don't touch it.
typedef LONG (NTAPI *NtAllocateVirtualMemory_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef LONG (NTAPI *NtQueryVirtualMemory_t)(HANDLE, PVOID, int, PVOID, SIZE_T, PSIZE_T);
static NtAllocateVirtualMemory_t pNtAlloc;
static NtQueryVirtualMemory_t pNtQuery;
void mem_track_lazy(uint64_t addr, uint64_t size, uint32_t winprot) {
    if (!pNtAlloc) {
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        pNtQuery = (NtQueryVirtualMemory_t)(void *)GetProcAddress(nt, "NtQueryVirtualMemory");
        pNtAlloc = (NtAllocateVirtualMemory_t)(void *)GetProcAddress(nt, "NtAllocateVirtualMemory");
    }
    track(addr, size, MR_ANON, winprot);
}
static const mregion *lazy_at(uint64_t a) {   // lk held
    for (int i = nregs - 1; i >= 0; i--)
        if (regs[i].lazy && a >= regs[i].addr && a < regs[i].addr + regs[i].size) return &regs[i];
    return NULL;
}
// [a, e) inside region r: commit what is only reserved there (committed pages keep their contents and protection)
static int commit_reserved(const mregion *r, uint64_t a, uint64_t e) {
    int any = 0;
    while (a < e) {
        MEMORY_BASIC_INFORMATION m;
        SIZE_T got = 0;
        if (!pNtQuery || pNtQuery((HANDLE)-1, (PVOID)a, 0, &m, sizeof m, &got) < 0) break;   // MemoryBasicInformation
        uint64_t rend = (uint64_t)m.BaseAddress + m.RegionSize;
        if (rend > e) rend = e;
        if (m.State == MEM_RESERVE) {
            PVOID at = (PVOID)a; SIZE_T sz = (SIZE_T)(rend - a);
            if (pNtAlloc((HANDLE)-1, &at, 0, &sz, MEM_COMMIT, r->lazy) >= 0) any = 1;
        }
        a = rend;
    }
    return any;
}
// Threads that touch memory while it is swapped fault, for some microseconds: they wait here and go on. Without locks:
// the handler may run with macOS's TSD in the TEB. The last 16 swaps are kept, as one may be over before its fault is looked at.
static struct { volatile uint64_t base, end; volatile LONG busy; } swaps[16];
static int swap_next;
int place_begin(uint64_t base, uint64_t size) {
    int i = swap_next++ & 15;
    swaps[i].end = 0;
    MemoryBarrier();
    swaps[i].base = base; swaps[i].busy = 1;
    MemoryBarrier();
    swaps[i].end = base + size;
    return i;
}
void place_end(int i) { MemoryBarrier(); swaps[i].busy = 0; }
int place_fault(uint64_t addr, int write) {
    if (!pNtQuery) return 0;
    int hit = 0;
    for (int i = 0; i < 16; i++) {
        if (addr < swaps[i].base || addr >= swaps[i].end) continue;
        hit = 1;
        while (swaps[i].busy && addr >= swaps[i].base && addr < swaps[i].end) YieldProcessor();
    }
    if (!hit) return 0;
    MEMORY_BASIC_INFORMATION m; SIZE_T got = 0;
    if (pNtQuery((HANDLE)-1, (PVOID)addr, 0, &m, sizeof m, &got) < 0 || m.State != MEM_COMMIT) return 0;
    DWORD w = PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;   // a real fault stays one
    return (m.Protect & (write ? w : w | PAGE_READONLY | PAGE_EXECUTE_READ)) && !(m.Protect & PAGE_GUARD);
}
int mem_fault(uint64_t addr) {
    if (!pNtAlloc) return 0;
    lock();
    const mregion *r = lazy_at(addr);
    int ok = 0;
    if (r) {
        uint64_t a = addr & ~0xFFFFull, e = a + 0x10000;
        if (a < r->addr) a = r->addr;
        if (e > r->addr + r->size) e = r->addr + r->size;
        ok = commit_reserved(r, a, e);
        extern volatile LONG fault_lazy;
        InterlockedIncrement(&fault_lazy);
        if (!ok) {                                         // another thread got there first: is it committed now?
            MEMORY_BASIC_INFORMATION m; SIZE_T got = 0;
            ok = pNtQuery((HANDLE)-1, (PVOID)addr, 0, &m, sizeof m, &got) >= 0 && m.State == MEM_COMMIT && m.Protect != PAGE_NOACCESS;
        }
    }
    unlock();
    return ok;
}
void mem_commit_range(uint64_t addr, uint64_t len) {
    if (!pNtAlloc || !len) return;
    lock();
    for (int i = 0; i < nregs; i++) {
        const mregion *r = &regs[i];
        if (!r->lazy || addr + len <= r->addr || addr >= r->addr + r->size) continue;
        uint64_t a = addr > r->addr ? addr : r->addr, e = addr + len < r->addr + r->size ? addr + len : r->addr + r->size;
        commit_reserved(r, a & ~0xFFFull, (e + 0xFFF) & ~0xFFFull);
    }
    unlock();
}
void mem_commit_lazy(uint64_t below) {       // the regions smaller than this, whole (kern.c, draws())
    if (!pNtAlloc) return;
    lock();
    for (int i = 0; i < nregs; i++)
        if (regs[i].lazy && regs[i].lazy != PAGE_NOACCESS && regs[i].size < below) commit_reserved(&regs[i], regs[i].addr, regs[i].addr + regs[i].size);
    unlock();
}
void mem_prepare(uint64_t addr, uint64_t len, int write) {
    extern void shreg_arm(uint64_t, uint64_t);
    if (!len) return;
    mem_commit_range(addr, len);
    if (write) shreg_arm(addr, len);
}

void mem_untrack(uint64_t addr) {
    lock();
    for (int i = 0; i < nregs; i++)
        if (regs[i].addr == addr) { regs[i] = regs[--nregs]; break; }
    unlock();
}

// execve: the old image's memory (its mappings, allocations and main stack), once nothing runs on
// it: what the process still holds while it waits for the new image is the loader's alone.
// No lock: the other threads are stopped (one of them might hold it).
void mem_release_all(void) {
    for (int i = 0; i < nregs; i++) {
        if (regs[i].kind == MR_CODE) continue;            // the loader's trampolines
        MEMORY_BASIC_INFORMATION m;
        if (!VirtualQuery((void *)regs[i].addr, &m, sizeof m) || m.State == MEM_FREE) continue;
        if (m.Type == MEM_MAPPED) UnmapViewOfFile(m.AllocationBase);
        else VirtualFree(m.AllocationBase, 0, MEM_RELEASE);
    }
    nregs = 0;
}

uint32_t mem_lazy_prot(uint64_t a) {      // the Windows protection of the lazy region at a, 0: none there
    lock();
    const mregion *r = lazy_at(a);
    uint32_t p = r ? r->lazy : 0;
    unlock();
    return p;
}

int mem_snapshot(mregion *out, int max) {
    lock();
    int n = nregs < max ? nregs : max;
    memcpy(out, regs, (size_t)n * sizeof *out);
    unlock();
    return n;
}

// mprotect / mach_vm_protect to no access: only the pages already committed change; reserved ones stay reserved (a
// later protection that opens them commits them). Committing a reservation just to forbid it cost its whole size:
// JavaScriptCore closes its big regions so, and a WebContent process took about 1 GB of commit, the session ran
// Windows out of it as Safari loaded a page. 0, or -1 if part of the range isn't ours at all.
int mem_protect_none(uint64_t addr, uint64_t len) {
    uint64_t a = addr & ~0xFFFull, e = (addr + len + 0xFFF) & ~0xFFFull;
    int bad = 0;
    while (a < e) {
        MEMORY_BASIC_INFORMATION m;
        if (!VirtualQuery((void *)a, &m, sizeof m)) return -1;
        uint64_t end = (uint64_t)m.BaseAddress + m.RegionSize;
        if (end > e) end = e;
        if (m.State == MEM_COMMIT) {
            DWORD old;
            if (!VirtualProtect((void *)a, end - a, PAGE_NOACCESS, &old)) bad = 1;
        } else if (m.State == MEM_FREE) bad = 1;
        a = end;
    }
    return bad ? -1 : 0;
}
