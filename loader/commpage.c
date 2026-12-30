// The x86_64 commpage: a page every macOS process sees at 0x7fffffe00000,
// read directly by Apple's libraries (layout: xnu osfmk/i386/cpu_capabilities.h).
//
//   - CPU capabilities pick libc's string routines (SSE4.2/AVX2/...); we
//     report what this CPU actually has, from CPUID
//   - CPU counts, cache line size, page shifts, memory size
//   - nanotime data for mach_absolute_time(), which has no kernel fallback on
//     x86_64: ns = (((rdtsc - tsc_base) << shift) * scale >> 32) + ns_base,
//     spinning while the generation is 0. We calibrate the TSC against QPC.
//   - the new gettimeofday block stays zero: libc then uses the gettimeofday
//     syscall, which we serve.

#include "xnuwin.h"
#include <cpuid.h>
#include <x86intrin.h>

#define COMMPAGE ((uint8_t *)0x00007fffffe00000ull)

#define kHasMMX 0x1
#define kHasSSE 0x2
#define kHasSSE2 0x4
#define kHasSSE3 0x8
#define kCache64 0x20
#define kFastThreadLocalStorage 0x80
#define kHasSupplementalSSE3 0x100
#define k64Bit 0x200
#define kHasSSE4_1 0x400
#define kHasSSE4_2 0x800
#define kHasAES 0x1000
#define kNumCPUsShift 16
#define kHasAVX1_0 0x01000000
#define kHasRDRAND 0x02000000
#define kHasF16C 0x04000000
#define kHasENFSTRG 0x08000000
#define kHasFMA 0x10000000
#define kHasAVX2_0 0x20000000
#define kHasBMI1 0x40000000
#define kHasBMI2 0x80000000
#define kHasRDSEED 0x0000000800000000ULL
#define kHasADX 0x0000000400000000ULL

static uint64_t cpu_caps(unsigned ncpu) {
    unsigned a, b, c, d;
    uint64_t caps = k64Bit | kCache64 | kFastThreadLocalStorage | ((uint64_t)(ncpu > 255 ? 255 : ncpu) << kNumCPUsShift);
    __cpuid(1, a, b, c, d);
    if (d & (1u << 23)) caps |= kHasMMX;
    if (d & (1u << 25)) caps |= kHasSSE;
    if (d & (1u << 26)) caps |= kHasSSE2;
    if (c & (1u << 0)) caps |= kHasSSE3;
    if (c & (1u << 9)) caps |= kHasSupplementalSSE3;
    if (c & (1u << 19)) caps |= kHasSSE4_1;
    if (c & (1u << 20)) caps |= kHasSSE4_2;
    if (c & (1u << 25)) caps |= kHasAES;
    if (c & (1u << 12)) caps |= kHasFMA;
    if (c & (1u << 29)) caps |= kHasF16C;
    if (c & (1u << 30)) caps |= kHasRDRAND;
    if ((c & (1u << 28)) && (c & (1u << 27))) caps |= kHasAVX1_0;   // AVX + OSXSAVE
    __cpuid_count(7, 0, a, b, c, d);
    if (b & (1u << 3)) caps |= kHasBMI1;
    if (b & (1u << 8)) caps |= kHasBMI2;
    if (b & (1u << 9)) caps |= kHasENFSTRG;
    if ((b & (1u << 5)) && (caps & kHasAVX1_0)) caps |= kHasAVX2_0;
    if (b & (1u << 18)) caps |= kHasRDSEED;
    if (b & (1u << 19)) caps |= kHasADX;
    return caps;                       // AVX-512 left out: not on this CPU class, and needs OS state checks
}

static uint64_t tsc_hz;

// Measured once (30 ms): the programs this one starts get it in XNUWIN_TSC_HZ, so they start sooner and all count alike.
static void calibrate_tsc(void) {
    LARGE_INTEGER f, q0, q1;
    char v[32];
    DWORD n = GetEnvironmentVariableA("XNUWIN_TSC_HZ", v, sizeof v);
    if (n && n < sizeof v && (tsc_hz = strtoull(v, NULL, 10)) > 100000000ull) return;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&q0);
    uint64_t t0 = __rdtsc();
    Sleep(30);
    QueryPerformanceCounter(&q1);
    uint64_t t1 = __rdtsc();
    tsc_hz = (uint64_t)((double)(t1 - t0) * (double)f.QuadPart / (double)(q1.QuadPart - q0.QuadPart));
    snprintf(v, sizeof v, "%llu", (unsigned long long)tsc_hz);
    SetEnvironmentVariableA("XNUWIN_TSC_HZ", v);
}

uint64_t commpage_tsc_hz(void) { return tsc_hz; }

// mach_absolute_time() as macOS code computes it from the commpage (nanoseconds; kevent timers)
static uint64_t nt_tsc_base, nt_ns_base;
static uint32_t nt_scale;
uint64_t commpage_mach_time(void) {
    return (uint64_t)(((unsigned __int128)(__rdtsc() - nt_tsc_base) * nt_scale) >> 32) + nt_ns_base;
}
// The window server is told of 4 at most (XNUWIN_WS_NCPU): drawing without a GPU, it wakes a thread for each processor for
// every small piece, and with 36 the waking took longer than the drawing (a 30 a second video in a window: 19; 8: 27; 4: 30).
unsigned mac_ncpu(void) {
    static unsigned n;
    if (!n) { SYSTEM_INFO si; GetSystemInfo(&si); extern int is_window_server(void); int ws = is_window_server(); const char *e = ws ? getenv("XNUWIN_WS_NCPU") : NULL; if (!e) e = getenv("XNUWIN_NCPU");
        unsigned most = e ? (unsigned)atoi(e) : ws ? 4 : 0; n = most && most < si.dwNumberOfProcessors ? most : si.dwNumberOfProcessors; }
    return n;
}

void commpage_init(void) {
    uint8_t *p = VirtualAlloc(COMMPAGE, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p != COMMPAGE) DIE("cannot map the commpage at %p (error %lu)\n", (void *)COMMPAGE, GetLastError());
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof ms;
    GlobalMemoryStatusEx(&ms);
    unsigned ncpu = mac_ncpu();
    uint64_t caps = cpu_caps(ncpu);

    memcpy(p + 0x000, "commpage 64-bit", 16);              // _COMM_PAGE_SIGNATURE
    memcpy(p + 0x010, &caps, 8);                            // _COMM_PAGE_CPU_CAPABILITIES64
    *(uint16_t *)(p + 0x01E) = 14;                          // _COMM_PAGE_VERSION
    *(uint32_t *)(p + 0x020) = (uint32_t)caps;              // _COMM_PAGE_CPU_CAPABILITIES
    p[0x022] = (uint8_t)(ncpu > 255 ? 255 : ncpu);          // _COMM_PAGE_NCPUS
    *(uint16_t *)(p + 0x026) = 64;                          // _COMM_PAGE_CACHE_LINESIZE
    p[0x034] = p[0x035] = p[0x036] = p[0x022];              // active / physical / logical CPUs
    p[0x037] = 1;                                           // _COMM_PAGE_CPU_CLUSTERS
    *(uint64_t *)(p + 0x038) = ms.ullTotalPhys;             // _COMM_PAGE_MEMORY_SIZE
    *(uint32_t *)(p + 0x044) = 0;                           // _COMM_PAGE_KDEBUG_ENABLE: off
    p[0x04D] = 12;                                          // _COMM_PAGE_KERNEL_PAGE_SHIFT
    p[0x04E] = 12;                                          // _COMM_PAGE_USER_PAGE_SHIFT_64

    // nanotime: mach_absolute_time() in nanoseconds since boot, as the performance counter counts them. That is
    // every process's clock and xnuwin-server's (SYSTEM_CLOCK, the framebuffer's vblank times), so mach times
    // agree between processes: the base is a counter reading next to the TSC reading (GetTickCount64, 15.6 ms
    // steps, put each process's clock up to a tick apart).
    calibrate_tsc();
    LARGE_INTEGER qf, qc;
    QueryPerformanceFrequency(&qf);
    QueryPerformanceCounter(&qc);
    uint64_t tsc = __rdtsc();
    uint32_t shift = 0;                                     // xnu: 0 unless the TSC is slower than ~1 GHz
    uint32_t scale = (uint32_t)((1000000000.0 * 4294967296.0) / (double)tsc_hz);
    *(uint64_t *)(p + 0x050) = tsc;                         // _NT_TSC_BASE
    *(uint32_t *)(p + 0x058) = scale;                       // _NT_SCALE
    *(uint32_t *)(p + 0x05c) = shift;                       // _NT_SHIFT
    *(uint64_t *)(p + 0x060) = (uint64_t)((unsigned __int128)qc.QuadPart * 1000000000u / (uint64_t)qf.QuadPart);   // _NT_NS_BASE
    *(uint32_t *)(p + 0x068) = 1;                           // _NT_GENERATION: valid
    nt_tsc_base = tsc; nt_scale = scale; nt_ns_base = *(uint64_t *)(p + 0x060);
    *(uint64_t *)(p + 0x088) = 0;                           // _COMM_PAGE_APPROX_TIME_SUPPORTED: no

    DWORD old;
    VirtualProtect(p, 0x1000, PAGE_READONLY, &old);
    VirtualProtect(p + 0x1000, 0x1000, PAGE_NOACCESS, &old);   // commpage text (PFZ routines): not provided yet
    VLOG("commpage at %p: caps 0x%llx, %u CPUs, TSC %.3f GHz\n", (void *)p, (unsigned long long)caps, ncpu, tsc_hz / 1e9);
}
