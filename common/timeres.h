// Timers to the millisecond, as macOS's are, for the loader and xnuwin-server (link with -lwinmm).
// Without it a timed wait or a threadpool timer ends on Windows' 15.6 ms tick: a 60 Hz libdispatch timer fired every
// other tick (32 Hz), and WindowServer's mk_timer for its next update (a threadpool timer in xnuwin-server) often
// fired after the vblank it was set for, so it drew on every other one. Per process since Windows 10 2004; Windows 11
// honours it only in a process that opts out of timer-resolution power throttling.
#pragma once
#include <windows.h>
#include <mmsystem.h>
#include <stdint.h>

// Now, in microseconds, for deadlines: GetTickCount64 goes in steps of 15.6 ms whatever the resolution, so a wait of 5 ms
// that looked at it again took 16 (semaphore_timedwait: Core Audio's clients missed their cycles)
static inline uint64_t now_us(void) {
    static LARGE_INTEGER f; LARGE_INTEGER t;
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (uint64_t)(t.QuadPart / f.QuadPart) * 1000000 + (uint64_t)(t.QuadPart % f.QuadPart) * 1000000 / (uint64_t)f.QuadPart;
}

static inline void timer_resolution_1ms(void) {
    struct { ULONG version, control, state; } pt = { 1, 0x4, 0 };   // PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION, off
    BOOL (WINAPI *setinfo)(HANDLE, int, void *, DWORD) =
        (BOOL (WINAPI *)(HANDLE, int, void *, DWORD))(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetProcessInformation");
    if (setinfo) setinfo(GetCurrentProcess(), 4, &pt, sizeof pt);   // ProcessPowerThrottling (Windows 8 on)
    timeBeginPeriod(1);
}
