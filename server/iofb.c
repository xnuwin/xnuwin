// The framebuffer (included by iokit.c): an IONDRVFramebuffer as a Mac or VM has for a firmware framebuffer, one
// fixed mode, 32-bit, no acceleration. Its VRAM is the display section (common/display.h), which xnuwin-display
// shows on Windows with D3D12 and WindowServer maps (kIOFBVRAMMemory) and draws into on the CPU.
#include "../common/display.h"

static HANDLE fb_sec;                  // the VRAM section: the display header, then the pixels
static xwd_header *fb_hdr;
static uint32_t fb_w = 1440, fb_h = 900, fb_row, fb_scale = 1;
static HANDLE fb_display_proc;
static ionode *fb_node, *fb_display;   // the framebuffer and its display in the registry
static HANDLE fb_input_ev;             // xnuwin-display sets it after each input event it puts in the header's ring

// XNUWIN_DISPLAY_MODE=WxH picks the mode (default 1440x900; with XNUWIN_SEAMLESS, the primary monitor's size in
// pixels, so macOS's screen lies 1:1 over the Windows desktop); the HID system's screen is the same size.
// XNUWIN_DISPLAY_SCALE=2: a Retina screen of that many points, so twice the pixels each way (1440x900: 2880x1800)
// Without WxH, the screen follows the window's size once it runs (fb_follow).
// =full: the primary monitor's own pixels (xnuwin-display then covers it, without a frame); =fit: as many as a window has
// there beside the taskbar. With either, a Retina screen keeps these pixels, for half as many points.
static int fb_fit, fb_fixed;
static int fb_monitor(int window) {
    DEVMODEW dm = { .dmSize = sizeof dm };
    if (!EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm)) return 0;
    uint32_t w = dm.dmPelsWidth, h = dm.dmPelsHeight;
    if (window) {
        MONITORINFO mi = { sizeof mi };                                  // in this program's units: scaled, it isn't told the monitor's
        RECT r = { 0, 0, 0, 0 };
        GetMonitorInfoW(MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY), &mi);
        AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
        LONG mw = mi.rcMonitor.right - mi.rcMonitor.left, mh = mi.rcMonitor.bottom - mi.rcMonitor.top;
        if (mw <= 0 || mh <= 0) return 0;
        w = (uint32_t)((int64_t)(mi.rcWork.right - mi.rcWork.left - (r.right - r.left) - 1) * w / mw);
        h = (uint32_t)((int64_t)(mi.rcWork.bottom - mi.rcWork.top - (r.bottom - r.top) - 1) * h / mh);
    }
    w &= ~1u; h &= ~1u;
    if (w < 640 || h < 480 || w > 7680 || h > 4320) return 0;
    fb_w = w; fb_h = h;
    return 1;
}
static void fb_mode(void) {
    if (fb_row) return;
    char v[MAX_PATH];
    DEVMODEW dm = { .dmSize = sizeof dm };
    if (GetEnvironmentVariableA("XNUWIN_SEAMLESS", v, sizeof v) && strcmp(v, "0") &&
        EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth >= 640 && dm.dmPelsHeight >= 480 &&
        dm.dmPelsWidth <= 7680 && dm.dmPelsHeight <= 4320) { fb_w = dm.dmPelsWidth; fb_h = dm.dmPelsHeight; }
    if (GetEnvironmentVariableA("XNUWIN_DISPLAY_MODE", v, sizeof v)) {
        unsigned w, h;
        if (!strcmp(v, "full") || !strcmp(v, "fit")) fb_fit = fb_monitor(v[1] == 'i');
        else if (sscanf(v, "%ux%u", &w, &h) == 2 && w >= 640 && h >= 480 && w <= 7680 && h <= 4320) { fb_w = w; fb_h = h; fb_fixed = 1; }
    }
    if (GetEnvironmentVariableA("XNUWIN_DISPLAY_SCALE", v, sizeof v) && v[0] == '2' && fb_w <= 3840 && fb_h <= 2160) { fb_scale = 2; if (!fb_fit) { fb_w *= 2; fb_h *= 2; } }
    fb_row = xwd_row_bytes(fb_w);
    hid_w = (int)fb_w; hid_h = (int)fb_h;
}
#define FB_MAX_W 3840
#define FB_MAX_H 2400
static uint32_t fb_max_w, fb_max_h;
static int fb_vram(void) {
    if (fb_hdr) return 1;
    fb_mode();
    fb_max_w = fb_w > FB_MAX_W ? fb_w : FB_MAX_W; fb_max_h = fb_h > FB_MAX_H ? fb_h : FB_MAX_H;
    uint64_t size = xwd_section_size(fb_max_w, fb_max_h);           // room for the largest screen: its size may change
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };             // inheritable: xnuwin-display gets it
    fb_sec = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, (DWORD)(size >> 32), (DWORD)size, NULL);
    if (!fb_sec) return 0;
    fb_hdr = MapViewOfFile(fb_sec, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!fb_hdr) { CloseHandle(fb_sec); fb_sec = NULL; return 0; }
    fb_hdr->magic = XWD_MAGIC; fb_hdr->version = XWD_VERSION; fb_hdr->section_size = size;
    fb_hdr->width = fb_w; fb_hdr->height = fb_h; fb_hdr->row_bytes = fb_row; fb_hdr->format = XWD_FMT_BGRA8;
    fb_hdr->mode_gen = 1;
    char sl[8]; fb_hdr->follow = !fb_fixed && !(GetEnvironmentVariableA("XNUWIN_SEAMLESS", sl, sizeof sl) && strcmp(sl, "0"));
    uint8_t *px = (uint8_t *)fb_hdr + XWD_FB_OFFSET;               // dark grey until WindowServer draws
    for (uint32_t y = 0; y < fb_h; y++) for (uint32_t x = 0; x < fb_w; x++) ((uint32_t *)(px + (size_t)y * fb_row))[x] = 0xFF202020u;
    VLOG("iokit: framebuffer VRAM %ux%u, %u bytes a row, section %llu bytes\n", fb_w, fb_h, fb_row, (unsigned long long)size);
    return 1;
}

// The event xnuwin-display sets after each input event (inheritable, an auto-reset event); XnuwinHID waits on it too
static HANDLE fb_input_event(void) {
    if (!fb_input_ev) {
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        fb_input_ev = CreateEventW(&sa, FALSE, FALSE, NULL);
    }
    return fb_input_ev;
}

// xnuwin-display.exe (next to this program) shows the VRAM; it inherits only the section. XNUWIN_DISPLAY=0: none
static void fb_start_display(void) {
    if (fb_display_proc && WaitForSingleObject(fb_display_proc, 0) == WAIT_TIMEOUT) return;
    char v[8];
    if (GetEnvironmentVariableA("XNUWIN_DISPLAY", v, sizeof v) && v[0] == '0') return;
    if (!fb_vram()) return;
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR *slash = wcsrchr(exe, L'\\');
    if (!n || !slash) return;
    wcscpy(slash + 1, L"xnuwin-display.exe");
    fb_input_event();
    swprintf(cmd, sizeof cmd / sizeof *cmd, L"\"%ls\" --section %llu --event %llu", exe, (unsigned long long)(uintptr_t)fb_sec,
             (unsigned long long)(uintptr_t)fb_input_ev);
    SIZE_T asz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &asz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = malloc(asz);
    InitializeProcThreadAttributeList(al, 1, 0, &asz);
    HANDLE inh[3] = { fb_sec, fb_input_ev, GetStdHandle(STD_ERROR_HANDLE) };   // and this program's stderr, for its log
    int ninh = inh[2] && inh[2] != INVALID_HANDLE_VALUE && SetHandleInformation(inh[2], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) ? 3 : 2;
    UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inh, ninh * sizeof *inh, NULL, NULL);
    STARTUPINFOEXW si = { 0 };
    si.StartupInfo.cb = sizeof si;
    si.lpAttributeList = al;
    if (ninh == 3) { si.StartupInfo.dwFlags = STARTF_USESTDHANDLES; si.StartupInfo.hStdError = inh[2]; }
    PROCESS_INFORMATION pi;
    if (CreateProcessW(exe, cmd, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, NULL, NULL, &si.StartupInfo, &pi)) {
        CloseHandle(pi.hThread);
        if (fb_display_proc) CloseHandle(fb_display_proc);
        fb_display_proc = pi.hProcess;
        VLOG("iokit: started xnuwin-display (pid %lu)\n", pi.dwProcessId);
    } else LOG("iokit: cannot start %ls: %lu\n", exe, GetLastError());
    DeleteProcThreadAttributeList(al);
    free(al);
}

// ---- the user client (IOFramebufferUserClient, IOGraphics-600) --------------------------------------------
// Connect type 0: WindowServer's (one at a time); type 1: shared, read-only, only while a type 0 is open.
// The answers are a boot display's (IONDRVFramebuffer driving its IOBootNDRV): mode 100, depth index 0,
// 32-bit direct RGB, no hardware cursor, gamma and CLUT accepted.
#define FB_MODE_ID        100
#define kIOReturnUnsupportedMode   ((int32_t)0xE00002E6)
#define kIOReturnNoMemory          ((int32_t)0xE00002BD)
#define kIOReturnNotOpen           ((int32_t)0xE00002CD)
#define kIOReturnExclusiveAccess   ((int32_t)0xE00002C5)
#define kIOReturnNotReadable       ((int32_t)0xE00002CE)
#define kIOFBCursorMemory 100
#define kIOFBVRAMMemory   110
#define FOURCC(a, b, c, d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))

static ioconn *fb_server_conn;         // the open type-0 connection
static uint32_t fb_alias_mode = 0xFFFFFFFF;

// The shared cursor memory (StdFBShmem_t, IOFramebufferShared.h; images from offset 236). The cursor is a
// software one: WindowServer gets hardwareCursorCapable 0. Not drawn into the VRAM yet (extSetCursorPosition).
static HANDLE fb_cur_sec;
static uint8_t *fb_cur;
static uint32_t fb_cur_size;
static void fb_put16(uint32_t off, int16_t v) { memcpy(fb_cur + off, &v, 2); }
static void fb_put32(uint32_t off, int32_t v) { memcpy(fb_cur + off, &v, 4); }
static void fb_put64(uint32_t off, uint64_t v) { memcpy(fb_cur + off, &v, 8); }

// mach_absolute_time as the loader's commpage gives it: the performance counter in nanoseconds (loader/commpage.c)
static uint64_t fb_mach_time(void) {
    static LARGE_INTEGER f;
    if (!f.QuadPart) QueryPerformanceFrequency(&f);
    LARGE_INTEGER q; QueryPerformanceCounter(&q);
    return (uint64_t)((unsigned __int128)q.QuadPart * 1000000000u / (uint64_t)f.QuadPart);
}
// Vblank: the shared memory's vblCount, vblDelta and vblTime (written last: readers re-read it until it holds still).
// The framebuffer is a display of its own, as a VM's is: by default it refreshes at 60 Hz on its own clock, and
// xnuwin-display shows its latest contents at the Windows monitor's rate (a laptop panel may run at 48 Hz, and
// WindowServer, so every app's frames, followed that). XNUWIN_DISPLAY_HZ=n: n Hz; 0: the display's presents (the
// header's vblank count), or 60 Hz while there is no display.
static void fb_window_size(uint32_t w, uint32_t h);
static DWORD WINAPI fb_vbl_thread(void *arg) {
    (void)arg;
    HANDLE tm = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    const char *hz_env = getenv("XNUWIN_DISPLAY_HZ");
    int hz = hz_env ? atoi(hz_env) : 60;
    LARGE_INTEGER due; due.QuadPart = -10000;                       // following the display: polled every 1 ms
    if (tm && hz <= 0) SetWaitableTimer(tm, &due, 1, NULL, NULL, FALSE);
    uint64_t period = 1000000000ull / (uint64_t)(hz > 0 ? hz : 60), next = 0;
    int64_t seen = -1; uint64_t count = 0, last = 0;
    for (;;) {
        uint64_t now, delta;
        if (hz > 0) {                                               // our own refresh: ticks on a fixed schedule
            uint64_t t = fb_mach_time();
            if (!next || next + period < t) next = t + period;      // the start, or a stall: start again from now
            if (tm) {                                               // wait for the tick itself (not polled)
                LARGE_INTEGER rel; rel.QuadPart = next > t ? -(LONGLONG)((next - t) / 100) : -1;
                SetWaitableTimer(tm, &rel, 0, NULL, NULL, FALSE);
                WaitForSingleObject(tm, INFINITE);
            } else Sleep(1);
            if (fb_mach_time() < next) continue;
            // the tick as scheduled, and the exact period: WindowServer sets its update timer from vblTime and
            // vblDelta, and the time this thread woke (up to a ms later) made it miss a vblank now and then
            now = next; delta = period;
            next += period;
            if (!fb_cur || !fb_hdr) continue;
        } else {
            if (tm) WaitForSingleObject(tm, INFINITE); else Sleep(1);
            if (!fb_cur || !fb_hdr) continue;
            int64_t v = fb_hdr->vblank;
            if (v == seen) {
                if (!fb_hdr->display_pid && fb_mach_time() - last > period) v = seen + 1;   // no display: 60 Hz
                else continue;
            }
            seen = v;
            now = fb_mach_time(); delta = last ? now - last : period;
        }
        last = now;
        fb_put64(80, ++count);                                      // vblCount
        fb_put64(72, delta); fb_put64(104, delta);                  // vblDelta, vblDeltaReal
        MemoryBarrier();
        fb_put64(64, now);                                          // vblTime
        static uint32_t ww, wh, told_w, told_h, still;              // the window's size: once it has stood still for 1/3 s
        uint32_t nw = fb_hdr->want_w, nh = fb_hdr->want_h;
        if (nw != ww || nh != wh) { ww = nw; wh = nh; still = 0; }
        else if (fb_hdr->follow && nw && nh && (nw != told_w || nh != told_h) && ++still >= 20) { told_w = nw; told_h = nh; still = 0; fb_window_size(nw, nh); }
    }
    return 0;
}

static int32_t fb_create_cursor(uint32_t version, uint32_t w, uint32_t ww) {
    uint32_t frames;
    if (w > 256 || ww > 256) return kIOReturnNoMemory;
    if (!w) return kIOReturnBadArgument;
    if ((version & 0xFF) == 3) {
        frames = (version >> 16) & 0xFF;
        if (frames > 32) return kIOReturnNoMemory;
        if (!frames) return kIOReturnBadArgument;
        iv_add(fb_node->props, "IOFBWaitCursorFrames", iv_num(frames - 1, 32));
        iv_add(fb_node->props, "IOFBWaitCursorPeriod", iv_num(33333333, 32));
    } else if ((version & 0xFF) == 2) frames = 4;
    else return kIOReturnUnsupported;
    uint32_t a = w * w * 4, b = ww * ww * 4;
    uint32_t size = 240 + a + (a > b ? a : b) + (frames - 1) * b;
    if (!fb_cur || size > fb_cur_size) {
        if (fb_cur) { UnmapViewOfFile(fb_cur); CloseHandle(fb_cur_sec); }
        fb_cur_size = (size + 0xFFF) & ~0xFFFu;
        fb_cur_sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, fb_cur_size, NULL);
        fb_cur = fb_cur_sec ? MapViewOfFile(fb_cur_sec, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
        if (!fb_cur) { if (fb_cur_sec) CloseHandle(fb_cur_sec); fb_cur_sec = NULL; fb_cur_size = 0; return kIOReturnNoMemory; }
        static int vbl_started;
        if (!vbl_started) { vbl_started = 1; CloseHandle(CreateThread(NULL, 0, fb_vbl_thread, NULL, 0, NULL)); }
    }
    memset(fb_cur, 0, fb_cur_size);
    fb_put32(56, (int32_t)(version & 0xFF));                       // version
    fb_put32(60, (int32_t)size);                                    // structSize
    fb_cur[8] = 1;                                                  // cursorShow: hidden
    fb_cur[200] = 0;                                                // hardwareCursorCapable
    fb_put16(48, 0); fb_put16(50, (int16_t)fb_w); fb_put16(52, 0); fb_put16(54, (int16_t)fb_h);   // screenBounds
    fb_put16(204, (int16_t)w); fb_put16(206, (int16_t)w);           // cursorSize[0], then the wait cursor's
    for (int i = 1; i < 4; i++) { fb_put16(204 + 4 * i, (int16_t)ww); fb_put16(206 + 4 * i, (int16_t)ww); }
    VLOG("iokit: framebuffer cursor memory: version %u, %ux%u, wait %ux%u, %u frames, %u bytes\n", version & 0xFF, w, w, ww, ww, frames, size);
    return 0;
}

static void fb_pixel_info(uint8_t *p, uint32_t w, uint32_t h) {                          // IOPixelInformation, 172 bytes
    memset(p, 0, 172);
    uint32_t v[6] = { xwd_row_bytes(w), 0, 32, 2, 3, 8 };                     // bytesPerRow/Plane, bitsPerPixel, kIORGBDirectPixels, components, bits each
    memcpy(p, v, sizeof v);
    uint32_t masks[3] = { 0x00FF0000, 0x0000FF00, 0x000000FF };
    memcpy(p + 24, masks, sizeof masks);
    memcpy(p + 88, "--------RRRRRRRRGGGGGGGGBBBBBBBB", 32);
    memcpy(p + 156, &w, 4); memcpy(p + 160, &h, 4);           // activeWidth, activeHeight
}

static int32_t fb_attribute_get(uint32_t a, uint64_t *out) {
    *out = 0;
    switch (a) {
    case FOURCC('w','s','c','h'): case FOURCC('w','s','e','d'): case FOURCC('w','s','u','p'):   // connect change; WindowServer check-in
    case FOURCC('c','r','s','r'): case FOURCC('v','c','l','t'): case FOURCC('m','r','d','f'): case FOURCC('c','l','a','m'):
        return 0;
    case FOURCC('v','r','s','v'): *out = 1; return 0;               // VRAM save: online, not mirrored
    case FOURCC('g','s','l','r'): case FOURCC('g','s','l','g'): case FOURCC('g','s','l','b'): return kIOReturnNotReadable;
    }
    return kIOReturnUnsupported;
}
static int32_t fb_attribute_set(uint32_t a, uint32_t v) {
    switch (a) {
    case FOURCC('m','i','r','r'): return v ? kIOReturnUnsupported : 0;
    case FOURCC('c','r','s','c'): return kIOReturnBadArgument;
    case FOURCC('w','s','r','v'):                                   // WindowServer active: unaccelerated, ...
    case FOURCC('g','s','l','r'): case FOURCC('g','s','l','g'): case FOURCC('g','s','l','b'):
    case FOURCC('p','o','w','r'): case FOURCC('p','w','r','s'): case FOURCC('d','p','o','w'): case FOURCC('s','p','w','r'):
    case FOURCC(' ','d','g','s'): case FOURCC('c','a','p','d'): case FOURCC('s','H','D','C'): case FOURCC('p','n','l','p'):
        return 0;
    }
    return kIOReturnUnsupported;
}

static const char *fb_sel_name[] = { "CreateSharedCursor", "GetPixelInformation", "GetCurrentDisplayMode", "SetStartupDisplayMode",
    "SetDisplayMode", "GetInformationForDisplayMode", "GetDisplayModeCount", "GetDisplayModes", "GetVRAMMapOffset", "SetBounds",
    "SetNewCursor", "SetGammaTable", "SetCursorVisible", "SetCursorPosition", "AcknowledgeNotification", "SetColorConvertTable",
    "SetCLUTWithEntries", "ValidateDetailedTiming", "GetAttribute", "SetAttribute", "SetHibernateGammaTable" };

// The modes: the one in use (fb_mode_id, fb_w x fb_h), and the one the window's new size asks for, until macOS takes it.
// A size gets a new ID each time: macOS keeps what it knows of an ID.
static uint32_t fb_mode_id = FB_MODE_ID, fb_next_id, fb_next_w, fb_next_h, fb_last_id = FB_MODE_ID;
// A mode however a caller names it: its ID, 0 (kIODisplayModeIDCurrent), the alias set, or the alias base form
static int fb_is_mode(uint64_t m, uint32_t *w, uint32_t *h) {
    uint32_t v = (uint32_t)m;
    if (fb_next_id && (v == fb_next_id || v == (0x40000000u | fb_next_id))) { *w = fb_next_w; *h = fb_next_h; return 1; }
    *w = fb_w; *h = fb_h;
    return v == fb_mode_id || v == 0 || (fb_alias_mode != 0xFFFFFFFF && v == fb_alias_mode) || v == (0x40000000u | fb_mode_id);
}
static void fb_take_next(void) {                                    // macOS chose the new mode: the framebuffer has its size now
    LOG("iokit: the screen is %ux%u now (was %ux%u)\n", fb_next_w, fb_next_h, fb_w, fb_h);
    fb_w = fb_next_w; fb_h = fb_next_h; fb_row = xwd_row_bytes(fb_w); fb_mode_id = fb_next_id; fb_next_id = 0;
    fb_alias_mode = 0xFFFFFFFF;
    hid_w = (int)fb_w; hid_h = (int)fb_h;
    if (!fb_hdr) return;
    memset((uint8_t *)fb_hdr + XWD_FB_OFFSET, 0, (size_t)fb_row * fb_h);
    fb_hdr->width = fb_w; fb_hdr->height = fb_h; fb_hdr->row_bytes = fb_row;
    MemoryBarrier(); fb_hdr->mode_gen++;
}
// The window has had another size for a while (fb_vbl_thread): offer it as a mode and say the connection changed, as a
// Mac's driver does when another monitor is plugged in. CoreDisplay then asks for the modes again.
static void fb_window_size(uint32_t w, uint32_t h) {
    AcquireSRWLockExclusive(&L);
    if (w > fb_max_w) w = fb_max_w;
    if (h > fb_max_h) h = fb_max_h;
    if (w < 640) w = 640;
    if (h < 480) h = 480;
    if (w >= 2560) { w &= ~1u; h &= ~1u; }                          // large enough for a Retina mode: half of it, whole points
    if (w == fb_w && h == fb_h) fb_next_id = 0;
    else {
        fb_next_id = ++fb_last_id; fb_next_w = w; fb_next_h = h;
        LOG("iokit: the window is %ux%u: offered as mode %u\n", w, h, fb_next_id);
        io_tell(fb_node, 0xE0000020u);                              // kIOMessageServiceIsSuspended
    }
    ReleaseSRWLockExclusive(&L);
}
static int32_t fb_method_impl(ioconn *cn, iocall *c) {
    const uint64_t *in = c->sin;
    uint32_t w, h;
    if (cn->type == 1) return kIOReturnUnsupported;                // the shared connection has no methods
    switch (c->sel) {
    case 0: if (c->nsin < 3) return kIOReturnBadArgument;          // CreateSharedCursor(version, maxWidth, maxWaitWidth)
        return fb_create_cursor((uint32_t)in[0], (uint32_t)in[1], (uint32_t)in[2]);
    case 1:                                                         // GetPixelInformation(mode, depth, aperture)
        if (c->nsin < 3) return kIOReturnBadArgument;
        if (in[2] || in[1]) return kIOReturnUnsupportedMode;
        if (!fb_is_mode(in[0], &w, &h)) return kIOReturnBadArgument;
        fb_pixel_info(c->iout, w, h); c->niout = 172;
        return 0;
    case 2:                                                         // GetCurrentDisplayMode -> mode, depth
        c->sout[0] = fb_alias_mode != 0xFFFFFFFF ? fb_alias_mode : fb_mode_id; c->sout[1] = 0; c->nsout = 2;
        return 0;
    case 3: return 0;                                               // SetStartupDisplayMode
    case 4: {                                                       // SetDisplayMode(mode, depth)
        if (c->nsin < 2) return kIOReturnBadArgument;
        uint32_t m = (uint32_t)in[0];
        if (fb_next_id && (m & ~0x40000000u) == fb_next_id) { if (in[1]) return kIOReturnUnsupportedMode; fb_take_next(); return 0; }
        if (m & 0x40000000) { fb_alias_mode = m & ~0x40000000u; return 0; }   // an alias: no change
        if (m && m != fb_mode_id) return kIOReturnUnsupportedMode;
        if (in[1]) return kIOReturnUnsupportedMode;
        fb_alias_mode = 0xFFFFFFFF;
        return 0;
    }
    case 5: {                                                       // GetInformationForDisplayMode(mode) -> IODisplayModeInformation (+ timing)
        if (c->nsin < 1 || c->maxiout < 36) return kIOReturnBadArgument;
        if (!fb_is_mode(in[0], &w, &h)) return kIOReturnUnsupportedMode;
        uint32_t n = c->maxiout < sizeof c->iout ? c->maxiout : (uint32_t)sizeof c->iout;
        memset(c->iout, 0, n);
        uint32_t info[5] = { w, h, 0, 0, 0x3 };                     // nominal size, refresh 0 (a boot display), max depth 0, valid|safe
        memcpy(c->iout, info, sizeof info);
        c->niout = n;                                               // the size asked for (timing, if any, left zero: not valid)
        return 0;
    }
    case 6: c->sout[0] = 1; c->nsout = 1; return 0;                 // GetDisplayModeCount
    case 7: {                                                       // GetDisplayModes -> IODisplayModeID[]
        if (c->maxiout < 4) return kIOReturnBadArgument;
        uint32_t id = fb_next_id ? fb_next_id : fb_mode_id;         // only the new one: with the old one still there, macOS keeps to that
        memcpy(c->iout, &id, 4); c->niout = 4;
        return 0;
    }
    case 8: c->sout[0] = 0; c->nsout = 1; return 0;                 // GetVRAMMapOffset: the VRAM starts at pixel (0,0)
    case 9:                                                         // SetBounds(IOGBounds[1 or 2])
        if (c->niin < 8) return kIOReturnBadArgument;
        if (fb_cur) memcpy(fb_cur + 48, c->iin, 8);
        return 0;
    case 10: return kIOReturnUnsupported;                           // SetNewCursor: no hardware cursor
    case 11: case 20:                                               // SetGammaTable, SetHibernateGammaTable: accepted
        if (c->nsin < 3 || in[0] != 3 || !in[1] || in[1] > 1024 || !in[2] || in[2] > 16) return kIOReturnBadArgument;
        return 0;
    case 12: return kIOReturnBadArgument;                           // SetCursorVisible: no hardware cursor
    case 13:                                                        // SetCursorPosition(x, y, frame)
        if (!fb_cur || c->nsin < 3) return kIOReturnBadArgument;
        if ((int64_t)in[0] < 0 || (int64_t)in[1] < 0 || in[0] > fb_w || in[1] > fb_h) return kIOReturnBadArgument;
        fb_put16(28, (int16_t)in[0]); fb_put16(30, (int16_t)in[1]);      // cursorLoc (the image is not drawn yet)
        fb_put32(4, (int32_t)in[2]);
        return 0;
    case 14: return 0;                                              // AcknowledgeNotification
    case 15: return kIOReturnUnsupported;                           // SetColorConvertTable
    case 16: return 0;                                              // SetCLUTWithEntries
    case 17: return kIOReturnUnsupported;                           // ValidateDetailedTiming
    case 18: {                                                      // GetAttribute(attr) -> value
        if (c->nsin < 1) return kIOReturnBadArgument;
        int32_t kr = fb_attribute_get((uint32_t)in[0], &c->sout[0]);
        c->nsout = 1;
        return kr;
    }
    case 19:                                                        // SetAttribute(attr, value)
        if (c->nsin < 2) return kIOReturnBadArgument;
        return fb_attribute_set((uint32_t)in[0], (uint32_t)in[1]);
    }
    return kIOReturnBadArgument;
}
static int32_t fb_method(ioconn *cn, iocall *c) {
    int32_t kr = fb_method_impl(cn, c);
    char a[8] = "";
    if ((c->sel == 18 || c->sel == 19) && c->nsin) {
        uint32_t v = (uint32_t)c->sin[0];
        a[0] = ' '; a[1] = (char)(v >> 24); a[2] = (char)(v >> 16); a[3] = (char)(v >> 8); a[4] = (char)v;
    }
    char sc[96] = ""; int o = 0;
    for (uint32_t i = 0; i < c->nsin && i < 5 && o < (int)sizeof sc - 24; i++)
        o += snprintf(sc + o, sizeof sc - (size_t)o, "%s0x%llx", i ? ", " : "", (unsigned long long)c->sin[i]);
    VLOG("iokit: framebuffer %s%s (%s; %u bytes in) -> 0x%x\n", c->sel < 21 ? fb_sel_name[c->sel] : "?", a, sc, c->niin, (unsigned)kr);
    return kr;
}

// Opening: one server connection (type 0) at a time; the shared one (type 1) needs it. The first open starts
// the display. A connection whose task has died is closed, as XNU closes a dead task's user clients: a
// WindowServer that crashed never called io_service_close, and the one launchd started next got exclusive
// access refused and aborted ("FB: 0 of 1 opened").
static int32_t fb_open(ioconn *cn) {
    if (cn->type > 1) return kIOReturnBadArgument;
    if (cn->type == 0) {
        if (fb_server_conn && fb_server_conn->owner && fb_server_conn->owner->dead) {
            LOG("iokit: the framebuffer's last server (pid %lu) died: pid %lu opens it\n", fb_server_conn->owner->pid, cn->owner ? cn->owner->pid : 0);
            fb_server_conn = NULL;
        }
        if (fb_server_conn) return kIOReturnExclusiveAccess;
        if (!fb_vram()) return kIOReturnNoMemory;
        fb_server_conn = cn;
        fb_start_display();
    } else if (!fb_server_conn) return kIOReturnNotOpen;
    return 0;
}
static void fb_close(ioconn *cn) { if (cn == fb_server_conn) fb_server_conn = NULL; }

// IOConnectSetNotificationPort: the kernel sends header-only messages at once: the rendezvous (0x87654321), then
// minus its IOGraphics types revision. No power messages follow: the display never sleeps.
static void fb_send_simple(port *p, int32_t id) {
    kmsg *m = calloc(1, sizeof *m);
    m->size = 24; m->data = calloc(1, 24);
    mach_msg_header_t *h = (void *)m->data;
    h->msgh_size = 24; h->msgh_id = id;
    m->local_type = PORT_SEND;
    enqueue(p, m);
}
static void fb_notification_port(ioconn *cn) {
    if (!cn->notify || cn->notify->dead) return;
    fb_send_simple(cn->notify, (int32_t)0x87654321);
    fb_send_simple(cn->notify, -76);                                // IOGRAPHICSTYPES_REV of IOGraphics-600
}

// clientMemoryForType: the cursor memory (100) and the VRAM (110, from pixel (0,0); also the aperture, 0)
static int fb_memory(ioconn *cn, uint32_t type, HANDLE *sec, uint64_t *size, uint64_t *off) {
    if (type == kIOFBCursorMemory) {
        if (!fb_cur) return kIOReturnBadArgument;                   // before CreateSharedCursor
        static int published;
        if (!published) { published = 1; iv_add(io_resources->props, "WindowServer", iv_str("IOService")); }
        *sec = fb_cur_sec; *size = fb_cur_size; *off = 0;
        return 0;
    }
    if (type == kIOFBVRAMMemory || type == 0) {
        if (!fb_vram()) return kIOReturnNoMemory;
        *sec = fb_sec; *off = XWD_FB_OFFSET;
        *size = ((uint64_t)xwd_row_bytes(fb_max_w) * fb_max_h + 0xFFF) & ~0xFFFull;   // whatever size it gets
        return 0;
    }
    VLOG("iokit: framebuffer memory type %u (connection type %u): none\n", type, cn->type);
    return kIOReturnBadArgument;
}

// ---- AppleGPUWrangler -------------------------------------------------------------------------------------
// CoreDisplay's CGXMappedDisplayStart opens GPUWrangler (GPUWranglerOpenWithTimeout), which polls for this
// service (AppleGraphicsControl's, on every Mac). Its user client is not public: every call is logged and
// answered "unsupported" until a trace shows what WindowServer needs from it.
static int32_t gw_method(ioconn *cn, iocall *c) {
    VLOG("iokit: AppleGPUWrangler (type %u) selector 0x%x: %u scalars in, %u bytes in (%08x), %u scalars and %u bytes out wanted\n",
         cn->type, c->sel, c->nsin, c->niin, c->niin >= 4 ? *(const uint32_t *)c->iin : 0, c->maxsout, c->maxiout);
    // GPUWrangler.framework's selectors (disassembled with tools/dev/disasm.ps1):
    switch (c->sel) {
    case 0xA0000001:                   // GPUWranglerOpenWithTimeout: version check ('GW' 2 in, 4 bytes out; only success matters)
        if (c->niin == 4 && c->maxiout >= 4) { memcpy(c->iout, c->iin, 4); c->niout = 4; }
        return 0;
    case 0xA0000004:                   // GPUWranglerWaitForPublish(deadline): retried until it succeeds: all (no) GPUs published
        return 0;
    case 0xA0000002: case 0xA0000003:  // one GPU's information / the GPU list (its first u32 the count): none, all zero
        c->niout = c->maxiout < sizeof c->iout ? c->maxiout : (uint32_t)sizeof c->iout;
        memset(c->iout, 0, c->niout);
        return 0;
    }
    return kIOReturnUnsupported;
}

// ---- the registry: GPUWrangler on IOResources; the display device, its framebuffer, connection and display ----
static void fb_registry(void) {
    fb_mode();
    ionode *gw = io_add(io_resources, "AppleGPUWrangler", "AppleGPUWrangler", NULL);
    iv_add(gw->props, "IOClass", iv_str("AppleGPUWrangler"));
    iv_add(gw->props, "IOProviderClass", iv_str("IOResources"));
    iv_add(gw->props, "IOMatchCategory", iv_str("AppleGPUWrangler"));
    iv_add(gw->props, "IOUserClientClass", iv_str("AppleGPUWranglerClient"));
    iv_add(gw->props, "CFBundleIdentifier", iv_str("com.apple.AppleGPUWrangler"));
    ionode *dw = io_add(io_resources, "IODisplayWrangler", "IODisplayWrangler", NULL);   // IOGraphics' display wrangler
    iv_add(dw->props, "IOClass", iv_str("IODisplayWrangler"));
    iv_add(dw->props, "IOProviderClass", iv_str("IOResources"));
    iv_add(dw->props, "CFBundleIdentifier", iv_str("com.apple.iokit.IOGraphicsFamily"));
    iv_add(io_resources->props, "IODisplayWrangler", iv_str("IODisplayWrangler"));

    ionode *pci = io_add(io_platform, "IOPCIDevice", "display", "2");    // a VGA-class PCI function, as in a VM
    iv_add(pci->props, "name", iv_data("display", 8));
    iv_add(pci->props, "class-code", iv_data("\x00\x00\x03\x00", 4));    // display controller, VGA
    iv_add(pci->props, "AAPL,boot-display", iv_data("\x01\x00\x00\x00", 4));
    ionode *fb = fb_node = io_add(pci, "IONDRVFramebuffer", "IONDRVFramebuffer", NULL);
    iv_add(fb->props, "IOClass", iv_str("IONDRVFramebuffer"));
    iv_add(fb->props, "IOProviderClass", iv_str("IOPCIDevice"));
    iv_add(fb->props, "CFBundleIdentifier", iv_str("com.apple.iokit.IONDRVSupport"));
    iv_add(fb->props, "IOMatchCategory", iv_str("IOFramebuffer"));
    iv_add(fb->props, "IONameMatch", iv_str("display"));
    iv_add(fb->props, "IOProbeScore", iv_num(20000, 32));
    // what IOFramebuffer and IONDRVFramebuffer publish for a boot display (IOGraphics-600)
    iv_add(fb->props, "IOPMStrictTreeOrder", iv_bool(1));
    iv_add(fb->props, "IOFBTransform", iv_num(0, 64));
    iv_add(fb->props, "IOFramebufferOpenGLIndex", iv_num(0, 64));
    iv_add(fb->props, "IOFBMemorySize", iv_num((uint64_t)xwd_row_bytes(FB_MAX_W) * FB_MAX_H, 32));
    iv_add(fb->props, "IOFBGammaWidth", iv_num(8, 32));
    iv_add(fb->props, "IOFBGammaCount", iv_num(256, 32));
    iv_add(fb->props, "IOFBGammaHeaderSize", iv_num(12, 32));
    iv_add(fb->props, "IOFBProbeOptions", iv_num(1, 32));
    iv_add(fb->props, "IOFBNeedsRefresh", iv_bool(0));
    iv_add(fb->props, "IOFBCursorInfo", iv_new(IV_ARRAY));                  // no hardware cursor
    iv_add(fb->props, "IOFBUIScale", iv_data(fb_scale == 2 ? "\x02\x00\x00\x00" : "\x01\x00\x00\x00", 4));
    iv_add(fb->props, "boot-gamma-restored", iv_data("\x00\x00\x00\x00", 4));
    iv_add(fb->props, "IONDRVFramebufferGeneration", iv_data("\x01\x00\x00\x00\x00\x00\x00\x00", 8));
    iv_add(fb->props, "IODisplayParameters", iv_new(IV_DICT));
    ionode *dc = io_add(fb, "IODisplayConnect", "display0", NULL);
    iv_add(dc->props, "IOClass", iv_str("IODisplayConnect"));
    ionode *d = fb_display = io_add(dc, "AppleDisplay", "AppleDisplay", NULL);
    iv_add(d->props, "IOClass", iv_str("AppleDisplay"));
    iv_add(d->props, "IOProviderClass", iv_str("IODisplayConnect"));
    iv_add(d->props, "CFBundleIdentifier", iv_str("com.apple.iokit.IOGraphicsFamily"));
    iv_add(d->props, "IODisplayConnectFlags", iv_data("\x00\x00\x00\x00", 4));
    iv_add(d->props, "DisplayVendorID", iv_num(0x756E6B6E, 32));           // 'unkn': no EDID
    iv_add(d->props, "DisplayProductID", iv_num(0x717, 32));               // kDisplayProductIDGeneric
    iv_add(d->props, "DisplaySerialNumber", iv_num(0, 32));
    char path[256], key[300];
    io_path(pci, path, sizeof path);
    snprintf(key, sizeof key, "%s-756e6b6e-717-0", path);
    iv_add(d->props, "IODisplayPrefsKey", iv_str(key));
    io_path(d, path, sizeof path);
    snprintf(key, sizeof key, "%s-756e6b6e-717", path);
    iv_add(d->props, "IODisplayPrefsKeyOld", iv_str(key));
    iv_add(d->props, "IODisplayParameters", iv_new(IV_DICT));
}
