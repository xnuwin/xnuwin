// xnuwin-display: shows the emulated framebuffer's VRAM in a window (common/display.h has the section's layout).
//
// Zero-copy: the VRAM section is opened as a D3D12 heap (ID3D12Device3::OpenExistingHeapFromFileMapping), a buffer is
// placed over the pixels, and each vblank the GPU copies that buffer into the swap chain's back buffer and presents.
// The CPU never touches the pixels. Where the device cannot open the section (some drivers, WARP), the fallback
// maps the section and copies the pixels into an upload buffer on the CPU (--cpu-copy forces it).
//
//   xnuwin-display --section <handle>        a section handle inherited from xnuwin-server
//   xnuwin-display --name <name>             a named section
//   xnuwin-display --test [WxH]              its own section, with a moving test pattern drawn by a CPU thread
// Options: --adapter N (DXGI adapter index), --warp, --cpu-copy, --frames N (exit after N presents),
//          --verify (with --test: after the frames, read the back buffer back and compare it with the VRAM),
//          --modeswitch (with --test: change the mode halfway, as WindowServer's setDisplayMode would)
#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS            // C wrappers for the methods that return structs (GetAdapterLuid)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d12.h>
#include <dxgi1_6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/display.h"
#include "seamless.h"
#include "../common/timeres.h"

#define FAIL(...) do { fprintf(stderr, "xnuwin-display: " __VA_ARGS__); exit(1); } while (0)
#define CHECK(hr, what) do { HRESULT h_ = (hr); if (FAILED(h_)) FAIL("%s failed: 0x%08lx\n", what, (unsigned long)h_); } while (0)
#define NBUF 2

static HANDLE sec;
static uint8_t *view;                 // the section, mapped here (the header; and the pixels for the CPU-copy path)
static xwd_header *hdr;
static HWND wnd;
static volatile LONG quit;

// ---- D3D12 state --------------------------------------------------------------------------------------------
static ID3D12Device *dev;
static ID3D12CommandQueue *queue;
static ID3D12CommandAllocator *alloc;
static ID3D12GraphicsCommandList *list;
static ID3D12Fence *fence;
static UINT64 fence_val;
static HANDLE fence_ev;
static IDXGIFactory4 *factory;
static IDXGISwapChain3 *swap;
static HANDLE frame_wait;
static ID3D12Resource *backbuf[NBUF];
static ID3D12Heap *vram_heap;         // the section itself, as a heap (zero-copy)
static ID3D12Resource *vram_buf;      // a buffer placed over the pixels: zero-copy's source; or the upload buffer
static int zero_copy;
static uint32_t cur_w, cur_h, cur_row; // the mode the buffers were made for
static int64_t cur_gen = -1;

static void gpu_wait(void) {
    CHECK(ID3D12CommandQueue_Signal(queue, fence, ++fence_val), "Signal");
    if (ID3D12Fence_GetCompletedValue(fence) < fence_val) {
        ID3D12Fence_SetEventOnCompletion(fence, fence_val, fence_ev);
        WaitForSingleObject(fence_ev, INFINITE);
    }
}

static D3D12_RESOURCE_DESC buffer_desc(UINT64 size, D3D12_RESOURCE_FLAGS fl) {
    D3D12_RESOURCE_DESC d = {0};
    d.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER; d.Width = size; d.Height = 1; d.DepthOrArraySize = 1; d.MipLevels = 1;
    d.Format = DXGI_FORMAT_UNKNOWN; d.SampleDesc.Count = 1; d.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR; d.Flags = fl;
    return d;
}
static ID3D12Resource *committed_buffer(D3D12_HEAP_TYPE type, UINT64 size, D3D12_RESOURCE_STATES st) {
    D3D12_HEAP_PROPERTIES hp = { type, D3D12_CPU_PAGE_PROPERTY_UNKNOWN, D3D12_MEMORY_POOL_UNKNOWN, 1, 1 };
    D3D12_RESOURCE_DESC d = buffer_desc(size, D3D12_RESOURCE_FLAG_NONE);
    ID3D12Resource *r;
    CHECK(ID3D12Device_CreateCommittedResource(dev, &hp, D3D12_HEAP_FLAG_NONE, &d, st, NULL, &IID_ID3D12Resource, (void **)&r), "CreateCommittedResource");
    return r;
}

// The source of each frame's copy: the pixels themselves (zero-copy), else an upload buffer the CPU fills
static void make_source(int force_cpu) {
    uint64_t fb_size = hdr->section_size - XWD_FB_OFFSET;
    if (!force_cpu) {
        ID3D12Device3 *d3 = NULL;
        HRESULT hr = ID3D12Device_QueryInterface(dev, &IID_ID3D12Device3, (void **)&d3);
        if (SUCCEEDED(hr)) {
            hr = ID3D12Device3_OpenExistingHeapFromFileMapping(d3, sec, &IID_ID3D12Heap, (void **)&vram_heap);
            ID3D12Device3_Release(d3);
            if (SUCCEEDED(hr)) {
                D3D12_RESOURCE_DESC d = buffer_desc(fb_size, D3D12_RESOURCE_FLAG_ALLOW_CROSS_ADAPTER);
                hr = ID3D12Device_CreatePlacedResource(dev, vram_heap, XWD_FB_OFFSET, &d, D3D12_RESOURCE_STATE_COPY_SOURCE, NULL,
                                                       &IID_ID3D12Resource, (void **)&vram_buf);
                if (SUCCEEDED(hr)) { zero_copy = 1; return; }
                fprintf(stderr, "xnuwin-display: placing the VRAM buffer failed (0x%08lx): CPU copy\n", (unsigned long)hr);
                ID3D12Heap_Release(vram_heap); vram_heap = NULL;
            } else fprintf(stderr, "xnuwin-display: OpenExistingHeapFromFileMapping failed (0x%08lx): CPU copy\n", (unsigned long)hr);
        } else fprintf(stderr, "xnuwin-display: no ID3D12Device3: CPU copy\n");
    }
    vram_buf = committed_buffer(D3D12_HEAP_TYPE_UPLOAD, fb_size, D3D12_RESOURCE_STATE_GENERIC_READ);
    zero_copy = 0;
}

static void release_backbufs(void) { for (int i = 0; i < NBUF; i++) if (backbuf[i]) { ID3D12Resource_Release(backbuf[i]); backbuf[i] = NULL; } }
static void get_backbufs(void) {
    for (int i = 0; i < NBUF; i++) CHECK(IDXGISwapChain3_GetBuffer(swap, i, &IID_ID3D12Resource, (void **)&backbuf[i]), "GetBuffer");
}

// One framebuffer pixel is one screen pixel, always: nothing is stretched. The back buffers are the part of the framebuffer
// the window shows, view_w x view_h from (view_x, view_y) on. The window never gets larger than the framebuffer; in a smaller
// one (a small screen) the view goes along with the mouse: its left edge shows the left edge, its right edge the right one.
static uint32_t view_w, view_h, view_x, view_y;
static DWORD wnd_style = WS_OVERLAPPEDWINDOW;
static void view_size(uint32_t *w, uint32_t *h) {
    RECT r; GetClientRect(wnd, &r);
    *w = r.right > 0 ? (uint32_t)r.right : view_w ? view_w : 1; *h = r.bottom > 0 ? (uint32_t)r.bottom : view_h ? view_h : 1;   // minimized: as before
    if (*w > cur_w) *w = cur_w;
    if (*h > cur_h) *h = cur_h;
}
static void view_mouse(int x, int y) {                      // the mouse is at (x, y) in the window
    int mx = (int)(cur_w - view_w), my = (int)(cur_h - view_h);
    if (x < 0) x = 0;
    if (y < 0) y = 0;
    view_x = view_w > 1 ? (uint32_t)((int64_t)mx * x / (view_w - 1)) : 0; view_y = view_h > 1 ? (uint32_t)((int64_t)my * y / (view_h - 1)) : 0;
    if ((int)view_x > mx) view_x = (uint32_t)mx;
    if ((int)view_y > my) view_y = (uint32_t)my;
}
static void frame_size(uint32_t w, uint32_t h, int *ow, int *oh) {   // a window with a w x h picture, its frame included
    RECT r = { 0, 0, (LONG)w, (LONG)h };
    BOOL (WINAPI *adj)(LPRECT, DWORD, BOOL, DWORD, UINT) = (BOOL (WINAPI *)(LPRECT, DWORD, BOOL, DWORD, UINT))(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "AdjustWindowRectExForDpi");
    UINT (WINAPI *dpi)(HWND) = (UINT (WINAPI *)(HWND))(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow");
    if (adj && dpi) adj(&r, wnd_style, FALSE, 0, dpi(wnd)); else AdjustWindowRect(&r, wnd_style, FALSE);
    *ow = r.right - r.left; *oh = r.bottom - r.top;
}
static void place_window(void) {                            // the picture's size; the whole monitor when it is that size; else no more than fits
    MONITORINFO mi = { sizeof mi };
    GetMonitorInfoW(MonitorFromWindow(wnd, MONITOR_DEFAULTTOPRIMARY), &mi);
    RECT cr; GetClientRect(wnd, &cr);
    if (hdr->follow && swap && cr.right - (LONG)cur_w >= 0 && cr.right - (LONG)cur_w < 2 && cr.bottom - (LONG)cur_h >= 0 && cr.bottom - (LONG)cur_h < 2) return;   // the size it asked for
    if (hdr->follow && swap && (cr.right != (LONG)cur_w || cr.bottom != (LONG)cur_h) && hdr->want_w) return;   // it has another by now, and will ask again
    int full = (LONG)cur_w == mi.rcMonitor.right - mi.rcMonitor.left && (LONG)cur_h == mi.rcMonitor.bottom - mi.rcMonitor.top;
    wnd_style = full ? WS_POPUP : WS_OVERLAPPEDWINDOW;
    SetWindowLongW(wnd, GWL_STYLE, (LONG)(wnd_style | (GetWindowLongW(wnd, GWL_STYLE) & WS_VISIBLE)));
    int w, h, x = mi.rcMonitor.left, y = mi.rcMonitor.top;
    frame_size(cur_w, cur_h, &w, &h);
    if (!full) {
        int ww = mi.rcWork.right - mi.rcWork.left, wh = mi.rcWork.bottom - mi.rcWork.top;
        if (w > ww) w = ww;
        if (h > wh) h = wh;
        x = mi.rcWork.left + (ww - w) / 2; y = mi.rcWork.top + (wh - h) / 2;
    }
    SetWindowPos(wnd, NULL, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
}
static void view_resize(void) {                             // the window has another size: so have the back buffers, and soon macOS's screen
    RECT cr; GetClientRect(wnd, &cr);
    if (hdr->follow && swap && !IsIconic(wnd) && cr.right > 0 && cr.bottom > 0) { hdr->want_w = (uint32_t)cr.right; hdr->want_h = (uint32_t)cr.bottom; }
    uint32_t w, h; view_size(&w, &h);
    if (w == view_w && h == view_h) {
        if (view_x > cur_w - w) view_x = cur_w - w;         // the framebuffer got smaller
        if (view_y > cur_h - h) view_y = cur_h - h;
        return;
    }
    if (swap) {
        gpu_wait();
        release_backbufs();
        CHECK(IDXGISwapChain3_ResizeBuffers(swap, NBUF, w, h, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT), "ResizeBuffers");
        get_backbufs();
    }
    view_w = w; view_h = h;
    POINT m; GetCursorPos(&m); ScreenToClient(wnd, &m); view_mouse(m.x, m.y);
    fprintf(stderr, "xnuwin-display: the window shows %ux%u of %ux%u, pixel for pixel\n", w, h, cur_w, cur_h);
}

static void apply_mode(void) {
    uint32_t w = hdr->width, h = hdr->height, row = hdr->row_bytes;
    if (!w || !h || row < w * 4 || row % XWD_ROW_ALIGN || XWD_FB_OFFSET + (uint64_t)row * h > hdr->section_size)
        FAIL("bad mode %ux%u, %u bytes a row (section %llu)\n", w, h, row, (unsigned long long)hdr->section_size);
    cur_gen = hdr->mode_gen;
    if (w == cur_w && h == cur_h && row == cur_row) return;
    cur_w = w; cur_h = h; cur_row = row;
    place_window();
    view_resize();
    if (!swap) {
        DXGI_SWAP_CHAIN_DESC1 sd = {0};
        sd.Width = view_w; sd.Height = view_h; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM; sd.SampleDesc.Count = 1;
        sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = NBUF;
        sd.Scaling = DXGI_SCALING_NONE; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD; sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
        sd.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
        IDXGISwapChain1 *s1;
        CHECK(IDXGIFactory4_CreateSwapChainForHwnd(factory, (IUnknown *)queue, wnd, &sd, NULL, NULL, &s1), "CreateSwapChainForHwnd");
        CHECK(IDXGISwapChain1_QueryInterface(s1, &IID_IDXGISwapChain3, (void **)&swap), "IDXGISwapChain3");
        IDXGISwapChain1_Release(s1);
        IDXGIFactory4_MakeWindowAssociation(factory, wnd, DXGI_MWA_NO_ALT_ENTER);
        IDXGISwapChain3_SetMaximumFrameLatency(swap, 1);
        frame_wait = IDXGISwapChain3_GetFrameLatencyWaitableObject(swap);
        get_backbufs();
    }
    fprintf(stderr, "xnuwin-display: mode %ux%u, %u bytes a row\n", w, h, row);
}

static void barrier(ID3D12Resource *r, D3D12_RESOURCE_STATES from, D3D12_RESOURCE_STATES to) {
    D3D12_RESOURCE_BARRIER b = {0};
    b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    b.Transition.pResource = r; b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    b.Transition.StateBefore = from; b.Transition.StateAfter = to;
    ID3D12GraphicsCommandList_ResourceBarrier(list, 1, &b);
}

// One frame: VRAM -> back buffer, present. With readback: the back buffer also goes to `rb` (row pitch cur_row).
static void frame(ID3D12Resource *rb) {
    if (!zero_copy) {                                      // the CPU-copy path: the pixels into the upload buffer
        void *p; D3D12_RANGE none = { 0, 0 };
        CHECK(ID3D12Resource_Map(vram_buf, 0, &none, &p), "Map");
        memcpy(p, view + XWD_FB_OFFSET, (size_t)cur_row * cur_h);
        ID3D12Resource_Unmap(vram_buf, 0, NULL);
    }
    UINT i = IDXGISwapChain3_GetCurrentBackBufferIndex(swap);
    CHECK(ID3D12CommandAllocator_Reset(alloc), "allocator Reset");
    CHECK(ID3D12GraphicsCommandList_Reset(list, alloc, NULL), "list Reset");
    barrier(backbuf[i], D3D12_RESOURCE_STATE_PRESENT, D3D12_RESOURCE_STATE_COPY_DEST);
    D3D12_TEXTURE_COPY_LOCATION dst = {0}, src = {0};
    dst.pResource = backbuf[i]; dst.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX; dst.SubresourceIndex = 0;
    src.pResource = vram_buf; src.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    src.PlacedFootprint.Offset = 0;
    src.PlacedFootprint.Footprint.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    src.PlacedFootprint.Footprint.Width = cur_w; src.PlacedFootprint.Footprint.Height = cur_h;
    src.PlacedFootprint.Footprint.Depth = 1; src.PlacedFootprint.Footprint.RowPitch = cur_row;
    D3D12_BOX part = { view_x, view_y, 0, view_x + view_w, view_y + view_h, 1 };
    ID3D12GraphicsCommandList_CopyTextureRegion(list, &dst, 0, 0, 0, &src, &part);
    if (rb) {
        barrier(backbuf[i], D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_COPY_SOURCE);
        D3D12_TEXTURE_COPY_LOCATION rd = src, bs = dst;
        rd.pResource = rb; rd.PlacedFootprint.Footprint.Width = view_w; rd.PlacedFootprint.Footprint.Height = view_h;
        ID3D12GraphicsCommandList_CopyTextureRegion(list, &rd, 0, 0, 0, &bs, NULL);
        barrier(backbuf[i], D3D12_RESOURCE_STATE_COPY_SOURCE, D3D12_RESOURCE_STATE_PRESENT);
    } else barrier(backbuf[i], D3D12_RESOURCE_STATE_COPY_DEST, D3D12_RESOURCE_STATE_PRESENT);
    CHECK(ID3D12GraphicsCommandList_Close(list), "list Close");
    ID3D12CommandQueue_ExecuteCommandLists(queue, 1, (ID3D12CommandList **)&list);
    CHECK(IDXGISwapChain3_Present(swap, 1, 0), "Present");
    gpu_wait();                                            // one frame in flight: simple, and the allocator is free again
    LARGE_INTEGER q; QueryPerformanceCounter(&q);
    hdr->vblank_qpc = q.QuadPart;
    InterlockedIncrement64((LONG64 *)&hdr->vblank);
}

// ---- the test pattern ---------------------------------------------------------------------------------------
static volatile LONG pattern_stop, pattern_idle, pattern_switch;
static void draw_pattern(uint32_t t) {
    uint32_t w = hdr->width, h = hdr->height, row = hdr->row_bytes;
    uint8_t *fb = view + XWD_FB_OFFSET;
    uint32_t bar = (t * 8) % w, sq = 64;
    for (uint32_t y = 0; y < h; y++) {
        uint32_t *px = (uint32_t *)(fb + (size_t)y * row);
        for (uint32_t x = 0; x < w; x++) {
            uint32_t r = x * 255 / w, g = y * 255 / h, b = (t * 2) & 255;
            if (((x / sq) ^ (y / sq)) & 1) { r /= 2; g /= 2; }
            if (x - bar < 24) r = g = b = 255;             // a white bar moving right
            px[x] = 0xFF000000u | r << 16 | g << 8 | b;    // ARGB as macOS writes it: B, G, R, A in memory
        }
    }
}
static DWORD WINAPI pattern_thread(void *arg) {
    (void)arg;
    for (uint32_t t = 0; !pattern_stop; t++) {
        if (pattern_switch == 1) {                         // a mode change, as setDisplayMode would make
            hdr->width = 1024; hdr->height = 768; hdr->row_bytes = xwd_row_bytes(1024);
            InterlockedIncrement64((LONG64 *)&hdr->mode_gen);
            pattern_switch = 2;
        }
        draw_pattern(t);
        InterlockedIncrement64((LONG64 *)&hdr->writes);
        Sleep(16);
    }
    draw_pattern(12345);                                   // a still frame for --verify
    pattern_idle = 1;
    return 0;
}

// ---- XNUWIN_DISPLAY_SHOT=<file.bmp>: the VRAM written to a bitmap every 10 s (debugging, and headless checks) ----
static void shot(const char *path) {
    if (!cur_w || !cur_h) return;
    char tmp[MAX_PATH + 8];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f) return;
    uint32_t rowb = cur_w * 4, img = rowb * cur_h;
    BITMAPFILEHEADER fh = { 0x4D42, (DWORD)(sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER) + img), 0, 0,
                            (DWORD)(sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER)) };
    BITMAPINFOHEADER ih = { sizeof ih, (LONG)cur_w, -(LONG)cur_h, 1, 32, BI_RGB, img, 2835, 2835, 0, 0 };   // top-down
    fwrite(&fh, sizeof fh, 1, f); fwrite(&ih, sizeof ih, 1, f);
    for (uint32_t y = 0; y < cur_h; y++) fwrite(view + XWD_FB_OFFSET + (size_t)y * cur_row, 1, rowb, f);
    fclose(f);
    MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING);
}

// ---- input: into the header's ring, for xnuwin-server -------------------------------------------------------
static HANDLE input_ev;               // --event: set after each event
static long n_events;
static void push(uint32_t type, uint32_t code, int32_t x, int32_t y, int32_t dx, int32_t dy, uint32_t down) {
    uint32_t head = hdr->ev_head;
    if (head - hdr->ev_tail >= XWD_EVQ) return;                    // full: the server is behind; drop
    xwd_event *e = &hdr->ev[head % XWD_EVQ];
    LARGE_INTEGER q; QueryPerformanceCounter(&q);
    e->type = type; e->code = code; e->x = x; e->y = y; e->dx = dx; e->dy = dy; e->down = down; e->pad = 0; e->qpc = q.QuadPart;
    MemoryBarrier();
    hdr->ev_head = head + 1;
    n_events++;
    if (input_ev) SetEvent(input_ev);
}
static void to_fb(HWND h, LPARAM lp, int screen, int32_t *x, int32_t *y) {   // window client -> framebuffer pixels
    POINT p = { (short)LOWORD(lp), (short)HIWORD(lp) };
    if (screen) ScreenToClient(h, &p);
    view_mouse(p.x, p.y);
    *x = p.x + (int32_t)view_x; *y = p.y + (int32_t)view_y;
    if (*x < 0) *x = 0;
    if (*y < 0) *y = 0;
    if (cur_w && *x >= (int32_t)cur_w) *x = (int32_t)cur_w - 1;
    if (cur_h && *y >= (int32_t)cur_h) *y = (int32_t)cur_h - 1;
}

// ---- while macOS starts ----
// Its window stays dark for a minute, on a new installation for several: until the desktop's first window is in
// xnuwin-winlist's list, a small panel in the middle says so, with the time. (A window of its own: what GDI draws
// into the big one is hidden by the swap chain.)
static HWND note;
static ULONGLONG note_t0;
static FILETIME note_since;
static char note_list[MAX_PATH];
static int dpi_of(HWND h) {
    UINT (WINAPI *dpi)(HWND) = (UINT (WINAPI *)(HWND))(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetDpiForWindow");
    return dpi ? (int)dpi(h) : 96;
}
static LRESULT CALLBACK noteproc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    if (m == WM_NCHITTEST) return HTTRANSPARENT;
    if (m != WM_PAINT) return DefWindowProcW(h, m, wp, lp);
    PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
    RECT r; GetClientRect(h, &r);
    int dpi = dpi_of(h), s = (int)((GetTickCount64() - note_t0) / 1000);
    HBRUSH b = CreateSolidBrush(RGB(38, 38, 40)); FillRect(dc, &r, b); DeleteObject(b);
    SetBkMode(dc, TRANSPARENT);
    for (int i = 0; i < 2; i++) {
        WCHAR t[160];
        if (i == 0) swprintf(t, 160, L"macOS is starting   %d:%02d", s / 60, s % 60);
        else swprintf(t, 160, s < 75 ? L"The desktop appears here in about a minute." : L"The first start takes several minutes: macOS lists all its apps, once.");
        HFONT f = CreateFontW(-MulDiv(i ? 14 : 22, dpi, 96), 0, 0, 0, i ? 400 : 600, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI"), o = SelectObject(dc, f);
        SetTextColor(dc, i ? RGB(190, 190, 195) : RGB(255, 255, 255));
        RECT q = { r.left, MulDiv(i ? 64 : 24, dpi, 96), r.right, r.bottom };
        DrawTextW(dc, t, -1, &q, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);
        SelectObject(dc, o); DeleteObject(f);
    }
    EndPaint(h, &ps);
    return 0;
}
static int desktop_there(void) {                            // an app's window in the list, written since we started
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExA(note_list, GetFileExInfoStandard, &a) || CompareFileTime(&a.ftLastWriteTime, &note_since) < 0) return 0;
    FILE *f = fopen(note_list, "r");
    if (!f) return 0;
    char ln[512]; int there = 0;
    while (fgets(ln, sizeof ln, f)) { ln[strcspn(ln, "\r\n")] = 0; size_t n = strlen(ln); if (n && !(n > 13 && !strcmp(ln + n - 13, "Window Server"))) there = 1; }
    fclose(f);
    return there;
}
static void note_place(void) {
    RECT r; GetClientRect(wnd, &r); POINT p = { r.right / 2, r.bottom / 2 }; ClientToScreen(wnd, &p);
    int dpi = dpi_of(wnd), w = MulDiv(520, dpi, 96), t = MulDiv(112, dpi, 96);
    SetWindowPos(note, NULL, p.x - w / 2, p.y - t / 2, w, t, SWP_NOZORDER | SWP_NOACTIVATE);
}
static void note_open(HINSTANCE me) {
    const char *root = getenv("XNUWIN_ROOT");
    if (!root || !*root) return;
    snprintf(note_list, sizeof note_list, "%s\\private\\var\\run\\xnuwin-windows", root);
    GetSystemTimeAsFileTime(&note_since); note_t0 = GetTickCount64();
    WNDCLASSW wc = {0}; wc.lpfnWndProc = noteproc; wc.hInstance = me; wc.lpszClassName = L"xnuwin-starting"; wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    RegisterClassW(&wc);
    note = CreateWindowExW(WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW, wc.lpszClassName, L"", WS_POPUP | WS_DISABLED, 0, 0, 10, 10, wnd, NULL, me, NULL);
    note_place(); ShowWindow(note, SW_SHOWNOACTIVATE);
    SetWindowTextW(wnd, L"xnuwin: macOS is starting");
    // started by a program that shows the progress itself: behind the other windows until the desktop is there
    if (getenv("XNUWIN_DISPLAY_BEHIND")) SetWindowPos(wnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}
static void note_tick(void) {                               // each picture: the place; each second: the time, and is it over?
    static ULONGLONG last;
    if (!note) return;
    note_place();
    if (GetTickCount64() - last < 1000) return;
    last = GetTickCount64();
    if (desktop_there() || last - note_t0 > 40 * 60 * 1000) { DestroyWindow(note); note = NULL; SetWindowTextW(wnd, L"xnuwin"); if (getenv("XNUWIN_DISPLAY_BEHIND")) SetWindowPos(wnd, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); return; }
    InvalidateRect(note, NULL, FALSE);
}

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    int32_t x, y;
    switch (m) {
    case WM_CLOSE: quit = 1; return 0;
    case WM_GETMINMAXINFO: if (cur_w && !hdr->follow) {                      // no larger than the picture: nothing to stretch it for
        MINMAXINFO *mm = (MINMAXINFO *)lp; int w, h1;
        frame_size(cur_w, cur_h, &w, &h1);
        mm->ptMaxTrackSize.x = w; mm->ptMaxTrackSize.y = h1;
        if (mm->ptMaxSize.x > w) mm->ptMaxSize.x = w;
        if (mm->ptMaxSize.y > h1) mm->ptMaxSize.y = h1;
    } return 0;
    case WM_DPICHANGED: if (cur_w) place_window(); return 0;       // on a monitor with another scale: the frame's size, not the picture's
    case WM_MOUSEMOVE: to_fb(h, lp, 0, &x, &y); push(XWD_EV_MOVE, 0, x, y, 0, 0, 0); return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_RBUTTONDOWN: case WM_RBUTTONUP: case WM_MBUTTONDOWN: case WM_MBUTTONUP: {
        uint32_t b = (m == WM_LBUTTONDOWN || m == WM_LBUTTONUP) ? 0 : (m == WM_RBUTTONDOWN || m == WM_RBUTTONUP) ? 1 : 2;
        int down = m == WM_LBUTTONDOWN || m == WM_RBUTTONDOWN || m == WM_MBUTTONDOWN;
        if (down) SetCapture(h); else ReleaseCapture();
        to_fb(h, lp, 0, &x, &y); push(XWD_EV_BUTTON, b, x, y, 0, 0, (uint32_t)down);
        return 0;
    }
    case WM_MOUSEWHEEL: case WM_MOUSEHWHEEL: {
        int d = (short)HIWORD(wp);
        to_fb(h, lp, 1, &x, &y);
        push(XWD_EV_SCROLL, 0, x, y, m == WM_MOUSEHWHEEL ? d : 0, m == WM_MOUSEWHEEL ? d : 0, 0);
        return 0;
    }
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP: {
        uint32_t sc = (uint32_t)(lp >> 16) & 0xFF;
        if (lp & (1 << 24)) sc |= 0xE000;                          // extended (arrows, right Ctrl/Alt, ...)
        push(XWD_EV_KEY, sc, 0, 0, 0, 0, m == WM_KEYDOWN || m == WM_SYSKEYDOWN);
        return 0;                                                  // Alt and F10 do not reach the window menu
    }
    case WM_SETFOCUS: case WM_KILLFOCUS: push(XWD_EV_FOCUS, 0, 0, 0, 0, 0, m == WM_SETFOCUS); break;
    }
    return DefWindowProcW(h, m, wp, lp);
}

int main(int argc, char **argv) {
    int test = 0, verify = 0, warp = 0, cpu = 0, modeswitch = 0, adapter = -1;
    timer_resolution_1ms();            // the seamless loop's Sleep(16) to the millisecond (common/timeres.h)
    long frames = -1;
    uint32_t tw = 1440, th = 900;
    const char *name = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--test")) { test = 1; if (i + 1 < argc && sscanf(argv[i + 1], "%ux%u", &tw, &th) == 2) i++; }
        else if (!strcmp(argv[i], "--section") && i + 1 < argc) sec = (HANDLE)(uintptr_t)_strtoui64(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--name") && i + 1 < argc) name = argv[++i];
        else if (!strcmp(argv[i], "--event") && i + 1 < argc) input_ev = (HANDLE)(uintptr_t)_strtoui64(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--adapter") && i + 1 < argc) adapter = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--frames") && i + 1 < argc) frames = atol(argv[++i]);
        else if (!strcmp(argv[i], "--warp")) warp = 1;
        else if (!strcmp(argv[i], "--cpu-copy")) cpu = 1;
        else if (!strcmp(argv[i], "--verify")) verify = 1;
        else if (!strcmp(argv[i], "--modeswitch")) modeswitch = 1;
        else FAIL("usage: xnuwin-display (--section H | --name N | --test [WxH]) [--adapter N] [--warp] [--cpu-copy] [--frames N] [--verify] [--modeswitch]\n");
    }
    // the section
    if (test) {
        uint64_t size = xwd_section_size(tw > 1440 ? tw : 1440, th > 900 ? th : 900);
        sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, (DWORD)(size >> 32), (DWORD)size, NULL);
        if (!sec) FAIL("CreateFileMapping: %lu\n", GetLastError());
        view = MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        hdr = (xwd_header *)view;
        hdr->magic = XWD_MAGIC; hdr->version = XWD_VERSION; hdr->section_size = size;
        hdr->width = tw; hdr->height = th; hdr->row_bytes = xwd_row_bytes(tw); hdr->format = XWD_FMT_BGRA8;
        hdr->mode_gen = 1;
    } else {
        if (name) { WCHAR wn[256]; MultiByteToWideChar(CP_UTF8, 0, name, -1, wn, 256); sec = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, wn); }
        if (!sec) FAIL("no section (--section, --name or --test)\n");
        view = MapViewOfFile(sec, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (!view) FAIL("MapViewOfFile: %lu\n", GetLastError());
        hdr = (xwd_header *)view;
        if (hdr->magic != XWD_MAGIC || hdr->version != XWD_VERSION) FAIL("not a VRAM section (magic %08x)\n", hdr->magic);
    }
    hdr->display_pid = GetCurrentProcessId();

    BOOL (WINAPI *dpi)(HANDLE) = (BOOL (WINAPI *)(HANDLE))(void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "SetProcessDpiAwarenessContext");
    if (dpi) dpi((HANDLE)-4);                         // per-monitor v2: 1 framebuffer pixel = 1 screen pixel

    // XNUWIN_SEAMLESS: each macOS window as a Windows window (seamless.c), from xnuwin-winlist's list of them;
    // the value is the list's Windows path, or 1 for %USERPROFILE%\.macos\private\var\run\xnuwin-windows
    char seam_path[MAX_PATH] = "";
    const char *seam = getenv("XNUWIN_SEAMLESS");
    if (seam && *seam && strcmp(seam, "0")) {
        if (!strcmp(seam, "1")) snprintf(seam_path, sizeof seam_path, "%s\\.macos\\private\\var\\run\\xnuwin-windows", getenv("USERPROFILE") ? getenv("USERPROFILE") : ".");
        else snprintf(seam_path, sizeof seam_path, "%s", seam);
    }

    // the window
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = wndproc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"xnuwin-display";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW); wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    RegisterClassW(&wc);
    wnd = CreateWindowExW(0, wc.lpszClassName, L"xnuwin", WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 640, 480,
                          NULL, NULL, wc.hInstance, NULL);
    if (!seam_path[0]) { ShowWindow(wnd, SW_SHOWNOACTIVATE); if (!test) note_open(wc.hInstance); }
    else seamless_init(seam_path, hdr, view, push);

    // the device
    CHECK(CreateDXGIFactory2(0, &IID_IDXGIFactory4, (void **)&factory), "CreateDXGIFactory2");
    if (getenv("XNUWIN_WARP")) warp = 1;       // no graphics card: it is busy with something else
    IDXGIAdapter1 *ad = NULL;
    if (warp) CHECK(IDXGIFactory4_EnumWarpAdapter(factory, &IID_IDXGIAdapter1, (void **)&ad), "EnumWarpAdapter");
    else if (adapter >= 0 && IDXGIFactory4_EnumAdapters1(factory, (UINT)adapter, &ad) != S_OK) FAIL("no adapter %d\n", adapter);
    CHECK(D3D12CreateDevice((IUnknown *)ad, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev), "D3D12CreateDevice");
    {
        LUID luid = ID3D12Device_GetAdapterLuid(dev);
        IDXGIAdapter1 *a = NULL; DXGI_ADAPTER_DESC1 d; char nm[128] = "?";
        if (SUCCEEDED(IDXGIFactory4_EnumAdapterByLuid(factory, luid, &IID_IDXGIAdapter1, (void **)&a))) {
            IDXGIAdapter1_GetDesc1(a, &d); WideCharToMultiByte(CP_UTF8, 0, d.Description, -1, nm, sizeof nm, NULL, NULL);
            IDXGIAdapter1_Release(a);
        }
        fprintf(stderr, "xnuwin-display: adapter %s\n", nm);
    }
    if (ad) IDXGIAdapter1_Release(ad);
    D3D12_COMMAND_QUEUE_DESC qd = { D3D12_COMMAND_LIST_TYPE_DIRECT, 0, D3D12_COMMAND_QUEUE_FLAG_NONE, 0 };
    CHECK(ID3D12Device_CreateCommandQueue(dev, &qd, &IID_ID3D12CommandQueue, (void **)&queue), "CreateCommandQueue");
    CHECK(ID3D12Device_CreateCommandAllocator(dev, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void **)&alloc), "CreateCommandAllocator");
    CHECK(ID3D12Device_CreateCommandList(dev, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc, NULL, &IID_ID3D12GraphicsCommandList, (void **)&list), "CreateCommandList");
    ID3D12GraphicsCommandList_Close(list);
    CHECK(ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence), "CreateFence");
    fence_ev = CreateEventW(NULL, FALSE, FALSE, NULL);

    make_source(cpu);
    fprintf(stderr, "xnuwin-display: %s\n", zero_copy ? "zero-copy (the VRAM section is a D3D12 heap)" : "CPU copy into an upload buffer");
    apply_mode();
    if (test) CreateThread(NULL, 0, pattern_thread, NULL, 0, NULL);

    LARGE_INTEGER qf, t0, t1; QueryPerformanceFrequency(&qf); QueryPerformanceCounter(&t0);
    long n = 0, n0 = 0;
    while (!quit && (frames < 0 || n < frames)) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        if (hdr->mode_gen != cur_gen) apply_mode();
        if (seam_path[0]) {                                // no swap chain on screen: a vblank every 16 ms, and the windows
            Sleep(16);
            LARGE_INTEGER q; QueryPerformanceCounter(&q);
            hdr->vblank_qpc = q.QuadPart;
            InterlockedIncrement64((LONG64 *)&hdr->vblank);
            seamless_tick();
        } else {
            view_resize(); note_tick();
            WaitForSingleObjectEx(frame_wait, 1000, TRUE);
            frame(NULL);
        }
        n++;
        if (test && modeswitch && n == frames / 2 && !pattern_switch) pattern_switch = 1;
        QueryPerformanceCounter(&t1);
        double s = (double)(t1.QuadPart - t0.QuadPart) / qf.QuadPart;
        static const char *shotpath; static int shotinit; static LARGE_INTEGER lastshot;
        if (!shotinit) { shotinit = 1; shotpath = getenv("XNUWIN_DISPLAY_SHOT"); }
        if (shotpath && (double)(t1.QuadPart - lastshot.QuadPart) / qf.QuadPart >= 10.0) { lastshot = t1; shot(shotpath); }
        if (s >= 2.0) {
            if (test || verify) fprintf(stderr, "xnuwin-display: %.1f presents/s, %lld frames drawn, %ld input events\n",
                                        (n - n0) / s, (long long)hdr->writes, n_events);
            t0 = t1; n0 = n;
        }
    }
    int bad = 0;
    if (verify && test) {                                  // the still frame, then back buffer == VRAM?
        pattern_stop = 1;
        while (!pattern_idle) Sleep(1);
        if (hdr->mode_gen != cur_gen) apply_mode();
        ID3D12Resource *rb;
        D3D12_HEAP_PROPERTIES hp = { D3D12_HEAP_TYPE_READBACK, D3D12_CPU_PAGE_PROPERTY_UNKNOWN, D3D12_MEMORY_POOL_UNKNOWN, 1, 1 };
        D3D12_RESOURCE_DESC d = buffer_desc((UINT64)cur_row * cur_h, D3D12_RESOURCE_FLAG_NONE);
        CHECK(ID3D12Device_CreateCommittedResource(dev, &hp, D3D12_HEAP_FLAG_NONE, &d, D3D12_RESOURCE_STATE_COPY_DEST, NULL, &IID_ID3D12Resource, (void **)&rb), "readback buffer");
        WaitForSingleObjectEx(frame_wait, 1000, TRUE);
        frame(rb);
        uint8_t *p; D3D12_RANGE all = { 0, (SIZE_T)cur_row * cur_h };
        CHECK(ID3D12Resource_Map(rb, 0, &all, (void **)&p), "readback Map");
        for (uint32_t y = 0; y < view_h; y++)
            if (memcmp(p + (size_t)y * cur_row, view + XWD_FB_OFFSET + (size_t)(view_y + y) * cur_row + view_x * 4, (size_t)view_w * 4)) { if (!bad++) fprintf(stderr, "xnuwin-display: row %u differs\n", y); }
        ID3D12Resource_Unmap(rb, 0, NULL);
        fprintf(stderr, "xnuwin-display: verify %ux%u of %ux%u %s: %s\n", view_w, view_h, cur_w, cur_h, zero_copy ? "zero-copy" : "cpu-copy",
                bad ? "FAILED" : "back buffer matches VRAM");
    }
    hdr->display_pid = 0;
    return bad ? 2 : 0;
}
