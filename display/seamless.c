// xnuwin-display's seamless mode: each macOS window as a window of its own on the Windows desktop, instead of the
// whole screen in one window. WindowServer still composites everything into the framebuffer; xnuwin-winlist
// (display/winlist.c, a macOS program) writes WindowServer's list of on-screen windows to a file, and here each
// one gets a borderless Windows window at the same place, showing that rectangle of the framebuffer. macOS has
// already drawn overlapping windows over each other, so mirroring the stacking order is enough.
// Mouse and keys go into the same input ring as the full-screen window's, at framebuffer coordinates (the
// framebuffer's top left is the primary monitor's). The desktop picture, Finder's desktop icons and anything
// else below layer 0 is left out, so the Windows desktop shows through; so is the cursor's layer (macOS draws
// its cursor into the framebuffer too, so over a macOS window that is the one that shows, and Windows' is hidden).
// An app's windows carry its icon (xnuwin-winlist writes it, xnuwin-icons/<pid>.ico next to the list) and an
// AppUserModelID of their own, so the taskbar shows each app as itself, not as xnuwin-display.
#define _WIN32_WINNT 0x0A00                 // GetDpiForWindow
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <propsys.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../common/display.h"
#include "seamless.h"

#define MAXW 64
typedef struct { int id, layer, x, y, w, h, pid; char owner[128]; } mwin;
typedef struct { int id; HWND hw; int layer, x, y, w, h, rounded, pid, iconed; } proxy;
typedef struct { int pid; char owner[128]; HICON big, small; } appicon;

static WCHAR list_path[MAX_PATH];
static FILETIME list_time;
static xwd_header *hdr;
static uint8_t *view;
static seamless_push_fn push;
static proxy px[MAXW];
static int npx;
static ATOM cls;
static WCHAR icon_dir[MAX_PATH];
static appicon icons[MAXW];
static int nicons;

// the app's icon, as xnuwin-winlist wrote it (none yet: NULLs, and asked again with the next list)
static appicon *icon_of(int pid, const char *owner, HWND h) {
    appicon *a = NULL;
    for (int i = 0; i < nicons; i++) if (icons[i].pid == pid) a = &icons[i];
    if (a && strcmp(a->owner, owner)) {                // the pid is another program's now
        if (a->big) DestroyIcon(a->big);
        if (a->small) DestroyIcon(a->small);
        a->big = a->small = NULL;
    }
    if (!a) {
        if (nicons == MAXW) { if (icons[0].big) DestroyIcon(icons[0].big); if (icons[0].small) DestroyIcon(icons[0].small); icons[0] = icons[--nicons]; }
        a = &icons[nicons++];
        a->big = a->small = NULL;
    }
    a->pid = pid;
    snprintf(a->owner, sizeof a->owner, "%s", owner);
    if (!a->big) {
        WCHAR f[MAX_PATH];
        _snwprintf(f, MAX_PATH, L"%ls/%d.ico", icon_dir, pid);
        f[MAX_PATH - 1] = 0;
        UINT dpi = GetDpiForWindow(h);
        int big = GetSystemMetricsForDpi(SM_CXICON, dpi), small = GetSystemMetricsForDpi(SM_CXSMICON, dpi);
        a->big = (HICON)LoadImageW(NULL, f, IMAGE_ICON, big, big, LR_LOADFROMFILE);
        a->small = a->big ? (HICON)LoadImageW(NULL, f, IMAGE_ICON, small, small, LR_LOADFROMFILE) : NULL;
    }
    return a;
}

// the taskbar's identity for an app's windows: "xnuwin.<owner name>", so its windows group as that app, apart from
// other apps' (all are xnuwin-display's windows) and with its icon. Its name ("Safari - 1 running window", not
// "xnuwin-display.exe") is the relaunch display name, which Windows takes only with a relaunch command; a pinned
// button can't start a macOS app yet, so pinning is turned off and the command is only this program.
static void set_app_id(HWND h, const char *owner) {
    static HRESULT (WINAPI *get_store)(HWND, REFIID, void **);
    if (!get_store) {
        HMODULE sh = LoadLibraryW(L"shell32.dll");
        get_store = sh ? (void *)GetProcAddress(sh, "SHGetPropertyStoreForWindow") : NULL;
        if (!get_store) return;
    }
    static const GUID iid_store = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
    static const PROPERTYKEY key_id = { { 0x9F4C2855, 0x9F79, 0x4B39, { 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3 } }, 5 };
    WCHAR id[128] = L"xnuwin.";
    int n = 7;
    for (const char *c = owner; *c && n < 127; c++)   // letters and digits (an AppUserModelID has no spaces)
        if ((*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9')) id[n++] = (WCHAR)*c;
    id[n] = 0;
    static const PROPERTYKEY key_cmd  = { { 0x9F4C2855, 0x9F79, 0x4B39, { 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3 } }, 2 };
    static const PROPERTYKEY key_name = { { 0x9F4C2855, 0x9F79, 0x4B39, { 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3 } }, 4 };
    static const PROPERTYKEY key_nopin = { { 0x9F4C2855, 0x9F79, 0x4B39, { 0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3 } }, 9 };
    WCHAR name[128], cmd[MAX_PATH + 2];
    if (!MultiByteToWideChar(CP_UTF8, 0, owner, -1, name, 128)) name[0] = 0;
    cmd[0] = L'"';
    DWORD k = GetModuleFileNameW(NULL, cmd + 1, MAX_PATH);
    cmd[k + 1] = L'"'; cmd[k + 2] = 0;
    IPropertyStore *ps = NULL;
    if (FAILED(get_store(h, &iid_store, (void **)&ps)) || !ps) return;
    PROPVARIANT v;
    memset(&v, 0, sizeof v);
    if (name[0]) {
        v.vt = VT_LPWSTR; v.pwszVal = cmd;   IPropertyStore_SetValue(ps, &key_cmd, &v);
        v.vt = VT_LPWSTR; v.pwszVal = name;  IPropertyStore_SetValue(ps, &key_name, &v);
        memset(&v, 0, sizeof v);
        v.vt = VT_BOOL; v.boolVal = VARIANT_TRUE; IPropertyStore_SetValue(ps, &key_nopin, &v);
        memset(&v, 0, sizeof v);
    }
    v.vt = VT_LPWSTR; v.pwszVal = id;
    IPropertyStore_SetValue(ps, &key_id, &v);
    IPropertyStore_Commit(ps);
    IPropertyStore_Release(ps);
}

static HWND proxy_window(int id) {
    for (int i = 0; i < npx; i++) if (px[i].id == id) return px[i].hw;
    return NULL;
}
static proxy *proxy_of(HWND h) {
    for (int i = 0; i < npx; i++) if (px[i].hw == h) return &px[i];
    return NULL;
}

// a point on the Windows desktop -> framebuffer pixels (clamped)
static void to_fb(POINT p, int32_t *x, int32_t *y) {
    *x = p.x; *y = p.y;
    if (*x < 0) *x = 0;
    if (*y < 0) *y = 0;
    if (hdr->width && *x >= (int32_t)hdr->width) *x = (int32_t)hdr->width - 1;
    if (hdr->height && *y >= (int32_t)hdr->height) *y = (int32_t)hdr->height - 1;
}

static LRESULT CALLBACK proxy_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    int32_t x, y;
    POINT p;
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        proxy *q = proxy_of(h);
        uint32_t fw = hdr->width, fh = hdr->height, row = hdr->row_bytes;
        if (q && fw && fh && row) {
            int sx = q->x < 0 ? 0 : q->x, sy = q->y < 0 ? 0 : q->y;      // the part of the window on the framebuffer
            int w = q->w - (sx - q->x), hh = q->h - (sy - q->y);
            if (sx + w > (int)fw) w = (int)fw - sx;
            if (sy + hh > (int)fh) hh = (int)fh - sy;
            if (w > 0 && hh > 0) {
                BITMAPINFO bi = {0};
                bi.bmiHeader.biSize = sizeof bi.bmiHeader;
                bi.bmiHeader.biWidth = (LONG)(row / 4);
                bi.bmiHeader.biHeight = -hh;                     // top-down, starting at the window's first row
                bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
                const uint8_t *bits = view + XWD_FB_OFFSET + (size_t)sy * row;
                StretchDIBits(dc, sx - q->x, sy - q->y, w, hh, sx, 0, w, hh, bits, &bi, DIB_RGB_COLORS, SRCCOPY);
            }
        }
        EndPaint(h, &ps);
        return 0;
    }
    case WM_ERASEBKGND: return 1;
    case WM_MOUSEACTIVATE: return MA_ACTIVATE;
    // The cursor: macOS draws its own into the framebuffer (there is no hardware cursor), so over a macOS window the
    // Windows one is hidden. When the mouse leaves a window, macOS's cursor goes where the Windows one is now, which
    // is on the Windows desktop, outside every macOS window: no stale copy stays at the window's edge.
    case WM_SETCURSOR:
        if (LOWORD(lp) == HTCLIENT) { SetCursor(NULL); return TRUE; }
        break;
    case WM_MOUSEMOVE: {
        TRACKMOUSEEVENT t = { sizeof t, TME_LEAVE, h, 0 };
        TrackMouseEvent(&t);
        p.x = (short)LOWORD(lp); p.y = (short)HIWORD(lp); ClientToScreen(h, &p); to_fb(p, &x, &y);
        push(XWD_EV_MOVE, 0, x, y, 0, 0, 0);
        return 0;
    }
    case WM_MOUSELEAVE:
        if (GetCapture() != h && GetCursorPos(&p)) { to_fb(p, &x, &y); push(XWD_EV_MOVE, 0, x, y, 0, 0, 0); }
        return 0;
    case WM_LBUTTONDOWN: case WM_LBUTTONUP: case WM_RBUTTONDOWN: case WM_RBUTTONUP: case WM_MBUTTONDOWN: case WM_MBUTTONUP: {
        uint32_t b = (m == WM_LBUTTONDOWN || m == WM_LBUTTONUP) ? 0 : (m == WM_RBUTTONDOWN || m == WM_RBUTTONUP) ? 1 : 2;
        int down = m == WM_LBUTTONDOWN || m == WM_RBUTTONDOWN || m == WM_MBUTTONDOWN;
        if (down) SetCapture(h); else ReleaseCapture();        // a drag (a window's title bar) keeps going outside
        p.x = (short)LOWORD(lp); p.y = (short)HIWORD(lp); ClientToScreen(h, &p); to_fb(p, &x, &y);
        push(XWD_EV_MOVE, 0, x, y, 0, 0, 0);
        push(XWD_EV_BUTTON, b, x, y, 0, 0, (uint32_t)down);
        return 0;
    }
    case WM_MOUSEWHEEL: case WM_MOUSEHWHEEL: {
        int d = (short)HIWORD(wp);
        p.x = (short)LOWORD(lp); p.y = (short)HIWORD(lp); to_fb(p, &x, &y);   // screen coordinates already
        push(XWD_EV_SCROLL, 0, x, y, m == WM_MOUSEHWHEEL ? d : 0, m == WM_MOUSEWHEEL ? d : 0, 0);
        return 0;
    }
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP: {
        uint32_t sc = (uint32_t)(lp >> 16) & 0xFF;
        if (lp & (1 << 24)) sc |= 0xE000;
        push(XWD_EV_KEY, sc, 0, 0, 0, 0, m == WM_KEYDOWN || m == WM_SYSKEYDOWN);
        return 0;
    }
    case WM_SETFOCUS: case WM_KILLFOCUS: push(XWD_EV_FOCUS, 0, 0, 0, 0, 0, m == WM_SETFOCUS); break;
    case WM_CLOSE: return 0;                                   // macOS closes its windows, not Windows
    }
    return DefWindowProcW(h, m, wp, lp);
}

int seamless_init(const char *path, xwd_header *h, uint8_t *v, seamless_push_fn fn) {
    MultiByteToWideChar(CP_UTF8, 0, path, -1, list_path, MAX_PATH);
    hdr = h; view = v; push = fn;
    wcscpy(icon_dir, list_path);                        // xnuwin-icons, next to the list
    WCHAR *slash = wcsrchr(icon_dir, L'\\'), *fwd = wcsrchr(icon_dir, L'/');
    if (fwd > slash) slash = fwd;
    wcscpy(slash ? slash + 1 : icon_dir, L"xnuwin-icons");
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = proxy_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"xnuwin-seamless";
    wc.hCursor = NULL;                                         // macOS's cursor, drawn in the framebuffer, shows instead
    cls = RegisterClassW(&wc);
    fprintf(stderr, "xnuwin-display: seamless, windows from %s\n", path);
    return cls != 0;
}

// the list file, if it changed: the windows, front to back
static int read_list(mwin *out, int max, int *changed) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    *changed = 0;
    if (!GetFileAttributesExW(list_path, GetFileExInfoStandard, &a)) return -1;
    if (!CompareFileTime(&a.ftLastWriteTime, &list_time)) return 0;
    HANDLE f = CreateFileW(list_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return -1;
    static char buf[65536];
    DWORD got = 0;
    ReadFile(f, buf, sizeof buf - 1, &got, NULL);
    CloseHandle(f);
    buf[got] = 0;
    list_time = a.ftLastWriteTime;
    *changed = 1;
    int n = 0;
    for (char *line = buf; *line && n < max;) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        mwin *w = &out[n];
        int used = 0;
        if (sscanf(line, "%d %d %d %d %d %d %d %n", &w->id, &w->layer, &w->x, &w->y, &w->w, &w->h, &w->pid, &used) >= 7) {
            snprintf(w->owner, sizeof w->owner, "%s", line + used);
            if (w->layer >= 0 && w->layer < 2147483630) n++;  // not below 0 (the desktop picture and icons), nor the cursor (Windows draws its own)
        }
        if (!nl) break;
        line = nl + 1;
    }
    return n;
}

void seamless_tick(void) {
    static mwin list[MAXW];
    static int nlist = -1;
    int changed = 0;
    int n = read_list(list, MAXW, &changed);
    if (changed) {
        nlist = n;
        // windows that went away
        for (int i = 0; i < npx;) {
            int keep = 0;
            for (int j = 0; j < nlist; j++) if (list[j].id == px[i].id) keep = 1;
            if (keep) { i++; continue; }
            DestroyWindow(px[i].hw);
            px[i] = px[--npx];
        }
        // new ones, and where each is now; then the stacking order, front to back
        HWND after = HWND_TOP;
        for (int j = 0; j < nlist; j++) {
            mwin *w = &list[j];
            HWND h = proxy_window(w->id);
            int top = w->layer > 0;                            // the menu bar, the Dock, menus: over the apps
            if (!h && npx < MAXW) {
                WCHAR title[160];
                MultiByteToWideChar(CP_UTF8, 0, w->owner, -1, title, 160);
                h = CreateWindowExW((top ? WS_EX_TOOLWINDOW | WS_EX_TOPMOST : WS_EX_APPWINDOW), L"xnuwin-seamless", title,
                                    WS_POPUP, w->x, w->y, w->w, w->h, NULL, NULL, GetModuleHandleW(NULL), NULL);
                px[npx++] = (proxy){ w->id, h, w->layer, w->x, w->y, w->w, w->h, 0, w->pid, 0 };
                if (!top) set_app_id(h, w->owner);             // before it shows, so the taskbar groups it so
                ShowWindow(h, SW_SHOWNOACTIVATE);
            }
            if (!h) continue;
            proxy *q = proxy_of(h);
            if (!top && (q->w != w->w || q->h != w->h || !q->rounded)) {   // an app's window: macOS's rounded corners
                SetWindowRgn(h, CreateRoundRectRgn(0, 0, w->w + 1, w->h + 1, 20, 20), FALSE);   // (10 points)
                q->rounded = 1;
            }
            if (!top && !q->iconed) {                           // its app's icon, once xnuwin-winlist wrote it
                appicon *a = icon_of(w->pid, w->owner, h);
                if (a->big) {
                    SendMessageW(h, WM_SETICON, ICON_BIG, (LPARAM)a->big);
                    SendMessageW(h, WM_SETICON, ICON_SMALL, (LPARAM)(a->small ? a->small : a->big));
                    q->iconed = 1;
                }
            }
            q->x = w->x; q->y = w->y; q->w = w->w; q->h = w->h; q->layer = w->layer;
            SetWindowPos(h, top ? HWND_TOPMOST : after, w->x, w->y, w->w, w->h, SWP_NOACTIVATE);
            if (!top) after = h;
        }
    }
    for (int i = 0; i < npx; i++) { InvalidateRect(px[i].hw, NULL, FALSE); UpdateWindow(px[i].hw); }
}
