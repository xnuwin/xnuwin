// The VRAM section that xnuwin-server shares with xnuwin-display (and maps into WindowServer as the
// framebuffer's memory). One pagefile-backed section:
//   offset 0:              this header (the first 64 KB)
//   offset XWD_FB_OFFSET:  the pixels, `row_bytes` apart, B8G8R8A8 (macOS's 32-bit ARGB, little-endian)
// xnuwin-display opens the whole section as a D3D12 heap (OpenExistingHeapFromFileMapping) and has the GPU copy
// the pixels to the screen each vblank, so the CPU never copies them. D3D12 needs the rows 256-byte aligned and
// resources at 64 KB offsets; xwd_row_bytes gives the row size the framebuffer reports to macOS.
#pragma once
#include <stdint.h>

#define XWD_MAGIC      0x31445758u       // "XWD1"
#define XWD_VERSION    1
#define XWD_FB_OFFSET  0x10000u          // 64 KB: D3D12_DEFAULT_RESOURCE_PLACEMENT_ALIGNMENT
#define XWD_ROW_ALIGN  256u              // D3D12_TEXTURE_DATA_PITCH_ALIGNMENT

enum { XWD_FMT_BGRA8 = 0 };

// Input from the display window, for xnuwin-server to turn into IOHIDSystem events: a ring the display writes
// (ev_head) and the server reads (ev_tail); the display sets the event handle it was given (--event) after each.
#define XWD_EVQ 256
enum { XWD_EV_MOVE = 1, XWD_EV_BUTTON, XWD_EV_KEY, XWD_EV_SCROLL, XWD_EV_FOCUS };
typedef struct {
    uint32_t type;
    uint32_t code;                       // button: 0 left, 1 right, 2 middle; key: the PC scancode (0xE000 | code: extended)
    int32_t x, y;                        // the pointer, in framebuffer pixels
    int32_t dx, dy;                      // scroll: wheel units * 120 (WHEEL_DELTA)
    uint32_t down;                       // button/key pressed; focus gained
    uint32_t pad;
    int64_t qpc;                         // QueryPerformanceCounter
} xwd_event;

typedef struct {
    uint32_t magic, version;
    uint64_t section_size;               // the whole section
    // the mode: written by the producer (xnuwin-server), then mode_gen bumped
    uint32_t width, height, row_bytes, format;
    volatile int64_t mode_gen;           // changes when the mode does (the display recreates its buffers)
    // written by the display
    volatile int64_t vblank;             // presents so far
    volatile int64_t vblank_qpc;         // QueryPerformanceCounter at the last one
    volatile int64_t display_pid;        // the display process, while it runs
    // written by the producer: frames drawn (the test pattern counts them; informational)
    volatile int64_t writes;
    volatile uint32_t ev_head, ev_tail;  // the input ring (free-running counters; slot = counter % XWD_EVQ)
    xwd_event ev[XWD_EVQ];
    // the screen follows the window's size: `follow` (the producer's: it can), and the size the window has now (the display's)
    volatile uint32_t follow, want_w, want_h;
} xwd_header;
_Static_assert(sizeof(xwd_header) <= XWD_FB_OFFSET, "the header fits before the pixels");

static inline uint32_t xwd_row_bytes(uint32_t width) { return (width * 4 + XWD_ROW_ALIGN - 1) & ~(XWD_ROW_ALIGN - 1); }
static inline uint64_t xwd_section_size(uint32_t max_w, uint32_t max_h) {
    uint64_t s = XWD_FB_OFFSET + (uint64_t)xwd_row_bytes(max_w) * max_h;
    return (s + 0xFFFF) & ~(uint64_t)0xFFFF;
}
