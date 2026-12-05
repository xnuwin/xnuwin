// macOS x86_64 test program: IOKit's HID event system, as WindowServer starts it (WSInitialize).
//   IOHIDEventSystemCreate, IOHIDEventSystemOpen with an event callback, then lists the services it found and prints
//   the events that arrive (hidsys [seconds] [inject]). With "inject" it writes a pointer move, a click, a key press
//   (with a repeated down, as Windows sends) and a wheel notch into XnuwinHIDDevice's input ring, as xnuwin-display
//   does, signals it (the user client's selector 0, as the display's event), and checks XnuwinHID.plugin turns them
//   into the right events. Exits 0 when all is as expected. Run it from the root (/Users/Shared): IOKit's HID code
//   needs a main bundle, which a program started from a Windows path has not.
#include "../common/display.h"
typedef unsigned long size_t;
typedef const void *CFTypeRef, *CFArrayRef, *CFAllocatorRef, *CFDictionaryRef;
typedef long CFIndex;
typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
void _exit(int) __attribute__((noreturn));
int atoi(const char *);
int strcmp(const char *, const char *);

static void *sym(void *h, const char *name) {
    void *p = dlsym(h, name);
    if (!p) { say("dlsym %s: %s\n", name, dlerror()); _exit(3); }
    return p;
}

static void *iokit;
static long n_events, n_pointer, n_keys, n_scroll, n_buttons, key_downs, key_ups;
static double last_x = -1, last_y = -1;
static long last_mask = -1;
enum { T_BUTTON = 2, T_KEYBOARD = 3, T_SCROLL = 6, T_POINTER = 17 };
#define FIELD(t, i) (((t) << 16) | (i))
static void callback(void *target, void *refcon, void *sender, void *event) {
    int (*type)(void *) = sym(iokit, "IOHIDEventGetType");
    long (*ival)(void *, unsigned) = sym(iokit, "IOHIDEventGetIntegerValue");
    double (*fval)(void *, unsigned) = sym(iokit, "IOHIDEventGetFloatValue");
    void *(*child)(void *, unsigned) = sym(iokit, "IOHIDEventGetEvent");
    (void)target; (void)refcon; (void)sender;
    int t = type(event);
    n_events++;
    switch (t) {
    case T_POINTER:
        n_pointer++;
        last_x = fval(event, FIELD(T_POINTER, 0)); last_y = fval(event, FIELD(T_POINTER, 1));
        last_mask = ival(event, FIELD(T_POINTER, 3));
        if (child(event, T_BUTTON)) n_buttons++;
        say("event: pointer %.3f %.3f buttons %ld%s\n", last_x, last_y, last_mask, child(event, T_BUTTON) ? " (with a button event)" : "");
        break;
    case T_KEYBOARD: {
        long page = ival(event, FIELD(T_KEYBOARD, 0)), usage = ival(event, FIELD(T_KEYBOARD, 1)), down = ival(event, FIELD(T_KEYBOARD, 2));
        n_keys++;
        if (down) key_downs++; else key_ups++;
        say("event: key page %ld usage 0x%lx %s\n", page, usage, down ? "down" : "up");
        break;
    }
    case T_SCROLL:
        n_scroll++;
        say("event: scroll %.2f %.2f\n", fval(event, FIELD(T_SCROLL, 0)), fval(event, FIELD(T_SCROLL, 1)));
        break;
    default: say("event: type %d\n", t);
    }
}

static xwd_header *ring;
static void push(uint32_t type, uint32_t code, int32_t x, int32_t y, int32_t dx, int32_t dy, uint32_t down) {
    xwd_event *e = &ring->ev[ring->ev_head % XWD_EVQ];
    e->type = type; e->code = code; e->x = x; e->y = y; e->dx = dx; e->dy = dy; e->down = down; e->pad = 0; e->qpc = 0;
    __sync_synchronize();
    ring->ev_head++;
}

int main(int argc, char **argv) {
    int secs = argc > 1 ? atoi(argv[1]) : 3, inject = argc > 2 && !strcmp(argv[2], "inject");
    unsigned (*sleep)(unsigned) = sym(dlopen("/usr/lib/libSystem.B.dylib", 1), "sleep");
    iokit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", 1);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    if (!iokit || !cf) { say("dlopen: %s\n", dlerror()); _exit(2); }
    void *(*create)(CFAllocatorRef) = sym(iokit, "IOHIDEventSystemCreate");
    int (*open)(void *, void *, void *, void *, void *) = sym(iokit, "IOHIDEventSystemOpen");
    CFArrayRef (*services)(void *, void *) = sym(iokit, "IOHIDEventSystemCopyServices");
    CFIndex (*count)(CFArrayRef) = sym(cf, "CFArrayGetCount");
    void *sys = create(0);
    say("IOHIDEventSystemCreate: %p\n", sys);
    if (!sys) _exit(1);
    int ok = open(sys, (void *)callback, 0, 0, 0);
    say("IOHIDEventSystemOpen: %d\n", ok);
    if (!ok) _exit(1);
    sleep(1);
    CFArrayRef a = services(sys, 0);
    long ns = a ? (long)count(a) : -1L;
    say("services: %ld\n", ns);
    if (inject) {
        CFDictionaryRef (*matching)(const char *) = sym(iokit, "IOServiceMatching");
        unsigned (*get)(unsigned, CFDictionaryRef) = sym(iokit, "IOServiceGetMatchingService");
        int (*sopen)(unsigned, unsigned, unsigned, unsigned *) = sym(iokit, "IOServiceOpen");
        int (*map)(unsigned, unsigned, unsigned, uint64_t *, uint64_t *, unsigned) = sym(iokit, "IOConnectMapMemory64");
        unsigned *task = sym(dlopen("/usr/lib/libSystem.B.dylib", 1), "mach_task_self_");
        unsigned svc = get(0, matching("XnuwinHIDDevice")), conn = 0;
        uint64_t addr = 0, size = 0;
        if (!svc || sopen(svc, *task, 0, &conn) || map(conn, 0, *task, &addr, &size, 1) || !addr) { say("cannot map the ring\n"); _exit(1); }
        ring = (xwd_header *)(uintptr_t)addr;
        say("ring mapped: %llu bytes, %ux%u\n", (unsigned long long)size, ring->width, ring->height);
        uint32_t w = ring->width, h = ring->height;
        push(XWD_EV_MOVE, 0, (int32_t)(w - 1) / 2, (int32_t)(h - 1) / 4, 0, 0, 0);
        push(XWD_EV_BUTTON, 0, (int32_t)(w - 1) / 2, (int32_t)(h - 1) / 4, 0, 0, 1);
        push(XWD_EV_BUTTON, 0, (int32_t)(w - 1) / 2, (int32_t)(h - 1) / 4, 0, 0, 0);
        push(XWD_EV_KEY, 0x1E, 0, 0, 0, 0, 1);           // A
        push(XWD_EV_KEY, 0x1E, 0, 0, 0, 0, 1);           // Windows' auto-repeat: dropped
        push(XWD_EV_KEY, 0x1E, 0, 0, 0, 0, 0);
        push(XWD_EV_KEY, 0xE048, 0, 0, 0, 0, 1);         // Up (extended)
        push(XWD_EV_KEY, 0xE048, 0, 0, 0, 0, 0);
        push(XWD_EV_SCROLL, 0, 0, 0, 0, 120, 0);
        // what the display does next (SetEvent): selector 0 of XnuwinHIDUserClient, so the plugin is told
        int (*call)(unsigned, unsigned, const uint64_t *, unsigned, uint64_t *, unsigned *) = sym(iokit, "IOConnectCallScalarMethod");
        int kr = call(conn, 0, 0, 0, 0, 0);
        if (kr) { say("cannot signal the ring: 0x%x\n", kr); _exit(1); }
    }
    for (int i = 1; i < secs; i++) sleep(1);
    say("events: %ld (pointer %ld, keys %ld, scroll %ld)\n", n_events, n_pointer, n_keys, n_scroll);
    if (!inject) _exit(ns >= 1 ? 0 : 1);
    int good = ns >= 1 && n_pointer == 3 && n_buttons == 2 && key_downs == 2 && key_ups == 2 && n_scroll == 1 &&
               last_x > 0.49 && last_x < 0.51 && last_y > 0.24 && last_y < 0.26 && last_mask == 0;
    say(good ? "ok: the ring's entries arrived as HID events\n" : "FAIL\n");
    _exit(good ? 0 : 1);
}
