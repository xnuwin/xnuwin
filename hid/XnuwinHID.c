// XnuwinHID.plugin: the keyboard and pointer of xnuwin's display window, as a HID event service plugin.
//
// macOS's HID event system (IOKit's, run by WindowServer) matches IOKit services with HIDServiceSupport and loads
// the plugin their IOCFPlugInTypes name for kIOHIDServicePlugInTypeID, as it does IOHIDFamily's IOHIDNXEventRouter
// for IOHIDSystem. xnuwin-server publishes XnuwinHIDDevice (server/iokit.c) naming this bundle. The plugin opens the
// service, maps its memory (the display section's header, common/display.h), and turns each entry of the input ring
// xnuwin-display fills into an IOHIDEvent: keys (PC scancodes to HID usages), the pointer (absolute, as a tablet's),
// buttons and the wheel. As IOHIDNXEventRouter does with its queue, it sets a notification port on the connection:
// xnuwin-server sends it a message each time the display signals new input, and a Mach-receive dispatch source on
// the event system's queue reads the ring then. (Not a timer: xnuwin's libdispatch timers do not fire yet.)
//
// No SDK: macOS types are declared here, and IOKit, CoreFoundation and libdispatch are reached with dlsym.
#include "../common/display.h"

typedef unsigned long size_t;
typedef int boolean_t;
typedef int kern_return_t, IOReturn, HRESULT;
typedef unsigned int mach_port_t, io_service_t, io_connect_t, IOOptionBits, UInt32;
typedef int SInt32;
typedef unsigned short UInt16;
typedef const void *CFTypeRef, *CFStringRef, *CFDictionaryRef, *CFAllocatorRef, *CFUUIDRef;
typedef void *CFMutableDictionaryRef, *IOHIDEventRef, *dispatch_queue_t, *dispatch_source_t;
typedef struct { uint8_t b[16]; } CFUUIDBytes;
typedef CFUUIDBytes REFIID;

typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, "XnuwinHID: " __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
void *malloc(size_t);
void free(void *);
uint64_t mach_absolute_time(void);

#define S_OK 0
#define E_NOINTERFACE ((HRESULT)0x80000004)
#define kIOReturnSuccess 0
#define kIOReturnUnsupported ((IOReturn)0xe00002c7)
#define kIOMapAnywhere 1
#define kIOHIDEventOptionIsAbsolute 1

// ---- the functions this plugin calls --------------------------------------------------------------------------
static struct {
    // CoreFoundation
    CFTypeRef (*CFRetain)(CFTypeRef);
    void (*CFRelease)(CFTypeRef);
    unsigned char (*CFEqual)(CFTypeRef, CFTypeRef);
    CFUUIDRef (*CFUUIDCreateFromUUIDBytes)(CFAllocatorRef, CFUUIDBytes);
    CFUUIDRef (*CFUUIDGetConstantUUIDWithBytes)(CFAllocatorRef, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t,
                                                 uint8_t, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t, uint8_t);
    CFMutableDictionaryRef (*CFDictionaryCreateMutableCopy)(CFAllocatorRef, long, CFDictionaryRef);
    CFMutableDictionaryRef (*CFDictionaryCreateMutable)(CFAllocatorRef, long, const void *, const void *);
    const void *(*CFDictionaryGetValue)(CFDictionaryRef, const void *);
    void (*CFDictionarySetValue)(CFMutableDictionaryRef, const void *, const void *);
    const void *kCFTypeDictionaryKeyCallBacks, *kCFTypeDictionaryValueCallBacks;
    // IOKit
    kern_return_t (*IOServiceOpen)(io_service_t, mach_port_t, UInt32, io_connect_t *);
    kern_return_t (*IOConnectMapMemory64)(io_connect_t, UInt32, mach_port_t, uint64_t *, uint64_t *, IOOptionBits);
    kern_return_t (*IOObjectRetain)(mach_port_t);
    kern_return_t (*IOObjectRelease)(mach_port_t);
    kern_return_t (*IORegistryEntryCreateCFProperties)(io_service_t, CFMutableDictionaryRef *, CFAllocatorRef, IOOptionBits);
    IOHIDEventRef (*IOHIDEventCreateKeyboardEvent)(CFAllocatorRef, uint64_t, uint32_t, uint32_t, boolean_t, IOOptionBits);
    IOHIDEventRef (*IOHIDEventCreateRelativePointerEvent)(CFAllocatorRef, uint64_t, double, double, double, uint32_t,
                                                          uint32_t, IOOptionBits);
    IOHIDEventRef (*IOHIDEventCreateScrollEvent)(CFAllocatorRef, uint64_t, double, double, double, IOOptionBits);
    kern_return_t (*IOConnectSetNotificationPort)(io_connect_t, UInt32, mach_port_t, uintptr_t);
    // libSystem
    mach_port_t *mach_task_self_;
    kern_return_t (*mach_port_allocate)(mach_port_t, UInt32, mach_port_t *);
    kern_return_t (*mach_port_insert_right)(mach_port_t, mach_port_t, mach_port_t, UInt32);
    kern_return_t (*mach_msg)(void *, int, UInt32, UInt32, mach_port_t, UInt32, mach_port_t);
    const void *dispatch_source_type_mach_recv;
    dispatch_source_t (*dispatch_source_create)(const void *, uintptr_t, uintptr_t, dispatch_queue_t);
    void (*dispatch_source_set_event_handler_f)(dispatch_source_t, void (*)(void *));
    void (*dispatch_set_context)(void *, void *);
    void (*dispatch_resume)(void *);
    void (*dispatch_source_cancel)(dispatch_source_t);
    void (*dispatch_release)(void *);
} f;
static int f_ok;

static int load(void) {
    if (f_ok) return f_ok > 0;
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    void *io = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", 1);
    void *sys = dlopen("/usr/lib/libSystem.B.dylib", 1);
    f_ok = -1;
    if (!cf || !io || !sys) { say("dlopen failed\n"); return 0; }
#define L(h, n) if (!(*(void **)&f.n = dlsym(h, #n))) { say("no %s\n", #n); return 0; }
    L(cf, CFRetain) L(cf, CFRelease) L(cf, CFEqual) L(cf, CFUUIDCreateFromUUIDBytes) L(cf, CFUUIDGetConstantUUIDWithBytes)
    L(cf, CFDictionaryCreateMutableCopy) L(cf, CFDictionaryCreateMutable) L(cf, CFDictionaryGetValue) L(cf, CFDictionarySetValue)
    L(cf, kCFTypeDictionaryKeyCallBacks) L(cf, kCFTypeDictionaryValueCallBacks)
    L(io, IOServiceOpen) L(io, IOConnectMapMemory64) L(io, IOObjectRetain) L(io, IOObjectRelease)
    L(io, IORegistryEntryCreateCFProperties)
    L(io, IOHIDEventCreateKeyboardEvent) L(io, IOHIDEventCreateRelativePointerEvent) L(io, IOHIDEventCreateScrollEvent)
    L(io, IOConnectSetNotificationPort)
    L(sys, mach_task_self_) L(sys, mach_port_allocate) L(sys, mach_port_insert_right) L(sys, mach_msg)
    L(sys, dispatch_source_create) L(sys, dispatch_source_set_event_handler_f) L(sys, dispatch_set_context)
    L(sys, dispatch_resume) L(sys, dispatch_source_cancel) L(sys, dispatch_release)
#undef L
    if (!(f.dispatch_source_type_mach_recv = dlsym(sys, "_dispatch_source_type_mach_recv"))) { say("no mach-receive source type\n"); return 0; }
    f_ok = 1;
    return 1;
}

#define UUID(a, b, c, d, e, g, h, i, j, k, l, m, n, o, p, q) f.CFUUIDGetConstantUUIDWithBytes(0, a, b, c, d, e, g, h, i, j, k, l, m, n, o, p, q)
// kIOHIDServicePlugInTypeID, IUnknownUUID, kIOCFPlugInInterfaceID, kIOHIDServiceInterface2ID, kIOHIDServiceInterfaceID
#define PLUGIN_TYPE UUID(0x05,0x16,0xB5,0x63,0xB1,0x5B,0x11,0xDA,0x96,0xEB,0x00,0x14,0x51,0x97,0x58,0xEF)
#define IUNKNOWN    UUID(0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46)
#define CFPLUGIN    UUID(0xC2,0x44,0xE8,0x58,0x10,0x9C,0x11,0xD4,0x91,0xD4,0x00,0x50,0xE4,0xC6,0x42,0x6F)
#define SERVICE2    UUID(0x6F,0xE2,0x2A,0xBF,0x68,0xB9,0x11,0xDB,0xA7,0x1F,0x00,0x16,0xCB,0xC1,0x10,0xF7)
#define SERVICE1    UUID(0xD1,0x2C,0x83,0x3F,0xB1,0x5B,0x11,0xDA,0x90,0x2D,0x00,0x14,0x51,0x97,0x58,0xEF)

// ---- the object: an IOCFPlugInInterface and an IOHIDServiceInterface2, as IOHIDNXEventRouter is ------------------
typedef void (*event_cb)(void *target, void *refcon, void *sender, IOHIDEventRef event, IOOptionBits options);
struct obj;
typedef struct {
    void *reserved;
    HRESULT (*QueryInterface)(void *, REFIID, void **);
    UInt32 (*AddRef)(void *);
    UInt32 (*Release)(void *);
    UInt16 version, revision;
    IOReturn (*Probe)(void *, CFDictionaryRef, io_service_t, SInt32 *);
    IOReturn (*Start)(void *, CFDictionaryRef, io_service_t);
    IOReturn (*Stop)(void *);
} plugin_vt;
typedef struct {
    void *reserved;
    HRESULT (*QueryInterface)(void *, REFIID, void **);
    UInt32 (*AddRef)(void *);
    UInt32 (*Release)(void *);
    boolean_t (*Open)(void *, IOOptionBits);
    void (*Close)(void *, IOOptionBits);
    CFTypeRef (*CopyProperty)(void *, CFStringRef);
    boolean_t (*SetProperty)(void *, CFStringRef, CFTypeRef);
    void (*SetEventCallback)(void *, event_cb, void *, void *);
    void (*ScheduleWithDispatchQueue)(void *, dispatch_queue_t);
    void (*UnscheduleFromDispatchQueue)(void *, dispatch_queue_t);
    IOHIDEventRef (*CopyEvent)(void *, uint32_t, IOHIDEventRef, IOOptionBits);
    IOReturn (*SetOutputEvent)(void *, IOHIDEventRef);
} service_vt;
typedef struct { const void *vt; struct obj *o; } iface;
typedef struct obj {
    iface plugin, service;               // what QueryInterface hands out (a pointer to a vtable pointer)
    UInt32 refs;
    io_service_t svc;
    CFMutableDictionaryRef props;
    event_cb cb; void *target, *refcon;
    dispatch_source_t source;            // the notification port's, on the event system's queue
    io_connect_t conn;
    mach_port_t port;                    // the notification port: a message when there is new input
    xwd_header *ring;                    // the display header, once mapped
    uint32_t buttons;                    // the pointer's buttons now
    int32_t x, y;                        // its position (framebuffer pixels)
    uint8_t down[512];                   // keys held, by scancode index (Windows repeats key-downs)
} obj;
static obj *O(void *self) { return ((iface *)self)->o; }

static HRESULT query(void *self, REFIID iid, void **ppv) {
    obj *o = O(self);
    CFUUIDRef u = f.CFUUIDCreateFromUUIDBytes(0, iid);
    *ppv = 0;
    if (f.CFEqual(u, IUNKNOWN) || f.CFEqual(u, CFPLUGIN)) *ppv = &o->plugin;
    else if (f.CFEqual(u, SERVICE2) || f.CFEqual(u, SERVICE1)) *ppv = &o->service;
    f.CFRelease(u);
    if (!*ppv) return E_NOINTERFACE;
    o->refs++;
    return S_OK;
}
static UInt32 addref(void *self) { return ++O(self)->refs; }
static UInt32 release(void *self) {
    obj *o = O(self);
    if (--o->refs) return o->refs;
    if (o->props) f.CFRelease(o->props);
    if (o->svc) f.IOObjectRelease(o->svc);
    free(o);
    return 0;
}

// IOCFPlugInInterface
static IOReturn probe(void *self, CFDictionaryRef props, io_service_t svc, SInt32 *order) {
    (void)self; (void)props; (void)svc; (void)order;
    return kIOReturnSuccess;
}
static IOReturn start(void *self, CFDictionaryRef props, io_service_t svc) {
    obj *o = O(self);
    o->svc = svc; f.IOObjectRetain(svc);
    if (props) o->props = f.CFDictionaryCreateMutableCopy(0, 0, props);
    else f.IORegistryEntryCreateCFProperties(svc, &o->props, 0, 0);
    if (!o->props) o->props = f.CFDictionaryCreateMutable(0, 0, f.kCFTypeDictionaryKeyCallBacks, f.kCFTypeDictionaryValueCallBacks);
    say("started for service 0x%x\n", svc);
    return kIOReturnSuccess;
}
static IOReturn stop(void *self) { (void)self; return kIOReturnSuccess; }

// IOHIDServiceInterface2
static boolean_t open_(void *self, IOOptionBits opt) { (void)self; (void)opt; return 1; }
static void close_(void *self, IOOptionBits opt) { (void)self; (void)opt; }
static CFTypeRef copy_property(void *self, CFStringRef key) {
    CFTypeRef v = f.CFDictionaryGetValue(O(self)->props, key);
    return v ? f.CFRetain(v) : 0;
}
static boolean_t set_property(void *self, CFStringRef key, CFTypeRef v) {
    f.CFDictionarySetValue(O(self)->props, key, v);
    return 1;
}
static void set_event_callback(void *self, event_cb cb, void *target, void *refcon) {
    obj *o = O(self);
    o->cb = cb; o->target = target; o->refcon = refcon;
}
static IOHIDEventRef copy_event(void *self, uint32_t type, IOHIDEventRef matching, IOOptionBits opt) {
    (void)self; (void)type; (void)matching; (void)opt;
    return 0;
}
static IOReturn set_output_event(void *self, IOHIDEventRef e) { (void)self; (void)e; return kIOReturnUnsupported; }

// ---- from the ring to IOHIDEvents --------------------------------------------------------------------------------
// PC scancode set 1 (Windows' lParam bits 16-23; extended keys 0xE0xx) to HID keyboard usages (page 7)
static const uint8_t sc_usage[0x59] = {
    0, 0x29, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2D, 0x2E, 0x2A, 0x2B,   // 00 Esc 1-0 - = Bksp Tab
    0x14, 0x1A, 0x08, 0x15, 0x17, 0x1C, 0x18, 0x0C, 0x12, 0x13, 0x2F, 0x30, 0x28, 0xE0, 0x04, 0x16, // 10 QWERTYUIOP [ ] Enter LCtrl A S
    0x07, 0x09, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x33, 0x34, 0x35, 0xE1, 0x31, 0x1D, 0x1B, 0x06, 0x19, // 20 DFGHJKL ; ' ` LShift \ ZXCV
    0x05, 0x11, 0x10, 0x36, 0x37, 0x38, 0xE5, 0x55, 0xE2, 0x2C, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, // 30 BNM , . / RShift KP* LAlt Space Caps F1-F5
    0x3F, 0x40, 0x41, 0x42, 0x43, 0x53, 0x47, 0x5F, 0x60, 0x61, 0x56, 0x5C, 0x5D, 0x5E, 0x57, 0x59, // 40 F6-F10 NumLock ScrLk KP7 8 9 - 4 5 6 + 1
    0x5A, 0x5B, 0x62, 0x63, 0, 0, 0x64, 0x44, 0x45,                                                   // 50 KP2 3 0 . - - ISO\ F11 F12
};
static uint32_t usage_of(uint32_t sc) {
    if (!(sc & 0xE000)) return sc < sizeof sc_usage ? sc_usage[sc] : 0;
    switch (sc & 0xFF) {
    case 0x1C: return 0x58;  case 0x1D: return 0xE4;  case 0x35: return 0x54;  case 0x37: return 0x46;   // KPEnter RCtrl KP/ PrtSc
    case 0x38: return 0xE6;  case 0x47: return 0x4A;  case 0x48: return 0x52;  case 0x49: return 0x4B;   // RAlt Home Up PgUp
    case 0x4B: return 0x50;  case 0x4D: return 0x4F;  case 0x4F: return 0x4D;  case 0x50: return 0x51;   // Left Right End Down
    case 0x51: return 0x4E;  case 0x52: return 0x49;  case 0x53: return 0x4C;                            // PgDn Insert Delete
    case 0x5B: return 0xE3;  case 0x5C: return 0xE7;  case 0x5D: return 0x65;                            // LWin RWin Menu: Command, Menu
    }
    return 0;
}
static int key_index(uint32_t sc) { return (sc & 0xFF) | (sc & 0xE000 ? 256 : 0); }

static void dispatch(obj *o, IOHIDEventRef e) {
    if (!e) return;
    if (o->cb) o->cb(o->target, o->refcon, &o->service, e, 0);
    f.CFRelease(e);
}
static void pointer(obj *o, uint64_t ts, uint32_t old) {
    double w = o->ring->width > 1 ? o->ring->width - 1 : 1, h = o->ring->height > 1 ? o->ring->height - 1 : 1;
    dispatch(o, f.IOHIDEventCreateRelativePointerEvent(0, ts, o->x / w, o->y / h, 0, o->buttons, old, kIOHIDEventOptionIsAbsolute));
}
static void key(obj *o, uint64_t ts, uint32_t sc, int down) {
    uint32_t u = usage_of(sc);
    int k = key_index(sc);
    if (!u || (down && o->down[k]) || (!down && !o->down[k])) return;   // unknown, a repeat, or never pressed here
    o->down[k] = (uint8_t)down;
    dispatch(o, f.IOHIDEventCreateKeyboardEvent(0, ts, 7, u, down, 0));
}
static void release_all(obj *o, uint64_t ts) {       // focus lost: what is held here is let go
    for (int k = 0; k < 512; k++) if (o->down[k]) key(o, ts, (k & 0xFF) | (k & 256 ? 0xE000 : 0), 0);
    if (o->buttons) { uint32_t old = o->buttons; o->buttons = 0; pointer(o, ts, old); }
}

// the connection, the ring and the notification port (MACH_PORT_RIGHT_RECEIVE 1, MACH_MSG_TYPE_MAKE_SEND 20)
static int connect_ring(obj *o) {
    kern_return_t kr;
    if ((kr = f.IOServiceOpen(o->svc, *f.mach_task_self_, 0, &o->conn))) { say("cannot open the service 0x%x: 0x%x\n", o->svc, kr); return 0; }
    uint64_t addr = 0, size = 0;
    if ((kr = f.IOConnectMapMemory64(o->conn, 0, *f.mach_task_self_, &addr, &size, kIOMapAnywhere)) || !addr) {
        say("cannot map the input ring: 0x%x\n", kr);
        return 0;
    }
    xwd_header *h = (xwd_header *)(uintptr_t)addr;
    if (h->magic != XWD_MAGIC) { say("the ring's header is not the display's (0x%x)\n", h->magic); return 0; }
    if ((kr = f.mach_port_allocate(*f.mach_task_self_, 1, &o->port)) ||
        (kr = f.mach_port_insert_right(*f.mach_task_self_, o->port, o->port, 20)) ||
        (kr = f.IOConnectSetNotificationPort(o->conn, 0, o->port, 0))) {
        say("cannot set the notification port: 0x%x\n", kr);
        return 0;
    }
    o->ring = h;
    h->ev_tail = h->ev_head;                         // what came before anyone listened is dropped
    say("reading the display's input (%ux%u)\n", h->width, h->height);
    return 1;
}

static void read_ring(void *ctx) {
    obj *o = ctx;
    struct { uint32_t bits, size, remote, local, voucher; int32_t id; uint8_t trailer[64]; } msg;
    while (!f.mach_msg(&msg, 0x102, 0, sizeof msg, o->port, 0, 0)) {}   // MACH_RCV_MSG | MACH_RCV_TIMEOUT: the wake-ups
    xwd_header *h = o->ring;
    uint32_t tail = h->ev_tail;
    while (tail != h->ev_head) {
        xwd_event e = h->ev[tail % XWD_EVQ];
        __sync_synchronize();
        h->ev_tail = ++tail;
        uint64_t ts = mach_absolute_time();
        switch (e.type) {
        case XWD_EV_MOVE:
            if (e.x == o->x && e.y == o->y) break;
            o->x = e.x; o->y = e.y;
            pointer(o, ts, o->buttons);
            break;
        case XWD_EV_BUTTON: {
            uint32_t old = o->buttons, bit = e.code == 0 ? 1 : e.code == 1 ? 2 : 4;
            o->buttons = e.down ? old | bit : old & ~bit;
            o->x = e.x; o->y = e.y;
            if (o->buttons != old) pointer(o, ts, old);
            break;
        }
        case XWD_EV_SCROLL:                          // wheel notches of 120; positive: away from the user, or right
            dispatch(o, f.IOHIDEventCreateScrollEvent(0, ts, -e.dx / 120.0, e.dy / 120.0, 0, 0));
            break;
        case XWD_EV_KEY: key(o, ts, e.code, e.down != 0); break;
        case XWD_EV_FOCUS: if (!e.down) release_all(o, ts); break;
        }
    }
}

static void schedule(void *self, dispatch_queue_t q) {
    obj *o = O(self);
    if (o->source || (!o->ring && !connect_ring(o))) return;
    o->source = f.dispatch_source_create(f.dispatch_source_type_mach_recv, o->port, 0, q);
    if (!o->source) { say("cannot make the port's dispatch source\n"); return; }
    f.dispatch_set_context(o->source, o);
    f.dispatch_source_set_event_handler_f(o->source, read_ring);
    f.dispatch_resume(o->source);
}
static void unschedule(void *self, dispatch_queue_t q) {
    obj *o = O(self);
    (void)q;
    if (!o->source) return;
    f.dispatch_source_cancel(o->source);
    f.dispatch_release(o->source);
    o->source = 0;
}

static const plugin_vt plugin_vtable = { 0, query, addref, release, 1, 0, probe, start, stop };
static const service_vt service_vtable = { 0, query, addref, release, open_, close_, copy_property, set_property,
                                           set_event_callback, schedule, unschedule, copy_event, set_output_event };

// The factory Info.plist names (CFPlugInFactories)
void *XnuwinHIDFactory(CFAllocatorRef alloc, CFUUIDRef type) {
    (void)alloc;
    if (!load() || !f.CFEqual(type, PLUGIN_TYPE)) return 0;
    obj *o = malloc(sizeof *o);
    if (!o) return 0;
    for (size_t i = 0; i < sizeof *o; i++) ((volatile uint8_t *)o)[i] = 0;
    o->plugin.vt = &plugin_vtable; o->plugin.o = o;
    o->service.vt = &service_vtable; o->service.o = o;
    o->refs = 1;
    return &o->plugin;
}
