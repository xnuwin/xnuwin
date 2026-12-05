// macOS x86_64 test program: IOSurface through Apple's IOSurface.framework (xnuwin-server's IOSurfaceRoot).
//   Creates a 64x32 BGRA surface, writes a pattern through its base address, looks it up by id and through a Mach
//   port (each a second view of the same memory) and checks the pattern is there; prints each step, exits 0 if all pass.
typedef unsigned long size_t;
typedef const void *CFTypeRef;
typedef const void *CFStringRef, *CFDictionaryRef, *CFNumberRef, *IOSurfaceRef;
typedef void *CFMutableDictionaryRef;
typedef long CFIndex;
typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
void _exit(int) __attribute__((noreturn));

static void *lib(const char *path) {
    void *h = dlopen(path, 1);
    if (!h) { say("dlopen %s: %s\n", path, dlerror()); _exit(2); }
    return h;
}
static void *sym(void *h, const char *name) {
    void *p = dlsym(h, name);
    if (!p) { say("dlsym %s: %s\n", name, dlerror()); _exit(3); }
    return p;
}
static int fails;
#define CHECK(c, ...) do { if (c) say("  ok   " __VA_ARGS__); else { say("  FAIL " __VA_ARGS__); fails++; } } while (0)

int main(void) {
    void *cf = lib("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
    void *ios = lib("/System/Library/Frameworks/IOSurface.framework/IOSurface");
    CFMutableDictionaryRef (*DictCreate)(void *, CFIndex, const void *, const void *) = sym(cf, "CFDictionaryCreateMutable");
    void (*DictSet)(CFMutableDictionaryRef, const void *, const void *) = sym(cf, "CFDictionarySetValue");
    CFNumberRef (*NumCreate)(void *, CFIndex, const void *) = sym(cf, "CFNumberCreate");
    const void *keycb = sym(cf, "kCFTypeDictionaryKeyCallBacks"), *valcb = sym(cf, "kCFTypeDictionaryValueCallBacks");
    IOSurfaceRef (*Create)(CFDictionaryRef) = sym(ios, "IOSurfaceCreate");
    unsigned (*GetID)(IOSurfaceRef) = sym(ios, "IOSurfaceGetID");
    void *(*Base)(IOSurfaceRef) = sym(ios, "IOSurfaceGetBaseAddress");
    size_t (*Width)(IOSurfaceRef) = sym(ios, "IOSurfaceGetWidth");
    size_t (*Height)(IOSurfaceRef) = sym(ios, "IOSurfaceGetHeight");
    size_t (*Bpr)(IOSurfaceRef) = sym(ios, "IOSurfaceGetBytesPerRow");
    size_t (*Alloc)(IOSurfaceRef) = sym(ios, "IOSurfaceGetAllocSize");
    unsigned (*Format)(IOSurfaceRef) = sym(ios, "IOSurfaceGetPixelFormat");
    int (*Lock)(IOSurfaceRef, unsigned, unsigned *) = sym(ios, "IOSurfaceLock");
    int (*Unlock)(IOSurfaceRef, unsigned, unsigned *) = sym(ios, "IOSurfaceUnlock");
    IOSurfaceRef (*Lookup)(unsigned) = sym(ios, "IOSurfaceLookup");
    unsigned (*MakePort)(IOSurfaceRef) = sym(ios, "IOSurfaceCreateMachPort");
    IOSurfaceRef (*FromPort)(unsigned) = sym(ios, "IOSurfaceLookupFromMachPort");
    void (*Release)(CFTypeRef) = sym(cf, "CFRelease");
    CFStringRef kW = *(CFStringRef *)sym(ios, "kIOSurfaceWidth"), kH = *(CFStringRef *)sym(ios, "kIOSurfaceHeight");
    CFStringRef kBpe = *(CFStringRef *)sym(ios, "kIOSurfaceBytesPerElement"), kFmt = *(CFStringRef *)sym(ios, "kIOSurfacePixelFormat");

    CFMutableDictionaryRef d = DictCreate(0, 0, keycb, valcb);
    int w = 64, h = 32, bpe = 4, fmt = 0x42475241;      // 'BGRA'
    DictSet(d, kW, NumCreate(0, 9, &w));                 // kCFNumberIntType
    DictSet(d, kH, NumCreate(0, 9, &h));
    DictSet(d, kBpe, NumCreate(0, 9, &bpe));
    DictSet(d, kFmt, NumCreate(0, 9, &fmt));
    IOSurfaceRef s = Create(d);
    CHECK(s != 0, "IOSurfaceCreate: %p\n", s);
    if (!s) _exit(1);
    unsigned id = GetID(s);
    unsigned *px = Base(s);
    say("  id %u, %lux%lu, %lu bytes a row, %lu bytes, format %08x, base %p\n", id, Width(s), Height(s), Bpr(s), Alloc(s), Format(s), (void *)px);
    CHECK(Width(s) == 64 && Height(s) == 32 && Bpr(s) >= 256 && Alloc(s) >= Bpr(s) * 32 && Format(s) == 0x42475241, "properties\n");
    CHECK(Lock(s, 0, 0) == 0, "IOSurfaceLock\n");
    size_t rowpx = Bpr(s) / 4;
    for (int y = 0; y < 32; y++) for (int x = 0; x < 64; x++) px[y * rowpx + x] = 0xFF000000u | (unsigned)(y << 8) | (unsigned)x;
    CHECK(Unlock(s, 0, 0) == 0, "IOSurfaceUnlock\n");

    IOSurfaceRef l = Lookup(id);
    unsigned *lp = l ? Base(l) : 0;
    CHECK(l && lp && lp[5 * rowpx + 7] == (0xFF000000u | (5u << 8) | 7u), "IOSurfaceLookup(%u): %p, base %p, sees the pixels\n", id, l, (void *)lp);
    unsigned port = MakePort(s);
    CHECK(port != 0, "IOSurfaceCreateMachPort: 0x%x\n", port);
    IOSurfaceRef m = port ? FromPort(port) : 0;
    unsigned *mp = m ? Base(m) : 0;
    CHECK(m && GetID(m) == id && mp && mp[31 * rowpx + 63] == (0xFF000000u | (31u << 8) | 63u), "IOSurfaceLookupFromMachPort: %p, sees the pixels\n", m);
    if (lp && lp != px) { lp[0] = 0x12345678; CHECK(px[0] == 0x12345678, "a write through the lookup's view shows in the first\n"); }
    if (m) Release(m);
    if (l) Release(l);
    Release(s);
    say(fails ? "surface: %d FAILED\n" : "surface: all passed\n", fails);
    return fails ? 1 : 0;
}
