// An IOSurface made around memory a program already has (IOSurfaceAddress): the same memory there, the same pixels in another process,
// and what that one writes comes back.      surfwrap      exit status: how many were wrong
typedef const void *id; typedef unsigned long u64; typedef unsigned u32; typedef unsigned char u8;
extern int printf(const char *, ...), snprintf(char *, u64, const char *, ...), atoi(const char *), posix_spawn(int *, const char *, const void *, const void *, char *const *, char *const *), waitpid(int, int *, int);
extern void *mmap(void *, u64, int, int, int, long), *dlopen(const char *, int), *dlsym(void *, const char *); extern char **environ;
extern id CFDictionaryCreateMutable(id, long, const void *, const void *), CFStringCreateWithCString(id, const char *, u32), CFNumberCreate(id, long, const void *); extern void CFDictionarySetValue(id, id, id), CFRelease(id); extern id kCFBooleanTrue; extern char kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks;
static id (*create)(id), (*lookup)(u32); static int (*lock)(id, u32, u32 *), (*unlock)(id, u32, u32 *); static u8 *(*base)(id); static u32 (*ident)(id); static u64 (*row)(id);
static int bad; static void ok(const char *w, int good) { printf("%s %s\n", good ? "ok  " : "FAIL", w); bad += !good; }
int main(int c, char **v) {
    void *l = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", 2); create = dlsym(l, "IOSurfaceCreate"); lookup = dlsym(l, "IOSurfaceLookup"); lock = dlsym(l, "IOSurfaceLock"); unlock = dlsym(l, "IOSurfaceUnlock");
    base = dlsym(l, "IOSurfaceGetBaseAddress"); ident = dlsym(l, "IOSurfaceGetID"); row = dlsym(l, "IOSurfaceGetBytesPerRow");
    if (c > 1) {                       // the other process: what it sees, and it writes a 77
        id s = lookup((u32)atoi(v[1])); if (!s) return 100; int e = 0; lock(s, 0, 0); u8 *p = base(s); e |= p[0] != 10; e |= (p[300 * 1280 + 40] != atoi(v[2])) << 1; e |= (p[479 * 1280 + 1279] != 30) << 2; p[5] = 77; unlock(s, 0, 0); return e;
    }
    enum { W = 320, H = 480, N = W * H * 4 }; u8 *m = mmap(0, N, 3, 0x1002, -1, 0); m[0] = 10; m[300 * 1280 + 40] = 20; m[N - 1] = 30;
    id d = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks); static const char *k[] = { "IOSurfaceWidth", "IOSurfaceHeight", "IOSurfaceBytesPerElement", "IOSurfaceBytesPerRow", "IOSurfaceAllocSize", "IOSurfacePixelFormat", "IOSurfaceAddress" };
    long n[] = { W, H, 4, W * 4, N, 'BGRA', (long)m }; for (int i = 0; i < 7; i++) CFDictionarySetValue(d, CFStringCreateWithCString(0, k[i], 0x8000100), CFNumberCreate(0, 4, &n[i]));
    CFDictionarySetValue(d, CFStringCreateWithCString(0, "IOSurfaceIsGlobal", 0x8000100), kCFBooleanTrue);
    id s = create(d); ok("made", s != 0); if (!s) return bad;
    ok("its address is the memory's", base(s) == m); ok("its row", row(s) == 1280); ok("its pixels", base(s)[300 * 1280 + 40] == 20);
    char a[16]; snprintf(a, sizeof a, "%u", ident(s));
    for (int i = 0; i < 2; i++) {
        lock(s, 0, 0); m[300 * 1280 + 40] = (u8)(20 + i); m[5] = 0; unlock(s, 0, 0);
        char t[8]; snprintf(t, sizeof t, "%d", 20 + i); char *av[] = { v[0], a, t, 0 }; int p = 0, st = 0; posix_spawn(&p, v[0], 0, 0, av, environ); waitpid(p, &st, 0);
        printf("     the other process: %d\n", st >> 8); ok(i ? "another process sees the change" : "another process sees the pixels", st == 0); ok("what it wrote came back", m[5] == 77);
    }
    CFRelease(s); ok("the memory is still there after it", m[0] == 10 && m[N - 1] == 30); return bad;
}
