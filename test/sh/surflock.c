// IOSurface locks: the seed rises with each unlock after writing, not after reading, and another process sees it; and what one costs:  surflock
extern int printf(const char *, ...), atoi(const char *), posix_spawn(int *, const char *, void *, void *, char **, char **), waitpid(int, int *, int), snprintf(char *, unsigned long, const char *, ...), fflush(void *);
extern void *dlopen(const char *, int), *dlsym(void *, const char *); extern unsigned long long clock_gettime_nsec_np(int); extern char **environ;
typedef void *P; static P io, cf; static int bad;
static void is(const char *w, long got, long want) { bad |= got != want; printf("%s %s: %ld, want %ld\n", got == want ? "ok  " : "FAIL", w, got, want); fflush(0); }
#define F(lib, ret, name, ...) ret (*name)(__VA_ARGS__) = dlsym(lib, #name)
int main(int argc, char **argv) {
    cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 2); io = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", 2);
    F(io, P, IOSurfaceCreate, P); F(io, P, IOSurfaceLookup, unsigned); F(io, unsigned, IOSurfaceGetID, P); F(io, unsigned, IOSurfaceGetSeed, P); F(io, int, IOSurfaceLock, P, unsigned, unsigned *); F(io, int, IOSurfaceUnlock, P, unsigned, unsigned *); F(io, unsigned char *, IOSurfaceGetBaseAddress, P);
    F(cf, P, CFDictionaryCreateMutable, P, long, P, P); F(cf, void, CFDictionarySetValue, P, P, P); F(cf, P, CFNumberCreate, P, long, const void *); F(cf, void, CFRelease, P);
    unsigned a = 0, b = 0;
    if (argc > 1) {                                                              // the other process: writes twice
        P s = IOSurfaceLookup((unsigned)atoi(argv[1])); if (!s) { printf("FAIL no surface %s\n", argv[1]); return 1; }
        for (int i = 0; i < 2; i++) { IOSurfaceLock(s, 0, &a); IOSurfaceGetBaseAddress(s)[7] = (unsigned char)(0x40 + i); IOSurfaceUnlock(s, 0, &b); } return 0; }
    P d = CFDictionaryCreateMutable(0, 0, dlsym(cf, "kCFTypeDictionaryKeyCallBacks"), dlsym(cf, "kCFTypeDictionaryValueCallBacks"));
    int v[3] = { 64, 64, 4 }; const char *k[3] = { "kIOSurfaceWidth", "kIOSurfaceHeight", "kIOSurfaceBytesPerElement" };
    for (int i = 0; i < 3; i++) CFDictionarySetValue(d, *(P *)dlsym(io, k[i]), CFNumberCreate(0, 9, &v[i]));
    for (int n = 0; n < 3; n++) {                                                // three surfaces after each other
        P s = IOSurfaceCreate(d); unsigned s0 = IOSurfaceGetSeed(s); is("lock", IOSurfaceLock(s, 0, &a), 0); is("  its seed", a, s0); is("unlock", IOSurfaceUnlock(s, 0, &b), 0); is("  raised", b, s0 + 1);
        IOSurfaceLock(s, 1, &a); IOSurfaceUnlock(s, 1, &b); is("read only: the same", b, s0 + 1); is("GetSeed", IOSurfaceGetSeed(s), s0 + 1);
        char id[16]; snprintf(id, 16, "%u", IOSurfaceGetID(s)); char *av[] = { argv[0], id, 0 }; int pid, st = -1; posix_spawn(&pid, argv[0], 0, 0, av, environ); waitpid(pid, &st, 0);
        is("another process wrote", st, 0); IOSurfaceLock(s, 1, &a); is("  seen in the seed", a, s0 + 3); is("  and in the pixels", IOSurfaceGetBaseAddress(s)[7], 0x41); IOSurfaceUnlock(s, 1, 0);
        if (n == 2) { unsigned long long t = clock_gettime_nsec_np(8); for (int i = 0; i < 1000; i++) IOSurfaceLock(s, 1, 0), IOSurfaceUnlock(s, 1, 0); printf("a lock and unlock: %.2f us\n", (clock_gettime_nsec_np(8) - t) / 1e6); }
        CFRelease(s); }
    return bad;
}
