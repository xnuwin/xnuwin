// How long resolving a bookmark takes (LaunchServices resolves the volume's for every app and plug-in while it lists them):
//   bookmark [PATH] [TIMES]
typedef unsigned long long u64; typedef const void *CF;
int printf(const char *, ...); void *dlopen(const char *, int); void *dlsym(void *, const char *); long strlen(const char *); int atoi(const char *);
u64 mach_absolute_time(void);
int main(int argc, char **argv) {
    const char *p = argc > 1 ? argv[1] : "/"; int n = argc > 2 ? atoi(argv[2]) : 200;
    void *h = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    CF (*url)(CF, const char *, long, char) = dlsym(h, "CFURLCreateFromFileSystemRepresentation");
    CF (*make)(CF, CF, u64, CF, CF, CF *) = dlsym(h, "CFURLCreateBookmarkData");
    CF (*res)(CF, CF, u64, CF, CF, char *, CF *) = dlsym(h, "CFURLCreateByResolvingBookmarkData");
    CF (*prop)(CF, CF, CF) = dlsym(h, "CFURLCreateResourcePropertiesForKeysFromBookmarkData");
    char (*get)(CF, CF, void *, CF *) = dlsym(h, "CFURLCopyResourcePropertyForKey");
    void (*rel)(CF) = dlsym(h, "CFRelease"); void (*clear)(CF) = dlsym(h, "CFURLClearResourcePropertyCache");
    CF *volid = dlsym(h, "kCFURLVolumeIdentifierKey"); (void)prop;
    CF u = url(0, p, strlen(p), 1), err = 0, b = make(0, u, 0, 0, 0, &err);
    if (!b) { printf("no bookmark for %s\n", p); return 1; }
    for (int k = 0; k < 2; k++) {
        u64 t = mach_absolute_time(); int ok = 0;
        for (int i = 0; i < n; i++) { char stale = 0; CF r = res(0, b, 1ull << 8 | 1ull << 9, 0, 0, &stale, &err), v = 0; if (r) { ok++; if (get(r, *volid, &v, &err) && v) rel(v); rel(r); } }
        t = mach_absolute_time() - t; printf("%s: %d of %d resolved, %llu us each\n", p, ok, n, t / 1000 / (u64)n);
        t = mach_absolute_time(); for (int i = 0; i < n; i++) { CF v = 0; clear(u); if (get(u, *volid, &v, &err) && v) rel(v); }
        t = mach_absolute_time() - t; printf("   its volume's id alone: %llu us each\n", t / 1000 / (u64)n);
    }
    return 0;
}
