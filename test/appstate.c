// macOS x86_64 test program: what WindowServer and LaunchServices know of the running apps, on a booted system.
//   appstate                prints WindowServer's front process (SLPSGetFrontProcess), and NSWorkspace's running and
//                           frontmost applications (LaunchServices' view)
//   appstate activate <pid> also asks for that app to be made frontmost (NSRunningApplication activate, then
//                           SLPSSetFrontProcessWithOptions with its PSN) and prints the front process again
// Run from the root (/Users/Shared): AppKit wants a main bundle.
typedef unsigned long size_t;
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

typedef struct { unsigned int hi, lo; } PSN;
static void *sym(void *h, const char *name) {
    void *p = dlsym(h, name);
    if (!p) { say("dlsym %s: %s\n", name, dlerror()); _exit(3); }
    return p;
}
static void *objc, *(*msg)(void *, void *, ...), *(*cls)(const char *), *(*sel)(const char *);
#define M(o, s, ...) msg((o), sel(s), ##__VA_ARGS__)
static const char *str(void *nsstring) {
    if (!nsstring) return "(nil)";
    return (const char *)M(nsstring, "UTF8String");
}

int main(int argc, char **argv) {
    void *sl = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", 1);
    void *ak = dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", 1);
    objc = dlopen("/usr/lib/libobjc.A.dylib", 1);
    if (!sl || !ak || !objc) { say("dlopen: %s\n", dlerror()); _exit(2); }
    msg = sym(objc, "objc_msgSend"); cls = sym(objc, "objc_getClass"); sel = sym(objc, "sel_registerName");
    int (*getfront)(PSN *) = sym(sl, "SLPSGetFrontProcess");
    int (*setfront_opt)(PSN *, unsigned, unsigned) = sym(sl, "SLPSSetFrontProcessWithOptions");
    void *as = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", 1);
    int (*psnforpid)(int, PSN *) = as ? dlsym(as, "GetProcessForPID") : 0;   // HIServices: LaunchServices' PSN of a pid
    void *pool = M(M(cls("NSAutoreleasePool"), "alloc"), "init");
    if (argc > 1 && !strcmp(argv[1], "checkin")) {    // check this process in with LaunchServices as an app would
        void *ls = dlopen("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/LaunchServices", 1);
        void *(*checkin)(int, void *) = ls ? dlsym(ls, "_LSApplicationCheckIn") : 0;
        void *(*asn)(void) = ls ? dlsym(ls, "_LSGetCurrentApplicationASN") : 0;
        if (!checkin) { say("no _LSApplicationCheckIn\n"); _exit(2); }
        void *info = M(cls("NSMutableDictionary"), "dictionary");
        void *ns = cls("NSString");
        void *v1 = M(ns, "stringWithUTF8String:", "com.xnuwin.appstate"), *k1 = M(ns, "stringWithUTF8String:", "CFBundleIdentifier");
        void *v2 = M(ns, "stringWithUTF8String:", "appstate"), *k2 = M(ns, "stringWithUTF8String:", "CFBundleName");
        M(info, "setObject:forKey:", v1, k1);
        M(info, "setObject:forKey:", v2, k2);
        void *r = checkin(-2, info);                   // kLSDefaultSessionID
        say("_LSApplicationCheckIn: %s\n", r ? str(M(r, "description")) : "NULL (refused)");
        if (asn) { void *a = asn(); say("_LSGetCurrentApplicationASN: %s\n", a ? str(M(a, "description")) : "NULL"); }
    }
    PSN f = { 0, 0 };
    int e = getfront(&f);
    say("WindowServer's front process: err %d, psn %u.%u\n", e, f.hi, f.lo);
    void *ws = M(cls("NSWorkspace"), "sharedWorkspace");
    void *apps = M(ws, "runningApplications");
    long n = (long)M(apps, "count");
    say("running applications (LaunchServices): %ld\n", n);
    for (long i = 0; i < n; i++) {
        void *a = M(apps, "objectAtIndex:", i);
        say("  pid %d %s active %d policy %ld\n", (int)(long)M(a, "processIdentifier"), str(M(a, "bundleIdentifier")),
            (int)(long)M(a, "isActive") & 0xff, (long)M(a, "activationPolicy"));
    }
    void *front = M(ws, "frontmostApplication");
    say("frontmost application: %s (pid %d)\n", front ? str(M(front, "bundleIdentifier")) : "(none)",
        front ? (int)(long)M(front, "processIdentifier") : -1);
    if (argc > 2 && !strcmp(argv[1], "activate")) {
        int pid = atoi(argv[2]);
        void *a = M(cls("NSRunningApplication"), "runningApplicationWithProcessIdentifier:", pid);
        say("NSRunningApplication for %d: %p\n", pid, a);
        if (a) say("activateWithOptions: %d\n", (int)(long)M(a, "activateWithOptions:", 3UL) & 0xff);
        if (psnforpid) {
            PSN p = { 0, 0 };
            e = psnforpid(pid, &p);
            say("GetProcessForPID: err %d, psn %u.%u\n", e, p.hi, p.lo);
            if (!e) say("SLPSSetFrontProcessWithOptions: %d\n", setfront_opt(&p, 0, 0x200));   // kCPSUserGenerated
        } else say("no GetProcessForPID\n");
        e = getfront(&f);
        say("WindowServer's front process now: err %d, psn %u.%u\n", e, f.hi, f.lo);
    }
    (void)pool;
    _exit(0);
}
