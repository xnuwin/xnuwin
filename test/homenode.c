// macOS x86_64 test program: the steps Finder takes to find the user's home folder at start-up, one by one.
// Finder (TGlobalNodes' constructor) asks NSFileManager for directory 103 in domain 0x10000 (create: YES), then
// makes a DesktopServices node of that URL (NodeCopyFromURL). A NULL node is what makes Finder say "The home
// folder for this user isn't located in the usual place or can't be accessed".
//   homenode        prints each step's result
typedef unsigned long size_t;
typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
void _exit(int) __attribute__((noreturn));
unsigned getuid(void);
char *getenv(const char *);

static void *sym(void *h, const char *name) {
    void *p = dlsym(h, name);
    if (!p) { say("dlsym %s: %s\n", name, dlerror()); _exit(3); }
    return p;
}
static void *(*msg)(void *, void *, ...), *(*cls)(const char *), *(*sel)(const char *);
#define M(o, s, ...) msg((o), sel(s), ##__VA_ARGS__)
static const char *str(void *o) { return o ? (const char *)M(M(o, "description"), "UTF8String") : "(nil)"; }

static int (*getattrlist)(const char *, void *, void *, size_t, unsigned);   // not in test/libSystem.tbd: from dlsym
int strcmp(const char *, const char *);
typedef struct { unsigned short count, reserved; unsigned cmn, vol, dir, file, fork; } attrlist;
// getattrlist's ids of a path, as CoreFoundation's file reference URLs use them
static void ids(const char *p) {
    attrlist al = { 5, 0, 0x4 | 0x20 | 0x2000000 | 0x4000000, 0, 0, 0, 0 };   // FSID, OBJID, FILEID, PARENTID
    struct { unsigned len; unsigned fsid[2], objid[2]; unsigned long long fileid, parent; } __attribute__((packed)) b;
    int r = getattrlist(p, &al, &b, sizeof b, 0x1);       // FSOPT_NOFOLLOW
    say("%-18s r %d len %u fsid %#x.%#x objid %u.%u fileid %llu parent %llu\n", p, r, b.len, b.fsid[0], b.fsid[1],
        b.objid[0], b.objid[1], b.fileid, b.parent);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "ids")) {
        getattrlist = sym(dlopen("/usr/lib/libSystem.B.dylib", 1), "getattrlist");
        for (int i = 2; i < argc; i++) ids(argv[i]);
        _exit(0);
    }
    if (argc > 2 && !strcmp(argv[1], "raw")) {          // CoreServices' big request (a URL's properties), dumped
        getattrlist = sym(dlopen("/usr/lib/libSystem.B.dylib", 1), "getattrlist");
        attrlist al = { 5, 0, 0xd61f9e0d, 0, 5, 1, 0x350 };
        unsigned char b[954];
        for (int i = 0; i < (int)sizeof b; i++) b[i] = 0xee;
        int r = getattrlist(argv[2], &al, b, sizeof b, 0x25);
        unsigned len = *(unsigned *)b;
        say("r %d len %u\n", r, len);
        for (unsigned i = 0; i < len && i < sizeof b; i += 4) say("%3u: %08x%s", i, *(unsigned *)(b + i), (i / 4) % 6 == 5 ? "\n" : "  ");
        say("\n");
        _exit(0);
    }
    if (argc > 1 && !strcmp(argv[1], "refs")) {         // the URL properties a file reference URL is made of
        dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", 1);
        void *o = dlopen("/usr/lib/libobjc.A.dylib", 1);
        msg = sym(o, "objc_msgSend"); cls = sym(o, "objc_getClass"); sel = sym(o, "sel_registerName");
        void *fnd = dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", 1);
        void **kfile = sym(fnd, "NSURLFileIdentifierKey"), **kres = sym(fnd, "NSURLFileResourceIdentifierKey");
        void **kvol = sym(fnd, "NSURLVolumeIdentifierKey");
        for (int i = 2; i < argc; i++) {
            void *s = M(cls("NSString"), "stringWithUTF8String:", argv[i]);
            void *u = M(cls("NSURL"), "fileURLWithPath:", s);
            void *v1 = 0, *v2 = 0, *v3 = 0, *e = 0;
            M(u, "getResourceValue:forKey:error:", &v1, *kfile, &e);
            M(u, "getResourceValue:forKey:error:", &v2, *kres, &e);
            M(u, "getResourceValue:forKey:error:", &v3, *kvol, &e);
            say("%s: fileid %s  resource %s  volume %s  ref %s\n", argv[i], str(v1), str(v2), str(v3), str(M(u, "fileReferenceURL")));
            // the private keys CoreFoundation's __CFURLCopyFileReferenceURLPath builds the reference from
            static const char *priv[] = { "_kCFURLFileIDKey", "_kCFURLVolumeIDKey", "_kCFURLVolumeIsHFSStandardKey",
                                          "_kCFURLParentDirectoryIDKey", "kCFURLIsDirectoryKey" };
            void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
            for (int k = 0; k < 5; k++) {
                void **key = dlsym(cf, priv[k]), *v = 0;
                if (key) M(u, "getResourceValue:forKey:error:", &v, *key, &e);
                say("    %s: %s\n", priv[k], key ? str(v) : "(no symbol)");
            }
        }
        _exit(0);
    }
    void *fnd = dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", 1);
    void *objc = dlopen("/usr/lib/libobjc.A.dylib", 1);
    void *ds = dlopen("/System/Library/PrivateFrameworks/DesktopServicesPriv.framework/DesktopServicesPriv", 1);
    if (!fnd || !objc || !ds) { say("dlopen: %s\n", dlerror()); _exit(2); }
    msg = sym(objc, "objc_msgSend"); cls = sym(objc, "objc_getClass"); sel = sym(objc, "sel_registerName");
    void *(*home)(void) = sym(fnd, "NSHomeDirectory");
    void *(*node_from_url)(void *, unsigned, unsigned) = sym(ds, "NodeCopyFromURL");
    void *(*special)(unsigned, void **, unsigned, unsigned) = sym(ds, "NodeCopySpecialFolder");
    void *pool = M(M(cls("NSAutoreleasePool"), "alloc"), "init");
    say("uid %u, NSHomeDirectory: %s\n", getuid(), str(home()));
    if (argc > 1 && !strcmp(argv[1], "order")) {      // homenode order: as TGlobalNodes' constructor: 'root', then 'boot', then home
        void *n1 = 0, *n2 = 0;
        special(0x726f6f74, &n1, 0, 0);
        special(0x626f6f74, &n2, 0, 0);
        say("first: root %p, boot %p\n", n1, n2);
    }
    void *fm = M(cls("NSFileManager"), "defaultManager");
    void *err = 0;
    void *url = M(fm, "URLForDirectory:inDomain:appropriateForURL:create:error:", 103L, 0x10000L, (void *)0, 1, &err);
    say("URLForDirectory 103 / 0x10000: %s\n", str(url));
    if (!url) say("  error: %s\n", str(err));
    void *url2 = M(fm, "URLForDirectory:inDomain:appropriateForURL:create:error:", 103L, 1L, (void *)0, 1, &err);
    say("URLForDirectory 103 / user: %s\n", str(url2));
    if (url) {
        void *n = node_from_url(url, 0, 0);
        say("NodeCopyFromURL: %p\n", n);
    }
    static const char *paths[] = { "/", "/System", "/Users", "/Users/Shared", "/tmp", "/private/tmp", "/var",
                                   "/private/var", "/private/var/root", "/var/root", "/Library" };
    for (int i = 0; i < (int)(sizeof paths / sizeof *paths); i++) {   // which paths get a node, and their file references
        void *s = M(cls("NSString"), "stringWithUTF8String:", paths[i]);   // (M can't nest: a macro isn't expanded in itself)
        void *u = M(cls("NSURL"), "fileURLWithPath:", s);
        void *ref = M(u, "fileReferenceURL");
        void *back = ref ? M(ref, "filePathURL") : 0;
        say("%-18s node %p  ref %s  back %s\n", paths[i], node_from_url(u, 0, 0), str(ref), str(back));
    }
    void *rn = 0;
    special(0x726f6f74, &rn, 0, 0);    // 'root', as Finder's constructor asks first
    say("NodeCopySpecialFolder root: %p\n", rn);
    (void)pool;
    _exit(0);
}
