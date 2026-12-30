// A library to load into Finder: what it thinks it may do with a folder, and which entries of its File menu are on.
//   DYLD_INSERT_LIBRARIES=finderprobe.dylib PROBE_PATHS=/a:/b /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder
typedef unsigned long size_t; typedef unsigned int u32; typedef unsigned char u8; typedef void *id;
int dprintf(int, const char *, ...); void *dlsym(void *, const char *); char *getenv(const char *); int usleep(u32); int pthread_create(void **, void *, void *(*)(void *), void *);
void dispatch_sync_f(void *, void *, void (*)(void *)); extern char _dispatch_main_q; id objc_getClass(const char *); void *sel_registerName(const char *); void *dlopen(const char *, int);
id objc_msgSend(void); const char *sel_getName(void *);
#define M(o, s, ...) ((id (*)(id, void *, ...))objc_msgSend)((id)(o), sel_registerName(s), ##__VA_ARGS__)
static const char *cs(id s) { return s ? (const char *)((id (*)(id, void *))objc_msgSend)(s, sel_registerName("UTF8String")) : "-"; }
static id str(const char *p) { return ((id (*)(id, void *, const char *))objc_msgSend)(objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), p); }
static void one(const char *p, const char *where) {
    int (*perm)(id, u32 *) = dlsym((void *)-2, "NodeGetPermissions"); id (*tnode)(id) = dlsym((void *)-2, "_Z15TNodeFromFINodeP6FINode");
    id u = ((id (*)(id, void *, id))objc_msgSend)(objc_getClass("NSURL"), sel_registerName("fileURLWithPath:"), str(p));
    id n = ((id (*)(id, void *, id))objc_msgSend)(objc_getClass("FINode"), sel_registerName("fiNodeFromURL:"), u);
    u32 all = 0x7fffffff, each = 0; int e = perm ? perm(n, &all) : -1;
    for (int b = 0; perm && b < 31; b++) { u32 m = 1u << b; if (!perm(n, &m)) each |= m; }
    dprintf(2, "probe %s %s: node %p, %d, may 0x%x, bit by bit 0x%x", where, p, n, e, all, each);
    if (tnode && n) { u8 *t = tnode(n), *i = t ? *(u8 **)(t + 0x10) : 0; if (i) { dprintf(2, ", info"); for (int k = 0x70; k < 0x80; k++) dprintf(2, " %02x", i[k]); } }
    dprintf(2, "\n");
}
static void paths(void *w) {
    static char b[1000]; const char *l = getenv("PROBE_PATHS"); int n = 0;
    for (l = l ? l : "/Users/Shared"; ; l++) { if (*l && *l != ':') { if (n < 999) b[n++] = *l; continue; } b[n] = 0; if (n) one(b, w); n = 0; if (!*l) break; }
}
static void menu(void *w) {
    id app = M(objc_getClass("NSApplication"), "sharedApplication"), file = M(((id (*)(id, void *, long))objc_msgSend)(M(app, "mainMenu"), sel_registerName("itemAtIndex:"), 1), "submenu");
    M(file, "update"); long n = (long)M(file, "numberOfItems");
    for (long i = 0; i < n; i++) {
        id it = ((id (*)(id, void *, long))objc_msgSend)(file, sel_registerName("itemAtIndex:"), i); void *a = M(it, "action"); if (!a) continue;
        id t = ((id (*)(id, void *, void *, id, id))objc_msgSend)(app, sel_registerName("targetForAction:to:from:"), a, M(it, "target"), it);
        dprintf(2, "probe menu %s: %s, %s, by %s\n", cs(M(it, "title")), (long)M(it, "isEnabled") & 1 ? "on" : "OFF", sel_getName(a), t ? cs(M(t, "className")) : "nobody");
    }
}
static void *go(void *a) { (void)a; for (int i = 0; i < 2; i++) { usleep(9000000); paths("side"); dispatch_sync_f(&_dispatch_main_q, "main", paths); } dispatch_sync_f(&_dispatch_main_q, 0, menu); return 0; }
__attribute__((constructor)) static void start(void) { void *t; pthread_create(&t, 0, go, 0); }
