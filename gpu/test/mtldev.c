// macOS x86_64 probe: what Metal finds. Prints MTLCreateSystemDefaultDevice() and every device in MTLCopyAllDevices()
// with its name; exits 0 when there is a default device.
//   xnuwin.exe mtldev
typedef unsigned long size_t;
int printf(const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);

typedef void *id;
static id (*msg)(id, void *, ...);
static void *(*sel)(const char *);
static const char *str(id s) {
    if (!s) return "(nil)";
    const char *c = (const char *)msg(s, sel("UTF8String"));
    return c ? c : "?";
}

int main(void) {
    void *m = dlopen("/System/Library/Frameworks/Metal.framework/Metal", 1);
    void *o = dlopen("/usr/lib/libobjc.A.dylib", 1);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    if (!m || !o || !cf) { printf("dlopen: %s\n", dlerror()); return 2; }
    msg = dlsym(o, "objc_msgSend");
    sel = dlsym(o, "sel_registerName");
    id (*create)(void) = dlsym(m, "MTLCreateSystemDefaultDevice");
    id (*all)(void) = dlsym(m, "MTLCopyAllDevices");
    long (*count)(id) = dlsym(cf, "CFArrayGetCount");
    id (*at)(id, long) = dlsym(cf, "CFArrayGetValueAtIndex");
    id d = create();
    printf("default device: %p %s\n", d, d ? str(msg(d, sel("name"))) : "");
    if (d) printf("  maxBufferLength %lu MB, registryID 0x%lx\n", (unsigned long)msg(d, sel("maxBufferLength")) >> 20,
                  (unsigned long)msg(d, sel("registryID")));
    id a = all();
    long n = a ? count(a) : 0;
    printf("%ld device(s)\n", n);
    for (long i = 0; i < n; i++) {
        id x = at(a, i);
        printf("  %ld: %s (class %s)\n", i, str(msg(x, sel("name"))), str(msg(msg(x, sel("class")), sel("description"))));
    }
    return d ? 0 : 1;
}
