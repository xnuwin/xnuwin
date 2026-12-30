// Logs chosen Objective-C calls of a program with their arguments and answers.
//   DYLD_INSERT_LIBRARIES=objspy.dylib OBJSPY="Class selector|Class selector" OBJSPY_LOG=FILE PROGRAM
// "@" after the selector (or "@0") says the answer is an object, "@N" (N = digits) that argument N is one: "TNode setValue:forNode:@1".
// A "+" before the class: a class method. Only methods whose arguments and answer fit in ordinary registers.
typedef void *id, *SEL, *Method; typedef unsigned long u64;
extern int snprintf(char *, u64, const char *, ...); extern char *getenv(const char *), *strdup(const char *), *strchr(const char *, int); extern u64 strlen(const char *);
extern int open(const char *, int, ...); extern long write(int, const void *, u64); extern id objc_getClass(const char *), object_getClass(id); extern const char *object_getClassName(id), *class_getName(id);
extern SEL sel_registerName(const char *); extern Method class_getInstanceMethod(id, SEL); extern void *method_getImplementation(Method), *method_setImplementation(Method, void *); extern void objc_msgSend(void);
extern void _dyld_register_func_for_add_image(void (*)(const void *, long));
#define N 24
static struct { char *cls, *sel; void *was; int obj, args; } spy[N]; static int nspy, fd = 2;
static __thread int deep;
static const char *show(id o, char *b) {
    if ((u64)o < 4096) { snprintf(b, 300, "%lu", (u64)o); return b; }
    id s = ((id (*)(id, SEL))objc_msgSend)(o, sel_registerName("description")); const char *c = s ? ((const char *(*)(id, SEL))objc_msgSend)(s, sel_registerName("UTF8String")) : "nil";
    snprintf(b, 300, "<%s> %s", object_getClassName(o), c ? c : "?"); return b;
}
static u64 call(int k, u64 self, u64 sel, u64 a, u64 b, u64 c, u64 d) {
    char t[2000], x[300]; int o = 0, top = !deep;
    if (top) {
        deep = 1; o = snprintf(t, 300, "%s %s (self %lx)", spy[k].cls, spy[k].sel, self); u64 v[4] = { a, b, c, d }; int n = 0;
        for (char *s = spy[k].sel; *s; s++) n += *s == ':';
        for (int i = 0; i < n && i < 4; i++) o += snprintf(t + o, 340, "\n   %d: %s", i + 1, spy[k].args & 1 << (i + 1) ? show((id)v[i], x) : (snprintf(x, 300, "%lx", v[i]), x));
        deep = 0;
    }
    u64 r = ((u64 (*)(u64, u64, u64, u64, u64, u64))spy[k].was)(self, sel, a, b, c, d);
    if (top) { deep = 1; o += snprintf(t + o, 340, "\n   = %s\n", spy[k].obj ? show((id)r, x) : (snprintf(x, 300, "%lx", r), x)); write(fd, t, (u64)o); deep = 0; }
    return r;
}
#define W(k) static u64 w##k(u64 s, u64 q, u64 a, u64 b, u64 c, u64 d) { return call(k, s, q, a, b, c, d); }
W(0) W(1) W(2) W(3) W(4) W(5) W(6) W(7) W(8) W(9) W(10) W(11) W(12) W(13) W(14) W(15) W(16) W(17) W(18) W(19) W(20) W(21) W(22) W(23)
static void *const wrap[N] = { w0, w1, w2, w3, w4, w5, w6, w7, w8, w9, w10, w11, w12, w13, w14, w15, w16, w17, w18, w19, w20, w21, w22, w23 };
static void hook(const void *mh, long slide) {
    (void)mh; (void)slide;
    for (int k = 0; k < nspy; k++) {
        if (spy[k].was) continue;
        char *n = spy[k].cls; id c = objc_getClass(n + (*n == '+')); if (!c) continue;
        Method m = class_getInstanceMethod(*n == '+' ? object_getClass(c) : c, sel_registerName(spy[k].sel)); if (!m) continue;
        spy[k].was = method_getImplementation(m); method_setImplementation(m, wrap[k]);
        char t[300]; write(fd, t, (u64)snprintf(t, 300, "watching %s %s\n", n, spy[k].sel));
    }
}
__attribute__((constructor)) static void start(void) {
    char *e = getenv("OBJSPY"), *l = getenv("OBJSPY_LOG"); if (!e) return;
    if (l) fd = open(l, 0x209, 0666);                       // write, append, create
    for (char *p = strdup(e); p && *p && nspy < N;) {
        char *z = strchr(p, '|'); if (z) *z++ = 0;
        char *s = strchr(p, ' '); if (!s) break;
        *s++ = 0; spy[nspy].cls = p; spy[nspy].sel = s; char *at = strchr(s, '@');
        if (at) { *at++ = 0; spy[nspy].obj = !*at || strchr(at, '0'); for (; *at; at++) spy[nspy].args |= 1 << (*at - '0'); }
        nspy++; p = z;
    }
    _dyld_register_func_for_add_image(hook);
}
