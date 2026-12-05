// The Objective-C runtime from C (objc.h)
#include "objc.h"
typedef long ssize_t;
ssize_t write(int, const void *, size_t);

Class (*objc_getClass_)(const char *);
SEL (*sel_)(const char *);
const char *(*sel_name)(SEL);
id (*msg)(id, SEL, ...);
id (*msg_super)(void *, SEL, ...);
static int (*class_addMethod_)(Class, SEL, IMP, const char *);
static int (*class_addIvar_)(Class, const char *, size_t, unsigned char, const char *);
static void *(*class_getIvar)(Class, const char *);
static long (*ivar_offset)(void *);
static Class (*allocateClassPair)(Class, const char *, size_t);
static void (*registerClassPair)(Class);
static Class (*getMeta)(const char *);
static const char *(*class_name)(Class);
static void *(*getProtocol)(const char *);
static int (*addProtocol)(Class, void *);
static void *(*block_copy_)(const void *);
static void (*block_release_)(const void *);

int objc_init(void) {
    if (msg) return 0;
#define S(v, name) if (!(*(void **)&v = dlsym(RTLD_DEFAULT, name))) return -1;
    S(objc_getClass_, "objc_getClass") S(sel_, "sel_registerName") S(sel_name, "sel_getName")
    S(msg_super, "objc_msgSendSuper") S(class_addMethod_, "class_addMethod") S(class_addIvar_, "class_addIvar")
    S(class_getIvar, "class_getInstanceVariable") S(ivar_offset, "ivar_getOffset")
    S(allocateClassPair, "objc_allocateClassPair") S(registerClassPair, "objc_registerClassPair")
    S(getMeta, "objc_getMetaClass") S(class_name, "class_getName") S(getProtocol, "objc_getProtocol")
    S(addProtocol, "class_addProtocol") S(block_copy_, "_Block_copy") S(block_release_, "_Block_release")
    S(msg, "objc_msgSend")
#undef S
    return 0;
}

void say(const char *fmt, const char *a, const char *b) {
    char m[512];
    int n = snprintf(m, sizeof m, fmt, a, b);
    write(2, m, n > 0 && n < (int)sizeof m ? (size_t)n : 0);
}
id str(const char *s) { return msg(objc_getClass_("NSString"), sel_("stringWithUTF8String:"), s ? s : ""); }

// any message a class has no method for: say which, and answer it with 0 (nil, NO, nothing), so what Metal expects
// shows one message at a time
static unsigned long long stub(id self, SEL cmd) { (void)self; (void)cmd; return 0; }
static int resolve(id cls, SEL cmd, SEL s) {
    (void)cmd;
    say("XnuwinMetal: stub for -[%s %s]\n", class_name(cls), sel_name(s));
    return class_addMethod_(cls, s, (IMP)stub, "Q16@0:8");
}

Class make_class(const char *name, const char *base, const char *const *protocols) {
    Class c = allocateClassPair(objc_getClass_(base ? base : "NSObject"), name, 0);
    if (!c) return 0;
    class_addIvar_(c, "_xnuwin", sizeof(void *), 3, "^v");
    for (; protocols && *protocols; protocols++) {
        void *p = getProtocol(*protocols);
        if (p) addProtocol(c, p); else say("XnuwinMetal: no protocol %s%s\n", *protocols, "");
    }
    return c;
}
void add_method(Class c, const char *sel, void *imp, const char *types) { class_addMethod_(c, sel_(sel), (IMP)imp, types); }
void register_class(Class c) {
    registerClassPair(c);
    class_addMethod_(getMeta(class_name(c)), sel_("resolveInstanceMethod:"), (IMP)resolve, "c24@0:8:16");
}
void **state(id self) {
    Class (*object_class)(id) = dlsym(RTLD_DEFAULT, "object_getClass");
    long off = ivar_offset(class_getIvar(object_class(self), "_xnuwin"));
    return (void **)((char *)self + off);
}
id new_object(Class c, void *st) {
    id o = msg(msg(c, sel_("alloc")), sel_("init"));
    if (o) *state(o) = st;
    return o;
}
void release(id o) { if (o) msg(o, sel_("release")); }
id retain(id o) { return o ? msg(o, sel_("retain")) : 0; }
id autorelease(id o) { return o ? msg(o, sel_("autorelease")) : 0; }
void super_dealloc(id self, Class c) {
    Class (*superclass)(Class) = dlsym(RTLD_DEFAULT, "class_getSuperclass");
    struct { id receiver; Class super_class; } sup = { self, superclass(c) };
    msg_super(&sup, sel_("dealloc"));
}
id msg_stret(void *out, id o, const char *sel) {
    static void (*stret)(void *, id, SEL);
    if (!stret) stret = dlsym(RTLD_DEFAULT, "objc_msgSend_stret");
    stret(out, o, sel_(sel));
    return o;
}
void *block_copy(void *b) { return block_copy_(b); }
void block_release(void *b) { block_release_(b); }
