// Shaders. Metal source compiles with Apple's own compiler, MTLCompiler.framework, called in this process through
// its C entry points (MTLCodeGenServiceCreate, MTLCodeGenServiceBuildRequest; request 13: source in, metallib out),
// as xnulinux does: Metal's usual route is its XPC service, which xnuwin's launchd doesn't reach yet. A metallib
// (compiled here, or given) becomes the runtime's library: metal2vulkan reads its AIR, and a compute pipeline is
// SPIR-V on the Vulkan device.
#include "mtl.h"
size_t strlen(const char *);
int pthread_create(void *, const void *, void *(*)(void *), void *);
int pthread_join(void *, void **);
int pthread_attr_init(void *);
int pthread_attr_setstacksize(void *, size_t);

static Class library_class, function_class, pipeline_class;
typedef struct { u64 h; id names; id label; } xlib;
typedef struct { u64 h; id name, library; } xfn;
typedef struct { u64 h, max_threads, width; id label; } xpipe;

// ---- the compiler -----------------------------------------------------------------------------------
typedef struct {
    // a block Metal's compiler calls with its reply: global (never copied), with our context after it
    void *isa; int flags, reserved;
    void (*invoke)(void *, int, const void *, size_t, const char *);
    void *desc;
    void *metallib; size_t len; char message[512]; int called;
    const unsigned char *request; size_t request_len;
} reply_block;
static struct { unsigned long reserved, size; } reply_desc = { 0, sizeof(reply_block) };
extern void *_NSConcreteGlobalBlock[];

static void *(*codegen_build)(void *, void *, unsigned, const void *, size_t, void *);
static void *codegen;

void *malloc(size_t);
static void *malloc_copy(const void *p, size_t n) { void *q = malloc(n ? n : 1); if (q) memcpy(q, p, n); return q; }

static void on_reply(void *blk, int status, const void *reply, size_t length, const char *why) {
    reply_block *r = blk;
    r->called = 1;
    unsigned hdr = 0, warn = 0;
    if (reply && length >= 16) { memcpy(&hdr, (const char *)reply + 8, 4); memcpy(&warn, (const char *)reply + 12, 4); }
    if (status || !reply || length < 16 || (u64)hdr + warn > length) {
        snprintf(r->message, sizeof r->message, "%s", why && *why ? why : "MTLCompiler failed");
        return;
    }
    r->len = length - hdr - warn;
    r->metallib = malloc_copy((const char *)reply + hdr + warn, r->len);
    if (warn) snprintf(r->message, sizeof r->message, "%.*s", (int)(warn < 511 ? warn : 511), (const char *)reply + hdr);
}
static void *build_thread(void *blk) {
    reply_block *r = blk;
    codegen_build(codegen, 0, 13, r->request, r->request_len, r);
    return 0;
}

static int compiler_open(void) {
    if (codegen) return 0;
    static const char *const paths[] = {
        "/System/Library/PrivateFrameworks/MTLCompiler.framework/MTLCompiler",
        "/System/Library/PrivateFrameworks/MTLCompiler.framework/Versions/32023/MTLCompiler",
        "/System/Library/PrivateFrameworks/MTLCompiler.framework/Versions/32024/MTLCompiler",
        "/System/Library/PrivateFrameworks/MTLCompiler.framework/Versions/Current/MTLCompiler", 0 };
    void *(*open)(const char *, int) = dlsym(RTLD_DEFAULT, "dlopen");
    void *lib = 0;
    for (int i = 0; paths[i] && !lib; i++) lib = open(paths[i], 2);
    if (!lib) return -1;
    void *(*create)(const char *) = dlsym(lib, "MTLCodeGenServiceCreate");
    codegen_build = dlsym(lib, "MTLCodeGenServiceBuildRequest");
    if (!create || !codegen_build) return -1;
    codegen = create("xnuwin-metal");
    return codegen ? 0 : -1;
}

// source -> metallib (malloc'd), or NULL with the compiler's message in why
static void *compile_source(const char *src, id options, size_t *len, char *why, size_t whyn) {
    if (compiler_open()) { snprintf(why, whyn, "MTLCompiler.framework not available"); return 0; }
    int fast = options ? (int)(long)msg(options, sel_("fastMathEnabled")) & 1 : 1;
    const char *tmp = getenv("TMPDIR");
    char args[1024];
    snprintf(args, sizeof args, "--driver-mode=metal -x metal -std=metal3.1 %s -fmodules-cache-path=%s/xnuwin-msl",
             fast ? "-ffast-math" : "-fno-fast-math", tmp && *tmp ? tmp : "/private/tmp");
    size_t sl = strlen(src), sb = (sl + 1 + 3) & ~(size_t)3, ob = strlen(args) + 1;
    unsigned char *req = calloc(1, 16 + sb + ob);
    if (!req) return 0;
    u64 sbq = sb, obq = ob;
    memcpy(req, &sbq, 8); memcpy(req + 8, &obq, 8);
    memcpy(req + 16, src, sl); memcpy(req + 16 + sb, args, ob);
    reply_block r = { _NSConcreteGlobalBlock, 1 << 28, 0, on_reply, &reply_desc, 0, 0, "", 0, req, 16 + sb + ob };
    // on a thread with a large stack: the compiler's frontend recurses deep
    unsigned long attr[8] = { 0 }, thread = 0;
    pthread_attr_init(attr);
    pthread_attr_setstacksize(attr, 16u << 20);
    if (pthread_create(&thread, attr, build_thread, &r)) build_thread(&r); else pthread_join((void *)thread, 0);
    free(req);
    if (!r.called) snprintf(why, whyn, "MTLCompiler did not respond");
    else snprintf(why, whyn, "%s", r.message);
    *len = r.len;
    return r.metallib;
}

// ---- libraries --------------------------------------------------------------------------------------
static id new_library(const void *bytes, size_t len, id *err) {
    u64 h = XW(xw_library_new, g_xdev, bytes, len);
    if (!h) {
        if (err) *err = error_with("MTLLibraryErrorDomain", 1, bridge_error());   // MTLLibraryErrorUnsupported
        return 0;
    }
    xlib *l = calloc(1, sizeof *l);
    l->h = h;
    id names = msg(objc_getClass_("NSMutableArray"), sel_("array"));
    for (u64 i = 0, n = XW(xw_library_function_count, h); i < n; i++) {
        char name[512];
        XW(xw_library_function_name, h, i, name, sizeof name);
        msg(names, sel_("addObject:"), str(name));
    }
    l->names = msg(names, sel_("copy"));
    return new_object(library_class, l);
}
static id l_names(id self, SEL cmd) { (void)cmd; return ((xlib *)*state(self))->names; }
static id l_new_function(id self, SEL cmd, id name) {
    (void)cmd;
    const char *n = name ? (const char *)msg(name, sel_("UTF8String")) : 0;
    u64 h = n ? XW(xw_library_new_function, ((xlib *)*state(self))->h, n) : 0;
    if (!h) return 0;                                       // Metal: nil for a name the library doesn't have
    xfn *f = calloc(1, sizeof *f);
    f->h = h; f->name = msg(name, sel_("copy")); f->library = retain(self);
    return new_object(function_class, f);
}
static id l_label(id self, SEL cmd) { (void)cmd; return ((xlib *)*state(self))->label; }
static void l_set_label(id self, SEL cmd, id v) { (void)cmd; xlib *l = *state(self); id o = l->label; l->label = msg(v, sel_("copy")); release(o); }
static void l_dealloc(id self, SEL cmd) {
    (void)cmd;
    xlib *l = *state(self);
    if (l) { XW(xw_library_release, l->h); release(l->names); release(l->label); free(l); }
    super_dealloc(self, library_class);
}

static id f_name(id self, SEL cmd) { (void)cmd; return ((xfn *)*state(self))->name; }
static unsigned long long f_type(id self, SEL cmd) { (void)self; (void)cmd; return 3; }   // MTLFunctionTypeKernel
static void f_dealloc(id self, SEL cmd) {
    (void)cmd;
    xfn *f = *state(self);
    if (f) { XW(xw_function_release, f->h); release(f->name); release(f->library); free(f); }
    super_dealloc(self, function_class);
}

u64 function_handle(id f) {
    Class (*object_class)(id) = dlsym(RTLD_DEFAULT, "object_getClass");
    return f && object_class(f) == function_class ? ((xfn *)*state(f))->h : 0;
}

// ---- compute pipelines -------------------------------------------------------------------------------
u64 pipeline_handle(id p) {
    Class (*object_class)(id) = dlsym(RTLD_DEFAULT, "object_getClass");
    return p && object_class(p) == pipeline_class ? ((xpipe *)*state(p))->h : 0;
}
static unsigned long long p_max(id self, SEL cmd) { (void)cmd; return ((xpipe *)*state(self))->max_threads; }
static unsigned long long p_width(id self, SEL cmd) { (void)cmd; return ((xpipe *)*state(self))->width; }
static unsigned long long p_zero(id self, SEL cmd) { (void)self; (void)cmd; return 0; }
static id p_label(id self, SEL cmd) { (void)cmd; return ((xpipe *)*state(self))->label; }
static void p_dealloc(id self, SEL cmd) {
    (void)cmd;
    xpipe *p = *state(self);
    if (p) { XW(xw_compute_pipeline_release, p->h); release(p->label); free(p); }
    super_dealloc(self, pipeline_class);
}

// ---- the device's -----------------------------------------------------------------------------------
static id d_library_source(id self, SEL cmd, id source, id options, id *err) {
    (void)self; (void)cmd;
    if (err) *err = 0;
    const char *src = source ? (const char *)msg(source, sel_("UTF8String")) : 0;
    if (!src) { if (err) *err = error_with("MTLLibraryErrorDomain", 3, "no source"); return 0; }
    char why[512] = "";
    size_t len = 0;
    void *metallib = compile_source(src, options, &len, why, sizeof why);
    if (!metallib) { if (err) *err = error_with("MTLLibraryErrorDomain", 3, why); return 0; }   // MTLLibraryErrorCompileFailure
    id l = new_library(metallib, len, err);
    free(metallib);
    return l;
}
static id d_library_data(id self, SEL cmd, id data, id *err) {
    (void)self; (void)cmd;
    id (*map)(id, const void **, size_t *) = dlsym(RTLD_DEFAULT, "dispatch_data_create_map");
    const void *bytes = 0; size_t len = 0;
    id m = data ? map(data, &bytes, &len) : 0;
    id l = new_library(bytes, len, err);
    release(m);
    return l;
}
static id d_compute_pipeline(id self, SEL cmd, id fn, id *err) {
    (void)self; (void)cmd;
    Class (*object_class)(id) = dlsym(RTLD_DEFAULT, "object_getClass");
    if (!fn || object_class(fn) != function_class) { if (err) *err = error_with("CompilerError", 1, "not a function of this device"); return 0; }
    u64 h = XW(xw_compute_pipeline_new, g_xdev, ((xfn *)*state(fn))->h);
    if (!h) { if (err) *err = error_with("CompilerError", 1, bridge_error()); return 0; }
    xpipe *p = calloc(1, sizeof *p);
    p->h = h;
    p->max_threads = XW(xw_compute_pipeline_max_threads, h);
    p->width = XW(xw_compute_pipeline_thread_width, h);
    if (err) *err = 0;
    return new_object(pipeline_class, p);
}
static id d_compute_pipeline_opts(id self, SEL cmd, id fn, unsigned long long opts, id *reflection, id *err) {
    (void)opts;
    if (reflection) *reflection = 0;
    return d_compute_pipeline(self, cmd, fn, err);
}

int library_classes(void) {
    static const char *const lp[] = { "MTLLibrary", 0 }, *const fp[] = { "MTLFunction", 0 },
                             *const pp[] = { "MTLComputePipelineState", 0 };
    Class l = library_class = make_class("XnuwinMetalLibrary", 0, lp);
    Class f = function_class = make_class("XnuwinMetalFunction", 0, fp);
    Class p = pipeline_class = make_class("XnuwinMetalComputePipeline", 0, pp);
    if (!l || !f || !p) return -1;
    add_method(l, "functionNames", l_names, "@16@0:8");
    add_method(l, "newFunctionWithName:", l_new_function, "@24@0:8@16");
    add_method(l, "device", obj_device, "@16@0:8");
    add_method(l, "label", l_label, "@16@0:8");
    add_method(l, "setLabel:", l_set_label, "v24@0:8@16");
    add_method(l, "dealloc", l_dealloc, "v16@0:8");
    add_method(f, "name", f_name, "@16@0:8");
    add_method(f, "functionType", f_type, "Q16@0:8");
    add_method(f, "device", obj_device, "@16@0:8");
    add_method(f, "dealloc", f_dealloc, "v16@0:8");
    add_method(p, "maxTotalThreadsPerThreadgroup", p_max, "Q16@0:8");
    add_method(p, "threadExecutionWidth", p_width, "Q16@0:8");
    add_method(p, "staticThreadgroupMemoryLength", p_zero, "Q16@0:8");
    add_method(p, "device", obj_device, "@16@0:8");
    add_method(p, "label", p_label, "@16@0:8");
    add_method(p, "dealloc", p_dealloc, "v16@0:8");
    register_class(l); register_class(f); register_class(p);
    return 0;
}
void device_library_methods(Class dev) {
    add_method(dev, "newLibraryWithSource:options:error:", d_library_source, "@40@0:8@16@24^@32");
    add_method(dev, "newLibraryWithData:error:", d_library_data, "@32@0:8@16^@24");
    add_method(dev, "newComputePipelineStateWithFunction:error:", d_compute_pipeline, "@32@0:8@16^@24");
    add_method(dev, "newComputePipelineStateWithFunction:options:reflection:error:", d_compute_pipeline_opts, "@48@0:8@16Q24^@32^@40");
}
