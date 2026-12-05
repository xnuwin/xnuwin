// MTLBuffer on the runtime's buffers. Shared and managed ones are host-visible and mapped: -contents is that mapping
// (in this process, as the bridge is), and what the GPU writes is there after the command buffer completes.
#include "mtl.h"

static Class buffer_class;
id obj_device(id self, SEL cmd) { (void)self; (void)cmd; return g_device; }

id error_with(const char *domain, long code, const char *message) {
    id info = msg(objc_getClass_("NSDictionary"), sel_("dictionaryWithObject:forKey:"), str(message), str("NSLocalizedDescription"));
    return msg(objc_getClass_("NSError"), sel_("errorWithDomain:code:userInfo:"), str(domain), code, info);
}

xbuf *buffer_of(id b) {
    Class (*object_class)(id) = dlsym(RTLD_DEFAULT, "object_getClass");
    return b && object_class(b) == buffer_class ? (xbuf *)*state(b) : 0;
}

static unsigned long long b_length(id self, SEL cmd) { (void)cmd; return ((xbuf *)*state(self))->len; }
static void *b_contents(id self, SEL cmd) { (void)cmd; return ((xbuf *)*state(self))->map; }
static unsigned long long b_options(id self, SEL cmd) { (void)cmd; return ((xbuf *)*state(self))->opts; }
static unsigned long long b_storage(id self, SEL cmd) { (void)cmd; return ((xbuf *)*state(self))->opts >> 4 & 0xf; }
static unsigned long long b_cache(id self, SEL cmd) { (void)cmd; return ((xbuf *)*state(self))->opts & 0xf; }
static unsigned long long b_hazard(id self, SEL cmd) { (void)cmd; return ((xbuf *)*state(self))->opts >> 8 & 0x3; }
static unsigned long long b_gpu_address(id self, SEL cmd) { (void)cmd; return XW(xw_buffer_gpu_address, ((xbuf *)*state(self))->h); }
static unsigned long long b_purgeable(id self, SEL cmd, unsigned long long st) { (void)self; (void)cmd; (void)st; return 2; }   // NonVolatile
static void b_modified(id self, SEL cmd, NSRANGE_ARGS) { (void)self; (void)cmd; (void)loc; (void)len; }   // coherent memory
static id b_label(id self, SEL cmd) { (void)cmd; return ((xbuf *)*state(self))->label; }
static void b_set_label(id self, SEL cmd, id l) {
    (void)cmd;
    xbuf *b = *state(self);
    id old = b->label;
    b->label = msg(l, sel_("copy"));
    release(old);
}
static id b_nil(id self, SEL cmd) { (void)self; (void)cmd; return 0; }
static void b_dealloc(id self, SEL cmd) {
    (void)cmd;
    xbuf *b = *state(self);
    if (b) { XW(xw_buffer_release, b->h); release(b->label); free(b); }
    super_dealloc(self, buffer_class);
}

int buffer_classes(void) {
    static const char *const protocols[] = { "MTLBuffer", "MTLResource", 0 };
    Class c = buffer_class = make_class("XnuwinMetalBuffer", 0, protocols);
    if (!c) return -1;
    add_method(c, "length", b_length, "Q16@0:8");
    add_method(c, "allocatedSize", b_length, "Q16@0:8");
    add_method(c, "contents", b_contents, "^v16@0:8");
    add_method(c, "resourceOptions", b_options, "Q16@0:8");
    add_method(c, "storageMode", b_storage, "Q16@0:8");
    add_method(c, "cpuCacheMode", b_cache, "Q16@0:8");
    add_method(c, "hazardTrackingMode", b_hazard, "Q16@0:8");
    add_method(c, "gpuAddress", b_gpu_address, "Q16@0:8");
    add_method(c, "setPurgeableState:", b_purgeable, "Q24@0:8Q16");
    add_method(c, "didModifyRange:", b_modified, "v32@0:8{_NSRange=QQ}16");
    add_method(c, "device", obj_device, "@16@0:8");
    add_method(c, "label", b_label, "@16@0:8");
    add_method(c, "setLabel:", b_set_label, "v24@0:8@16");
    add_method(c, "heap", b_nil, "@16@0:8");
    add_method(c, "dealloc", b_dealloc, "v16@0:8");
    register_class(c);
    return 0;
}

static id new_buffer(unsigned long long len, unsigned long long opts, const void *bytes) {
    u64 h = XW(xw_buffer_new, g_xdev, len, opts, bytes);
    if (!h) { say("XnuwinMetal: buffer: %s%s\n", bridge_error(), ""); return 0; }
    xbuf *b = calloc(1, sizeof *b);
    if (!b) { XW(xw_buffer_release, h); return 0; }
    b->h = h; b->len = len; b->opts = opts;
    b->map = (void *)XW(xw_buffer_contents, h);
    return new_object(buffer_class, b);
}
static id d_new_buffer(id self, SEL cmd, unsigned long long len, unsigned long long opts) {
    (void)self; (void)cmd;
    return new_buffer(len, opts, 0);
}
static id d_new_buffer_bytes(id self, SEL cmd, const void *bytes, unsigned long long len, unsigned long long opts) {
    (void)self; (void)cmd;
    return new_buffer(len, opts, bytes);
}

void device_buffer_methods(Class dev) {
    add_method(dev, "newBufferWithLength:options:", d_new_buffer, "@32@0:8Q16Q24");
    add_method(dev, "newBufferWithBytes:length:options:", d_new_buffer_bytes, "@40@0:8^v16Q24Q32");
}
