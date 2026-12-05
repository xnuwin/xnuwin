// MTLTexture and MTLRenderPipelineState on the runtime's. The descriptors are Metal's own (MTLTextureDescriptor,
// MTLRenderPipelineDescriptor): the device reads what it needs from them.
#include "mtl.h"

static Class texture_class, rpipe_class;
typedef struct { u64 h, type, format, w, ht, mips, usage, opts; id label; void *surface; u64 plane; } xtex;
typedef struct { u64 h; id label; } xrpipe;

static Class (*object_class_)(id);
static Class class_of(id o) { if (!object_class_) object_class_ = dlsym(RTLD_DEFAULT, "object_getClass"); return o ? object_class_(o) : 0; }
u64 texture_handle(id t) { return class_of(t) == texture_class ? ((xtex *)*state(t))->h : 0; }
u64 render_pipeline_handle(id p) { return class_of(p) == rpipe_class ? ((xrpipe *)*state(p))->h : 0; }
static unsigned long long u(id o, const char *s) { return (unsigned long long)msg(o, sel_(s)); }
static void set_label(id *slot, id l) { id old = *slot; *slot = msg(l, sel_("copy")); release(old); }

// ---- textures ---------------------------------------------------------------------------------------
static xtex *tx(id self) { return *state(self); }
static unsigned long long t_width(id self, SEL cmd) { (void)cmd; return tx(self)->w; }
static unsigned long long t_height(id self, SEL cmd) { (void)cmd; return tx(self)->ht; }
static unsigned long long t_one(id self, SEL cmd) { (void)self; (void)cmd; return 1; }
static unsigned long long t_zero(id self, SEL cmd) { (void)self; (void)cmd; return 0; }
static unsigned long long t_format(id self, SEL cmd) { (void)cmd; return tx(self)->format; }
static unsigned long long t_type(id self, SEL cmd) { (void)cmd; return tx(self)->type; }
static unsigned long long t_usage(id self, SEL cmd) { (void)cmd; return tx(self)->usage; }
static unsigned long long t_mips(id self, SEL cmd) { (void)cmd; return tx(self)->mips; }
static unsigned long long t_storage(id self, SEL cmd) { (void)cmd; return tx(self)->opts >> 4 & 0xf; }
static unsigned long long t_options(id self, SEL cmd) { (void)cmd; return tx(self)->opts; }
static id t_nil(id self, SEL cmd) { (void)self; (void)cmd; return 0; }
static void *t_surface(id self, SEL cmd) { (void)cmd; return tx(self)->surface; }
static unsigned long long t_plane(id self, SEL cmd) { (void)cmd; return tx(self)->plane; }
static id t_label(id self, SEL cmd) { (void)cmd; return tx(self)->label; }
static void t_set_label(id self, SEL cmd, id l) { (void)cmd; set_label(&tx(self)->label, l); }
// replaceRegion:mipmapLevel:withBytes:bytesPerRow: (a 2D region)
static void t_replace(id self, SEL cmd, mtlregion r, unsigned long long level, const void *bytes, unsigned long long bpr) {
    (void)cmd;
    if (!XW(xw_texture_replace, tx(self)->h, r.x, r.y, r.w, r.h, level, bytes, bpr)) say("XnuwinMetal: replaceRegion: %s%s\n", bridge_error(), "");
}
// getBytes:bytesPerRow:fromRegion:mipmapLevel:
static void t_get_bytes(id self, SEL cmd, void *out, unsigned long long bpr, mtlregion r, unsigned long long level) {
    (void)cmd;
    if (!XW(xw_texture_get_bytes, tx(self)->h, out, bpr, r.x, r.y, r.w, r.h, level)) say("XnuwinMetal: getBytes: %s%s\n", bridge_error(), "");
}
static void surf_release(void *s);
static void t_dealloc(id self, SEL cmd) {
    (void)cmd;
    xtex *t = *state(self);
    if (t) { XW(xw_texture_release, t->h); release(t->label); if (t->surface) surf_release(t->surface); free(t); }
    super_dealloc(self, texture_class);
}

// ---- IOSurface-backed textures ---------------------------------------------------------------------
// The texture is the GPU's own; its IOSurface's pixels are copied in when it is made, and back out when a command
// buffer that drew into it completes (texture_sync_out), before its drawables are presented: what CoreAnimation and
// WindowServer read is the IOSurface. (xnulinux does the same for color surfaces.)
static struct {
    int (*lock)(void *, unsigned, unsigned *), (*unlock)(void *, unsigned, unsigned *);
    void *(*base)(void *), *(*base_plane)(void *, size_t);
    size_t (*bpr)(void *), (*bpr_plane)(void *, size_t), (*planes)(void *);
    void *(*retain)(void *); void (*release)(void *);
} surf;
static int surf_open(void) {
    if (surf.lock) return 0;
    void *(*open)(const char *, int) = dlsym(RTLD_DEFAULT, "dlopen");
    void *io = open("/System/Library/Frameworks/IOSurface.framework/IOSurface", 1);
    void *cf = open("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    if (!io || !cf) return -1;
    *(void **)&surf.unlock = dlsym(io, "IOSurfaceUnlock");
    *(void **)&surf.base = dlsym(io, "IOSurfaceGetBaseAddress");
    *(void **)&surf.base_plane = dlsym(io, "IOSurfaceGetBaseAddressOfPlane");
    *(void **)&surf.bpr = dlsym(io, "IOSurfaceGetBytesPerRow");
    *(void **)&surf.bpr_plane = dlsym(io, "IOSurfaceGetBytesPerRowOfPlane");
    *(void **)&surf.planes = dlsym(io, "IOSurfaceGetPlaneCount");
    *(void **)&surf.retain = dlsym(cf, "CFRetain");
    *(void **)&surf.release = dlsym(cf, "CFRelease");
    *(void **)&surf.lock = dlsym(io, "IOSurfaceLock");
    return surf.lock && surf.unlock && surf.base ? 0 : -1;
}
static void surf_release(void *s) { surf.release(s); }
static void *surf_pixels(xtex *t, u64 *bpr) {
    int planar = surf.planes(t->surface) > 0;
    *bpr = planar ? surf.bpr_plane(t->surface, t->plane) : surf.bpr(t->surface);
    return planar ? surf.base_plane(t->surface, t->plane) : surf.base(t->surface);
}
// the GPU's pixels into the IOSurface (after a command buffer that drew into the texture completed)
void texture_sync_out(id tex) {
    if (class_of(tex) != texture_class) return;
    xtex *t = tx(tex);
    if (!t->surface || surf.lock(t->surface, 0, 0)) return;
    u64 bpr;
    void *p = surf_pixels(t, &bpr);
    if (p && !XW(xw_texture_get_bytes, t->h, p, bpr, 0, 0, t->w, t->ht, 0)) say("XnuwinMetal: IOSurface out: %s%s\n", bridge_error(), "");
    surf.unlock(t->surface, 0, 0);
}
int texture_has_surface(id tex) { return class_of(tex) == texture_class && tx(tex)->surface; }

static id d_new_texture(id self, SEL cmd, id desc);
// newTextureWithDescriptor:iosurface:plane:
static id d_new_texture_surface(id self, SEL cmd, id desc, void *surface, unsigned long long plane) {
    if (!surface || surf_open()) return d_new_texture(self, cmd, desc);
    id d = msg(desc, sel_("copy"));
    msg(d, sel_("setStorageMode:"), 1ul);                     // managed: the CPU copies in and out
    id tex = d_new_texture(self, cmd, d);
    release(d);
    if (!tex) return 0;
    xtex *t = tx(tex);
    t->surface = surf.retain(surface);
    t->plane = plane;
    if (!surf.lock(surface, 1, 0)) {                         // read-only: its pixels so far
        u64 bpr;
        void *p = surf_pixels(t, &bpr);
        if (p) XW(xw_texture_replace, t->h, 0, 0, t->w, t->ht, 0, p, bpr);
        surf.unlock(surface, 1, 0);
    }
    return tex;
}
static id d_new_texture_surface_slice(id self, SEL cmd, id desc, void *surface, unsigned long long plane, unsigned long long slice) {
    (void)slice;
    return d_new_texture_surface(self, cmd, desc, surface, plane);
}

static id d_new_texture(id self, SEL cmd, id desc) {
    (void)self; (void)cmd;
    if (!desc) return 0;
    xtex t = { 0, u(desc, "textureType"), u(desc, "pixelFormat"), u(desc, "width"), u(desc, "height"),
               u(desc, "mipmapLevelCount"), u(desc, "usage"), u(desc, "resourceOptions"), 0 };
    if (!(t.h = XW(xw_texture_new, g_xdev, t.type, t.format, t.w, t.ht, t.mips, t.usage, t.opts))) {
        say("XnuwinMetal: texture: %s%s\n", bridge_error(), "");
        return 0;
    }
    xtex *p = calloc(1, sizeof *p);
    *p = t;
    return new_object(texture_class, p);
}

// ---- render pipelines -------------------------------------------------------------------------------
static id rp_label(id self, SEL cmd) { (void)cmd; return ((xrpipe *)*state(self))->label; }
static void rp_dealloc(id self, SEL cmd) {
    (void)cmd;
    xrpipe *p = *state(self);
    if (p) { XW(xw_render_pipeline_release, p->h); release(p->label); free(p); }
    super_dealloc(self, rpipe_class);
}
// newRenderPipelineStateWithDescriptor:error: (color attachment 0 and the depth format; no blending yet)
static id d_render_pipeline(id self, SEL cmd, id desc, id *err) {
    (void)self; (void)cmd;
    if (err) *err = 0;
    u64 vf = desc ? function_handle(msg(desc, sel_("vertexFunction"))) : 0;
    u64 ff = desc ? function_handle(msg(desc, sel_("fragmentFunction"))) : 0;
    if (!vf) { if (err) *err = error_with("CompilerError", 1, "no vertex function of this device"); return 0; }
    id att = msg(msg(desc, sel_("colorAttachments")), sel_("objectAtIndexedSubscript:"), 0ul);
    u64 h = XW(xw_render_pipeline_new, g_xdev, vf, ff, att ? u(att, "pixelFormat") : 0, u(desc, "depthAttachmentPixelFormat"));
    if (!h) { if (err) *err = error_with("CompilerError", 1, bridge_error()); return 0; }
    xrpipe *p = calloc(1, sizeof *p);
    p->h = h;
    return new_object(rpipe_class, p);
}
static id d_render_pipeline_opts(id self, SEL cmd, id desc, unsigned long long opts, id *reflection, id *err) {
    (void)opts;
    if (reflection) *reflection = 0;
    return d_render_pipeline(self, cmd, desc, err);
}

int texture_classes(void) {
    static const char *const tp[] = { "MTLTexture", "MTLResource", 0 }, *const pp[] = { "MTLRenderPipelineState", 0 };
    Class t = texture_class = make_class("XnuwinMetalTexture", 0, tp);
    Class p = rpipe_class = make_class("XnuwinMetalRenderPipeline", 0, pp);
    if (!t || !p) return -1;
    add_method(t, "width", t_width, "Q16@0:8");
    add_method(t, "height", t_height, "Q16@0:8");
    add_method(t, "depth", t_one, "Q16@0:8");
    add_method(t, "arrayLength", t_one, "Q16@0:8");
    add_method(t, "sampleCount", t_one, "Q16@0:8");
    add_method(t, "mipmapLevelCount", t_mips, "Q16@0:8");
    add_method(t, "pixelFormat", t_format, "Q16@0:8");
    add_method(t, "textureType", t_type, "Q16@0:8");
    add_method(t, "usage", t_usage, "Q16@0:8");
    add_method(t, "storageMode", t_storage, "Q16@0:8");
    add_method(t, "resourceOptions", t_options, "Q16@0:8");
    add_method(t, "isFramebufferOnly", t_zero, "c16@0:8");
    add_method(t, "iosurface", t_surface, "^v16@0:8");
    add_method(t, "iosurfacePlane", t_plane, "Q16@0:8");
    add_method(t, "parentTexture", t_nil, "@16@0:8");
    add_method(t, "buffer", t_nil, "@16@0:8");
    add_method(t, "replaceRegion:mipmapLevel:withBytes:bytesPerRow:", t_replace, "v80@0:8{?={?=QQQ}{?=QQQ}}16Q64r^v72Q80");
    add_method(t, "getBytes:bytesPerRow:fromRegion:mipmapLevel:", t_get_bytes, "v80@0:8^v16Q24{?={?=QQQ}{?=QQQ}}32Q80");
    add_method(t, "device", obj_device, "@16@0:8");
    add_method(t, "label", t_label, "@16@0:8");
    add_method(t, "setLabel:", t_set_label, "v24@0:8@16");
    add_method(t, "dealloc", t_dealloc, "v16@0:8");
    add_method(p, "device", obj_device, "@16@0:8");
    add_method(p, "label", rp_label, "@16@0:8");
    add_method(p, "dealloc", rp_dealloc, "v16@0:8");
    register_class(t); register_class(p);
    return 0;
}
void device_texture_methods(Class dev) {
    add_method(dev, "newTextureWithDescriptor:", d_new_texture, "@24@0:8@16");
    add_method(dev, "newTextureWithDescriptor:iosurface:plane:", d_new_texture_surface, "@40@0:8@16^{__IOSurface=}24Q32");
    add_method(dev, "newTextureWithDescriptor:iosurface:plane:slice:", d_new_texture_surface_slice, "@48@0:8@16^{__IOSurface=}24Q32Q40");
    add_method(dev, "newRenderPipelineStateWithDescriptor:error:", d_render_pipeline, "@32@0:8@16^@24");
    add_method(dev, "newRenderPipelineStateWithDescriptor:options:reflection:error:", d_render_pipeline_opts, "@48@0:8@16Q24^@32^@40");
}
