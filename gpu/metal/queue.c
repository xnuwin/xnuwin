// MTLCommandQueue, MTLCommandBuffer, MTLComputeCommandEncoder and MTLBlitCommandEncoder on the runtime's. commit
// hands the command buffer over; a thread of libdispatch's then waits for it in the bridge (no callback crosses
// from Windows code), marks it completed and calls the completed handlers.
#include "mtl.h"

static Class queue_class, cb_class, compute_class, blit_class, render_class;

typedef struct { u64 h; id label; } xqueue;
enum { NOT_ENQUEUED, ENQUEUED, COMMITTED, SCHEDULED, COMPLETED, ERROR };
typedef struct {
    u64 h;
    volatile long status, called;   // called: the completed handlers have run
    id queue, label;
    void *done[8];                  // completed handlers (blocks)
    int ndone;
    id surfaces[8];                 // IOSurface-backed textures drawn into: copied out when it completes
    int nsurfaces;
    id drawables[4];                // presentDrawable:, presented after that
    int ndrawables;
    u64 t_commit;                   // XNUWIN_METAL_TIMING: when it was committed (mach time)
} xcb;

// XNUWIN_METAL_TIMING: every 120 command buffers that presented, the average time from commit to completed (the
// GPU and the wait for it) and to presented (the IOSurface copies too), on stderr
static int timing = -1;
static u64 (*mach_time)(void);
static u64 tm_wait, tm_copy, tm_n, tm_max;
static void timing_init(void) {
    if (timing >= 0) return;
    timing = getenv("XNUWIN_METAL_TIMING") != 0;
    mach_time = (u64 (*)(void))dlsym(RTLD_DEFAULT, "mach_absolute_time");
}
typedef struct { u64 h; id cb; int ended; } xenc;

static void set_label(id *slot, id l) { id old = *slot; *slot = msg(l, sel_("copy")); release(old); }

// ---- the queue -------------------------------------------------------------------------------------
static id q_label(id self, SEL cmd) { (void)cmd; return ((xqueue *)*state(self))->label; }
static void q_set_label(id self, SEL cmd, id l) { (void)cmd; set_label(&((xqueue *)*state(self))->label, l); }
static void q_dealloc(id self, SEL cmd) {
    (void)cmd;
    xqueue *q = *state(self);
    if (q) { XW(xw_queue_release, q->h); release(q->label); free(q); }
    super_dealloc(self, queue_class);
}
static id q_command_buffer(id self, SEL cmd) {
    (void)cmd;
    u64 h = XW(xw_command_buffer_new, ((xqueue *)*state(self))->h);
    if (!h) { say("XnuwinMetal: command buffer: %s%s\n", bridge_error(), ""); return 0; }
    xcb *c = calloc(1, sizeof *c);
    if (!c) { XW(xw_command_buffer_release, h); return 0; }
    c->h = h;
    c->queue = retain(self);
    return autorelease(new_object(cb_class, c));
}

// ---- the command buffer ------------------------------------------------------------------------------
static void finished(xcb *c, id self) {
    _Bool (*cas)(long, long, volatile long *) = dlsym(RTLD_DEFAULT, "OSAtomicCompareAndSwapLong");
    if (!cas(0, 1, &c->called)) return;
    u64 t1 = timing > 0 && c->t_commit ? mach_time() : 0;
    for (int i = 0; i < c->nsurfaces; i++) { texture_sync_out(c->surfaces[i]); release(c->surfaces[i]); }
    if (t1 && c->ndrawables) {
        u64 t2 = mach_time(); tm_wait += t1 - c->t_commit; tm_copy += t2 - t1; if (t2 - c->t_commit > tm_max) tm_max = t2 - c->t_commit;
        if (++tm_n % 120 == 0) {
            char b[160];
            int (*sn)(char *, unsigned long, const char *, ...) = dlsym(RTLD_DEFAULT, "snprintf");
            sn(b, sizeof b, "commit to completed %.2f ms, then %.2f ms of IOSurface copies (average of 120; longest %.2f ms)",
               tm_wait / 120 / 1e6, tm_copy / 120 / 1e6, tm_max / 1e6);
            say("XnuwinMetal: %s%s\n", b, "");
            tm_wait = tm_copy = tm_max = 0;
        }
    }
    c->nsurfaces = 0;
    for (int i = 0; i < c->ndrawables; i++) { msg(c->drawables[i], sel_("present")); release(c->drawables[i]); }
    c->ndrawables = 0;
    c->status = (long)XW(xw_command_buffer_status, c->h);
    for (int i = 0; i < c->ndone; i++) { ((block *)c->done[i])->invoke(c->done[i], self); block_release(c->done[i]); }
    c->ndone = 0;
}
static void waiter(void *self) {
    xcb *c = *state(self);
    XW(xw_command_buffer_wait, c->h, 0);
    finished(c, self);
    release(self);                                         // commit's reference
}
static void cb_commit(id self, SEL cmd) {
    (void)cmd;
    xcb *c = *state(self);
    if (c->status >= COMMITTED) return;
    if (!XW(xw_command_buffer_commit, c->h)) { say("XnuwinMetal: commit: %s%s\n", bridge_error(), ""); c->status = ERROR; return; }
    c->status = SCHEDULED;
    timing_init();
    if (timing > 0) c->t_commit = mach_time();
    void *(*global_queue)(long, unsigned long) = dlsym(RTLD_DEFAULT, "dispatch_get_global_queue");
    void (*async_f)(void *, void *, void (*)(void *)) = dlsym(RTLD_DEFAULT, "dispatch_async_f");
    async_f(global_queue(0, 0), retain(self), waiter);
}
static void cb_wait(id self, SEL cmd) {
    (void)cmd;
    xcb *c = *state(self);
    if (c->status < SCHEDULED || c->status == ERROR) return;
    XW(xw_command_buffer_wait, c->h, 0);
    finished(c, self);                                     // or the waiter thread does: then wait for it
    void (*us)(unsigned) = dlsym(RTLD_DEFAULT, "usleep");
    while (c->status < COMPLETED) us(100);
}
// presentDrawable: (and its timed forms): presented once the command buffer completed and its IOSurfaces are filled
static void cb_present(id self, SEL cmd, id drawable) {
    (void)cmd;
    xcb *c = *state(self);
    if (drawable && c->ndrawables < 4) c->drawables[c->ndrawables++] = retain(drawable);
}
static void cb_present_at(id self, SEL cmd, id drawable, double t) { (void)t; cb_present(self, cmd, drawable); }
static void cb_nothing(id self, SEL cmd) { (void)self; (void)cmd; }
static unsigned long long cb_status(id self, SEL cmd) { (void)cmd; return (unsigned long long)((xcb *)*state(self))->status; }
static id cb_nil(id self, SEL cmd) { (void)self; (void)cmd; return 0; }
static void cb_add_completed(id self, SEL cmd, void *blk) {
    (void)cmd;
    xcb *c = *state(self);
    if (c->ndone < 8) c->done[c->ndone++] = block_copy(blk);
}
static id cb_queue(id self, SEL cmd) { (void)cmd; return ((xcb *)*state(self))->queue; }
static id cb_label(id self, SEL cmd) { (void)cmd; return ((xcb *)*state(self))->label; }
static void cb_set_label(id self, SEL cmd, id l) { (void)cmd; set_label(&((xcb *)*state(self))->label, l); }
static double cb_time(id self, SEL cmd) { (void)self; (void)cmd; return 0; }
static void cb_dealloc(id self, SEL cmd) {
    (void)cmd;
    xcb *c = *state(self);
    if (c) {
        XW(xw_command_buffer_release, c->h);
        for (int i = 0; i < c->ndone; i++) block_release(c->done[i]);
        release(c->queue); release(c->label);
        free(c);
    }
    super_dealloc(self, cb_class);
}

static id new_encoder(Class k, u64 h, id cb) {
    xenc *e = calloc(1, sizeof *e);
    if (!e) return 0;
    e->h = h;
    e->cb = retain(cb);
    return autorelease(new_object(k, e));
}
static id cb_compute(id self, SEL cmd) {
    (void)cmd;
    u64 h = XW(xw_compute_encoder_new, ((xcb *)*state(self))->h);
    if (!h) { say("XnuwinMetal: compute encoder: %s%s\n", bridge_error(), ""); return 0; }
    return new_encoder(compute_class, h, self);
}
static id cb_compute_type(id self, SEL cmd, unsigned long long type) { (void)type; return cb_compute(self, cmd); }
// renderCommandEncoderWithDescriptor: (Metal's MTLRenderPassDescriptor: color attachment 0, for now)
static id cb_render(id self, SEL cmd, id desc) {
    (void)cmd;
    id att = desc ? msg(msg(desc, sel_("colorAttachments")), sel_("objectAtIndexedSubscript:"), 0ul) : 0;
    u64 t = att ? texture_handle(msg(att, sel_("texture"))) : 0;
    if (!t) { say("XnuwinMetal: render pass: color attachment 0 is not a texture of this device%s%s\n", "", ""); return 0; }
    double clear[4] = { 0, 0, 0, 0 };
    msg_stret(clear, att, "clearColor");
    xcb *c = *state(self);
    id tex = msg(att, sel_("texture"));
    if (texture_has_surface(tex) && c->nsurfaces < 8) c->surfaces[c->nsurfaces++] = retain(tex);
    u64 h = XW(xw_render_encoder_new, ((xcb *)*state(self))->h, t, (u64)msg(att, sel_("level")),
               (u64)msg(att, sel_("loadAction")), (u64)msg(att, sel_("storeAction")), clear);
    if (!h) { say("XnuwinMetal: render encoder: %s%s\n", bridge_error(), ""); return 0; }
    return new_encoder(render_class, h, self);
}
static id cb_blit(id self, SEL cmd) {
    (void)cmd;
    u64 h = XW(xw_blit_encoder_new, ((xcb *)*state(self))->h);
    if (!h) { say("XnuwinMetal: blit encoder: %s%s\n", bridge_error(), ""); return 0; }
    return new_encoder(blit_class, h, self);
}

// ---- encoders ----------------------------------------------------------------------------------------
static xenc *enc(id self) { return *state(self); }
static void e_dealloc(id self, SEL cmd) {
    (void)cmd;
    xenc *e = *state(self);
    Class (*object_class)(id) = dlsym(RTLD_DEFAULT, "object_getClass");
    Class k = object_class(self);
    if (e) { release(e->cb); free(e); }                     // an encoder never ended is dropped with its command buffer
    super_dealloc(self, k);
}
static id e_device(id self, SEL cmd) { (void)self; (void)cmd; return g_device; }

static void c_set_pipeline(id self, SEL cmd, id p) {
    (void)cmd;
    u64 ph = pipeline_handle(p);
    if (!ph || !XW(xw_compute_set_pipeline, enc(self)->h, ph)) say("XnuwinMetal: setComputePipelineState: %s%s\n", ph ? bridge_error() : "not one of ours", "");
}
static void c_set_buffer(id self, SEL cmd, id buf, unsigned long long offset, unsigned long long index) {
    (void)cmd;
    xbuf *b = buffer_of(buf);
    if (!XW(xw_compute_set_buffer, enc(self)->h, b ? b->h : 0, offset, index)) say("XnuwinMetal: setBuffer: %s%s\n", bridge_error(), "");
}
static void c_set_bytes(id self, SEL cmd, const void *bytes, unsigned long long len, unsigned long long index) {
    (void)cmd;
    if (!XW(xw_compute_set_bytes, enc(self)->h, bytes, len, index)) say("XnuwinMetal: setBytes: %s%s\n", bridge_error(), "");
}
static void dispatch(id self, int threads, mtlsize g, mtlsize t) {
    u64 gs[3] = { g.w, g.h, g.d }, ts[3] = { t.w, t.h, t.d };
    if (!XW(xw_compute_dispatch, enc(self)->h, threads, gs, ts)) say("XnuwinMetal: dispatch: %s%s\n", bridge_error(), "");
}
static void c_dispatch_threads(id self, SEL cmd, mtlsize g, mtlsize t) { (void)cmd; dispatch(self, 1, g, t); }
static void c_dispatch_groups(id self, SEL cmd, mtlsize g, mtlsize t) { (void)cmd; dispatch(self, 0, g, t); }
static void c_end(id self, SEL cmd) {
    (void)cmd;
    xenc *e = enc(self);
    if (e->ended) return;
    e->ended = 1;
    if (!XW(xw_compute_end, e->h)) say("XnuwinMetal: endEncoding: %s%s\n", bridge_error(), "");
}

// ---- the render encoder -----------------------------------------------------------------------------
static void r_set_pipeline(id self, SEL cmd, id p) {
    (void)cmd;
    u64 ph = render_pipeline_handle(p);
    if (!ph || !XW(xw_render_set_pipeline, enc(self)->h, ph)) say("XnuwinMetal: setRenderPipelineState: %s%s\n", ph ? bridge_error() : "not one of ours", "");
}
static void r_buffer(id self, int stage, id buf, unsigned long long offset, unsigned long long index) {
    xbuf *b = buffer_of(buf);
    if (!XW(xw_render_set_buffer, enc(self)->h, stage, b ? b->h : 0, offset, index)) say("XnuwinMetal: set buffer: %s%s\n", bridge_error(), "");
}
static void r_vbuffer(id self, SEL cmd, id b, unsigned long long o, unsigned long long i) { (void)cmd; r_buffer(self, 0, b, o, i); }
static void r_fbuffer(id self, SEL cmd, id b, unsigned long long o, unsigned long long i) { (void)cmd; r_buffer(self, 1, b, o, i); }
static void r_bytes(id self, int stage, const void *bytes, unsigned long long len, unsigned long long index) {
    if (!XW(xw_render_set_bytes, enc(self)->h, stage, bytes, len, index)) say("XnuwinMetal: set bytes: %s%s\n", bridge_error(), "");
}
static void r_vbytes(id self, SEL cmd, const void *b, unsigned long long l, unsigned long long i) { (void)cmd; r_bytes(self, 0, b, l, i); }
static void r_fbytes(id self, SEL cmd, const void *b, unsigned long long l, unsigned long long i) { (void)cmd; r_bytes(self, 1, b, l, i); }
static void r_ftexture(id self, SEL cmd, id t, unsigned long long index) {
    (void)cmd;
    if (!XW(xw_render_set_fragment_texture, enc(self)->h, texture_handle(t), index)) say("XnuwinMetal: setFragmentTexture: %s%s\n", bridge_error(), "");
}
static void r_draw_n(id self, SEL cmd, unsigned long long prim, unsigned long long start, unsigned long long count, unsigned long long n) {
    (void)cmd;
    if (!XW(xw_render_draw, enc(self)->h, prim, start, count, n)) say("XnuwinMetal: drawPrimitives: %s%s\n", bridge_error(), "");
}
static void r_draw(id self, SEL cmd, unsigned long long prim, unsigned long long start, unsigned long long count) { r_draw_n(self, cmd, prim, start, count, 1); }
static void r_end(id self, SEL cmd) {
    (void)cmd;
    xenc *e = enc(self);
    if (e->ended) return;
    e->ended = 1;
    if (!XW(xw_render_end, e->h)) say("XnuwinMetal: endEncoding: %s%s\n", bridge_error(), "");
}
static void r_nothing(id self, SEL cmd) { (void)self; (void)cmd; }

static void bl_fill(id self, SEL cmd, id buf, NSRANGE_ARGS, unsigned char value) {
    (void)cmd;
    xbuf *b = buffer_of(buf);
    if (!b || !XW(xw_blit_fill, enc(self)->h, b->h, loc, len, value)) say("XnuwinMetal: fillBuffer: %s%s\n", b ? bridge_error() : "not one of ours", "");
}
static void bl_copy(id self, SEL cmd, id src, unsigned long long so, id dst, unsigned long long dof, unsigned long long size) {
    (void)cmd;
    xbuf *s = buffer_of(src), *d = buffer_of(dst);
    if (!s || !d || !XW(xw_blit_copy, enc(self)->h, s->h, so, d->h, dof, size)) say("XnuwinMetal: copyFromBuffer: %s%s\n", s && d ? bridge_error() : "not ours", "");
}
static void bl_end(id self, SEL cmd) {
    (void)cmd;
    xenc *e = enc(self);
    if (e->ended) return;
    e->ended = 1;
    if (!XW(xw_blit_end, e->h)) say("XnuwinMetal: endEncoding: %s%s\n", bridge_error(), "");
}

int queue_classes(void) {
    static const char *const qp[] = { "MTLCommandQueue", 0 }, *const cp[] = { "MTLCommandBuffer", 0 },
                             *const kp[] = { "MTLComputeCommandEncoder", "MTLCommandEncoder", 0 },
                             *const bp[] = { "MTLBlitCommandEncoder", "MTLCommandEncoder", 0 },
                             *const rp[] = { "MTLRenderCommandEncoder", "MTLCommandEncoder", 0 };
    Class q = queue_class = make_class("XnuwinMetalCommandQueue", 0, qp);
    Class c = cb_class = make_class("XnuwinMetalCommandBuffer", 0, cp);
    Class k = compute_class = make_class("XnuwinMetalComputeEncoder", 0, kp);
    Class b = blit_class = make_class("XnuwinMetalBlitEncoder", 0, bp);
    Class r = render_class = make_class("XnuwinMetalRenderEncoder", 0, rp);
    if (!q || !c || !k || !b || !r) return -1;
    add_method(q, "commandBuffer", q_command_buffer, "@16@0:8");
    add_method(q, "commandBufferWithUnretainedReferences", q_command_buffer, "@16@0:8");
    add_method(q, "device", obj_device, "@16@0:8");
    add_method(q, "label", q_label, "@16@0:8");
    add_method(q, "setLabel:", q_set_label, "v24@0:8@16");
    add_method(q, "dealloc", q_dealloc, "v16@0:8");

    add_method(c, "commit", cb_commit, "v16@0:8");
    add_method(c, "presentDrawable:", cb_present, "v24@0:8@16");
    add_method(c, "presentDrawable:atTime:", cb_present_at, "v32@0:8@16d24");
    add_method(c, "presentDrawable:afterMinimumDuration:", cb_present_at, "v32@0:8@16d24");
    add_method(c, "enqueue", cb_nothing, "v16@0:8");
    add_method(c, "waitUntilCompleted", cb_wait, "v16@0:8");
    add_method(c, "waitUntilScheduled", cb_nothing, "v16@0:8");
    add_method(c, "status", cb_status, "Q16@0:8");
    add_method(c, "error", cb_nil, "@16@0:8");
    add_method(c, "addCompletedHandler:", cb_add_completed, "v24@0:8@?16");
    add_method(c, "addScheduledHandler:", cb_add_completed, "v24@0:8@?16");
    add_method(c, "computeCommandEncoder", cb_compute, "@16@0:8");
    add_method(c, "computeCommandEncoderWithDispatchType:", cb_compute_type, "@24@0:8Q16");
    add_method(c, "blitCommandEncoder", cb_blit, "@16@0:8");
    add_method(c, "renderCommandEncoderWithDescriptor:", cb_render, "@24@0:8@16");
    add_method(c, "commandQueue", cb_queue, "@16@0:8");
    add_method(c, "device", obj_device, "@16@0:8");
    add_method(c, "label", cb_label, "@16@0:8");
    add_method(c, "setLabel:", cb_set_label, "v24@0:8@16");
    add_method(c, "GPUStartTime", cb_time, "d16@0:8");
    add_method(c, "GPUEndTime", cb_time, "d16@0:8");
    add_method(c, "dealloc", cb_dealloc, "v16@0:8");

    add_method(k, "setComputePipelineState:", c_set_pipeline, "v24@0:8@16");
    add_method(k, "setBuffer:offset:atIndex:", c_set_buffer, "v40@0:8@16Q24Q32");
    add_method(k, "setBytes:length:atIndex:", c_set_bytes, "v40@0:8^v16Q24Q32");
    add_method(k, "dispatchThreads:threadsPerThreadgroup:", c_dispatch_threads, "v64@0:8{?=QQQ}16{?=QQQ}40");
    add_method(k, "dispatchThreadgroups:threadsPerThreadgroup:", c_dispatch_groups, "v64@0:8{?=QQQ}16{?=QQQ}40");
    add_method(k, "endEncoding", c_end, "v16@0:8");
    add_method(k, "device", e_device, "@16@0:8");
    add_method(k, "dealloc", e_dealloc, "v16@0:8");

    add_method(b, "fillBuffer:range:value:", bl_fill, "v41@0:8@16{_NSRange=QQ}24C40");
    add_method(b, "copyFromBuffer:sourceOffset:toBuffer:destinationOffset:size:", bl_copy, "v56@0:8@16Q24@32Q40Q48");
    add_method(b, "endEncoding", bl_end, "v16@0:8");
    add_method(b, "device", e_device, "@16@0:8");
    add_method(b, "dealloc", e_dealloc, "v16@0:8");
    add_method(r, "setRenderPipelineState:", r_set_pipeline, "v24@0:8@16");
    add_method(r, "setVertexBuffer:offset:atIndex:", r_vbuffer, "v40@0:8@16Q24Q32");
    add_method(r, "setFragmentBuffer:offset:atIndex:", r_fbuffer, "v40@0:8@16Q24Q32");
    add_method(r, "setVertexBytes:length:atIndex:", r_vbytes, "v40@0:8^v16Q24Q32");
    add_method(r, "setFragmentBytes:length:atIndex:", r_fbytes, "v40@0:8^v16Q24Q32");
    add_method(r, "setFragmentTexture:atIndex:", r_ftexture, "v32@0:8@16Q24");
    add_method(r, "drawPrimitives:vertexStart:vertexCount:", r_draw, "v40@0:8Q16Q24Q32");
    add_method(r, "drawPrimitives:vertexStart:vertexCount:instanceCount:", r_draw_n, "v48@0:8Q16Q24Q32Q40");
    add_method(r, "endEncoding", r_end, "v16@0:8");
    add_method(r, "pushDebugGroup:", r_nothing, "v24@0:8@16");
    add_method(r, "popDebugGroup", r_nothing, "v16@0:8");
    add_method(r, "device", e_device, "@16@0:8");
    add_method(r, "dealloc", e_dealloc, "v16@0:8");
    register_class(q); register_class(c); register_class(k); register_class(b); register_class(r);
    return 0;
}

static id d_new_queue(id self, SEL cmd) {
    (void)self; (void)cmd;
    u64 h = XW(xw_queue_new, g_xdev);
    if (!h) { say("XnuwinMetal: queue: %s%s\n", bridge_error(), ""); return 0; }
    xqueue *q = calloc(1, sizeof *q);
    if (!q) return 0;
    q->h = h;
    return new_object(queue_class, q);
}
static id d_new_queue_max(id self, SEL cmd, unsigned long long n) { (void)n; return d_new_queue(self, cmd); }
void device_queue_methods(Class dev) {
    add_method(dev, "newCommandQueue", d_new_queue, "@16@0:8");
    add_method(dev, "newCommandQueueWithMaxCommandBufferCount:", d_new_queue_max, "@24@0:8Q16");
}
