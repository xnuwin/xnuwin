// macOS x86_64 test: Metal on the screen. An AppKit window whose view is backed by a CAMetalLayer; for about 6 s each
// frame takes the layer's next drawable, draws a rotating triangle over a slowly changing background into it, and
// presents it (presentDrawable:). Run under a desktop (launchd and WindowServer up), from inside the root:
// As an app (MtlWin.app, built by build.sh), started the way a Mac starts apps, through LaunchServices and launchd:
//   open --env XNUWIN_METAL=1 /Users/Shared/MtlWin.app --args [frames] [timer Hz, 60]   (scripts/desktop-run.ps1 -App)
typedef unsigned long size_t;
int printf(const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
int usleep(unsigned);
int atoi(const char *);
typedef struct FILE FILE;
extern FILE *__stdoutp;
int setvbuf(FILE *, char *, int, size_t);
int dup2(int, int);
unsigned long long mach_absolute_time(void);   // nanoseconds on Intel Macs
static unsigned long long t0;
static double secs(void) { return (mach_absolute_time() - t0) / 1e9; }
typedef void *id;
typedef struct { double x, y, w, h; } rect;
typedef struct { double w, h; } size2;
typedef struct { double r, g, b, a; } clearcolor;
static id (*msg)(id, void *, ...);
static void *(*sel)(const char *);
static void *(*cls)(const char *);
static const char *str(id s) { const char *c = s ? (const char *)msg(s, sel("UTF8String")) : 0; return c ? c : "(nil)"; }
static id ns(const char *s) { return msg(cls("NSString"), sel("stringWithUTF8String:"), s); }

static const char *src =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "struct V { float4 pos [[position]]; float4 color; };\n"
    "vertex V vmain(uint vid [[vertex_id]], constant float &angle [[buffer(0)]]) {\n"
    "    const float2 p[3] = { float2(-0.6, -0.5), float2(0.6, -0.5), float2(0.0, 0.7) };\n"
    "    const float4 c[3] = { float4(1, 0, 0, 1), float4(0, 1, 0, 1), float4(0, 0, 1, 1) };\n"
    "    float s = sin(angle), k = cos(angle);\n"
    "    float2 q = float2(p[vid].x * k - p[vid].y * s, p[vid].x * s + p[vid].y * k);\n"
    "    V v; v.pos = float4(q.x * 0.75, q.y, 0, 1); v.color = c[vid]; return v;\n"
    "}\n"
    "fragment float4 fmain(V in [[stage_in]]) { return in.color; }\n";


void exit(int);
static struct { id q, pso, layer; int frames, f, presented, missed; double start, steady; } st;   // steady: when frame 120 was committed
static struct { double begin, wait, work; } ft[150];                  // the first frames: when, waiting for a drawable, the rest
// one frame (a main-queue timer's handler): the layer's next drawable, the triangle at this frame's angle, presented
static void frame(void *ctx) {
    (void)ctx;
    if (st.f >= st.frames) {
        printf("frames: %d presented, %d without a drawable, at %.2f s (%.1f per second)\n", st.presented, st.missed, secs(),
               st.presented / (secs() - st.start));
        if (st.steady > 0) printf("after the first 120 frames: %.1f per second\n", (st.presented - 120) / (secs() - st.steady));
        // the first frames: those that came late (over 50 ms after the one before) or waited long (30 ms)
        double late = 0, wait = 0, work = 0;
        for (int i = 1; i < 150 && i < st.f; i++) {
            late += ft[i].begin - ft[i - 1].begin; wait += ft[i].wait; work += ft[i].work;
            if (ft[i].begin - ft[i - 1].begin > 0.050 || ft[i].wait > 0.030 || ft[i].work > 0.030)
                printf("  frame %3d at %.3f s: %5.1f ms after the last, %5.1f ms for a drawable, %5.1f ms to commit\n", i, ft[i].begin,
                       (ft[i].begin - ft[i - 1].begin) * 1e3, ft[i].wait * 1e3, ft[i].work * 1e3);
        }
        printf("first 150 frames: %.2f s, of it %.2f s waiting for drawables and %.2f s encoding and committing\n", late, wait, work);
        exit(st.presented ? 0 : 1);
    }
    int f = st.f++;
    double t_begin = secs();
    id drawable = msg(st.layer, sel("nextDrawable"));
    double t_got = secs();
    if (!drawable) { st.missed++; return; }
    id tex = msg(drawable, sel("texture"));
    id rpd = msg(cls("MTLRenderPassDescriptor"), sel("renderPassDescriptor"));
    id att = msg(msg(rpd, sel("colorAttachments")), sel("objectAtIndexedSubscript:"), 0ul);
    msg(att, sel("setTexture:"), tex);
    msg(att, sel("setLoadAction:"), 2ul);
    msg(att, sel("setStoreAction:"), 1ul);
    clearcolor bg = { 0.10 + 0.08 * (f % 120) / 120.0, 0.12, 0.20, 1 };
    ((void (*)(id, void *, clearcolor))msg)(att, sel("setClearColor:"), bg);
    id cb = msg(st.q, sel("commandBuffer"));
    id e = msg(cb, sel("renderCommandEncoderWithDescriptor:"), rpd);
    float angle = f / 60.0f;
    msg(e, sel("setRenderPipelineState:"), st.pso);
    msg(e, sel("setVertexBytes:length:atIndex:"), &angle, 4ul, 0ul);
    msg(e, sel("drawPrimitives:vertexStart:vertexCount:"), 3ul, 0ul, 3ul);
    msg(e, sel("endEncoding"));
    msg(cb, sel("presentDrawable:"), drawable);
    msg(cb, sel("commit"));
    if (f < 150) { ft[f].begin = t_begin; ft[f].wait = t_got - t_begin; ft[f].work = secs() - t_got; }
    if (st.presented == 120) st.steady = secs();
    if (!st.presented++) { st.start = secs(); printf("first frame committed at %.2f s (drawable %p, texture %p)\n", st.start, drawable, tex); }
    if (f == 1) {                                             // check: the IOSurface behind the drawable has the frame
        msg(cb, sel("waitUntilCompleted"));
        void *surface = msg(tex, sel("iosurface"));
        void *io = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", 1);
        int (*lock)(void *, unsigned, void *) = dlsym(io, "IOSurfaceLock"), (*unlock)(void *, unsigned, void *) = dlsym(io, "IOSurfaceUnlock");
        unsigned char *(*base)(void *) = dlsym(io, "IOSurfaceGetBaseAddress");
        size_t (*bpr)(void *) = dlsym(io, "IOSurfaceGetBytesPerRow"), (*w)(void *) = dlsym(io, "IOSurfaceGetWidth"), (*h)(void *) = dlsym(io, "IOSurfaceGetHeight");
        if (surface && !lock(surface, 1, 0)) {
            unsigned char *p = base(surface) + bpr(surface) * (h(surface) / 2) + 4 * (w(surface) / 2), *c = base(surface) + 4 * 2;
            printf("IOSurface %p %lux%lu: centre BGRA %u %u %u %u, corner %u %u %u %u\n", surface, (unsigned long)w(surface), (unsigned long)h(surface),
                   p[0], p[1], p[2], p[3], c[0], c[1], c[2], c[3]);
            unlock(surface, 1, 0);
        } else printf("drawable texture has no IOSurface (%p)\n", surface);
    }
}

int main(int argc, char **argv) {
    int frames = argc > 1 ? atoi(argv[1]) : 360, hz = argc > 2 ? atoi(argv[2]) : 60;   // mtlwin [frames] [timer Hz]
    t0 = mach_absolute_time();
    setvbuf(__stdoutp, 0, 2, 0);                              // unbuffered: progress shows even if it hangs
    dup2(2, 1);                                               // and on stderr, which a launchd-started app's log keeps
    void *o = dlopen("/usr/lib/libobjc.A.dylib", 1);
    void *m = dlopen("/System/Library/Frameworks/Metal.framework/Metal", 1);
    dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", 1);
    dlopen("/System/Library/Frameworks/QuartzCore.framework/QuartzCore", 1);
    msg = dlsym(o, "objc_msgSend"); sel = dlsym(o, "sel_registerName"); cls = dlsym(o, "objc_getClass");

    id d = ((id (*)(void))dlsym(m, "MTLCreateSystemDefaultDevice"))();
    if (!d) { printf("no device\n"); return 1; }
    printf("device: %s\n", str(msg(d, sel("name"))));
    id err = 0;
    id lib = msg(d, sel("newLibraryWithSource:options:error:"), ns(src), (id)0, &err);
    if (!lib) { printf("library: %s\n", err ? str(msg(err, sel("description"))) : "?"); return 1; }
    id pd = msg(msg(cls("MTLRenderPipelineDescriptor"), sel("alloc")), sel("init"));
    msg(pd, sel("setVertexFunction:"), msg(lib, sel("newFunctionWithName:"), ns("vmain")));
    msg(pd, sel("setFragmentFunction:"), msg(lib, sel("newFunctionWithName:"), ns("fmain")));
    msg(msg(msg(pd, sel("colorAttachments")), sel("objectAtIndexedSubscript:"), 0ul), sel("setPixelFormat:"), 80ul);   // BGRA8Unorm
    id pso = msg(d, sel("newRenderPipelineStateWithDescriptor:error:"), pd, &err);
    if (!pso) { printf("render pipeline: %s\n", err ? str(msg(err, sel("description"))) : "?"); return 1; }
    id q = msg(d, sel("newCommandQueue"));

    // the window, its view backed by a CAMetalLayer
    id app = msg(cls("NSApplication"), sel("sharedApplication"));
    msg(app, sel("setActivationPolicy:"), 0l);                 // Regular
    rect wframe = { 200, 200, 640, 480 };
    id win = ((id (*)(id, void *, rect, unsigned long, unsigned long, int))msg)(msg(cls("NSWindow"), sel("alloc")),
             sel("initWithContentRect:styleMask:backing:defer:"), wframe, 15ul, 2ul, 0);   // titled, closable, miniaturizable, resizable; buffered
    msg(win, sel("setTitle:"), ns("xnuwin Metal"));
    id layer = msg(cls("CAMetalLayer"), sel("layer"));
    msg(layer, sel("setDevice:"), d);
    msg(layer, sel("setPixelFormat:"), 80ul);
    size2 ds = { 640, 480 };
    ((void (*)(id, void *, size2))msg)(layer, sel("setDrawableSize:"), ds);
    id view = msg(win, sel("contentView"));
    msg(view, sel("setLayer:"), layer);
    msg(view, sel("setWantsLayer:"), 1);
    msg(win, sel("makeKeyAndOrderFront:"), (id)0);
    msg(app, sel("finishLaunching"));
    msg(app, sel("activateIgnoringOtherApps:"), 1);
    printf("window at %.2f s: %p, layer %p\n", secs(), win, layer);
    // frames from a main-queue timer while NSApplication runs the run loop, as an app would (CoreAnimation commits
    // at the end of each pass)
    st.q = q; st.pso = pso; st.layer = layer; st.frames = frames;
    void *(*source_create)(const void *, unsigned long, unsigned long, void *) = dlsym((void *)-2, "dispatch_source_create");
    void (*set_timer)(void *, unsigned long long, unsigned long long, unsigned long long) = dlsym((void *)-2, "dispatch_source_set_timer");
    void (*set_handler)(void *, void (*)(void *)) = dlsym((void *)-2, "dispatch_source_set_event_handler_f");
    void (*set_context)(void *, void *) = dlsym((void *)-2, "dispatch_set_context");
    void (*resume)(void *) = dlsym((void *)-2, "dispatch_resume");
    void *timer = source_create(dlsym((void *)-2, "_dispatch_source_type_timer"), 0, 0, dlsym((void *)-2, "_dispatch_main_q"));
    set_timer(timer, 0, 1000000000ull / (unsigned long long)(hz > 0 ? hz : 60), 1000000ull);
    set_context(timer, &st);
    set_handler(timer, frame);
    resume(timer);
    msg(app, sel("run"));
    return 1;
}
