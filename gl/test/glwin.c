// A window drawn with OpenGL, moving, and how many frames a second reach the screen:   glwin [core] [SECONDS]
extern int printf(const char *, ...), atoi(const char *), fflush(void *); extern void *dlopen(const char *, int), *dlsym(void *, const char *); extern unsigned long long clock_gettime_nsec_np(int);
typedef void *id; typedef struct { double x, y, w, h; } rect;
static id (*cls)(const char *), (*sel)(const char *); static void *msg;
#define M(ret, ...) ((ret (*)(id, id, ##__VA_ARGS__))msg)
#define G(ret, n, ...) ret (*n)(__VA_ARGS__) = dlsym(gl, #n)
int main(int argc, char **argv) {
    int core = argc > 1 && argv[1][0] == 'c'; double secs = argc > 1 + core ? atoi(argv[1 + core]) : 8;
    dlopen("/System/Library/Frameworks/Cocoa.framework/Cocoa", 2); void *gl = dlopen("/System/Library/Frameworks/OpenGL.framework/OpenGL", 2), *oc = dlopen("/usr/lib/libobjc.A.dylib", 2);
    cls = dlsym(oc, "objc_getClass"); sel = dlsym(oc, "sel_registerName"); msg = dlsym(oc, "objc_msgSend"); ((id (*)(void))dlsym(oc, "objc_autoreleasePoolPush"))();
    id app = M(id)(cls("NSApplication"), sel("sharedApplication")); M(int, long)(app, sel("setActivationPolicy:"), 0);
    id w = M(id, rect, long, long, int)(M(id)(cls("NSWindow"), sel("alloc")), sel("initWithContentRect:styleMask:backing:defer:"), (rect){ 260, 160, 640, 400 }, 3, 2, 0);
    M(void, id)(w, sel("setTitle:"), M(id, const char *)(cls("NSString"), sel("stringWithUTF8String:"), core ? "OpenGL 4.1 core" : "OpenGL 2.1"));
    int at[] = { 5, 8, 24, 73, core ? 99 : 0, 0x4100, 0 };
    id pf = M(id, int *)(M(id)(cls("NSOpenGLPixelFormat"), sel("alloc")), sel("initWithAttributes:"), at), cx = M(id, id, id)(M(id)(cls("NSOpenGLContext"), sel("alloc")), sel("initWithFormat:shareContext:"), pf, 0); if (!cx) { printf("FAIL no context\n"); return 1; }
    M(void, id)(w, sel("makeKeyAndOrderFront:"), 0); M(void, int)(app, sel("activateIgnoringOtherApps:"), 1); M(void, id)(cx, sel("setView:"), M(id)(w, sel("contentView"))); M(void)(cx, sel("makeCurrentContext")); M(void)(cx, sel("update"));
    G(const char *, glGetString, unsigned); G(unsigned, glGetError, void); G(void, glEnable, unsigned); G(void, glScissor, int, int, int, int); G(void, glViewport, int, int, int, int); G(void, glClearColor, float, float, float, float); G(void, glClear, unsigned);
    printf("%s | %s\n", glGetString(0x1F01), glGetString(0x1F02)); fflush(0);
    unsigned long long t = clock_gettime_nsec_np(8), now; int n = 0; id loop = M(id)(cls("NSRunLoop"), sel("currentRunLoop"));
    do { M(void, id)(loop, sel("runUntilDate:"), M(id, double)(cls("NSDate"), sel("dateWithTimeIntervalSinceNow:"), 0.0005));
        now = clock_gettime_nsec_np(8); int x = (int)((now - t) / 4000000 % 540);
        glViewport(0, 0, 640, 400); glEnable(0xC11); glScissor(0, 0, 640, 400); glClearColor(.1f, .2f, .7f, 1); glClear(0x4000); glScissor(x, 100, 100, 200); glClearColor(1, .6f, 0, 1); glClear(0x4000); M(void)(cx, sel("flushBuffer")); n++;
    } while (now - t < secs * 1e9);
    printf("%d frames, %.1f frames/s, GL error 0x%x\n", n, n * 1e9 / (now - t), glGetError()); return 0;
}
