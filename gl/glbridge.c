// OpenGL on the PC's GPU: XnuwinGL.dylib, macOS code put into a program that uses OpenGL (DYLD_INSERT_LIBRARIES).
//
// Apple's libGL calls every function through a table in the program's context (gl/table.py reads the places out of it).
// A new context's table is filled with stubs (stubs.h, made by gen.py) that write the call into a queue. A Windows
// thread of the context's own, with a context of the Windows driver current for good, takes the calls off and makes them.
// So a call costs a few nanoseconds here, the driver runs beside the program, and Windows' rule that a context belongs to
// one thread doesn't meet macOS programs that use theirs from several. Only calls that return something, or hand over
// memory that may change afterwards, wait.
//
// The program's window: the driver draws into a framebuffer object that stands for framebuffer 0. The swap reads it back and
// puts it into Apple's own software context, which goes on presenting it as before.
//   XNUWIN_GL=0     off      XNUWIN_GL_LOG=1      what it does, and frame times, on stderr
typedef unsigned long long u64; typedef unsigned int u32; typedef unsigned long size_t;
#define MS __attribute__((ms_abi))
extern long (*const volatile no_syscall)(long, ...);
void *dlsym(void *, const char *); void *dlopen(const char *, int); char *getenv(const char *); int unsetenv(const char *); int dprintf(int, const char *, ...), snprintf(char *, size_t, const char *, ...);
void *mmap(void *, size_t, int, int, int, long); int munmap(void *, size_t); void *calloc(size_t, size_t); void free(void *);
int strcmp(const char *, const char *); char *strchr(const char *, int); void *memcpy(void *, const void *, size_t); u64 mach_absolute_time(void);
void os_unfair_lock_lock(void *); void os_unfair_lock_unlock(void *); const char *getprogname(void);
typedef struct { double x, y, w, h; } rect;
int CGLCreateContext(void *, void *, void **); int CGLDestroyContext(void *); void CGLReleaseContext(void *); u32 CGLGetContextRetainCount(void *);
int CGLChoosePixelFormat(const int *, void **, int *); int CGLDescribePixelFormat(void *, int, int, int *); int CGLDescribeRenderer(void *, int, int, int *);
int CGLGetSurface(void *, int *, int *, int *); int CGLFlushDrawable(void *);

static long (*sysc)(long, ...);
static long hc(long op, u64 a, u64 b) { return sysc(1000, op, a, b); }      // xnuwin's host calls (loader/hostcall.c)
static int log_on; static unsigned mine;
#define SAY(...) do { if (log_on) dprintf(2, "[XnuwinGL] " __VA_ARGS__); } while (0)

// ---- Windows' functions
#define KERNEL(X) X(CreateThread, void *, (void *, size_t, void *, void *, u32, u32 *)) X(CreateEventA, void *, (void *, int, int, void *)) \
    X(SetEvent, int, (void *)) X(WaitForSingleObject, u32, (void *, u32)) X(CloseHandle, int, (void *)) X(GetLastError, u32, (void)) X(Sleep, void, (u32)) \
    X(SetThreadPriority, int, (void *, int)) X(GetCurrentThread, void *, (void)) X(QueryPerformanceCounter, int, (long long *))
#define USER(X) X(CreateWindowExA, void *, (u32, const char *, const char *, u32, int, int, int, int, void *, void *, void *, void *)) X(DestroyWindow, int, (void *)) \
    X(GetDC, void *, (void *)) X(ReleaseDC, int, (void *, void *)) X(PeekMessageA, int, (void *, void *, u32, u32, u32)) X(DispatchMessageA, long long, (void *)) \
    X(MsgWaitForMultipleObjects, u32, (u32, void **, int, u32, u32))
#define GDI(X) X(ChoosePixelFormat, int, (void *, void *)) X(SetPixelFormat, int, (void *, int, void *))
#define WGL(X) X(wglCreateContext, void *, (void *)) X(wglMakeCurrent, int, (void *, void *)) X(wglDeleteContext, int, (void *)) X(wglShareLists, int, (void *, void *)) \
    X(wglGetProcAddress, void *, (const char *))
#define DEF(n, r, a) static MS r (*n) a;
KERNEL(DEF) USER(DEF) GDI(DEF) WGL(DEF)
static long opengl32;
static int windows_open(void) {
    static int done; if (done) return done > 0;
    done = -1;
    if (!(sysc = dlsym((void *)-2, "__syscall"))) return 0;
    long m;
#define GET(n, r, a) if ((long)(n = (void *)hc(2, m, (u64)#n)) <= 0) { SAY("Windows has no %s\n", #n); return 0; }
    if ((m = hc(1, (u64)"kernel32.dll", 0)) <= 0) return 0; KERNEL(GET)
    if ((m = hc(1, (u64)"user32.dll", 0)) <= 0) return 0; USER(GET)
    if ((m = hc(1, (u64)"gdi32.dll", 0)) <= 0) return 0; GDI(GET)
    if ((m = opengl32 = hc(1, (u64)"opengl32.dll", 0)) <= 0) return 0; WGL(GET)
    done = 1; return 1;
}
// from macOS code: a Windows function, in its Windows shape
static u64 win(void *f, u64 a, u64 b, u64 c, u64 d, u64 e, u64 g) { u64 v[16] = { a, b, c, d, e, g }; return (u64)hc(3, (u64)f, (u64)v); }

// ---- a context
#define WORDS (1u << 19)
#define TABLE 0x1e80
typedef struct bctx {
    void *rend; char *cgl; struct bctx *next, *share;
    u64 *ring; u64 lw, rseen; volatile u64 w __attribute__((aligned(64))); volatile u64 r __attribute__((aligned(64))); volatile int asleep; volatile u64 ret;
    int client, core, samples, dbl;                        // the program's own memory is a vertex array; asked for in its pixel format
    void *sw[TABLE / 8];                                   // Apple's software context's table
    void *event, *thread, *hwnd, *dc, *rc; volatile int state;      // 1: ready, -1: failed, 2: end
    u32 fbo, col, dep, rfbo, rcol; int fw, fh, dfb, rfb, fails; // framebuffer 0, on the Windows side
    int width, height, vw, vh, sww, swh; u32 swtex, swfbo; void *swpix, *swsub, *swblit; char version[100], *exts; const char *extv[512]; int next_; void *pix; size_t pixn; u64 frames, lasterr, qdraw, qread, qall, tbound, tdraw, t0, tread, tshow, tlast;
} bctx;
static bctx *all, *last; static unsigned lk;
static bctx *of(void *rend) { bctx *c = last; if (c && c->rend == rend) return c; c = all; while (c && c->rend != rend) c = c->next; if (c) last = c; return c; }

#define PAUSE __asm__ volatile("pause")
#define head(k, n, x) ((u64)(k) | (u64)(n) << 16 | (u64)(x) << 32)
#define SKIP 0xffff
static inline void put_i(u64 *p, long v) { *p = (u64)v; }
static inline void put_p(u64 *p, const void *v) { *p = (u64)v; }
static inline void put_f(u64 *p, float v) { *p = 0; *(float *)p = v; }
static inline void put_d(u64 *p, double v) { *(double *)p = v; }
static inline int real(const void *p) { return (u64)p >= 1ull << 32; }       // below 4 GB no macOS program has memory: an offset into a buffer
static inline void copy(void *d, const void *s, long n) { char *a = d; const char *b = s; for (; n >= 8; n -= 8, a += 8, b += 8) *(u64 *)a = *(const u64 *)b; for (; n > 0; n--) *a++ = *b++; }
static int pcount(u32 p) {                                 // how many values a parameter has
    switch (p) { case 0x1200: case 0x1201: case 0x1202: case 0x1203: case 0x1600: case 0x1602: case 0x0B53: case 0x0B66: case 0x2201: case 0x1004: case 0x2501: case 0x2502: return 4;
    case 0x1204: case 0x1603: return 3; case 0x8E46: return 4; } return 1; }
static void nap(volatile u64 *p, u64 old, int k) { if (k < 4000) PAUSE; else win(Sleep, k > 40000 ? 1 : 0, 0, 0, 0, 0, 0); (void)p; (void)old; }
// lw is where the program writes next; w, what the Windows side may take. Moving w for every call would have the two processors
// pass its cache line back and forth, so it moves every 256 words, and whenever the program waits, flushes or swaps.
static inline void give(bctx *c) { __atomic_store_n(&c->w, c->lw, __ATOMIC_SEQ_CST); if (c->asleep) { c->asleep = 0; win(SetEvent, (u64)c->event, 0, 0, 0, 0, 0); } }
static inline u64 *room(bctx *c, u32 n) {
    u64 w = c->lw; u32 i = w & (WORDS - 1), pad = i + n > WORDS ? WORDS - i : 0;
    if (w + pad + n - c->rseen > WORDS - 64 && (c->rseen = c->r, w + pad + n - c->rseen > WORDS - 64)) for (int k = (give(c), 0); w + pad + n - (c->rseen = c->r) > WORDS - 64; k++) nap(&c->r, 0, k);
    if (pad) { c->ring[i] = head(SKIP, 0, 0); c->lw = w + pad; i = 0; }
    return c->ring + i;
}
static inline void sent(bctx *c, u32 n) { c->lw += n; if (c->lw - c->w >= 256) give(c); }
static void wait(bctx *c) { give(c); u64 w = c->lw; for (int k = 0; __atomic_load_n(&c->r, __ATOMIC_ACQUIRE) != w; k++) nap(&c->r, 0, k); }

#include "stubs.h"

// ---- the Windows side: runs on the context's own thread, a Windows one
u64 winvoke(void *f, const u64 *a, u64 n) MS;
__asm__(".text\n.globl _winvoke\n_winvoke:\n  pushq %rbp\n  movq %rsp, %rbp\n  subq $128, %rsp\n  movq %rcx, %r10\n  movq %rdx, %r11\n  cmpq $4, %r8\n  jbe 2f\n"
        "1:  movq -8(%r11,%r8,8), %rax\n  movq %rax, -8(%rsp,%r8,8)\n  decq %r8\n  cmpq $4, %r8\n  ja 1b\n"
        "2:  movq 0(%r11), %rcx\n  movq 8(%r11), %rdx\n  movq 16(%r11), %r8\n  movq 24(%r11), %r9\n"
        "  movq %rcx, %xmm0\n  movq %rdx, %xmm1\n  movq %r8, %xmm2\n  movq %r9, %xmm3\n  callq *%r10\n  leave\n  retq\n");
typedef u64 (*own)(bctx *, u64 *);
static void *fn[NSTUBS + 8]; static own ow[NSTUBS + 8]; static volatile int fn_ready; static u32 calls[NSTUBS + 8]; static u64 qcalls[NSTUBS + 8];      // counted for the log, with their time

#define G(X) X(BindFramebuffer, void, (u32, u32)) X(GenFramebuffers, void, (int, u32 *)) X(GenRenderbuffers, void, (int, u32 *)) X(BindRenderbuffer, void, (u32, u32)) \
    X(RenderbufferStorageMultisample, void, (u32, int, u32, int, int)) X(FramebufferRenderbuffer, void, (u32, u32, u32, u32)) X(DrawBuffer, void, (u32)) X(ReadBuffer, void, (u32)) \
    X(GetIntegerv, void, (u32, int *)) X(ReadPixels, void, (int, int, int, int, u32, u32, void *)) X(PixelStorei, void, (u32, int)) X(BindBuffer, void, (u32, u32)) X(GetError, u32, (void)) \
    X(BlitFramebuffer, void, (int, int, int, int, int, int, int, int, u32, u32)) X(Viewport, void, (int, int, int, int)) X(Scissor, void, (int, int, int, int)) X(GetString, const char *, (u32)) \
    X(CheckFramebufferStatus, u32, (u32)) X(DeleteFramebuffers, void, (int, const u32 *)) X(DrawBuffers, void, (int, const u32 *)) X(ClearColor, void, (float, float, float, float)) X(Clear, void, (u32)) \
    X(Finish, void, (void)) X(Flush, void, (void)) X(IsEnabled, unsigned char, (u32)) X(Enable, void, (u32)) X(Disable, void, (u32)) X(GetFloatv, void, (u32, float *)) X(GetFramebufferAttachmentParameteriv, void, (u32, u32, u32, int *))
#define GDEF(n, r, a) static MS r (*g##n) a;
G(GDEF)
static MS void *(*GetProc)(void *, const char *);
static MS void *look(const char *n) { void *p = wglGetProcAddress(n); if ((u64)p < 4 || p == (void *)-1) p = GetProc((void *)opengl32, n); return p; }

#define FB 0x8D40
#define DFB 0x8CA9
#define RFB 0x8CA8
static MS void surface(bctx *c, int w, int h) {            // framebuffer 0, w x h
    if (w < 1) w = 1; if (h < 1) h = 1;
    if (c->fbo && c->fw == w && c->fh == h) return;
    int first = !c->fbo, rb;
    if (first) { gGenFramebuffers(1, &c->fbo); gGenRenderbuffers(1, &c->col); gGenRenderbuffers(1, &c->dep); if (c->samples) { gGenFramebuffers(1, &c->rfbo); gGenRenderbuffers(1, &c->rcol); } }
    gGetIntegerv(0x8CA7, &rb);
    gBindRenderbuffer(0x8D41, c->col); gRenderbufferStorageMultisample(0x8D41, c->samples, 0x8058, w, h);
    gBindRenderbuffer(0x8D41, c->dep); gRenderbufferStorageMultisample(0x8D41, c->samples, 0x88F0, w, h);
    gBindFramebuffer(FB, c->fbo); gFramebufferRenderbuffer(FB, 0x8CE0, 0x8D41, c->col); gFramebufferRenderbuffer(FB, 0x821A, 0x8D41, c->dep); gDrawBuffer(0x8CE0); gReadBuffer(0x8CE0);
    u32 st = gCheckFramebufferStatus(FB); if (st != 0x8CD5) c->fails = st;
    if (c->samples) { gBindRenderbuffer(0x8D41, c->rcol); gRenderbufferStorageMultisample(0x8D41, 0, 0x8058, w, h); gBindFramebuffer(FB, c->rfbo); gFramebufferRenderbuffer(FB, 0x8CE0, 0x8D41, c->rcol); }
    gBindRenderbuffer(0x8D41, rb); gBindFramebuffer(DFB, c->dfb ? c->dfb : c->fbo); gBindFramebuffer(RFB, c->rfb ? c->rfb : c->fbo);
    if (first) { gViewport(0, 0, w, h); gScissor(0, 0, w, h); }
    c->fw = w; c->fh = h;
}
static u64 o_size(bctx *c, u64 *a) { surface(c, (int)a[0], (int)a[1]); return 0; }
static u64 o_bindfb(bctx *c, u64 *a) {
    u32 t = (u32)a[0], f = (u32)a[1]; if (t != RFB) c->dfb = f; if (t != DFB) c->rfb = f;
    gBindFramebuffer(t, f ? f : c->fbo); return 0; }
static u64 o_delfb(bctx *c, u64 *a) {
    const u32 *v = (const u32 *)a[1]; gDeleteFramebuffers((int)a[0], v);
    for (int i = 0; i < (int)a[0]; i++) { if (v[i] && (int)v[i] == c->dfb) { c->dfb = 0; gBindFramebuffer(DFB, c->fbo); } if (v[i] && (int)v[i] == c->rfb) { c->rfb = 0; gBindFramebuffer(RFB, c->fbo); } }
    return 0; }
static u32 buf0(u32 m) { return m >= 0x400 && m <= 0x40C ? 0x8CE0 : m; }     // GL_FRONT_LEFT .. GL_AUX: framebuffer 0's one colour buffer
static u64 o_drawbuf(bctx *c, u64 *a) { gDrawBuffer(c->dfb ? (u32)a[0] : buf0((u32)a[0])); return 0; }
static u64 o_readbuf(bctx *c, u64 *a) { gReadBuffer(c->rfb ? (u32)a[0] : buf0((u32)a[0])); return 0; }
static u64 o_drawbufs(bctx *c, u64 *a) { u32 v[16]; int n = (int)a[0]; const u32 *s = (const u32 *)a[1]; if (n > 16 || c->dfb) gDrawBuffers(n, s); else { for (int i = 0; i < n; i++) v[i] = buf0(s[i]); gDrawBuffers(n, v); } return 0; }
static int fixed(bctx *c, u32 p, int v) {                  // what a glGet says of framebuffer 0
    if ((p == 0x8CA6 || p == 0x8CAA) && (u32)v == c->fbo) return 0;
    if ((p == 0x0C01 && !c->dfb) || (p == 0x0C02 && !c->rfb)) return v == 0x8CE0 ? c->dbl ? 0x405 : 0x404 : v;
    if (p == 0x0C32) return c->dbl;                        // GL_DOUBLEBUFFER
    return v; }
static u64 o_getint(bctx *c, u64 *a) { int *v = (int *)a[1]; gGetIntegerv((u32)a[0], v); if (v) *v = fixed(c, (u32)a[0], *v); return 0; }
static u64 o_getbool(bctx *c, u64 *a) { int k = (u32)a[0] == 0x0C32; winvoke(fn[a[7]], a, 2); if (k && a[1]) *(unsigned char *)a[1] = (unsigned char)c->dbl; return 0; }
static u64 o_getatt(bctx *c, u64 *a) { u32 t = (u32)a[0], x = (u32)a[1]; int b = t == RFB ? c->rfb : c->dfb;
    if (!b) x = x == 0x1801 ? 0x8D00 : x == 0x1802 ? 0x8D20 : buf0(x);
    gGetFramebufferAttachmentParameteriv(t, x, (u32)a[2], (int *)a[3]); return 0; }
static u64 o_store(bctx *c, u64 *a) { (void)c; if ((u32)a[0] != 0x85B2) gPixelStorei((u32)a[0], (int)a[1]); return 0; }       // GL_UNPACK_CLIENT_STORAGE_APPLE: a hint
static u64 o_none(bctx *c, u64 *a) { (void)c; (void)a; return 0; }
static u64 o_present(bctx *c, u64 *a) {                    // (memory, w, h): framebuffer 0's picture, bottom row first
    long long qs = 0; if (a[3]) QueryPerformanceCounter(&qs);
    int al, rl, sr, sp, pb; u32 before = a[3] ? gGetError() : 0; surface(c, (int)a[1], (int)a[2]);       // the log's: an error of the program's own, or of what follows
    gGetIntegerv(0x0D05, &al); gGetIntegerv(0x0D02, &rl); gGetIntegerv(0x0D03, &sr); gGetIntegerv(0x0D04, &sp); gGetIntegerv(0x88ED, &pb);
    if (pb) gBindBuffer(0x88EB, 0);
    gPixelStorei(0x0D05, 4); gPixelStorei(0x0D02, 0); gPixelStorei(0x0D03, 0); gPixelStorei(0x0D04, 0);
    int sc = gIsEnabled(0x0C11); long long q0 = 0, q1 = 0, q2 = 0; if (a[3]) { QueryPerformanceCounter(&q0); gFinish(); QueryPerformanceCounter(&q1); }
    if (c->samples) { if (sc) gDisable(0x0C11); gBindFramebuffer(RFB, c->fbo); gBindFramebuffer(DFB, c->rfbo); gBlitFramebuffer(0, 0, c->fw, c->fh, 0, 0, c->fw, c->fh, 0x4000, 0x2600); gBindFramebuffer(RFB, c->rfbo); if (sc) gEnable(0x0C11); }
    else if (c->rfb) gBindFramebuffer(RFB, c->fbo);
    gReadPixels(0, 0, (int)a[1], (int)a[2], 0x80E1, 0x8367, (void *)a[0]);      // GL_BGRA, GL_UNSIGNED_INT_8_8_8_8_REV
    if (a[3]) { QueryPerformanceCounter(&q2); c->qdraw += q1 - q0; c->qread += q2 - q1; }
    if (c->samples) gBindFramebuffer(DFB, c->dfb ? c->dfb : c->fbo);
    if (c->samples || c->rfb) gBindFramebuffer(RFB, c->rfb ? c->rfb : c->fbo);
    gPixelStorei(0x0D05, al); gPixelStorei(0x0D02, rl); gPixelStorei(0x0D03, sr); gPixelStorei(0x0D04, sp); if (pb) gBindBuffer(0x88EB, pb);
    if (a[3]) { QueryPerformanceCounter(&q2); c->qall += q2 - qs; }
    return a[3] ? gGetError() | (u64)before << 16 : 0;
}
static u64 o_current(bctx *c, u64 *a) { return wglMakeCurrent(c->dc, a[0] ? c->rc : 0); }
enum { K_SIZE = NSTUBS, K_PRESENT, K_CURRENT };
static const struct { const char *n; own f; } owns[] = { {"glBindFramebuffer", o_bindfb}, {"glDeleteFramebuffers", o_delfb}, {"glDrawBuffer", o_drawbuf}, {"glReadBuffer", o_readbuf}, {"glDrawBuffers", o_drawbufs},
    {"glGetIntegerv", o_getint}, {"glGetBooleanv", o_getbool}, {"glGetFramebufferAttachmentParameteriv", o_getatt}, {"glPixelStorei", o_store}, {"glVertexArrayRangeAPPLE", o_none}, {"glFlushVertexArrayRangeAPPLE", o_none},
    {"glVertexArrayParameteriAPPLE", o_none}, {"glTextureRangeAPPLE", o_none}, {"glBufferParameteriAPPLE", o_none}, {"glObjectPurgeableAPPLE", o_none}, {"glObjectUnpurgeableAPPLE", o_none} };

static MS int gl_open(void) {                              // the driver's functions, once
    if (fn_ready) return 1;
#define GGET(n, r, a) if (!(g##n = look("gl" #n))) return 0;
    G(GGET)
    for (int k = 0; k < NSTUBS; k++) {
        const char *s = stubs[k].names; char b[96]; int i = 0;
        for (;; s++) { if (*s && *s != ' ') { if (i < 95) b[i++] = *s; continue; }
            b[i] = 0; i = 0; for (u32 j = 0; j < sizeof owns / sizeof *owns; j++) { const char *x = owns[j].n, *y = b; while (*x && *x == *y) x++, y++; if (*x == *y) ow[k] = owns[j].f; }
            if (!fn[k]) fn[k] = look(b); if (!*s) break; } }
    ow[K_SIZE] = o_size; ow[K_PRESENT] = o_present; ow[K_CURRENT] = o_current; fn_ready = 1; return 1;
}
static MS void pump(void) { u64 m[8]; while (PeekMessageA(m, 0, 0, 0, 1)) DispatchMessageA(m); }
static MS u32 worker(bctx *c) {
    static const struct { unsigned short size, ver; u32 flags; unsigned char v[28]; } pfd = { 40, 1, 0x25, { 0, 32, 0,0,0,0,0,0, 8, 0, 0, 0,0,0,0, 24, 8, 0, 0 } };
    c->hwnd = CreateWindowExA(0x80, "STATIC", "OpenGL", 0x80000000, 0, 0, 16, 16, 0, 0, 0, 0);
    int bad = !c->hwnd || !(c->dc = GetDC(c->hwnd)) || !SetPixelFormat(c->dc, ChoosePixelFormat(c->dc, (void *)&pfd), (void *)&pfd);
    if (!bad && !(c->rc = wglCreateContext(c->dc))) bad = 1;
    if (!bad && c->core >= 0x3200) {                        // 3.2 core and later: 4.1, macOS's newest, without the old functions
        int at[] = { 0x2091, 4, 0x2092, 1, 0x9126, 1, 0 }; void *(MS *make)(void *, void *, const int *) = 0, *n = 0;
        if (wglMakeCurrent(c->dc, c->rc)) make = (void *)wglGetProcAddress("wglCreateContextAttribsARB");
        if (make) n = make(c->dc, c->share ? c->share->rc : 0, at);
        wglMakeCurrent(0, 0); if (n) { wglDeleteContext(c->rc); c->rc = n; } else bad = 1;
    } else if (!bad && c->share && !wglShareLists(c->share->rc, c->rc)) c->fails = GetLastError();
    if (!bad && !wglMakeCurrent(c->dc, c->rc)) bad = 1;
    if (!bad && !gl_open()) bad = 1;
    if (bad) { c->fails = GetLastError(); c->state = -1; return 1; }
    SetThreadPriority(GetCurrentThread(), 1);
    surface(c, 1, 1); c->fw = 0; c->state = 1;
    u64 r = c->r, w = r; int told = 0;
    for (int idle = 0; c->state == 1;) {
        if (w == r && (w = __atomic_load_n(&c->w, __ATOMIC_ACQUIRE)) == r) {
            if (told) { __atomic_store_n(&c->r, r, __ATOMIC_RELEASE); told = 0; }
            if (++idle < 20000) { PAUSE; continue; }
            __atomic_store_n(&c->asleep, 1, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&c->w, __ATOMIC_SEQ_CST) == r && c->state == 1) { MsgWaitForMultipleObjects(1, &c->event, 0, 0xffffffff, 0x4ff); pump(); }
            c->asleep = 0; idle = 0; continue;
        }
        idle = 0; u64 *q = c->ring + (r & (WORDS - 1)), h = q[0]; u32 k = h & 0xffff, n = h >> 16 & 0xffff;
        if (k == SKIP) { r += WORDS - (r & (WORDS - 1)); told = 1; continue; }
        long long q0 = 0, q1; if (log_on) QueryPerformanceCounter(&q0);
        if (ow[k]) { u64 a[8]; for (u32 i = 0; i < 8; i++) a[i] = i < n ? q[1 + i] : 0; a[7] = k; c->ret = ow[k](c, a); }
        else if (fn[k]) c->ret = winvoke(fn[k], q + 1, n);
        else { c->ret = 0; c->fails = k | 1 << 30; }
        if (log_on) { QueryPerformanceCounter(&q1); calls[k]++; qcalls[k] += q1 - q0; }
        r += 1 + n + (h >> 32); if (++told == 64) { __atomic_store_n(&c->r, r, __ATOMIC_RELEASE); told = 0; }
    }
    wglMakeCurrent(0, 0); wglDeleteContext(c->rc); ReleaseDC(c->hwnd, c->dc); DestroyWindow(c->hwnd); c->state = 3; return 0;
}

// ---- the program's side
static u64 ask(bctx *c, int k, u64 a, u64 b, u64 d) { u64 *q = room(c, 5); q[1] = a; q[2] = b; q[3] = d; q[4] = log_on; q[0] = head(k, 4, 0); sent(c, 5); wait(c); return c->ret; }
static double now(void) { static double f; if (!f) { u32 t[2] = { 1, 1 }; int (*tb)(u32 *) = dlsym((void *)-2, "mach_timebase_info"); if (tb) tb(t); f = (double)t[0] / t[1] / 1e6; } return mach_absolute_time() * f; }      // ms
static int bounds(bctx *c) {                               // the window part's size in pixels
    static int (*get)(int, int, int, rect *); static int looked; int cid = 0, wid = 0, sid = 0; rect r = { 0 };
    if (!looked) { looked = 1; if (!(get = dlsym((void *)-2, "CGSGetSurfaceBounds"))) get = dlsym((void *)-2, "SLSGetSurfaceBounds"); }
    if (!get || CGLGetSurface(c->cgl, &cid, &wid, &sid) || !wid || get(cid, wid, sid, &r) || r.w < 1 || r.h < 1) return 0;
    int w = (int)r.w, h = (int)r.h; if (c->vw >= 2 * w - 2 && c->vh >= 2 * h - 2) w *= 2, h *= 2;       // a Retina window: the bounds are in points
    if (w != c->width || h != c->height) { SAY("window %d x %d\n", w, h); c->width = w; c->height = h; ask(c, K_SIZE, w, h, 0); }
    return 1;
}
static void (*viewport_stub)(void *, int, int, int, int);
static void my_viewport(void *r, int x, int y, int w, int h) {
    bctx *c = of(r); if (!c->dfb && (x + w != c->vw || y + h != c->vh)) { c->vw = x + w; c->vh = y + h; bounds(c); }
    viewport_stub(r, x, y, w, h);
}
#define SW(c, at) ((c)->sw[(at) / 8])
static void *apples(bctx *c, const char *name) {           // a function of Apple's software context, by its name
    for (int k = 0; k < NSTUBS; k++) { const char *a = stubs[k].names, *b = name; while (*b && *a == *b) a++, b++; if (!*b && (*a == ' ' || !*a)) return SW(c, stubs[k].at); }
    return 0; }
#define AP(n, ...) ((void (*)())apples(c, n))(c->rend, __VA_ARGS__)
static void paint(bctx *c) {                               // c->pix into the software context's framebuffer 0, unchanged: a texture that lies in that memory (APPLE_client_storage), and a blit.
    if (c->sww != c->width || c->swh != c->height || c->swpix != c->pix) {      // 1200x800: 0.9 ms; glDrawPixels, 12
        if (!c->swtex) { AP("glGenTextures", 1, &c->swtex); AP("glGenFramebuffers", 1, &c->swfbo); }
        AP("glPixelStorei", 0x85B2, 1); AP("glBindTexture", 0x84F5, c->swtex); AP("glTexParameteri", 0x84F5, 0x2801, 0x2600); AP("glTexParameteri", 0x84F5, 0x2800, 0x2600);
        AP("glTexImage2D", 0x84F5, 0, 0x8058, c->width, c->height, 0, 0x80E1, 0x8367, c->pix);
        AP("glBindFramebuffer", RFB, c->swfbo); AP("glFramebufferTexture2D", RFB, 0x8CE0, 0x84F5, c->swtex, 0); AP("glReadBuffer", 0x8CE0);
        c->sww = c->width; c->swh = c->height; c->swpix = c->pix;
        c->swsub = apples(c, "glTexSubImage2D"); c->swblit = apples(c, "glBlitFramebuffer"); }
    ((void (*)(void *, u32, int, int, int, int, int, u32, u32, void *))c->swsub)(c->rend, 0x84F5, 0, 0, 0, c->width, c->height, 0x80E1, 0x8367, c->pix);
    ((void (*)(void *, int, int, int, int, int, int, int, int, u32, u32))c->swblit)(c->rend, 0, 0, c->width, c->height, 0, 0, c->width, c->height, 0x4000, 0x2600);
}
static void show(bctx *c) {                                // the picture into Apple's software context, and that one's swap
    double t = now(); if (!bounds(c)) return; double tb = now(); if (log_on) wait(c); double t0 = now(); c->tbound += (u64)((tb - t) * 1000); c->tdraw += (u64)((t0 - tb) * 1000);
    size_t n = (size_t)c->width * c->height * 4;
    if (c->pixn < n) { if (c->pix) munmap(c->pix, c->pixn); c->pix = mmap(0, c->pixn = n, 3, 0x1002, -1, 0); }
    u64 e = ask(c, K_PRESENT, (u64)c->pix, c->width, c->height); double t1 = now();
    if (e || c->fails) { if (c->lasterr != (e | c->fails)) SAY("frame %llu: GL error: the program's 0x%llx, here 0x%llx; note 0x%x %s\n", c->frames, e >> 16, e & 0xffff, c->fails, c->fails >> 30 == 1 ? stubs[c->fails & 0xffff].names : ""); c->lasterr = e | c->fails; c->fails = 0; }
    paint(c);
    double t2 = now(); ((void (*)(void *))SW(c, 0x1278))(c->rend); double t3 = now();
    c->frames++; c->tread += (u64)((t1 - t0) * 1000); c->tshow += (u64)((t2 - t1) * 1000); c->tlast += (u64)((t3 - t2) * 1000);
    if (c->frames % 60 == 0) { t = now(); SAY("60 frames in %.0f ms: a frame's size %.2f ms, rest of the drawing %.2f ms, reading back %.2f ms (card %.2f, copy %.2f, all %.2f), into Apple's %.2f ms, swap %.2f ms\n", t - (double)c->t0, c->tbound / 60e3, c->tdraw / 60e3, c->tread / 60e3, c->qdraw / 600e3, c->qread / 600e3, c->qall / 600e3, c->tshow / 60e3, c->tlast / 60e3); for (int j = 0; j < 8; j++) { int b = 0; for (int k = 1; k < NSTUBS; k++) if (qcalls[k] > qcalls[b]) b = k; if (calls[b]) SAY("    %s: %u calls a frame, %.2f ms\n", stubs[b].names, calls[b] / 60, qcalls[b] / 600e3); calls[b] = 0; qcalls[b] = 0; }
        for (int k = 0; k < NSTUBS; k++) calls[k] = 0, qcalls[k] = 0;
        c->t0 = (u64)t; c->qall = c->qdraw = c->qread = c->tbound = c->tdraw = c->tread = c->tshow = c->tlast = 0; }
}
static void my_swap(void *r) { show(of(r)); }
static void (*flush_stub)(void *), (*finish_stub)(void *);
static void my_flush(void *r) { bctx *c = of(r); if (c->dbl || c->dfb) { flush_stub(r); give(c); } else show(c); }
static void my_finish(void *r) { bctx *c = of(r); finish_stub(r); wait(c); if (!c->dbl && !c->dfb) show(c); }

// What the context says it is: the version macOS has (4.1 core, or 2.1), and of the extensions those that Apple's context has too: a
// program calls them through libGL, which has no function for anything else.
static const char *(*string_stub)(void *, u32), *(*stringi_stub)(void *, u32, u32); static void (*int_stub)(void *, u32, int *);
static int same(const char *a, const char *b, char end) { while (*b && *a == *b) a++, b++; return !*b && (*a == end || !*a); }
static void describe(bctx *c) {
    const char *v = string_stub(c->rend, 0x1F02); if (!v) v = ""; int core = c->core >= 0x3200; const char *w = v; while (*w && *w != ' ') w++;
    snprintf(c->version, sizeof c->version, "%s%s", core ? "4.1" : "2.1", w);
    const char *(*as)(void *, u32) = apples(c, "glGetString"), *(*ai)(void *, u32, u32) = apples(c, "glGetStringi"); void (*an)(void *, u32, int *) = apples(c, "glGetIntegerv");
    int na = 0, nn = 0; const char *all_a = 0, *all_n = 0; if (core) { an(c->rend, 0x821D, &na); int_stub(c->rend, 0x821D, &nn); } else { all_a = as(c->rend, 0x1F03); all_n = string_stub(c->rend, 0x1F03); }
    char *o = c->exts = calloc(1, 32768); int left = 32000;
    for (int i = 0; c->next_ < 512 && left > 100; i++) {
        char e[100]; int l = 0; if (core) { if (i >= na) break; const char *x = ai(c->rend, 0x1F03, i); if (!x) continue; for (; x[l] && l < 99; l++) e[l] = x[l]; }
        else { while (all_a && *all_a == ' ') all_a++; if (!all_a || !*all_a) break; for (; *all_a && *all_a != ' '; all_a++) if (l < 99) e[l++] = *all_a; }
        e[l] = 0; int has = 0;
        if (core) for (int j = 0; j < nn && !has; j++) { const char *x = stringi_stub(c->rend, 0x1F03, j); has = x && same(x, e, 0); }
        else for (const char *x = all_n; x && *x && !has;) { has = same(x, e, ' '); while (*x && *x != ' ') x++; while (*x == ' ') x++; }
        if (!has) continue;
        c->extv[c->next_++] = o; for (int j = 0; j < l; j++) *o++ = e[j]; *o++ = core ? 0 : ' '; left -= l + 1; }
}
static const char *my_string(void *r, u32 what) { bctx *c = of(r); if (what == 0x1F02) return c->version; if (what == 0x8B8C) return c->core >= 0x3200 ? "4.10" : "1.20"; if (what == 0x1F03 && c->core < 0x3200) return c->exts; return string_stub(r, what); }
static const char *my_stringi(void *r, u32 what, u32 i) { bctx *c = of(r); if (what == 0x1F03 && i < (u32)c->next_ && c->core >= 0x3200) return c->extv[i]; return stringi_stub(r, what, i); }
static void my_int(void *r, u32 what, int *v) { bctx *c = of(r); int core = c->core >= 0x3200; if (core && v && what == 0x821B) *v = 4; else if (core && v && what == 0x821C) *v = 1; else if (core && v && what == 0x821D) *v = c->next_; else int_stub(r, what, v); }

// The samples a program asked for, by pixel format: the GPU does them. Apple's context is made without, or its blit writes each
// pixel once a sample (1120x660 in a core profile: 25 ms a frame).
static struct { void *pf; int n; } wanted[64]; static int nwanted;
static int samples_of(void *pf) { for (int i = 0; i < 64; i++) if (wanted[i].pf == pf) return wanted[i].n; return 0; }
static void samples_set(void *pf, int n) { int i = 0; os_unfair_lock_lock(&lk); while (i < 64 && wanted[i].pf != pf) i++; if (i == 64) i = nwanted++ & 63; wanted[i].n = n; wanted[i].pf = pf; os_unfair_lock_unlock(&lk); }

static bctx *find(void *cgl) { for (bctx *c = all; c; c = c->next) if (c->cgl == cgl) return c; return 0; }
static void attach(void *pf, void *share, char *cgl) {
    if (!windows_open()) return;
    bctx *c = calloc(1, sizeof *c); int v;
    c->cgl = cgl; c->rend = *(void **)cgl; memcpy(c->sw, cgl, TABLE);
#define ASK(k) (v = 0, CGLDescribePixelFormat(pf, 0, k, &v), v)
    c->dbl = ASK(5); c->samples = samples_of(pf); if (!c->samples && ASK(55)) c->samples = ASK(56); c->core = ASK(99);
    c->share = share ? find(share) : 0;
    c->ring = mmap(0, (WORDS + 64) * 8, 3, 0x1002, -1, 0); GetProc = (void *)hc(2, hc(1, (u64)"kernel32.dll", 0), (u64)"GetProcAddress");
    c->event = (void *)win(CreateEventA, 0, 0, 0, 0, 0, 0);
    if (c->share) ask(c->share, K_CURRENT, 0, 0, 0);
    c->thread = (void *)win(CreateThread, 0, 1 << 20, (u64)worker, (u64)c, 0, 0);
    double t = now(); while (c->thread && !c->state && now() - t < 10000) win(Sleep, 1, 0, 0, 0, 0, 0);
    if (c->share) ask(c->share, K_CURRENT, 1, 0, 0);
    if (c->state != 1) { SAY("no OpenGL from Windows (error %d): Apple's software one stays\n", c->fails); return; }
    os_unfair_lock_lock(&lk); c->next = all; all = c; os_unfair_lock_unlock(&lk);
    for (int k = 0; k < NSTUBS; k++) *(void **)(cgl + stubs[k].at) = stubs[k].stub;
#define TAKE(at, var, f) var = *(void **)(cgl + (at)); *(void **)(cgl + (at)) = (void *)f
    TAKE(0xa80, viewport_stub, my_viewport); TAKE(0x2d8, flush_stub, my_flush); TAKE(0x2d0, finish_stub, my_finish); *(void **)(cgl + 0x1278) = (void *)my_swap;
    #define AT(n) ({ int a_ = 0; for (int k = 0; k < NSTUBS; k++) if (same(stubs[k].names, n, ' ')) a_ = stubs[k].at; a_ ? a_ : TABLE - 8; })
    TAKE(AT("glGetString"), string_stub, my_string); TAKE(AT("glGetStringi"), stringi_stub, my_stringi); TAKE(AT("glGetIntegerv"), int_stub, my_int); describe(c);
    c->t0 = (u64)now();
    if (log_on) { const char *(*gs)(void *, u32) = *(void **)(cgl + 0x3b0); SAY("%s: %s, OpenGL %s (double buffer %d, samples %d, profile 0x%x, shared %d, note %d)\n", getprogname(), gs(c->rend, 0x1F01), gs(c->rend, 0x1F02), c->dbl, c->samples, c->core, !!c->share, c->fails); }
}
static void detach(void *cgl) {
    os_unfair_lock_lock(&lk); bctx **p = &all; while (*p && (*p)->cgl != cgl) p = &(*p)->next; bctx *c = *p; if (c) { *p = c->next; if (last == c) last = 0; for (bctx *o = all; o; o = o->next) if (o->share == c) o->share = 0; } os_unfair_lock_unlock(&lk);
    if (!c) return;
    wait(c); memcpy((char *)cgl + 8, (char *)c->sw + 8, TABLE - 8);
    c->state = 2; win(SetEvent, (u64)c->event, 0, 0, 0, 0, 0); win(WaitForSingleObject, (u64)c->thread, 2000, 0, 0, 0, 0); win(CloseHandle, (u64)c->thread, 0, 0, 0, 0, 0);
    munmap(c->ring, (WORDS + 64) * 8); if (c->pix) munmap(c->pix, c->pixn); free(c->exts); free(c);
}

static int on(void) { static int v; if (!v) { char *e = getenv("XNUWIN_GL"); v = e && *e == '0' ? -1 : 1; log_on = getenv("XNUWIN_GL_LOG") != 0; } return v > 0; }
static int my_create(void *pf, void *share, void **out) { int e = CGLCreateContext(pf, share, out); if (!e && on() && out && *out) attach(pf, share, *out); return e; }
static int my_destroy(void *c) { if (c && CGLGetContextRetainCount(c) == 1) detach(c); return CGLDestroyContext(c); }
static void my_release(void *c) { if (c && CGLGetContextRetainCount(c) == 1) detach(c); CGLReleaseContext(c); }
static int my_choose(const int *a, void **pf, int *n) {    // Apple's software renderer is no "accelerated" one, but a program that wants one gets the GPU here
    int b[128], k = 0, many = 0; if (!on()) return CGLChoosePixelFormat(a, pf, n);
    for (int i = 0; a && a[i] && k < 126; i++) {
        int t = a[i], val = t == 8 || t == 11 || t == 12 || t == 13 || t == 14 || t == 55 || t == 56 || t == 70 || t == 84 || t == 99 || t == 128 || t == 7;
        if (t == 73 || t == 72 || t == 97) continue;       // accelerated, no recovery, accelerated compute
        if (t == 70 || t == 84) { i++; continue; }         // one renderer, one display
        if (t == 55 || t == 56) { if (t == 56) many = a[i + 1]; i++; continue; }
        b[k++] = t; if (val) b[k++] = a[++i];
    }
    b[k] = 0; int e = CGLChoosePixelFormat(b, pf, n); SAY("pixel format: %d attributes, %d samples, error %d, %p\n", k, many, e, pf ? *pf : 0); if (!e && pf && *pf) samples_set(*pf, many > 8 ? 8 : many); return e;
}
static int my_describe(void *pf, int s, int k, int *v) { int e = CGLDescribePixelFormat(pf, s, k, v); if (!e && on()) { int n = samples_of(pf); if (k == 73) *v = 1; else if (n && k == 55) *v = 1; else if (n && k == 56) *v = n; } return e; }
static int my_renderer(void *ri, int n, int k, int *v) {
    int e = CGLDescribeRenderer(ri, n, k, v); if (e || !on()) return e;
    if (k == 73) *v = 1; else if (k == 120 || k == 121) *v = 0x7fffffff; else if (k == 131 || k == 132) *v = 8192; return e; }      // accelerated, its memory
#define TRADE(a, b) { (void *)a, (void *)b }
__attribute__((used, section("__DATA,__interpose"))) static const struct { void *new_, *old; } trades[] = { TRADE(my_create, CGLCreateContext), TRADE(my_destroy, CGLDestroyContext), TRADE(my_release, CGLReleaseContext),
    TRADE(my_choose, CGLChoosePixelFormat), TRADE(my_describe, CGLDescribePixelFormat), TRADE(my_renderer, CGLDescribeRenderer) };
__attribute__((constructor)) static void started(void) {     // the loader put this library in (loader/dyldboot.c): not into the programs this one starts
    char *e = getenv("DYLD_INSERT_LIBRARIES"); if (e && !strcmp(e, "/Library/Xnuwin/XnuwinGL.dylib")) unsetenv("DYLD_INSERT_LIBRARIES");
}
