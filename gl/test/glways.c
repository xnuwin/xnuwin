// How fast can a picture get into Apple's software context? (XNUWIN_GL=0)   glways [W H]
extern int printf(const char *, ...), atoi(const char *); extern unsigned long long clock_gettime_nsec_np(int); extern void *malloc(unsigned long); extern void *dlsym(void *, const char *);
typedef unsigned u32; extern int CGLChoosePixelFormat(const int *, void **, int *), CGLCreateContext(void *, void *, void **), CGLSetCurrentContext(void *);
extern void glGenFramebuffers(int, u32 *), glBindFramebuffer(u32, u32), glGenRenderbuffers(int, u32 *), glBindRenderbuffer(u32, u32), glRenderbufferStorage(u32, u32, int, int), glFramebufferRenderbuffer(u32, u32, u32, u32), glViewport(int, int, int, int), glFinish(void),
    glGenTextures(int, u32 *), glBindTexture(u32, u32), glTexImage2D(u32, int, int, int, int, int, u32, u32, const void *), glTexParameteri(u32, u32, int), glEnable(u32), glBegin(u32), glEnd(void), glVertex3f(float, float, float), glTexCoord2f(float, float), glReadPixels(int, int, int, int, u32, u32, void *);
static double now(void) { return clock_gettime_nsec_np(8) / 1e6; }
int main(int argc, char **argv) {
    int W = argc > 2 ? atoi(argv[1]) : 1200, H = argc > 2 ? atoi(argv[2]) : 800, attr[] = { 5, 8, 24, 0 }, n; void *pf = 0, *c = 0; CGLChoosePixelFormat(attr, &pf, &n); CGLCreateContext(pf, 0, &c); CGLSetCurrentContext(c);
    void (*DrawPixels)(int, int, u32, u32, const void *) = dlsym((void *)-2, "glDrawPixels"), (*WindowPos2i)(int, int) = dlsym((void *)-2, "glWindowPos2i"), (*TexSub)(u32, int, int, int, int, int, u32, u32, const void *) = dlsym((void *)-2, "glTexSubImage2D"),
         (*Tex2D)(u32, u32, u32, u32, int) = dlsym((void *)-2, "glFramebufferTexture2D"), (*Blit)(int, int, int, int, int, int, int, int, u32, u32) = dlsym((void *)-2, "glBlitFramebuffer"), (*Env)(u32, u32, int) = dlsym((void *)-2, "glTexEnvi"), (*Store)(u32, int) = dlsym((void *)-2, "glPixelStorei");
    u32 f[2], r, t, *px = malloc((long)W * H * 4), v; for (int i = 0; i < W * H; i++) px[i] = 0xff000000 | i * 77777;
    glGenFramebuffers(2, f); glBindFramebuffer(0x8D40, f[0]); glGenRenderbuffers(1, &r); glBindRenderbuffer(0x8D41, r); glRenderbufferStorage(0x8D41, 0x8058, W, H); glFramebufferRenderbuffer(0x8D40, 0x8CE0, 0x8D41, r); glViewport(0, 0, W, H);
#define T(name, ...) { double b = 1e9, t0; for (int k = 0; k < 8; k++) { px[5]++; t0 = now(); __VA_ARGS__; glFinish(); t0 = now() - t0; if (t0 < b) b = t0; } glReadPixels(5, 0, 1, 1, 0x80E1, 0x8367, &v); printf("%-34s %6.2f ms  %s\n", name, b, (v & 0xffffff) == (px[5] & 0xffffff) ? "right" : "WRONG"); }
    T("glDrawPixels", WindowPos2i(0, 0); DrawPixels(W, H, 0x80E1, 0x8367, px))
    for (int client = 0; client < 2; client++) {
        if (client) Store(0x85B2, 1);
        glGenTextures(1, &t); glBindTexture(0x84F5, t); glTexParameteri(0x84F5, 0x2801, 0x2600); glTexParameteri(0x84F5, 0x2800, 0x2600); glTexImage2D(0x84F5, 0, 0x8058, W, H, 0, 0x80E1, 0x8367, px); Env(0x2300, 0x2200, 0x1E01);
        T(client ? "upload only, client storage" : "upload only", TexSub(0x84F5, 0, 0, 0, W, H, 0x80E1, 0x8367, px))
        T("upload, drawn as a rectangle", TexSub(0x84F5, 0, 0, 0, W, H, 0x80E1, 0x8367, px); glEnable(0x84F5); glBegin(7); glTexCoord2f(0, 0); glVertex3f(-1, -1, 0); glTexCoord2f(W, 0); glVertex3f(1, -1, 0); glTexCoord2f(W, H); glVertex3f(1, 1, 0); glTexCoord2f(0, H); glVertex3f(-1, 1, 0); glEnd())
        glBindFramebuffer(0x8D40, f[1]); Tex2D(0x8D40, 0x8CE0, 0x84F5, t, 0); glBindFramebuffer(0x8CA9, f[0]);
        T("upload, glBlitFramebuffer", TexSub(0x84F5, 0, 0, 0, W, H, 0x80E1, 0x8367, px); glBindFramebuffer(0x8CA8, f[1]); Blit(0, 0, W, H, 0, 0, W, H, 0x4000, 0x2600); glBindFramebuffer(0x8CA8, f[0])) glBindFramebuffer(0x8D40, f[0]);
    }
    return 0;
}
