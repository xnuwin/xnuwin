// OpenGL's speed and its results, without a window:  glbench [FRAMES] [TRIANGLES]
// Textured, lit, depth-tested triangles into a 1200x800 framebuffer object, drawn one vertex at a time and from a buffer; a shader; read back
// and compared with what must be there.
extern int printf(const char *, ...), atoi(const char *); extern unsigned long long clock_gettime_nsec_np(int); extern void *malloc(unsigned long); extern double sin(double), cos(double);
typedef unsigned u32; extern int CGLChoosePixelFormat(const int *, void **, int *), CGLCreateContext(void *, void *, void **), CGLSetCurrentContext(void *), CGLDestroyContext(void *);
extern const char *glGetString(u32); extern u32 glGetError(void), glCheckFramebufferStatus(u32), glCreateShader(u32), glCreateProgram(void); extern int glGetUniformLocation(u32, const char *); extern void *glMapBuffer(u32, u32); extern unsigned char glUnmapBuffer(u32);
extern void glGetIntegerv(u32, int *), glEnable(u32), glClear(u32), glClearColor(float, float, float, float), glViewport(int, int, int, int), glMatrixMode(u32), glLoadIdentity(void), glRotatef(float, float, float, float), glTranslatef(float, float, float),
    glBegin(u32), glEnd(void), glVertex3f(float, float, float), glNormal3f(float, float, float), glTexCoord2f(float, float), glColor4f(float, float, float, float), glLightfv(u32, u32, const float *), glGenTextures(int, u32 *), glBindTexture(u32, u32),
    glTexImage2D(u32, int, int, int, int, int, u32, u32, const void *), glTexParameteri(u32, u32, int), glReadPixels(int, int, int, int, u32, u32, void *), glFinish(void), glFrustum(double, double, double, double, double, double),
    glGenFramebuffers(int, u32 *), glBindFramebuffer(u32, u32), glGenRenderbuffers(int, u32 *), glBindRenderbuffer(u32, u32), glRenderbufferStorage(u32, u32, int, int), glFramebufferRenderbuffer(u32, u32, u32, u32), glBufferData(u32, long, const void *, u32),
    glGenBuffers(int, u32 *), glBindBuffer(u32, u32), glVertexPointer(int, u32, int, const void *), glEnableClientState(u32), glShaderSource(u32, int, const char *const *, const int *), glCompileShader(u32), glGetShaderiv(u32, u32, int *), glAttachShader(u32, u32),
    glLinkProgram(u32), glGetProgramiv(u32, u32, int *), glUseProgram(u32), glUniform4fv(int, int, const float *), glDrawArrays(u32, int, int), glPushMatrix(void), glPopMatrix(void);
static int bad; static void is(const char *w, long g, long want) { int f = g != want; bad |= f; printf("%s %s: 0x%lx%s\n", f ? "FAIL" : "ok  ", w, g, f ? " (not as expected)" : ""); }
static double now(void) { return clock_gettime_nsec_np(8) / 1e6; }
static u32 at(int x, int y) { u32 v = 0; glReadPixels(x, y, 1, 1, 0x80E1, 0x8367, &v); return v & 0xffffff; }
int main(int argc, char **argv) {
    int frames = argc > 1 ? atoi(argv[1]) : 60, tris = argc > 2 ? atoi(argv[2]) : 20000, attr[] = { 5, 73, 11, 8, 12, 24, 0 }, n, v; void *pf = 0, *c = 0;
    if (CGLChoosePixelFormat(attr, &pf, &n) || !pf) { attr[1] = 5; printf("      no accelerated pixel format\n"); CGLChoosePixelFormat(attr, &pf, &n); } is("a pixel format", !pf, 0); if (!pf) return 1; is("a context", CGLCreateContext(pf, 0, &c), 0); CGLSetCurrentContext(c);
    printf("%s | %s\n", glGetString(0x1F01), glGetString(0x1F02));
    u32 f, r[2], t, tex[64 * 64], b, p, s; glGetIntegerv(0x8CA6, &v); is("framebuffer 0 is bound", v, 0);
    glGenFramebuffers(1, &f); glBindFramebuffer(0x8D40, f); glGenRenderbuffers(2, r); glBindRenderbuffer(0x8D41, r[0]); glRenderbufferStorage(0x8D41, 0x8058, 1200, 800); glFramebufferRenderbuffer(0x8D40, 0x8CE0, 0x8D41, r[0]);
    glBindRenderbuffer(0x8D41, r[1]); glRenderbufferStorage(0x8D41, 0x81A6, 1200, 800); glFramebufferRenderbuffer(0x8D40, 0x8D00, 0x8D41, r[1]); is("framebuffer complete", glCheckFramebufferStatus(0x8D40), 0x8CD5);
    glViewport(0, 0, 1200, 800); glEnable(0x0B71); glClearColor(1, .5, 0, 1); glClear(0x4100); is("cleared to orange", at(5, 5) & 0xff00ff, 0xff0000);
    glColor4f(0, 1, 0, 1); glBegin(4); glVertex3f(-1, -1, 0); glVertex3f(1, -1, 0); glVertex3f(0, 1, 0); glEnd(); is("a green triangle", at(600, 300), 0x00ff00); is("beside it", at(5, 795) >> 16, 0xff);
    glColor4f(0, 0, 1, 1); glBegin(4); glVertex3f(-1, -1, .5); glVertex3f(1, -1, .5); glVertex3f(0, 1, .5); glEnd(); is("behind it: hidden by depth", at(600, 300), 0x00ff00);
    float tri[] = { -1, -1, -.5, 1, -1, -.5, 0, 1, -.5 }; glColor4f(1, 0, 1, 1); glEnableClientState(0x8074); glVertexPointer(3, 0x1406, 0, tri); glDrawArrays(4, 0, 3); is("from the program's memory", at(600, 300), 0xff00ff);
    for (int i = 0; i < 9; i++) if (i % 3 == 2) tri[i] = -.7; glGenBuffers(1, &b); glBindBuffer(0x8892, b); glBufferData(0x8892, sizeof tri, tri, 0x88E4); glVertexPointer(3, 0x1406, 0, 0); glColor4f(1, 1, 0, 1); glDrawArrays(4, 0, 3); is("from a buffer", at(600, 300), 0xffff00);
    float *m = glMapBuffer(0x8892, 0x88BA); is("a mapped buffer reads", m && m[1] == -1, 1); if (m) { m[2] = m[5] = m[8] = -.8; is("unmap", glUnmapBuffer(0x8892), 1); }
    const char *vs = "void main(){gl_Position=gl_Vertex;}", *fs = "uniform vec4 k; void main(){gl_FragColor=k;}"; p = glCreateProgram(); s = glCreateShader(0x8B31); glShaderSource(s, 1, &vs, 0); glCompileShader(s); glGetShaderiv(s, 0x8B81, &v); is("vertex shader", v, 1); glAttachShader(p, s);
    s = glCreateShader(0x8B30); glShaderSource(s, 1, &fs, 0); glCompileShader(s); glGetShaderiv(s, 0x8B81, &v); is("fragment shader", v, 1); glAttachShader(p, s); glLinkProgram(p); glGetProgramiv(p, 0x8B82, &v); is("linked", v, 1);
    float k[] = { 0, 1, 1, 1 }; glUseProgram(p); glUniform4fv(glGetUniformLocation(p, "k"), 1, k); glDrawArrays(4, 0, 3); is("drawn by the shader", at(600, 300), 0x00ffff); glUseProgram(0); glBindBuffer(0x8892, 0); is("no error", glGetError(), 0);
    for (int i = 0; i < 4096; i++) tex[i] = (i / 8 ^ i / 512) & 1 ? 0xffc08040 : 0xff402010; glGenTextures(1, &t); glBindTexture(0x0DE1, t); glTexParameteri(0x0DE1, 0x2801, 0x2601); glTexImage2D(0x0DE1, 0, 0x8058, 64, 64, 0, 0x80E1, 0x8367, tex);
    glEnable(0x0DE1); glEnable(0x0B50); glEnable(0x4000); glEnable(0x0B57); glMatrixMode(0x1701); glLoadIdentity(); glFrustum(-1.5, 1.5, -1, 1, 2, 50); glMatrixMode(0x1700); glColor4f(1, 1, 1, 1); u32 *px = malloc(1200 * 800 * 4);
    double t0 = now(), read = 0; int side = 1; while (side * side * 2 < tris) side++;
    for (int q = 0; q < frames; q++) {
        glClear(0x4100); glLoadIdentity(); glTranslatef(0, 0, -5); glRotatef(q * 3, 1, 1, 0); glBegin(4);
        for (int i = 0; i < side; i++) for (int j = 0; j < side; j++) { static const int o[6][2] = { {0,0},{1,0},{1,1},{0,0},{1,1},{0,1} };
            for (int z = 0; z < 6; z++) { float x = (i + o[z][0]) * 4.f / side - 2, y = (j + o[z][1]) * 4.f / side - 2; glNormal3f(x * .3f, y * .3f, 1); glTexCoord2f(x * 4, y * 4); glVertex3f(x, y, .3f * x * y); } }
        glEnd(); double a = now(); glReadPixels(0, 0, 1200, 800, 0x80E1, 0x8367, px); read += now() - a;
    }
    double d = now() - t0; long sum = 0; for (int i = 0; i < 960000; i++) sum += (px[i] & 0xffffff) != 0xff8000 && (px[i] & 0xffffff) != 0xff7f00; is("the last picture has something in it", sum > 5000, 1); is("no error", glGetError(), 0);
    printf("%d frames of %d triangles, 1200x800: %.1f ms a frame, %.0f frames/s (waiting for the picture %.1f ms)\n", frames, side * side * 2, d / frames, frames * 1000 / d, read / frames); is("destroy", CGLDestroyContext(c), 0);
    printf(bad ? "FAILED\n" : "all ok\n"); return bad;
}
