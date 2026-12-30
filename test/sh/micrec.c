// micrec [SECONDS]: records from the Mac's default input and says how loud it was and which tone it heard (the PC's
// microphone, or with XNUWIN_MIC=loopback what the PC plays: play a tone meanwhile, `afplay`).
typedef unsigned long size_t; typedef unsigned int u32;
int printf(const char *, ...); void *dlopen(const char *, int); void *dlsym(void *, const char *); int usleep(u32); int atoi(const char *); void *memset(void *, int, size_t);
void *memset(void *p, int c, size_t n) { char *b = p; while (n--) *b++ = (char)c; return p; }
struct asbd { double rate; u32 fmt, flags, bpp, fpp, bpf, ch, bits, res; };
struct buf { u32 cap, pad; void *data; u32 size, pad2; void *user; };
static float s[48000 * 30]; static int n, calls;
static int (*enq)(void *, struct buf *, u32, void *);
static void got(void *u, void *q, struct buf *b, const void *t, u32 np, const void *d) {
    calls++;
    const float *f = b->data;
    for (u32 i = 0; i < b->size / 4 && n < 48000 * 30; i++) s[n++] = f[i];
    enq(q, b, 0, 0);
}
int main(int argc, char **argv) {
    int sec = argc > 1 ? atoi(argv[1]) : 5;
    void *l = dlopen("/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox", 1), *q = 0;
    int (*new)(const struct asbd *, void *, void *, void *, void *, u32, void **) = dlsym(l, "AudioQueueNewInput");
    int (*alloc)(void *, u32, struct buf **) = dlsym(l, "AudioQueueAllocateBuffer");
    int (*start)(void *, void *) = dlsym(l, "AudioQueueStart"), (*stop)(void *, unsigned char) = dlsym(l, "AudioQueueStop");
    enq = dlsym(l, "AudioQueueEnqueueBuffer");
    struct asbd f = { 48000, 0x6c70636d, 9, 4, 1, 4, 1, 32, 0 };
    int e = new(&f, got, 0, 0, 0, 0, &q);
    printf("new input: %d\n", e);
    if (e) return 1;
    for (int i = 0; i < 4; i++) { struct buf *b; if (!alloc(q, 4800 * 4, &b)) enq(q, b, 0, 0); }
    e = start(q, 0);
    printf("start: %d\n", e);
    usleep((u32)sec * 1000000);
    stop(q, 1);
    double sum = 0, peak = 0; int cross = 0, from = n / 4, holes = 0, run = 0;
    for (int i = from; i < n; i++) {
        double v = s[i]; sum += v * v; if (v < 0) v = -v; if (v > peak) peak = v;
        if (i > from && s[i - 1] < 0 && s[i] >= 0) cross++;
        if (s[i] == 0) run++; else { if (run > 24) holes++; run = 0; }
    }
    double r = n > from ? sum / (n - from) : 0, x = r > 1 ? r : 1;
    for (int i = 0; i < 60; i++) x = (x + r / x) / 2;
    printf("%d buffers, %.2f s in %d s; loudness %.4f, peak %.4f, tone %.0f Hz, holes %d\n", calls, n / 48000.0, sec, r > 0 ? x : 0.0, peak,
           n > from ? cross * 48000.0 / (n - from) : 0.0, holes);
    return 0;
}
