// macOS x86_64 test program: drawing without a window server. uidraw [out.png]
//   Loads CoreGraphics, CoreText and ImageIO with dlopen, draws shapes and text into a bitmap
//   context and writes it as a PNG (default /private/tmp/uidraw.png). Prints each step; exits 0
//   when the PNG was written.
typedef unsigned long size_t;
typedef double CGFloat;
typedef struct { CGFloat x, y; } CGPoint;
typedef struct { CGFloat w, h; } CGSize;
typedef struct { CGPoint o; CGSize s; } CGRect;
typedef unsigned short UniChar, CGGlyph;
typedef const void *CFTypeRef;
typedef void *CGContextRef;

typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
void _exit(int) __attribute__((noreturn));
unsigned long long mach_absolute_time(void);

#define FW(n) "/System/Library/Frameworks/" n ".framework/" n
static void *lib(const char *path) {
    void *h = dlopen(path, 1);
    if (!h) { say("dlopen %s: %s\n", path, dlerror()); _exit(2); }
    return h;
}
static void *sym(void *h, const char *name) {
    void *p = dlsym(h, name);
    if (!p) { say("dlsym %s: missing\n", name); _exit(2); }
    return p;
}
#define LOAD(h, type, name) __typeof__(type) name = (__typeof__(type))sym(h, #name)

static unsigned long long t0;
static void step(const char *what) { say("  %-34s %llu ms\n", what, (mach_absolute_time() - t0) / 1000000); }

int main(int argc, char **argv) {
    const char *out = argc > 1 ? argv[1] : "/private/tmp/uidraw.png";
    t0 = mach_absolute_time();
    void *cf = lib(FW("CoreFoundation")), *cg = lib(FW("CoreGraphics"));
    void *ct = lib(FW("CoreText")), *io = lib(FW("ImageIO"));
    step("frameworks loaded");
    LOAD(cf, CFTypeRef (*)(CFTypeRef, const char *, unsigned), CFStringCreateWithCString);
    LOAD(cf, CFTypeRef (*)(CFTypeRef, CFTypeRef, long, unsigned char), CFURLCreateWithFileSystemPath);
    LOAD(cf, void (*)(CFTypeRef), CFRelease);
    LOAD(cg, CFTypeRef (*)(void), CGColorSpaceCreateDeviceRGB);
    LOAD(cg, CGContextRef (*)(void *, size_t, size_t, size_t, size_t, CFTypeRef, unsigned), CGBitmapContextCreate);
    LOAD(cg, void (*)(CGContextRef, CGFloat, CGFloat, CGFloat, CGFloat), CGContextSetRGBFillColor);
    LOAD(cg, void (*)(CGContextRef, CGFloat, CGFloat, CGFloat, CGFloat), CGContextSetRGBStrokeColor);
    LOAD(cg, void (*)(CGContextRef, CGRect), CGContextFillRect);
    LOAD(cg, void (*)(CGContextRef, CGRect), CGContextFillEllipseInRect);
    LOAD(cg, void (*)(CGContextRef, CGFloat), CGContextSetLineWidth);
    LOAD(cg, void (*)(CGContextRef, CGFloat, CGFloat), CGContextMoveToPoint);
    LOAD(cg, void (*)(CGContextRef, CGFloat, CGFloat), CGContextAddLineToPoint);
    LOAD(cg, void (*)(CGContextRef), CGContextStrokePath);
    LOAD(cg, CFTypeRef (*)(CGContextRef), CGBitmapContextCreateImage);
    LOAD(cg, unsigned char *(*)(CGContextRef), CGBitmapContextGetData);
    LOAD(ct, CFTypeRef (*)(CFTypeRef, CGFloat, const void *), CTFontCreateWithName);
    LOAD(ct, unsigned char (*)(CFTypeRef, const UniChar *, CGGlyph *, long), CTFontGetGlyphsForCharacters);
    LOAD(ct, double (*)(CFTypeRef, int, const CGGlyph *, CGSize *, long), CTFontGetAdvancesForGlyphs);
    LOAD(ct, void (*)(CFTypeRef, const CGGlyph *, const CGPoint *, size_t, CGContextRef), CTFontDrawGlyphs);
    LOAD(io, CFTypeRef (*)(CFTypeRef, CFTypeRef, size_t, CFTypeRef), CGImageDestinationCreateWithURL);
    LOAD(io, void (*)(CFTypeRef, CFTypeRef, CFTypeRef), CGImageDestinationAddImage);
    LOAD(io, unsigned char (*)(CFTypeRef), CGImageDestinationFinalize);
    step("symbols found");

    const size_t W = 480, H = 300;
    CFTypeRef rgb = CGColorSpaceCreateDeviceRGB();
    CGContextRef c = CGBitmapContextCreate(0, W, H, 8, 0, rgb, 2 | (2 << 12));   // premultiplied first, 32-bit little endian (BGRA)
    if (!c) { say("CGBitmapContextCreate failed\n"); _exit(1); }
    step("bitmap context");
    CGContextSetRGBFillColor(c, 0.96, 0.96, 0.98, 1); CGContextFillRect(c, (CGRect){{0, 0}, {W, H}});
    CGContextSetRGBFillColor(c, 0.20, 0.45, 0.90, 1); CGContextFillRect(c, (CGRect){{0, H - 44}, {W, 44}});   // a title bar
    CGContextSetRGBFillColor(c, 1.00, 0.37, 0.34, 1); CGContextFillEllipseInRect(c, (CGRect){{14, H - 29}, {14, 14}});
    CGContextSetRGBFillColor(c, 1.00, 0.74, 0.18, 1); CGContextFillEllipseInRect(c, (CGRect){{36, H - 29}, {14, 14}});
    CGContextSetRGBFillColor(c, 0.16, 0.79, 0.25, 1); CGContextFillEllipseInRect(c, (CGRect){{58, H - 29}, {14, 14}});
    CGContextSetRGBStrokeColor(c, 0.20, 0.45, 0.90, 1); CGContextSetLineWidth(c, 3);
    for (int i = 0; i <= 8; i++) {                                     // a little chart
        CGFloat x = 40 + i * 50, y = 60 + (i % 3) * 30 + i * 6;
        if (i == 0) CGContextMoveToPoint(c, x, y); else CGContextAddLineToPoint(c, x, y);
    }
    CGContextStrokePath(c);
    step("shapes drawn");

    CFTypeRef font = CTFontCreateWithName(CFStringCreateWithCString(0, "Helvetica", 0x08000100), 30, 0);
    if (!font) { say("CTFontCreateWithName failed\n"); _exit(1); }
    static const char text[] = "Hello from CoreText on xnuwin";
    enum { N = sizeof text - 1 };
    UniChar u[N]; CGGlyph g[N]; CGSize adv[N]; CGPoint pos[N];
    for (int i = 0; i < N; i++) u[i] = (UniChar)text[i];
    if (!CTFontGetGlyphsForCharacters(font, u, g, N)) say("  (some characters have no glyph)\n");
    CTFontGetAdvancesForGlyphs(font, 0, g, adv, N);
    CGFloat x = 24;
    for (int i = 0; i < N; i++) { pos[i] = (CGPoint){x, H - 110}; x += adv[i].w; }
    CGContextSetRGBFillColor(c, 0.10, 0.10, 0.12, 1);
    CTFontDrawGlyphs(font, g, pos, N, c);
    step("text drawn");

    unsigned char *px = CGBitmapContextGetData(c);                      // a pixel of the title bar, as BGRA
    say("  title bar pixel BGRA %u %u %u %u\n", px[(10 * W + 200) * 4], px[(10 * W + 200) * 4 + 1], px[(10 * W + 200) * 4 + 2],
        px[(10 * W + 200) * 4 + 3]);
    CFTypeRef img = CGBitmapContextCreateImage(c);
    CFTypeRef path = CFStringCreateWithCString(0, out, 0x08000100);
    CFTypeRef url = CFURLCreateWithFileSystemPath(0, path, 0, 0);
    CFTypeRef dest = CGImageDestinationCreateWithURL(url, CFStringCreateWithCString(0, "public.png", 0x08000100), 1, 0);
    if (!dest) { say("CGImageDestinationCreateWithURL failed\n"); _exit(1); }
    CGImageDestinationAddImage(dest, img, 0);
    if (!CGImageDestinationFinalize(dest)) { say("CGImageDestinationFinalize failed\n"); _exit(1); }
    step("PNG written");
    say("wrote %s (%lux%lu)\n", out, W, H);
    CFRelease(dest); CFRelease(img);
    _exit(0);
}
