// Core Image on the processor with a picture as its input (ciblur.c only had plain colours): each filter three times, as wrong answers
// changed from run to run.      ciimage [default]   (default: whatever renderer it picks)      exit status: how many were wrong
typedef void *id, *SEL; typedef struct { double x, y, w, h; } rect; typedef struct { double w, h; } size;
extern int printf(const char *, ...); extern void *dlopen(const char *, int), *dlsym(void *, const char *); extern id objc_getClass(const char *); extern SEL sel_registerName(const char *); extern void objc_msgSend(void);
#define S(n) sel_registerName(n)
#define C(n) objc_getClass(n)
#define M(o, n) ((id (*)(id, SEL))objc_msgSend)(o, S(n))
#define M1(o, n, a) ((id (*)(id, SEL, id))objc_msgSend)(o, S(n), (id)(a))
#define M2(o, n, a, b) ((id (*)(id, SEL, id, id))objc_msgSend)(o, S(n), (id)(a), (id)(b))
static id str(const char *s) { return ((id (*)(id, SEL, const char *))objc_msgSend)(C("NSString"), S("stringWithUTF8String:"), s); }
static id ctx; static int bgra, rgba, bad; static unsigned char in[64 * 64 * 4], px[64 * 64 * 4];
static void see(const char *what, id im, int r, int g, int b, int a, int n) {      // the expected colour at the square's middle, and how many pixels
    for (int k = 0; k < 3; k++) {
        for (int i = 0; i < (int)sizeof px; i++) px[i] = 0;
        ((void (*)(id, SEL, id, void *, long, rect, int, id))objc_msgSend)(ctx, S("render:toBitmap:rowBytes:bounds:format:colorSpace:"), im, px, 256, (rect){ 0, 0, 64, 64 }, rgba, 0);
        int m = 0; for (int i = 3; i < (int)sizeof px; i += 4) m += px[i] > 0;
        unsigned char *q = px + (32 * 64 + 32) * 4; int d = 0, e[4] = { r, g, b, a }; for (int c = 0; c < 4; c++) { int x = q[c] - e[c]; if (x < 0) x = -x; if (x > d) d = x; }
        int ok = m == n && d <= 6; bad += !ok; printf("%s %-26s %4d pixels, middle %3d %3d %3d %3d   (%d, %d %d %d %d)\n", ok ? "ok  " : "FAIL", what, m, q[0], q[1], q[2], q[3], n, r, g, b, a);
    }
}
static id filter(const char *name, id im, id back) {
    id f = M1(C("CIFilter"), "filterWithName:", str(name)); if (!f) { printf("no %s\n", name); return 0; }
    M(f, "setDefaults"); M2(f, "setValue:forKey:", im, str("inputImage")); if (back) M2(f, "setValue:forKey:", back, str("inputBackgroundImage")); return M(f, "outputImage");
}
extern id objc_allocateClassPair(id, const char *, unsigned long); extern void objc_registerClassPair(id); extern int class_addMethod(id, SEL, void *, const char *);
static void give(id self, SEL s, unsigned char *to, unsigned long row, unsigned long x, unsigned long y, unsigned long w, unsigned long h, id info) {
    for (unsigned long j = 0; j < h; j++) for (unsigned long i = 0; i < 4 * w; i++) to[j * row + i] = in[(y + j) * 256 + 4 * x + i];
    printf("     asked for %lu,%lu %lux%lu, row %lu, at %p; there now: %d\n", x, y, w, h, row, (void *)to, to[32 * row + 128]);
}
int main(int c, char **v) {
    dlopen("/System/Library/Frameworks/CoreImage.framework/CoreImage", 2); M(C("NSAutoreleasePool"), "new");
    bgra = *(int *)dlsym((void *)-2, "kCIFormatBGRA8"); rgba = *(int *)dlsym((void *)-2, "kCIFormatRGBA8");
    id yes = ((id (*)(id, SEL, char))objc_msgSend)(C("NSNumber"), S("numberWithBool:"), 1), null = M(C("NSNull"), "null");
    id opt = M(C("NSMutableDictionary"), "dictionary"); M2(opt, "setObject:forKey:", null, *(id *)dlsym((void *)-2, "kCIContextWorkingColorSpace")); M2(opt, "setObject:forKey:", null, *(id *)dlsym((void *)-2, "kCIContextOutputColorSpace"));
    if (c < 2) M2(opt, "setObject:forKey:", yes, *(id *)dlsym((void *)-2, "kCIContextUseSoftwareRenderer"));
    ctx = M1(C("CIContext"), "contextWithOptions:", opt);
    for (int y = 16; y < 48; y++) for (int x = 16; x < 48; x++) { unsigned char *p = in + (y * 64 + x) * 4; p[0] = 40; p[1] = 80; p[2] = 160; p[3] = 255; }      // 32 x 32, r 160 g 80 b 40
    id data = ((id (*)(id, SEL, void *, unsigned long, int))objc_msgSend)(M(C("NSData"), "alloc"), S("initWithBytesNoCopy:length:freeWhenDone:"), in, sizeof in, 0);
    id im = ((id (*)(id, SEL, id, long, size, int, id))objc_msgSend)(M(C("CIImage"), "alloc"), S("initWithBitmapData:bytesPerRow:size:format:colorSpace:"), data, 256, (size){ 64, 64 }, bgra, 0);
    dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", 2);      // the same picture in shared picture memory, which Core Image copies every picture into
    id num[4]; int nv[4] = { 64, 64, 4, 'BGRA' }; for (int i = 0; i < 4; i++) num[i] = ((id (*)(id, SEL, int))objc_msgSend)(C("NSNumber"), S("numberWithInt:"), nv[i]);
    id prop = M(C("NSMutableDictionary"), "dictionary"); static const char *key[4] = { "IOSurfaceWidth", "IOSurfaceHeight", "IOSurfaceBytesPerElement", "IOSurfacePixelFormat" };
    for (int i = 0; i < 4; i++) M2(prop, "setObject:forKey:", num[i], str(key[i]));
    id sf = ((id (*)(id))dlsym((void *)-2, "IOSurfaceCreate"))(prop); int (*lock)(id, int, void *) = dlsym((void *)-2, "IOSurfaceLock"), (*unlock)(id, int, void *) = dlsym((void *)-2, "IOSurfaceUnlock");
    unsigned long row = ((unsigned long (*)(id))dlsym((void *)-2, "IOSurfaceGetBytesPerRow"))(sf); lock(sf, 0, 0); unsigned char *base = ((unsigned char *(*)(id))dlsym((void *)-2, "IOSurfaceGetBaseAddress"))(sf);
    for (int y = 0; y < 64; y++) for (int x = 0; x < 256; x++) base[y * row + x] = in[y * 256 + x];
    unlock(sf, 0, 0); printf("     surface %s, row %lu, base %p\n", sf ? "made" : "NONE", row, (void *)base);
    see("a surface's picture", M1(C("CIImage"), "imageWithIOSurface:", sf), 160, 80, 40, 255, 1024);
    id k = objc_allocateClassPair(C("NSObject"), "Giver", 0); class_addMethod(k, S("provideImageData:bytesPerRow:origin::size::userInfo:"), (void *)give, "v@:^vQQQQQ@"); objc_registerClassPair(k);   // a program that fills it when asked
    id gv = ((id (*)(id, SEL, id, unsigned long, unsigned long, int, id, id))objc_msgSend)(M(C("CIImage"), "alloc"), S("initWithImageProvider:size::format:colorSpace:options:"), M(M(k, "alloc"), "init"), 64, 64, bgra, 0, 0);
    see("a provider's picture", gv, 160, 80, 40, 255, 1024);
    id red = M1(C("CIImage"), "imageWithColor:", ((id (*)(id, SEL, double, double, double, double))objc_msgSend)(C("CIColor"), S("colorWithRed:green:blue:alpha:"), 1, 0, 0, 1));
    red = ((id (*)(id, SEL, rect))objc_msgSend)(red, S("imageByCroppingToRect:"), (rect){ 0, 0, 64, 64 });
    see("the picture itself", im, 160, 80, 40, 255, 1024);
    see("cropped", ((id (*)(id, SEL, rect))objc_msgSend)(im, S("imageByCroppingToRect:"), (rect){ 24, 24, 16, 16 }), 160, 80, 40, 255, 256);
    see("a plain colour", red, 255, 0, 0, 255, 4096);
    see("CIColorMatrix, unchanged", filter("CIColorMatrix", im, 0), 160, 80, 40, 255, 1024);
    see("CIColorInvert", filter("CIColorInvert", im, 0), 95, 175, 215, 255, 1024);
    see("over red", filter("CISourceOverCompositing", im, red), 160, 80, 40, 255, 4096);
    see("in red", filter("CISourceInCompositing", red, im), 255, 0, 0, 255, 1024);
    see("multiplied with red", filter("CIMultiplyBlendMode", im, red), 160, 0, 0, 255, 4096);
    printf("%d wrong\n", bad); return bad;
}
