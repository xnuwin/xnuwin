// A CoreUI lettering style drawn step by step, with the coverage of each step's picture: Calendar's icon had no date (its style
// IconDayBevel came out empty).      styletext [STYLE] [CATALOG BUNDLE]     exit status 1: the result is empty
typedef void *id, *SEL, *Method; typedef struct { double x, y, w, h; } rect;
extern int printf(const char *, ...); extern void *dlopen(const char *, int), *dlsym(void *, const char *); extern id objc_getClass(const char *), object_getClass(id);
extern SEL sel_registerName(const char *); extern const char *sel_getName(SEL); extern void objc_msgSend(void); extern void objc_msgSend_stret(void);
extern Method class_getInstanceMethod(id, SEL); extern void *method_getImplementation(Method), *method_setImplementation(Method, void *);
#define S(n) sel_registerName(n)
#define C(n) objc_getClass(n)
#define M(o, n) ((id (*)(id, SEL))objc_msgSend)(o, S(n))
#define M1(o, n, a) ((id (*)(id, SEL, id))objc_msgSend)(o, S(n), (id)(a))
#define M2(o, n, a, b) ((id (*)(id, SEL, id, id))objc_msgSend)(o, S(n), (id)(a), (id)(b))
static id str(const char *s) { return ((id (*)(id, SEL, const char *))objc_msgSend)(C("NSString"), S("stringWithUTF8String:"), s); }
static id ctx; static int fmt, quiet; static unsigned char px[128 * 128 * 4];
static int cover(id image, int *top) {        // how many of the 128 x 128 pixels have any alpha, and the largest value of each channel
    for (int i = 0; i < (int)sizeof px; i++) px[i] = 0;
    ((void (*)(id, SEL, id, void *, long, rect, int, id))objc_msgSend)(ctx, S("render:toBitmap:rowBytes:bounds:format:colorSpace:"), image, px, 512, (rect){ 0, 0, 128, 128 }, fmt, 0);
    int n = 0; for (int k = 0; k < 4; k++) top[k] = 0;
    for (int i = 0; i < 128 * 128; i++) { n += px[4 * i + 3] > 0; for (int k = 0; k < 4; k++) if (px[4 * i + k] > top[k]) top[k] = px[4 * i + k]; }
    return n;
}
static struct { const char *sel; int meta; void *was; } step[] = {
    { "composite:over:", 1 }, { "blend:over:blendKind:", 1 }, { "imageFromBlendWithMask:foreground:background:", 1 }, { "composite:into:", 1 },
    { "image:withAdjustedOpacity:", 0 }, { "imageWithColorOverlayOfImage:effect:", 0 }, { "imageWithInteriorGradientFillOfImage:effect:", 0 },
    { "imageWithHueSaturationOfImage:effect:", 0 }, { "imageWithInnerGlowOfImage:effect:", 0 }, { "imageWithInnerShadowOfImage:effect:", 0 },
    { "imageWithBevelEmbossOfImage:effect:", 0 }, { "imageWithOuterGlowOfImage:effect:", 0 }, { "imageWithEngraveShadowOfImage:effect:", 0 },
    { "imageWithExtraShadowOfImage:effect:", 0 }, { "compositeEffectStackWithShapeImage:withScale:blendOntoImage:", 0 } };
static id wrap(id self, SEL s, id a, id b, id c, id d, double x, double y, double z) {
    int i = 0, t[4]; while (step[i].sel && S(step[i].sel) != s) i++;
    id r = ((id (*)(id, SEL, id, id, id, id, double, double, double))step[i].was)(self, s, a, b, c, d, x, y, z);
    if (!quiet++) { int n = r ? cover(r, t) : -1; printf("%6d pixels, most %3d %3d %3d %3d  %s\n", n, n < 0 ? 0 : t[0], n < 0 ? 0 : t[1], n < 0 ? 0 : t[2], n < 0 ? 0 : t[3], sel_getName(s)); }
    quiet--; return r;
}
extern id CGColorSpaceCreateDeviceRGB(void), CGBitmapContextCreate(void *, unsigned long, unsigned long, unsigned long, unsigned long, id, unsigned), CTFontCreateWithName(id, double, const void *);
extern unsigned char CTFontGetGlyphsForCharacters(id, const unsigned short *, unsigned short *, long); extern void *CGBitmapContextGetData(id); extern unsigned long CGBitmapContextGetWidth(id), CGBitmapContextGetHeight(id), CGBitmapContextGetBytesPerRow(id);
extern id CTFontCopyGraphicsFont(id, void *); extern void CGContextSetFont(id, id), CGContextSetFontSize(id, double);
static void *mask_was, *draw_was;
static int count(const unsigned char *p, int w, int h, int row) { int n = 0; for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) n += p[y * row + 4 * x + 3] > 0; return n; }
static void tell(const char *what, id c) {
    int w = (int)CGBitmapContextGetWidth(c), h = (int)CGBitmapContextGetHeight(c), r = (int)CGBitmapContextGetBytesPerRow(c); printf("%6d pixels of %d x %d (row %d): %s\n", count(CGBitmapContextGetData(c), w, h, r), w, h, r, what);
}
static id mask(id self, SEL s, rect b, id from, double scale) { id r = ((id (*)(id, SEL, rect, id, double))mask_was)(self, s, b, from, scale); printf("       mask for %g,%g %gx%g at %g: %s\n", b.x, b.y, b.w, b.h, scale, r ? "made" : "NONE"); return r; }
static void draw(id self, SEL s, id m, rect b, id to, double scale) { tell("the letters' mask", m); ((void (*)(id, SEL, id, rect, id, double))draw_was)(self, s, m, b, to, scale); tell("the window after it", to); }
int main(int c, char **v) {
    dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", 2); dlopen("/System/Library/Frameworks/CoreImage.framework/CoreImage", 2); dlopen("/System/Library/PrivateFrameworks/CoreUI.framework/CoreUI", 2);
    M(C("NSAutoreleasePool"), "new"); fmt = *(int *)dlsym((void *)-2, "kCIFormatRGBA8");
    id b = M1(C("NSBundle"), "bundleWithPath:", str(c > 2 ? v[2] : "/System/Library/PrivateFrameworks/CalendarUIKit.framework"));
    id cat = M2(M(C("CUICatalog"), "alloc"), "initWithName:fromBundle:", str("TextEffects"), b), style = str(c > 1 ? v[1] : "IconDayBevel");
    id conf = M(M(C("CUIStyleEffectConfiguration"), "alloc"), "init"), preset = M2(cat, "newShapeEffectPresetForStylePresetName:styleConfiguration:", style, conf);
    id stack = M1(M(C("CUIShapeEffectStack"), "alloc"), "initWithEffectPreset:", preset);
    printf("catalogue %s, preset %s, stack %s\n", cat ? "yes" : "NO", preset ? "yes" : "NO", stack ? "yes" : "NO"); if (!stack) return 2;
    printf("%s\n", ((const char *(*)(id, SEL))objc_msgSend)(M(stack, "description"), S("UTF8String")));
    ctx = M(C("CUIShapeEffectStack"), "sharedCIContext"); printf("%s\n", ((const char *(*)(id, SEL))objc_msgSend)(M(ctx, "description"), S("UTF8String")));
    for (int i = 0; i < (int)(sizeof step / sizeof *step); i++) {
        id k = C("CUIShapeEffectStack"); Method m = class_getInstanceMethod(step[i].meta ? object_getClass(k) : k, S(step[i].sel));
        if (m) { step[i].was = method_getImplementation(m); method_setImplementation(m, (void *)wrap); } else printf("no %s\n", step[i].sel);
    }
    id shape = M1(C("CIImage"), "imageWithColor:", M(C("CIColor"), "blackColor")); int t[4];
    shape = ((id (*)(id, SEL, rect))objc_msgSend)(shape, S("imageByCroppingToRect:"), (rect){ 40, 40, 48, 48 });
    printf("%6d pixels: the shape (2304 expected)\n", cover(shape, t));
    id r = ((id (*)(id, SEL, id, double, int))objc_msgSend)(stack, S("processedImageFromShapeImage:withScale:invertShadows:"), shape, 1.0, 0);
    int n = r ? cover(r, t) : 0; printf("%s the result: %d pixels, most %d %d %d %d\n", n ? "ok  " : "FAIL", n, t[0], t[1], t[2], t[3]);
    // the same with letters, as AppKit draws them: a mask of the letters, the effect, and the picture into the window's context
    static unsigned char win[512 * 128]; id rgb = CGColorSpaceCreateDeviceRGB(), w = CGBitmapContextCreate(win, 128, 128, 8, 512, rgb, 0x2002);
    id text = ((id (*)(id, SEL, id, id, id))objc_msgSend)(cat, S("newTextEffectStackForStylePresetName:styleConfiguration:foregroundColor:"), style, conf, (id)0);
    id font = CTFontCreateWithName(str("Helvetica"), 64, 0); unsigned short ch[2] = { '3', '0' }, g[2] = { 0 }; struct { double x, y; } at[2] = { { 20, 40 }, { 58, 40 } };
    CTFontGetGlyphsForCharacters(font, ch, g, 2); CGContextSetFont(w, CTFontCopyGraphicsFont(font, 0)); CGContextSetFontSize(w, 64);     // as AppKit does
    Method m = class_getInstanceMethod(C("CUITextEffectStack"), S("newGlyphMaskContextForBounds:fromContext:withScale:")); mask_was = method_getImplementation(m); method_setImplementation(m, (void *)mask);
    m = class_getInstanceMethod(C("CUITextEffectStack"), S("drawProcessedMask:atBounds:inContext:withScale:")); draw_was = method_getImplementation(m); method_setImplementation(m, (void *)draw);
    printf("\nletters: stack %s, glyphs %d %d, Core Image %d\n", text ? "yes" : "NO", g[0], g[1], ((int (*)(id, SEL))objc_msgSend)(text, S("useCoreImageRendering")) & 1);
    ((void (*)(id, SEL, void *, id, id, void *, unsigned long, double, rect, double))objc_msgSend)(text, S("drawGlyphs:inContext:usingFont:atPositions:count:lineHeight:inBounds:atScale:"), g, w, font, at, 2, 77.0,
        (rect){ 0, 0, 128, 128 }, 1.0);
    int k = count(win, 128, 128, 512); printf("%s the window: %d pixels\n", k ? "ok  " : "FAIL", k);
    return !n || !k;
}
