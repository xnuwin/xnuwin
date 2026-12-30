// Core Image draws: a white square blurred, once with the processor and once with whatever it picks.   ciblur
typedef void *id, *SEL; typedef struct { double x, y, w, h; } rect;
extern int printf(const char *, ...); extern void *dlopen(const char *, int); extern id objc_getClass(const char *); extern SEL sel_registerName(const char *); extern void objc_msgSend(void); extern id CGColorSpaceCreateDeviceRGB(void); extern void *dlsym(void *, const char *);
#define S(n) sel_registerName(n)
#define M(o, n) ((id (*)(id, SEL))objc_msgSend)(o, S(n))
#define M1(o, n, a) ((id (*)(id, SEL, id))objc_msgSend)(o, S(n), a)
#define C(n) objc_getClass(n)
static id str(const char *s) { return ((id (*)(id, SEL, const char *))objc_msgSend)(C("NSString"), S("stringWithUTF8String:"), s); }
int main(void) {
    dlopen("/System/Library/Frameworks/CoreImage.framework/CoreImage", 2); M(C("NSAutoreleasePool"), "new"); int bad = 0;
    for (int sw = 1; sw >= 0; sw--) {
        id opt = sw ? ((id (*)(id, SEL, id, id))objc_msgSend)(C("NSDictionary"), S("dictionaryWithObject:forKey:"), ((id (*)(id, SEL, char))objc_msgSend)(C("NSNumber"), S("numberWithBool:"), 1), str("software_renderer")) : 0;
        id cx = M1(C("CIContext"), "contextWithOptions:", opt), im = M1(C("CIImage"), "imageWithColor:", M(C("CIColor"), "whiteColor"));
        im = ((id (*)(id, SEL, rect))objc_msgSend)(im, S("imageByCroppingToRect:"), (rect){ 16, 16, 32, 32 });
        im = ((id (*)(id, SEL, double))objc_msgSend)(im, S("imageByApplyingGaussianBlurWithSigma:"), 4.0);
        static unsigned char px[64 * 64 * 4]; for (int i = 0; i < (int)sizeof px; i++) px[i] = 0;
        ((void (*)(id, SEL, id, void *, long, rect, int, id))objc_msgSend)(cx, S("render:toBitmap:rowBytes:bounds:format:colorSpace:"), im, px, 256, (rect){ 0, 0, 64, 64 }, *(int *)dlsym((void *)-2, "kCIFormatRGBA8"), CGColorSpaceCreateDeviceRGB());
        int mid = px[(32 * 64 + 32) * 4], edge = px[(32 * 64 + 16) * 4], out = px[(2 * 64 + 2) * 4], ok = mid > 240 && edge > 60 && edge < 200 && out < 10; bad += !ok;
        printf("%s: %s middle %d edge %d outside %d\n", sw ? "processor" : "default", ok ? "PASS" : "FAIL", mid, edge, out);
    }
    return bad;
}
