// Loads a Dock tile plug-in as the Dock's helper does, with this program's own tile, and saves what it draws.   docktile PLUGIN OUT.png [SECONDS]
typedef void *id, *SEL; typedef struct { double x, y, w, h; } rect;
extern int printf(const char *, ...), atoi(const char *); extern char *strstr(const char *, const char *); extern void *dlopen(const char *, int); extern id objc_getClass(const char *); extern SEL sel_registerName(const char *); extern void objc_msgSend(void), objc_msgSend_stret(void); extern const char *object_getClassName(id);
#define S(n) sel_registerName(n)
#define M(o, n) ((id (*)(id, SEL))objc_msgSend)(o, S(n))
#define M1(o, n, a) ((id (*)(id, SEL, id))objc_msgSend)(o, S(n), a)
#define C(n) objc_getClass(n)
static id str(const char *s) { return ((id (*)(id, SEL, const char *))objc_msgSend)(C("NSString"), S("stringWithUTF8String:"), s); }
static void tree(id v, int d) {
    rect r; ((void (*)(rect *, id, SEL))objc_msgSend_stret)(&r, v, S("frame")); id s = ((char (*)(id, SEL, SEL))objc_msgSend)(v, S("respondsToSelector:"), S("stringValue")) ? M(v, "stringValue") : 0;
    printf("%*s%s %g,%g %gx%g %s\n", d * 2, "", object_getClassName(v), r.x, r.y, r.w, r.h, s ? ((const char *(*)(id, SEL))objc_msgSend)(s, S("UTF8String")) : "");
    if (s && d && ((char (*)(id, SEL, SEL))objc_msgSend)(v, S("respondsToSelector:"), S("attributedStringValue")) && !strstr(object_getClassName(v), "Image"))
        printf("%*s  %s\n", d * 2, "", ((const char *(*)(id, SEL))objc_msgSend)(M(M(v, "attributedStringValue"), "description"), S("UTF8String")));
    id a = M(v, "subviews"); long n = (long)M(a, "count"); for (long i = 0; i < n; i++) tree(((id (*)(id, SEL, long))objc_msgSend)(a, S("objectAtIndex:"), i), d + 1);
}
int main(int c, char **v) {
    if (c < 3) return 1;
    dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", 2); M(C("NSAutoreleasePool"), "new");
    id app = M(C("NSApplication"), "sharedApplication"); ((id (*)(id, SEL, long))objc_msgSend)(app, S("setActivationPolicy:"), 0); M(app, "finishLaunching");
    id b = M1(C("NSBundle"), "bundleWithPath:", str(v[1])), k = M(b, "principalClass"); printf("class %s\n", k ? ((const char *(*)(id, SEL))objc_msgSend)(M(k, "description"), S("UTF8String")) : "(none)"); if (!k) return 2;
    id tile = M(app, "dockTile"), p = M(k, "new"); M1(p, "setDockTile:", tile);
    M1(M(C("NSRunLoop"), "currentRunLoop"), "runUntilDate:", ((id (*)(id, SEL, double))objc_msgSend)(C("NSDate"), S("dateWithTimeIntervalSinceNow:"), c > 3 ? atoi(v[3]) : 5));
    id w = M(tile, "contentView"); printf("content view %s\n", w ? object_getClassName(w) : "(none)"); if (!w) return 3;
    M(tile, "display"); tree(w, 0);
    rect r; ((void (*)(rect *, id, SEL))objc_msgSend_stret)(&r, w, S("bounds")); id rep = ((id (*)(id, SEL, rect))objc_msgSend)(w, S("bitmapImageRepForCachingDisplayInRect:"), r);
    ((void (*)(id, SEL, rect, id))objc_msgSend)(w, S("cacheDisplayInRect:toBitmapImageRep:"), r, rep);
    id d = ((id (*)(id, SEL, long, id))objc_msgSend)(rep, S("representationUsingType:properties:"), 4, M(C("NSDictionary"), "dictionary")); ((char (*)(id, SEL, id, char))objc_msgSend)(d, S("writeToFile:atomically:"), str(v[2]), 0);
    printf("saved %ld bytes\n", (long)M(d, "length")); return 0;
}
