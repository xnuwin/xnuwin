// macOS x86_64 program: WindowServer's list of on-screen windows, for xnuwin-display's seamless mode.
// Every 50 ms it asks WindowServer for the windows on screen (CGWindowListCopyWindowInfo, the public API any Mac
// program can use) and, when the list changed, writes it to a file, front to back, one window a line:
//   <window id> <layer> <x> <y> <width> <height> <owner pid> <owner name>
// x, y, width and height are in points, from the top left of the display (here 1 point = 1 framebuffer pixel).
// The file is written whole and renamed into place, so a reader never sees half of it.
//   xnuwin-winlist [file]          default /private/var/run/xnuwin-windows
// It runs as a WindowServer client: start it once WindowServer is up.
// Each app's icon, for its windows on the Windows side: the first time a pid shows up with a window, its program's
// bundle (.../Foo.app/Contents/MacOS/Foo) is opened with CFBundle, its CFBundleIconFile (an .icns in
// Contents/Resources) read with ImageIO, drawn at the sizes Windows uses and written as a Windows .ico,
// xnuwin-icons/<pid>.ico next to the list, before the list that first names the pid. An app with its icon only in
// Assets.car gets none.
typedef unsigned long size_t;
typedef long ssize_t;
typedef const void *CFTypeRef;
typedef long CFIndex;
typedef struct { double x, y, w, h; } CGRect;
int snprintf(char *, size_t, const char *, ...);
size_t strlen(const char *);
int strcmp(const char *, const char *);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
long write(int, const void *, size_t);

#define F(ret, name, ...) static ret (*name)(__VA_ARGS__)
F(CFTypeRef, list_windows, unsigned, unsigned);                       // CGWindowListCopyWindowInfo
F(int, rect_from_dict, CFTypeRef, CGRect *);                          // CGRectMakeWithDictionaryRepresentation
F(CFIndex, array_count, CFTypeRef);
F(CFTypeRef, array_get, CFTypeRef, CFIndex);
F(CFTypeRef, dict_get, CFTypeRef, CFTypeRef);
F(int, number_get, CFTypeRef, int, void *);                           // CFNumberGetValue
F(int, string_get, CFTypeRef, char *, CFIndex, unsigned);             // CFStringGetCString
F(void, cf_release, CFTypeRef);
F(int, open_, const char *, int, ...);
F(int, close_, int);
F(int, rename_, const char *, const char *);
F(int, usleep_, unsigned);
F(int, mkdir_, const char *, int);
F(int, unlink_, const char *);
F(int, pidpath, int, void *, unsigned);                               // proc_pidpath
F(CFTypeRef, url_from_path, CFTypeRef, const char *, CFIndex, int);   // CFURLCreateFromFileSystemRepresentation
F(CFTypeRef, bundle_create, CFTypeRef, CFTypeRef);                    // CFBundleCreate
F(CFTypeRef, bundle_value, CFTypeRef, CFTypeRef);                     // CFBundleGetValueForInfoDictionaryKey
F(CFTypeRef, bundle_resource, CFTypeRef, CFTypeRef, CFTypeRef, CFTypeRef);   // CFBundleCopyResourceURL
F(CFTypeRef, string_create, CFTypeRef, const char *, unsigned);       // CFStringCreateWithCString
F(unsigned long, type_id, CFTypeRef);                                 // CFGetTypeID
F(unsigned long, string_type_id, void);                               // CFStringGetTypeID
F(CFTypeRef, source_create, CFTypeRef, CFTypeRef);                    // CGImageSourceCreateWithURL
F(size_t, source_count, CFTypeRef);                                   // CGImageSourceGetCount
F(CFTypeRef, source_image, CFTypeRef, size_t, CFTypeRef);             // CGImageSourceCreateImageAtIndex
F(size_t, image_width, CFTypeRef);                                    // CGImageGetWidth
F(CFTypeRef, rgb_space, void);                                        // CGColorSpaceCreateDeviceRGB
F(CFTypeRef, bitmap_create, void *, size_t, size_t, size_t, size_t, CFTypeRef, unsigned);   // CGBitmapContextCreate
F(void, set_quality, CFTypeRef, int);                                 // CGContextSetInterpolationQuality
F(void, draw_image, CFTypeRef, CGRect, CFTypeRef);                    // CGContextDrawImage

static char cur[65536], last[65536];

// ---- app icons ----
#define UTF8 0x08000100
static const int sizes[] = { 16, 20, 24, 32, 40, 48, 64, 256 };
#define NSIZES (int)(sizeof sizes / sizeof sizes[0])
static unsigned char ico[6 + 16 * NSIZES + 400000];   // header, directory, then per size: BITMAPINFOHEADER, BGRA, mask
static unsigned px[256 * 256];
static int seen[1024], nseen;
static char icon_dir[1024];

static void put16(unsigned char *p, unsigned v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void put32(unsigned char *p, unsigned v) { put16(p, v & 0xFFFF); put16(p + 2, v >> 16); }

// the image of the icon best for size s: the smallest at least that big, or else the biggest
static CFTypeRef pick(CFTypeRef src, int s) {
    size_t n = source_count(src), best = (size_t)-1, bw = 0;
    for (size_t i = 0; i < n; i++) {
        CFTypeRef im = source_image(src, i, 0);
        if (!im) continue;
        size_t w = image_width(im);
        cf_release(im);
        int better = best == (size_t)-1 || (bw < (size_t)s ? w > bw : (w >= (size_t)s && w < bw));
        if (better) { best = i; bw = w; }
    }
    return best == (size_t)-1 ? 0 : source_image(src, best, 0);
}

// a .ico of the image at url (anything ImageIO reads: .icns, .png), with 32-bit BMP entries; its length, or 0
static size_t make_ico(CFTypeRef url) {
    CFTypeRef src = source_create(url, 0);
    if (!src) return 0;
    if (!source_count(src)) { cf_release(src); return 0; }
    CFTypeRef cs = rgb_space();
    size_t o = 6 + 16 * NSIZES;
    put16(ico, 0); put16(ico + 2, 1); put16(ico + 4, NSIZES);
    for (int k = 0; k < NSIZES; k++) {
        int s = sizes[k];
        CFTypeRef im = pick(src, s);
        for (int i = 0; i < s * s; i++) px[i] = 0;
        if (im) {      // premultiplied BGRA in memory, row 0 the top
            CFTypeRef ctx = bitmap_create(px, s, s, 8, s * 4, cs, 2 | (2 << 12));   // PremultipliedFirst | 32Little
            if (ctx) { set_quality(ctx, 3); draw_image(ctx, (CGRect){ 0, 0, s, s }, im); cf_release(ctx); }
            cf_release(im);
        }
        unsigned mask_row = ((s + 31) / 32) * 4, len = 40 + s * s * 4 + mask_row * s;
        unsigned char *d = ico + 6 + 16 * k, *b = ico + o;
        d[0] = (unsigned char)(s == 256 ? 0 : s); d[1] = d[0]; d[2] = 0; d[3] = 0;
        put16(d + 4, 1); put16(d + 6, 32); put32(d + 8, len); put32(d + 12, (unsigned)o);
        for (unsigned i = 0; i < 40; i++) b[i] = 0;
        put32(b, 40); put32(b + 4, s); put32(b + 8, s * 2); put16(b + 12, 1); put16(b + 14, 32);
        unsigned char *p = b + 40, *m = p + s * s * 4;
        for (int y = 0; y < s; y++) {                       // bottom-up, the alpha not premultiplied
            const unsigned *row = px + (s - 1 - y) * s;
            for (int x = 0; x < s; x++) {
                unsigned v = row[x], a = v >> 24, c[3] = { v & 255, (v >> 8) & 255, (v >> 16) & 255 };
                for (int j = 0; j < 3; j++) {
                    unsigned u = a ? (c[j] * 255 + a / 2) / a : 0;
                    *p++ = (unsigned char)(u > 255 ? 255 : u);
                }
                *p++ = (unsigned char)a;
            }
        }
        for (unsigned i = 0; i < mask_row * s; i++) m[i] = 0;   // the AND mask: all drawn (the alpha decides)
        o += len;
    }
    cf_release(cs);
    cf_release(src);
    return o;
}

// the icon of the app pid runs, as icon_dir/<pid>.ico, if it has one
static void write_icon(int pid) {
    char path[1024], b[1024];
    snprintf(b, sizeof b, "%s/%d.ico", icon_dir, pid);
    unlink_(b);                                         // not an earlier process's
    int n = pidpath(pid, path, sizeof path);
    if (n <= 0) return;
    path[n < (int)sizeof path ? n : (int)sizeof path - 1] = 0;
    int end = -1;                                       // the bundle: the path through ".app" before /Contents/MacOS/
    for (int i = 0; path[i]; i++)
        if (!__builtin_memcmp(path + i, ".app/Contents/MacOS/", 20)) end = i + 4;
    if (end < 0) return;
    CFTypeRef burl = url_from_path(0, path, end, 1), bundle = burl ? bundle_create(0, burl) : 0, url = 0;
    if (burl) cf_release(burl);
    if (!bundle) return;
    static CFTypeRef k_icon, k_icns;
    if (!k_icon) { k_icon = string_create(0, "CFBundleIconFile", UTF8); k_icns = string_create(0, "icns", UTF8); }
    CFTypeRef name = bundle_value(bundle, k_icon);      // Info.plist, binary or XML; not ours to release
    if (name && type_id(name) == string_type_id()) {
        url = bundle_resource(bundle, name, 0, 0);      // "Foo.icns"
        if (!url) url = bundle_resource(bundle, name, k_icns, 0);   // "Foo"
    }
    if (url) {
        size_t len = make_ico(url);
        cf_release(url);
        snprintf(path, sizeof path, "%s.new", b);
        int fd = len ? open_(path, 0x1 | 0x200 | 0x400, 0644) : -1;
        if (fd >= 0) {
            long w = write(fd, ico, len);
            close_(fd);
            if (w == (long)len) rename_(path, b);
        }
    }
    cf_release(bundle);
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/private/var/run/xnuwin-windows";
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", 1);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    if (!cg || !cf) { write(2, "xnuwin-winlist: no CoreGraphics\n", 32); return 1; }
    list_windows = dlsym(cg, "CGWindowListCopyWindowInfo"); rect_from_dict = dlsym(cg, "CGRectMakeWithDictionaryRepresentation");
    array_count = dlsym(cf, "CFArrayGetCount"); array_get = dlsym(cf, "CFArrayGetValueAtIndex");
    dict_get = dlsym(cf, "CFDictionaryGetValue"); number_get = dlsym(cf, "CFNumberGetValue");
    string_get = dlsym(cf, "CFStringGetCString"); cf_release = dlsym(cf, "CFRelease");
    open_ = dlsym((void *)-2, "open"); close_ = dlsym((void *)-2, "close");
    rename_ = dlsym((void *)-2, "rename"); usleep_ = dlsym((void *)-2, "usleep");
    CFTypeRef k_num = *(CFTypeRef *)dlsym(cg, "kCGWindowNumber"), k_layer = *(CFTypeRef *)dlsym(cg, "kCGWindowLayer");
    CFTypeRef k_bounds = *(CFTypeRef *)dlsym(cg, "kCGWindowBounds"), k_pid = *(CFTypeRef *)dlsym(cg, "kCGWindowOwnerPID");
    CFTypeRef k_owner = *(CFTypeRef *)dlsym(cg, "kCGWindowOwnerName"), k_alpha = *(CFTypeRef *)dlsym(cg, "kCGWindowAlpha");
    void *io = dlopen("/System/Library/Frameworks/ImageIO.framework/ImageIO", 1);
    mkdir_ = dlsym((void *)-2, "mkdir"); unlink_ = dlsym((void *)-2, "unlink"); pidpath = dlsym((void *)-2, "proc_pidpath");
    url_from_path = dlsym(cf, "CFURLCreateFromFileSystemRepresentation"); bundle_create = dlsym(cf, "CFBundleCreate");
    bundle_value = dlsym(cf, "CFBundleGetValueForInfoDictionaryKey"); bundle_resource = dlsym(cf, "CFBundleCopyResourceURL");
    string_create = dlsym(cf, "CFStringCreateWithCString"); type_id = dlsym(cf, "CFGetTypeID");
    string_type_id = dlsym(cf, "CFStringGetTypeID");
    if (io) {
        source_create = dlsym(io, "CGImageSourceCreateWithURL"); source_count = dlsym(io, "CGImageSourceGetCount");
        source_image = dlsym(io, "CGImageSourceCreateImageAtIndex");
    }
    image_width = dlsym(cg, "CGImageGetWidth"); rgb_space = dlsym(cg, "CGColorSpaceCreateDeviceRGB");
    bitmap_create = dlsym(cg, "CGBitmapContextCreate"); set_quality = dlsym(cg, "CGContextSetInterpolationQuality");
    draw_image = dlsym(cg, "CGContextDrawImage");
    int icons = source_create && source_count && source_image && pidpath && mkdir_ && unlink_ && url_from_path && bundle_create;
    {   // the icons' folder, next to the list
        size_t n = strlen(path);
        while (n && path[n - 1] != '/') n--;
        snprintf(icon_dir, sizeof icon_dir, "%.*sxnuwin-icons", (int)n, path);
        if (icons) mkdir_(icon_dir, 0755);
    }
    char tmp[1024];
    snprintf(tmp, sizeof tmp, "%s.new", path);
    for (;;) {
        CFTypeRef arr = list_windows(1 | 16, 0);          // kCGWindowListOptionOnScreenOnly | ExcludeDesktopElements
        size_t o = 0;
        cur[0] = 0;
        for (CFIndex i = 0; arr && i < array_count(arr); i++) {
            CFTypeRef d = array_get(arr, i), v;
            int num = 0, layer = 0, pid = 0;
            double alpha = 1;
            CGRect r = { 0, 0, 0, 0 };
            char owner[128] = "";
            if ((v = dict_get(d, k_num))) number_get(v, 3, &num);          // kCFNumberSInt32Type
            if ((v = dict_get(d, k_layer))) number_get(v, 3, &layer);
            if ((v = dict_get(d, k_pid))) number_get(v, 3, &pid);
            if ((v = dict_get(d, k_alpha))) number_get(v, 13, &alpha);     // kCFNumberDoubleType
            if ((v = dict_get(d, k_bounds))) rect_from_dict(v, &r);
            if ((v = dict_get(d, k_owner))) string_get(v, owner, sizeof owner, 0x08000100);   // UTF-8
            for (char *c = owner; *c; c++) if (*c == '\n' || *c == '\r') *c = ' ';
            if (alpha <= 0 || r.w < 1 || r.h < 1) continue;
            if (icons && layer == 0 && pid > 0) {              // an app's window: its icon, once per pid
                int k = 0;
                while (k < nseen && seen[k] != pid) k++;
                if (k == nseen && nseen < (int)(sizeof seen / sizeof seen[0])) { seen[nseen++] = pid; write_icon(pid); }
            }
            int w = snprintf(cur + o, sizeof cur - o, "%d %d %d %d %d %d %d %s\n", num, layer, (int)r.x, (int)r.y, (int)r.w, (int)r.h, pid, owner);
            if (w < 0 || (size_t)w >= sizeof cur - o) break;
            o += (size_t)w;
        }
        if (arr) cf_release(arr);
        if (strcmp(cur, last)) {
            int fd = open_(tmp, 0x1 | 0x200 | 0x400, 0644);  // O_WRONLY | O_CREAT | O_TRUNC
            if (fd >= 0) {
                write(fd, cur, o);
                close_(fd);
                rename_(tmp, path);
                for (size_t i = 0; i <= o; i++) last[i] = cur[i];
            }
        }
        usleep_(50000);
    }
}
