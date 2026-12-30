// Letters drawn into a bitmap with the settings CoreUI uses for a lettering mask, one more at a time.   glyphmask     exit status: how many were empty
typedef void *id; typedef unsigned u32;
extern int printf(const char *, ...); extern id CGColorSpaceCreateDeviceRGB(void), CGColorSpaceCreateDeviceGray(void), CGBitmapContextCreate(void *, unsigned long, unsigned long, unsigned long, unsigned long, id, u32), CGColorCreate(id, const double *);
extern id CTFontCreateWithName(id, double, const void *), CFStringCreateWithCString(id, const char *, u32); extern unsigned char CTFontGetGlyphsForCharacters(id, const unsigned short *, unsigned short *, long);
extern id CTFontCreateUIFontForLanguage(u32, double, id); extern void *dlopen(const char *, int), *dlsym(void *, const char *);
extern void CTFontDrawGlyphs(id, const unsigned short *, const void *, unsigned long, id), CTFontDrawGlyphsAtPositions(id, const unsigned short *, const void *, unsigned long, id);
extern void CGContextSetShouldSmoothFonts(id, int), CGContextSetFontAntialiasingStyle(id, u32), CGContextSetGrayFillColor(id, double, double), CGContextSetAlpha(id, double), CGContextSetCompositeOperation(id, u32),
    CGContextSetFontSmoothingBackgroundColor(id, id), CGContextSetFontRenderingStyle(id, u32), CGContextTranslateCTM(id, double, double);
extern id CTFontCopyGraphicsFont(id, void *); extern void CGContextSetFont(id, id), CGContextSetFontSize(id, double);
static unsigned char px[132 * 132 * 4];
int main(void) {
    static const char *what[] = { "plain", "smoothing off", "+ antialiasing style 0x100", "+ gray fill", "+ alpha 1", "+ copy", "+ smoothing background", "rendering style 0 too", "only style 0x100", "only copy", "only background" };
    unsigned short ch[2] = { '3', '0' }, g[2] = { 0 }; double at[4] = { 20, 40, 58, 40 }; int bad = 0; dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", 2);
    for (int f = 0; f < 2; f++) {
        id font = f ? CTFontCreateUIFontForLanguage(2, 64, 0) : CTFontCreateWithName(CFStringCreateWithCString(0, "Helvetica", 0x8000100), 64, 0);
        CTFontGetGlyphsForCharacters(font, ch, g, 2); printf("%s: glyphs %d %d\n", f ? "system font" : "Helvetica", g[0], g[1]);
        for (int k = 0; k < 11; k++) for (int way = 0; way < 2; way++) {
            for (int i = 0; i < (int)sizeof px; i++) px[i] = 0;
            id c = CGBitmapContextCreate(px, 132, 132, 8, 528, CGColorSpaceCreateDeviceRGB(), 0x2002); int up = k < 8 ? k : 0;
            if (up >= 1) CGContextSetShouldSmoothFonts(c, 0);
            if (up >= 2 || k == 8) CGContextSetFontAntialiasingStyle(c, 0x100);
            if (up >= 3) CGContextSetGrayFillColor(c, 0, 1);
            if (up >= 4) CGContextSetAlpha(c, 1);
            if (up >= 5 || k == 9) CGContextSetCompositeOperation(c, 2);
            if (up >= 6 || k == 10) { double z[2] = { 0, 0 }; CGContextSetFontSmoothingBackgroundColor(c, CGColorCreate(CGColorSpaceCreateDeviceGray(), z)); }
            if (up >= 7) CGContextSetFontRenderingStyle(c, 0);
            CGContextSetFont(c, CTFontCopyGraphicsFont(font, 0)); CGContextSetFontSize(c, 64);        // "at positions" takes the font from the context
            (way ? CTFontDrawGlyphsAtPositions : CTFontDrawGlyphs)(font, g, at, 2, c);
            int n = 0, m = 0; for (int i = 3; i < (int)sizeof px; i += 4) { n += px[i] > 0; if (px[i] > m) m = px[i]; }
            if (!n) bad++; printf("%s %5d pixels, most %3d  %s%s\n", n ? "ok  " : "FAIL", n, m, what[k], way ? " (at positions)" : "");
        }
    }
    return bad;
}
