// The sidebar's icon colour, asked of AppKit and CoreUI (a tint must come through: 1 0.2 0.1).  build/look/tb.sh sidetint
typedef void *id, *SEL, *Ivar;
extern int printf(const char *, ...); extern void *dlopen(const char *, int); extern id objc_getClass(const char *), object_getClass(id); extern SEL sel_registerName(const char *); extern void objc_msgSend(void);
extern Ivar *class_copyIvarList(id, unsigned *); extern const char *ivar_getTypeEncoding(Ivar), *ivar_getName(Ivar); extern long ivar_getOffset(Ivar);
#define NULL ((void *)0)
typedef id (*M0)(id, SEL); typedef id (*M1)(id, SEL, id); typedef long (*L0)(id, SEL); typedef id (*M2)(id, SEL, long, long); typedef id (*M3)(id, SEL, id, id, void *); typedef id (*C4)(id, SEL, double, double, double, double);
#define S sel_registerName
#define C(n) ((id)objc_getClass(n))
#define m0(o, s) ((M0)objc_msgSend)((id)(o), S(s))
#define l0(o, s) ((L0)objc_msgSend)((id)(o), S(s))
#define m1(o, s, a) ((M1)objc_msgSend)((id)(o), S(s), (id)(a))
static id str(const char *s) { return ((id (*)(id, SEL, const char *))objc_msgSend)(C("NSString"), S("stringWithUTF8String:"), s); }
static const char *d(id o) { return o ? (const char *)m0(m0(o, "description"), "UTF8String") : "nil"; }
int main(void) {
    dlopen("/System/Library/Frameworks/AppKit.framework/AppKit", 2); m0(C("NSApplication"), "sharedApplication");
    id red = ((C4)objc_msgSend)(C("NSColor"), S("colorWithSRGBRed:green:blue:alpha:"), 1, 0.2, 0.1, 1); long (*acc)(void) = NULL; (void)acc;
    const char *names[] = { "NSAppearanceNameVibrantLight", "NSAppearanceNameAqua", "NSAppearanceNameVibrantDark" };
    for (int i = 0; i < 3; i++) {
        id ap = m1(m1(C("NSAppearance"), "appearanceNamed:", str(names[i])), "appearanceByApplyingTintColor:", red); m1(C("NSAppearance"), "setCurrentAppearance:", ap);
        id st = m0(m0(C("NSAppearanceContentStyle"), "sidebarContentStyle"), "copy"); m1(st, "setTintColor:", red);
        id c = ((M2)objc_msgSend)(st, S("_styleEffectConfigurationForContentType:renderingIntent:"), 1, 0), cat = m0(ap, "_coreUICatalog");
        printf("== %s\n tint %s\n config %s\n catalog %s\n", names[i], d(m0(ap, "tintColor")), d(c), d(cat));
        unsigned n = 0; Ivar *iv = class_copyIvarList(object_getClass(c), &n);
        for (unsigned k = 0; k < n; k++) { const char *t = ivar_getTypeEncoding(iv[k]); char *p = (char *)c + ivar_getOffset(iv[k]); if (*t == '@') printf("  %s = %s\n", ivar_getName(iv[k]), d(*(id *)p)); else if (*t == 'q' || *t == 'Q') printf("  %s = %ld\n", ivar_getName(iv[k]), *(long *)p); else if (*t == 'd') printf("  %s = %g\n", ivar_getName(iv[k]), *(double *)p); else printf("  %s (%s) = %d\n", ivar_getName(iv[k]), t, *(unsigned char *)p); }
        iv = class_copyIvarList(object_getClass(st), &n);
        for (unsigned k = 0; k < n; k++) { const char *t = ivar_getTypeEncoding(iv[k]); char *p = (char *)st + ivar_getOffset(iv[k]); if (*t == '@') printf("  style %s = %s\n", ivar_getName(iv[k]), d(*(id *)p)); else printf("  style %s (%s) = %ld\n", ivar_getName(iv[k]), t, *(long *)p); }
        void *w = NULL; (void)w;
        { id s = ((M3)objc_msgSend)(cat, S("newShapeEffectStackForStylePresetName:styleConfiguration:foregroundColor:"), NULL, c, (void *)m0(red, "CGColor")); printf("  preset: %s tintable %d effects %d\n", s ? "yes" : "none", s ? (int)(l0(s, "anyEffectAllowsTintSubstitution") & 1) : -1, s ? (int)(l0(s, "hasEffects") & 1) : -1); }
        { id F = ((id (*)(id, SEL, long))objc_msgSend)(st, S("compositingFilterForTemplateContentOfType:"), 1); printf(" filter: %s blend %ld allows %d\n", d(F), ((L0)objc_msgSend)(st, S("outputBlendModeForTemplateContent")), 0);
          if (F) { id ks = m0(F, "inputKeys"); id mv = m1(F, "valueForKey:", str("inputColorMatrix")); if (mv) { float M[20] = { 0 }; ((void (*)(id, SEL, void *, unsigned long))objc_msgSend)(mv, S("getValue:size:"), M, 80); for (int r = 0; r < 4; r++) printf("  | %6.3f %6.3f %6.3f %6.3f %6.3f\n", M[r*5], M[r*5+1], M[r*5+2], M[r*5+3], M[r*5+4]); } printf("  keys %s\n", d(ks)); long c2 = ks ? l0(ks, "count") : 0; for (long q = 0; q < c2; q++) { id kk = ((id (*)(id, SEL, long))objc_msgSend)(ks, S("objectAtIndex:"), q); printf("  %s = %s\n", d(kk), d(m1(F, "valueForKey:", kk))); } } }
        printf(" colour: %s\n", d(m0(st, "equivalentForegroundColorForTemplateImage")));
    }
    return 0;
}
