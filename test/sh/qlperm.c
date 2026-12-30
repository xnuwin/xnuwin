// May Quick Look show a file? (0, 2: yes; 1: "Preview not permitted")   qlperm FILE
typedef void *id, *SEL;
extern int printf(const char *, ...); extern void *dlopen(const char *, int), *dlsym(void *, const char *); extern id objc_getClass(const char *); extern SEL sel_registerName(const char *); extern void objc_msgSend(void); extern int *__error(void);
static id str(const char *s) { return ((id (*)(id, SEL, const char *))objc_msgSend)(objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s); }
int main(int c, char **v) {
    if (c < 2) return 1;
    dlopen("/System/Library/Frameworks/QuickLook.framework/QuickLook", 2);
    id u = ((id (*)(id, SEL, id))objc_msgSend)(objc_getClass("NSURL"), sel_registerName("fileURLWithPath:"), str(v[1])); const char *who[] = { "com.apple.finder", "com.apple.TextEdit" };
    for (int i = 0; i < 2; i++) printf("%s: %ld\n", who[i], ((long (*)(id, SEL, id, id))objc_msgSend)(objc_getClass("QLURLCheck"), sel_registerName("quickLookPermissionForFileAtURL:clientApplicationIdentifier:"), u, str(who[i])));
    int (*q)(const char *, const char *, char **) = dlsym((void *)-2, "sandbox_query_approval_policy_for_path"); char *p = 0; int r = q ? q("file-read-data", v[1], &p) : -99;
    printf("approval policy: %d errno %d %s\n", r, *__error(), p ? p : "(none)"); return 0;
}
