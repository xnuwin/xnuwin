// The address of an Objective-C method's implementation, for tools/dev/disasm.ps1 (ObjC methods have no exported
// symbols):  xnuwin.exe .\out\objcimp <dylib> <class> <+|-> <selector>   prints 0x<address>
typedef unsigned long uintptr_t;
int printf(const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);

int main(int argc, char **argv) {
    if (argc < 5) { printf("usage: objcimp <dylib> <class> <+|-> <selector>\n"); return 2; }
    if (!dlopen(argv[1], 1)) { printf("dlopen: %s\n", dlerror()); return 2; }
    void *(*get_class)(const char *) = dlsym((void *)-2, argv[3][0] == '+' ? "objc_getMetaClass" : "objc_getClass");
    void *(*sel)(const char *) = dlsym((void *)-2, "sel_registerName");
    void *(*imp)(void *, void *) = dlsym((void *)-2, "class_getMethodImplementation");
    if (!get_class || !sel || !imp) { printf("no ObjC runtime\n"); return 2; }
    void *c = get_class(argv[2]);
    if (!c) { printf("no class %s\n", argv[2]); return 1; }
    printf("0x%lx\n", (uintptr_t)imp(c, sel(argv[4])));
    return 0;
}
