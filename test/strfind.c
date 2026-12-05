// Debugging: which loaded images have a C string containing the text. strfind [-l lib ...] text...
// Searches the __TEXT,__cstring of every image dyld has loaded (dlopen more with -l), and prints
// "image: 0xaddr string" for each string that contains one of the texts.
typedef unsigned long size_t;
int printf(const char *, ...);
void *dlopen(const char *, int);
char *strstr(const char *, const char *);
int strcmp(const char *, const char *);
size_t strlen(const char *);
unsigned _dyld_image_count(void);
const void *_dyld_get_image_header(unsigned);
const char *_dyld_get_image_name(unsigned);
unsigned char *getsectiondata(const void *mh, const char *seg, const char *sect, unsigned long *size);

int main(int argc, char **argv) {
    int i = 1;
    while (i + 1 < argc && !strcmp(argv[i], "-l")) { if (!dlopen(argv[i + 1], 1)) printf("cannot load %s\n", argv[i + 1]); i += 2; }
    unsigned n = _dyld_image_count();
    for (unsigned k = 0; k < n; k++) {
        unsigned long sz = 0;
        unsigned char *p = getsectiondata(_dyld_get_image_header(k), "__TEXT", "__cstring", &sz);
        if (!p) continue;
        for (unsigned long o = 0; o < sz;) {
            const char *s = (const char *)p + o;
            size_t l = strlen(s);
            for (int t = i; t < argc; t++)
                if (l && strstr(s, argv[t])) { printf("%s: %p %.200s\n", _dyld_get_image_name(k), (const void *)s, s); break; }
            o += l + 1;
        }
    }
    return 0;
}
