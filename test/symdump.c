// macOS x86_64 tool: code from the shared cache, for disassembly on the Windows side (tools/dev/disasm.ps1).
//   symdump <dylib> <symbol|0xaddr> <bytes>   prints ".set BASE, 0x..." and the bytes as ".byte" lines
//   symdump -a <dylib> <addr>...         names addresses (dladdr): "0x... symbol+0xoff (image)"
// The dylib is loaded first, so addresses in it resolve.
typedef unsigned long size_t;
typedef struct FILE FILE;
extern FILE *__stdoutp, *__stderrp;
int fprintf(FILE *, const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
typedef struct { const char *dli_fname; void *dli_fbase; const char *dli_sname; void *dli_saddr; } Dl_info;
int dladdr(const void *, Dl_info *);
int atoi(const char *);
void _exit(int) __attribute__((noreturn));

static unsigned long long hex(const char *s) {
    unsigned long long v = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (; *s; s++) {
        int d = *s >= '0' && *s <= '9' ? *s - '0' : *s >= 'a' && *s <= 'f' ? *s - 'a' + 10 : *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : -1;
        if (d < 0) break;
        v = v * 16 + (unsigned)d;
    }
    return v;
}

int main(int argc, char **argv) {
    if (argc >= 4 && argv[1][0] == '-' && argv[1][1] == 'a') {
        if (!dlopen(argv[2], 1)) { fprintf(__stderrp, "dlopen: %s\n", dlerror()); _exit(2); }
        for (int i = 3; i < argc; i++) {
            int deref = argv[i][0] == '*';                           // *0x...: a call's pointer slot (mapped): name its target
            unsigned long long a = hex(argv[i] + deref);
            if (a < 0x100000000ull) { fprintf(__stdoutp, "%s ?\n", argv[i]); continue; }   // not the shared cache
            if (deref) {
                // only in the shared cache's data mappings (where its pointer slots are); data that was disassembled
                // as code gives addresses anywhere
                if (a < 0x7ff850000000ull || a >= 0x7ff870000000ull || (a & 7)) { fprintf(__stdoutp, "%s ?\n", argv[i]); continue; }
                const void *t = *(void *const *)a;
                Dl_info dt = { 0 };
                if (t && dladdr(t, &dt) && dt.dli_sname) fprintf(__stdoutp, "*0x%llx *-> %s\n", a, dt.dli_sname);
                else fprintf(__stdoutp, "*0x%llx ?\n", a);
                continue;
            }
            Dl_info di = { 0 };
            const unsigned char *c = (const unsigned char *)a;
            int known = dladdr((void *)a, &di) && di.dli_fname;
            if (known && c[0] == 0xFF && c[1] == 0x25) {             // a stub: jmp *slot(%rip); name what the slot holds
                int rel; __builtin_memcpy(&rel, c + 2, 4);
                const void *t = *(void *const *)(c + 6 + rel);
                Dl_info dt = { 0 };
                if (dladdr(t, &dt) && dt.dli_sname) { fprintf(__stdoutp, "0x%llx stub %s\n", a, dt.dli_sname); continue; }
            }
            static const void *cfstr_class;                          // a constant CFString: { isa, flags, cstr, length }
            if (!cfstr_class) cfstr_class = dlsym((void *)-2, "__CFConstantStringClassReference");
            if (known && cfstr_class && !(a & 7) && *(const void *const *)c == cfstr_class) {
                const char *cs = *(const char *const *)(c + 16);
                if (cs) { fprintf(__stdoutp, "0x%llx @\"%s\"\n", a, cs); continue; }
            }
            if (known) {                                             // a C string?
                int n = 0;
                while (n < 120 && c[n] >= 0x20 && c[n] < 0x7F) n++;
                if (n >= 3 && c[n] == 0) { fprintf(__stdoutp, "0x%llx \"%s\"\n", a, (const char *)c); continue; }
            }
            if (known && di.dli_sname)
                fprintf(__stdoutp, "0x%llx %s+0x%llx (%s, image at %p)\n", a, di.dli_sname, a - (unsigned long long)di.dli_saddr, di.dli_fname, di.dli_fbase);
            else fprintf(__stdoutp, "0x%llx ?\n", a);
        }
        return 0;
    }
    if (argc < 4) { fprintf(__stderrp, "usage: symdump <dylib> <symbol> <bytes> | -a <dylib> <addr>...\n"); _exit(1); }
    void *h = dlopen(argv[1], 1);
    if (!h) { fprintf(__stderrp, "dlopen: %s\n", dlerror()); _exit(2); }
    const unsigned char *p = argv[2][0] == '0' && argv[2][1] == 'x' ? (const unsigned char *)hex(argv[2]) : dlsym(h, argv[2]);   // or an address
    if (!p) { fprintf(__stderrp, "dlsym %s: %s\n", argv[2], dlerror()); _exit(3); }
    int n = atoi(argv[3]);
    fprintf(__stdoutp, "# %s %s\n.set BASE, 0x%llx\n", argv[1], argv[2], (unsigned long long)p);
    for (int i = 0; i < n; i += 16) {
        fprintf(__stdoutp, ".byte ");
        for (int k = i; k < i + 16 && k < n; k++) fprintf(__stdoutp, k > i ? ",0x%02x" : "0x%02x", p[k]);
        fprintf(__stdoutp, "\n");
    }
    return 0;
}
