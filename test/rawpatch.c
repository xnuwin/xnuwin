// rawpatch: apply an Apple RIDIFF10 image patch (a cryptex from an installer's
// payloadv2/image_patches) with Apple's own RawImagePatch() from
// /usr/lib/libParallelCompression.dylib. Runs under xnuwin: we never need to
// know the format.
//   rawpatch <patch> <output image> [base image, "-" for none] [threads] [verbosity]
// No base image: the patch is a full image (installers ship them that way).
//
// The argument block, as described by ipsw (pkg/ota/ridiff) and the OBTS v7
// cryptex-patcher demo; both agree on this binary layout.
typedef unsigned int uint32_t;
typedef struct {
    int (*progress)(void *key, float progress);    // optional; nonzero aborts
    void *progress_key;
    const char *input;                             // base image; NULL: full replacement
    const char *output;
    const char *patch;
    uint32_t not_cryptex_cache;
    uint32_t threads;                              // 0: every CPU
    uint32_t verbose;
} raw_image_patch_args;

int printf(const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
int atoi(const char *);
int strcmp(const char *, const char *);
unsigned long long mach_absolute_time(void);

// libParallelCompression reports failures only to os_log, through private
// pc_log_error/pc_log_warning(a, b, int, int, int err, const char *fmt, ...).
// With "log" as the 6th argument they are redirected here (offsets from this
// build of the library: they are local symbols, found with llvm-nm).
typedef __builtin_va_list va_list;
int vfprintf(void *, const char *, va_list);
int fprintf(void *, const char *, ...);
extern void *__stderrp;
int mprotect(void *, unsigned long, int);
char *strerror(int);
static void show_log(const char *a, const char *b, int c, int d, int err, const char *fmt, ...) {
    (void)a; (void)b; (void)d;
    va_list ap;
    __builtin_va_start(ap, fmt);
    fprintf(__stderrp, "  [libParallelCompression] line %d, err %d (%s): ", c, err, err > 0 ? strerror(err) : "-");
    vfprintf(__stderrp, fmt, ap);
    fprintf(__stderrp, "\n");
    __builtin_va_end(ap);
}
static void redirect(unsigned char *fn, void *to) {
    unsigned long page = (unsigned long)fn & ~0xFFFul;
    mprotect((void *)page, 0x2000, 7);
    unsigned long t = (unsigned long)to;
    fn[0] = 0x49; fn[1] = 0xBB;                        // mov r11, imm64 (al, the vararg count, stays intact)
    for (int i = 0; i < 8; i++) fn[2 + i] = (unsigned char)(t >> (8 * i));
    fn[10] = 0x41; fn[11] = 0xFF; fn[12] = 0xE3;        // jmp r11
    mprotect((void *)page, 0x2000, 5);
}

// returns nonzero to abort (a void function here left rax as "abort": "callback signaled abort")
static int progress(void *key, float p) {
    static int last = -1;
    int pct = (int)(p * 100.0f);
    (void)key;
    if (pct >= 0 && pct <= 100 && pct / 5 != last / 5) { printf("  %d%%\n", pct); last = pct; }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) { printf("usage: rawpatch <patch> <output image> [base image] [threads]\n"); return 2; }
    void *lib = dlopen("/usr/lib/libParallelCompression.dylib", 1 /* RTLD_LAZY */);
    if (!lib) { printf("dlopen: %s\n", dlerror()); return 1; }
    int (*patch)(raw_image_patch_args *) = (int (*)(raw_image_patch_args *))dlsym(lib, "RawImagePatch");
    if (!patch) { printf("dlsym: %s\n", dlerror()); return 1; }
    if (argc > 6 && !strcmp(argv[6], "log")) {
        unsigned char *base = (unsigned char *)patch - 0x33d78;     // RawImagePatch's offset
        redirect(base + 0xb91b, (void *)show_log);                 // _pc_log_error
        redirect(base + 0xba8e, (void *)show_log);                 // _pc_log_warning
    }
    // base "-": none (a full image)
    raw_image_patch_args a = { progress, 0, argc > 3 && strcmp(argv[3], "-") ? argv[3] : 0, argv[2], argv[1], 0,
                               argc > 4 ? (uint32_t)atoi(argv[4]) : 4, argc > 5 ? (uint32_t)atoi(argv[5]) : 1 };
    printf("RawImagePatch(%s -> %s)\n", argv[1], argv[2]);
    unsigned long long t0 = mach_absolute_time();
    int r = patch(&a);
    printf("RawImagePatch returned %d after %llu s\n", r, (mach_absolute_time() - t0) / 1000000000ull);
    return r;
}
