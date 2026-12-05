// A small, ordinary macOS x86_64 program. No Apple SDK: it links against
// test/libSystem.tbd, and at run time Apple's dyld binds it to Apple's real
// libSystem, as on a Mac.
//
//   hello            run the checks
//   hello crash      dereference NULL, to exercise the crash handler

typedef unsigned long size_t;
typedef long ssize_t;

ssize_t write(int fd, const void *buf, size_t n);
ssize_t read(int fd, void *buf, size_t n);
int getpid(void);
void _exit(int code) __attribute__((noreturn));
int *__error(void);
#define errno (*__error())

// data that needs fixups in the executable itself (dyld applies them)
static const char *const words[] = { "rebased", " pointer", " table" };   // rebases
static ssize_t (*const write_ptr)(int, const void *, size_t) = write;     // bind in data
static int main_initialized;
// The asm barrier stops LLVM from evaluating the constructor at compile time
// (it otherwise folds trivial constructors away and no initializer is emitted).
__attribute__((constructor)) static void main_init(void) { __asm__ volatile(""); main_initialized = 1; }

static size_t len(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void out(const char *s) { write(1, s, len(s)); }
static void num(long v) {
    char b[24]; int i = 23; b[i] = 0;
    int neg = v < 0; if (neg) v = -v;
    do { b[--i] = (char)('0' + v % 10); v /= 10; } while (v);
    if (neg) b[--i] = '-';
    out(b + i);
}
static int failures;
static void check(const char *what, int ok) { out(ok ? "  ok    " : "  FAIL  "); out(what); out("\n"); failures += !ok; }

static int streq(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return *a == *b; }

int main(int argc, char **argv) {
    if (argc > 1 && streq(argv[1], "crash")) {
        out("about to dereference NULL\n");
        volatile int *p = 0;
        return *p;
    }

    out("hello from a dynamically linked Mach-O on Windows\n");
    out("argc="); num(argc);
    for (int i = 0; i < argc; i++) { out(" argv["); num(i); out("]="); out(argv[i]); }
    out("\n");

    check("executable initializer ran", main_initialized);
    out("        "); for (int i = 0; i < 3; i++) out(words[i]); out("\n");
    check("rebased pointer table in the executable", streq(words[1], " pointer"));
    check("bound function pointer in data", write_ptr(1, "", 0) == 0);

    int pid = getpid();
    check("getpid() through the gate", pid > 0);

    char c;
    ssize_t r = read(99, &c, 1);
    check("read(99) fails with errno EBADF", r == -1 && errno == 9);
    errno = 0;
    getpid();
    check("errno stays per-thread across a Windows round trip", errno == 0);

    out(failures ? "SOME CHECKS FAILED\n" : "all checks passed\n");
    _exit(failures ? 1 : 0);
}
