// Tests of the loader's Windows side alone: the BSD file calls (loader/bsd.c and what it uses), called directly on a
// folder of their own. No macOS code runs, and no xnuwin-server is needed. Linked with the whole loader:
//   winfiles.exe FOLDER [test ...]      FOLDER is made if missing and used as the root; prints one line per check
#include "../loader/bsd.h"
#include <stdarg.h>
int bsd_syscall(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6, int64_t *val, int *err);
void bsd_init(const char *root_dir);

static int bad;
static void check(int ok, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    printf(ok ? "ok    " : "FAIL  "); vprintf(fmt, ap); printf("\n"); fflush(stdout);
    va_end(ap);
    if (!ok) bad++;
}
static int last_err;
static int64_t sys(uint32_t n, int64_t a1, int64_t a2, int64_t a3, int64_t a4, int64_t a5, int64_t a6) {   // -1 and last_err
    int64_t v = 0; int e = 0;
    if (!bsd_syscall(n, a1, a2, a3, a4, a5, a6, &v, &e)) e = 78;
    last_err = e;
    return e ? -1 : v;
}
#define S(p) ((int64_t)(intptr_t)(p))
#define O_CREAT_ 0x200
#define O_TRUNC_ 0x400
#define O_EVTONLY_ 0x8000
#define O_SYMLINK_ 0x200000

static void thread_init(void) {                            // what the loader gives each thread of a macOS process
    swapblk *b = VirtualAlloc(NULL, sizeof *b, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    b->mac = b->own_tsd;
    InitializeSRWLock(&b->io_lock);
    b->wake = CreateEventA(NULL, FALSE, FALSE, NULL);
    TlsSetValue(tls_idx, b);
}
static int64_t mk(const char *p, const char *text) {       // a new file with that text
    int64_t fd = sys(5, S(p), O_CREAT_ | O_TRUNC_ | 1, 0644, 0, 0, 0);
    if (fd >= 0) { sys(4, fd, S(text), (int64_t)strlen(text), 0, 0, 0); sys(6, fd, 0, 0, 0, 0, 0); }
    return fd;
}

// copyfile(3), 15.8: the file it opened must have the device, inode and type its path had
static void same(const char *p, int nofollow) {
    d_stat64 a, b, c;
    uint64_t xs = 0;
    int64_t r = sys(nofollow ? 342 : 341, S(p), S(&a), 0, S(&xs), 0, 0);
    check(r == 0, "%s: %s_extended (errno %d)", p, nofollow ? "lstat64" : "stat64", last_err);
    int64_t fd = sys(5, S(p), nofollow ? O_SYMLINK_ : 0, 0, 0, 0, 0);
    check(fd >= 0, "%s: open (errno %d)", p, last_err);
    if (fd < 0) return;
    sys(339, fd, S(&b), 0, 0, 0, 0);
    check(a.st_dev == b.st_dev && a.st_ino == b.st_ino && (a.st_mode & 0170000) == (b.st_mode & 0170000),
          "%s: path dev %x ino %llx mode %o, fd dev %x ino %llx mode %o", p, a.st_dev, (unsigned long long)a.st_ino, a.st_mode,
          b.st_dev, (unsigned long long)b.st_ino, b.st_mode);
    r = sys(nofollow ? 340 : 338, S(p), S(&c), 0, 0, 0, 0);
    check(r == 0 && (c.st_mode & 0170000) == (a.st_mode & 0170000), "%s: stat again, mode %o", p, c.st_mode);
    sys(6, fd, 0, 0, 0, 0, 0);
}
static void t_copy(void) {
    sys(136, S("/private"), 0755, 0, 0, 0, 0);
    sys(136, S("/private/d"), 0755, 0, 0, 0, 0);
    mk("/private/d/f", "hello");
    sys(57, S("f"), S("/private/d/l"), 0, 0, 0, 0);
    sys(57, S("nowhere"), S("/private/d/dangling"), 0, 0, 0, 0);
    sys(57, S("private"), S("/p"), 0, 0, 0, 0);
    same("/p/d", 0); same("/p/d/f", 0); same("/p/d", 1); same("/System/Volumes/Data/p/d", 0); same("/System/Volumes/Data/private/d", 0);
    sys(12, S("/private/d"), 0, 0, 0, 0, 0);
    same("f", 0); same(".", 0); same("..", 0); same("../d", 0);
    same("/private/d", 0); same("/private/d/f", 0); same("/private/d/l", 1); same("/private/d/dangling", 1); same("/private/d", 1);
}

// ---- a file replaced the way cfprefsd and Foundation do it ----
static void t_prefs(void) {
    static uint8_t s1[144], s2[144]; char b[64] = { 0 };
    sys(136, S("/Users"), 0755, 0, 0, 0, 0); sys(136, S("/Users/t"), 0755, 0, 0, 0, 0); sys(136, S("/Users/t/Prefs"), 0700, 0, 0, 0, 0);
    int64_t d = sys(5, S("/Users/t/Prefs"), 0x100000 | 0x1000000, 0, 0, 0, 0);          // O_DIRECTORY | O_CLOEXEC
    check(d >= 0, "the folder: fd %lld, errno %d", (long long)d, last_err);
    int64_t x = sys(5, S("/Users/t/Prefs"), 0x40000000 | 0x100000, 0, 0, 0, 0);         // O_SEARCH
    check(x >= 0, "the folder with O_SEARCH: fd %lld, errno %d", (long long)x, last_err); if (x >= 0) sys(6, x, 0, 0, 0, 0, 0);
    int64_t f = sys(463, d, S("a.plist.Xy12"), 2 | 0x200 | 0x800 | 0x1000000, 0600, 0, 0);   // O_CREAT | O_EXCL | O_RDWR
    check(f >= 0, "a new file in it: fd %lld, errno %d", (long long)f, last_err);
    check(sys(4, f, S("text"), 4, 0, 0, 0) == 4, "written");
    check(sys(124, f, 0600, 0, 0, 0, 0) == 0, "fchmod: errno %d", last_err);
    check(sys(123, f, 501, 20, 0, 0, 0) == 0, "fchown: errno %d", last_err);
    check(sys(95, f, 0, 0, 0, 0, 0) == 0, "fsync: errno %d", last_err);
    check(sys(465, d, S("a.plist.Xy12"), d, S("a.plist"), 0, 0) == 0, "renameat: errno %d", last_err);
    check(sys(339, f, S(s1), 0, 0, 0, 0) == 0 && sys(470, d, S("a.plist"), S(s2), 0, 0, 0) == 0, "stat by fd and by name");
    check(!memcmp(s1, s2, 32) && !memcmp(s1 + 48, s2 + 48, 56), "they are the same (dates, size, owner)");
    check(*(uint32_t *)(s1 + 16) == 501 && *(uint16_t *)(s1 + 4) == 0100600, "owner %u, mode %o", *(uint32_t *)(s1 + 16), *(uint16_t *)(s1 + 4));
    char gp[1024] = { 0 }; sys(92, f, 50, S(gp), 0, 0, 0); check(!strcmp(gp, "/Users/t/Prefs/a.plist"), "F_GETPATH: %s", gp);
    sys(124, f, 0640, 0, 0, 0, 0); sys(470, d, S("a.plist"), S(s2), 0, 0, 0); check(*(uint16_t *)(s2 + 4) == 0100640, "fchmod after the rename: %o", *(uint16_t *)(s2 + 4));
    sys(6, f, 0, 0, 0, 0, 0);
    sys(470, d, S("a.plist"), S(s2), 0, 0, 0); check(!memcmp(s1 + 48, s2 + 48, 16), "and after the close");
    f = sys(463, d, S("a.plist"), 0x100 | 0x1000000, 0, 0, 0);                          // O_NOFOLLOW
    check(f >= 0 && sys(3, f, S(b), 60, 0, 0, 0) == 4 && !strcmp(b, "text"), "read back: \"%s\"", b); sys(6, f, 0, 0, 0, 0, 0);
    check(sys(33, S("/Users/t/Prefs/a.plist"), 6, 0, 0, 0, 0) == 0, "access: errno %d", last_err);
    f = sys(463, d, S("none.plist"), 0, 0, 0, 0); check(f == -1 && last_err == 2, "one that isn't there: errno %d", last_err);
}

// ---- ACLs ----
static uint32_t *filesec(int n) {
    static uint32_t f[11 + 6 * 130];
    memset(f, 0, sizeof f);
    f[0] = 0x012cc16d; f[9] = (uint32_t)n;
    for (int i = 0; n > 0 && i < n && i < 130; i++) for (int k = 0; k < 6; k++) f[11 + 6 * i + k] = (uint32_t)(0x1000 * (i + 1) + k);
    return f;
}
static int64_t acl_size(const char *p, int64_t fd, uint32_t *out, uint64_t room) {
    static uint8_t st[144]; uint64_t z = room;
    int64_t r = fd >= 0 ? sys(343, fd, S(st), S(out), S(&z), 0, 0) : sys(341, S(p), S(st), S(out), S(&z), 0, 0);
    return r ? -1 : (int64_t)z;
}
static void t_acl(void) {
    uint32_t got[1000]; uint8_t s1[144], s2[144];
    sys(136, S("/private"), 0755, 0, 0, 0, 0); mk("/private/f", "text"); mk("/private/g", "text"); sys(136, S("/private/d"), 0755, 0, 0, 0, 0);
    check(acl_size("/private/f", -1, got, sizeof got) == 0, "none at first");
    sys(338, S("/private/f"), S(s1), 0, 0, 0, 0); Sleep(20);
    uint32_t *f = filesec(2);
    check(sys(282, S("/private/f"), -101, -101, -1, S(f), 0) == 0, "chmod +a: errno %d", last_err);
    sys(338, S("/private/f"), S(s2), 0, 0, 0, 0); check(!memcmp(s1 + 4, s2 + 4, 2) && !memcmp(s1 + 48, s2 + 48, 16), "permissions and date stay");
    check(acl_size("/private/f", -1, NULL, 0) == 92, "its size");
    memset(got, 0xee, sizeof got); check(acl_size("/private/f", -1, got, 91) == 92 && got[0] == 0xeeeeeeee, "too small a buffer: only the size");
    check(acl_size("/private/f", -1, got, sizeof got) == 92 && !memcmp(got, f, 92), "read back the same");
    int64_t a = sys(5, S("/private/f"), 0, 0, 0, 0, 0), b = sys(5, S("/private/g"), 1, 0, 0, 0, 0);
    check(acl_size(NULL, a, got, sizeof got) == 92, "by fd");
    check(sys(283, b, -101, -101, 0600, S(got), 0) == 0 && acl_size(NULL, b, got, sizeof got) == 92, "copied to another, by fd");
    sys(339, b, S(s2), 0, 0, 0, 0); check(*(uint16_t *)(s2 + 4) == 0100600, "with its mode: %o", *(uint16_t *)(s2 + 4));
    char l[256]; int64_t n = sys(240, S("/private/f"), S(l), sizeof l, 0, 0, 0); check(n == 0, "not among the xattrs (%lld bytes)", (long long)n);
    sys(128, S("/private/f"), S("/private/h"), 0, 0, 0, 0); check(acl_size("/private/h", -1, got, sizeof got) == 92, "kept through a rename");
    check(sys(282, S("/private/h"), -101, -101, -1, S(filesec(-1)), 0) == 0 && acl_size("/private/h", -1, got, sizeof got) == 92, "a filesec without an ACL leaves it");
    check(sys(282, S("/private/h"), -101, -101, -1, 1, 0) == 0 && acl_size("/private/h", -1, got, sizeof got) == 0, "removed: errno %d", last_err);
    check(sys(282, S("/private/h"), -101, -101, -1, 1, 0) == 0, "removed again");
    check(sys(282, S("/private/d"), -101, -101, -1, S(filesec(128)), 0) == 0 && acl_size("/private/d", -1, got, sizeof got) == 44 + 24 * 128, "a folder, 128 entries");
    check(sys(282, S("/private/d"), -101, -101, -1, S(filesec(129)), 0) == -1 && last_err == 22, "129: errno %d", last_err);
    check(sys(282, S("/private/none"), -101, -101, -1, S(filesec(1)), 0) == -1 && last_err == 2, "no such file: errno %d", last_err);
    check(sys(292, S("/private/m"), -101, -101, 0700, S(filesec(1)), 0) == 0 && acl_size("/private/m", -1, got, sizeof got) == 68, "mkdir with one");
    int64_t o = sys(277, S("/private/n"), 0x201, -101, -101, 0600, S(filesec(1))); check(o >= 0 && acl_size("/private/n", -1, got, sizeof got) == 68, "open with one");
    sys(6, a, 0, 0, 0, 0, 0); sys(6, b, 0, 0, 0, 0, 0); sys(6, o, 0, 0, 0, 0, 0);
}

static const struct { const char *name; void (*fn)(void); } tests[] = { { "copy", t_copy }, { "prefs", t_prefs }, { "acl", t_acl } };
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "winfiles FOLDER [test ...]\n"); return 2; }
    SetEnvironmentVariableA("XNUWIN_NO_MOUNTS", "1");
    char m[LD_PATH];                                       // a root with xnuwin's own links, not Windows symlinks
    CreateDirectoryA(argv[1], NULL);
    snprintf(m, sizeof m, "%s\\.xnuwin", argv[1]); CreateDirectoryA(m, NULL);
    strcat(m, "\\shim-links"); CloseHandle(CreateFileA(m, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL));
    tls_idx = TlsAlloc();
    thread_init();
    bsd_init(argv[1]);
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        int run = argc == 2;
        for (int k = 2; k < argc; k++) if (!strcmp(argv[k], tests[i].name)) run = 1;
        if (run) { printf("-- %s\n", tests[i].name); tests[i].fn(); }
    }
    printf("%d failed\n", bad);
    fflush(stdout);
    ExitProcess(bad != 0);
}
