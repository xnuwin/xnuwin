// Advisory locks across processes: fcntl POSIX and OFD locks, flock. locks [file] (default /private/tmp/locks.test)
typedef long long off_t;
struct flock { off_t l_start, l_len; int l_pid; short l_type, l_whence; };
int printf(const char *, ...);
int open(const char *, int, ...);
int close(int);
int fcntl(int, int, ...);
int flock(int, int);
int fork(void);
int waitpid(int, int *, int);
int getpid(void);
int usleep(unsigned);
int unlink(const char *);
void _exit(int);
int *__error(void);
#define errno (*__error())
enum { F_GETLK = 7, F_SETLK = 8, F_SETLKW = 9, F_OFD_SETLK = 90, F_OFD_GETLK = 92, F_RDLCK = 1, F_UNLCK = 2, F_WRLCK = 3 };
enum { LOCK_SH = 1, LOCK_EX = 2, LOCK_NB = 4, LOCK_UN = 8 };

static int fails;
static void check(int ok, const char *what) { printf("%s %s\n", ok ? "ok  " : "FAIL", what); if (!ok) fails++; }
static int lk(int fd, int cmd, short type, off_t start, off_t len) {
    struct flock f = { start, len, 0, type, 0 };
    return fcntl(fd, cmd, &f);
}
// in a child: try a lock, exit 0 if it was granted, 1 if refused with EAGAIN, 2 otherwise
static int child_try(const char *path, int cmd, short type, off_t start, off_t len) {
    int pid = fork();
    if (!pid) {
        int fd = open(path, 2);
        int r = lk(fd, cmd, type, start, len);
        _exit(r == 0 ? 0 : errno == 35 ? 1 : 2);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return (st >> 8) & 0xff;
}
static int child_flock(const char *path, int op) {
    int pid = fork();
    if (!pid) { int fd = open(path, 2); _exit(flock(fd, op) == 0 ? 0 : errno == 35 ? 1 : 2); }
    int st = 0;
    waitpid(pid, &st, 0);
    return (st >> 8) & 0xff;
}

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/private/tmp/locks.test";
    int fd = open(path, 2 | 0x200, 0644);           // O_RDWR | O_CREAT
    if (fd < 0) { printf("FAIL open %s: errno %d\n", path, errno); return 1; }

    check(lk(fd, F_SETLK, F_WRLCK, 0, 100) == 0, "parent: write lock 0-100");
    check(child_try(path, F_SETLK, F_WRLCK, 50, 10) == 1, "child: write lock 50-60 refused (EAGAIN)");
    check(child_try(path, F_SETLK, F_RDLCK, 0, 1) == 1, "child: read lock 0-1 refused");
    check(child_try(path, F_SETLK, F_WRLCK, 100, 10) == 0, "child: write lock 100-110 granted (no overlap)");
    {
        int pid = fork();
        if (!pid) {
            int f2 = open(path, 2);
            struct flock g = { 10, 5, 0, F_WRLCK, 0 };
            int r = fcntl(f2, F_GETLK, &g);
            _exit(r == 0 && g.l_type == F_WRLCK && g.l_start == 0 && g.l_len == 100 ? 0 : 3);
        }
        int st = 0; waitpid(pid, &st, 0);
        check(((st >> 8) & 0xff) == 0, "child: F_GETLK reports the parent's write lock 0-100");
    }
    check(lk(fd, F_SETLK, F_UNLCK, 40, 20) == 0, "parent: unlock 40-60 (splits the lock)");
    check(child_try(path, F_SETLK, F_WRLCK, 45, 10) == 0, "child: write lock 45-55 granted after the split");
    check(child_try(path, F_SETLK, F_WRLCK, 30, 15) == 1, "child: write lock 30-45 still refused");
    check(lk(fd, F_SETLK, F_RDLCK, 0, 40) == 0, "parent: downgrade 0-40 to a read lock");
    check(child_try(path, F_SETLK, F_RDLCK, 0, 40) == 0, "child: read lock 0-40 shared");
    close(fd);                                      // POSIX: closing drops the process's locks
    check(child_try(path, F_SETLK, F_WRLCK, 0, 0) == 0, "child: whole-file write lock after the parent's close");

    fd = open(path, 2);
    check(lk(fd, F_OFD_SETLK, F_WRLCK, 0, 10) == 0, "parent: OFD write lock 0-10");
    check(child_try(path, F_OFD_SETLK, F_WRLCK, 5, 1) == 1, "child: OFD write lock 5-6 refused");
    check(child_try(path, F_SETLK, F_RDLCK, 0, 1) == 1, "child: POSIX read lock 0-1 refused by the OFD lock");
    check(lk(fd, F_OFD_SETLK, F_UNLCK, 0, 10) == 0, "parent: OFD unlock");
    check(child_try(path, F_OFD_SETLK, F_WRLCK, 5, 1) == 0, "child: OFD write lock granted after the unlock");

    check(flock(fd, LOCK_EX | LOCK_NB) == 0, "parent: flock exclusive");
    check(child_flock(path, LOCK_SH | LOCK_NB) == 1, "child: flock shared refused (EWOULDBLOCK)");
    check(flock(fd, LOCK_UN) == 0, "parent: flock unlock");
    check(child_flock(path, LOCK_EX | LOCK_NB) == 0, "child: flock exclusive granted");
    close(fd);
    unlink(path);
    printf(fails ? "%d FAILED\n" : "all passed\n", fails);
    return fails != 0;
}
