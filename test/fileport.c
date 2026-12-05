// fileports: an fd made a Mach port and back (fileport_makeport / fileport_makefd), as launchd hands a job its
// sockets. A listening Unix socket at <path> goes through a fileport; a client connects; the copy accepts it and
// reads what it sent. Then a pipe, the same way.   xnuwin.exe .\out\fileport /Users/Shared/fp.sock
typedef unsigned long size_t;
typedef long ssize_t;
int printf(const char *, ...);
int socket(int, int, int);
int bind(int, const void *, unsigned);
int listen(int, int);
int accept(int, void *, unsigned *);
int connect(int, const void *, unsigned);
ssize_t read(int, void *, size_t);
ssize_t write(int, const void *, size_t);
int close(int);
int unlink(const char *);
int pipe(int[2]);
int fileport_makeport(int, unsigned *);
int fileport_makefd(unsigned);
int *__error(void);

struct sun { unsigned char len, family; char path[104]; };

static int fail(const char *what) { printf("%s failed: errno %d\n", what, *__error()); return 1; }

int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/Users/Shared/fp.sock";
    struct sun a = { 0, 1, { 0 } };
    int n = 0;
    while (path[n] && n < 103) { a.path[n] = path[n]; n++; }
    a.len = (unsigned char)(2 + n + 1);
    unlink(path);
    int l = socket(1, 1, 0);
    if (l < 0) return fail("socket");
    if (bind(l, &a, sizeof a)) return fail("bind");
    if (listen(l, 5)) return fail("listen");
    unsigned port = 0;
    if (fileport_makeport(l, &port)) return fail("fileport_makeport (socket)");
    int l2 = fileport_makefd(port);
    if (l2 < 0) return fail("fileport_makefd (socket)");
    printf("listening socket %d -> fileport 0x%x -> fd %d\n", l, port, l2);
    close(l);
    int c = socket(1, 1, 0);
    if (c < 0 || connect(c, &a, sizeof a)) return fail("connect");
    write(c, "hello", 5);
    int s = accept(l2, 0, 0);
    if (s < 0) return fail("accept on the copy");
    char buf[16] = { 0 };
    ssize_t r = read(s, buf, sizeof buf - 1);
    printf("accepted on the copy, read %ld: %s\n", (long)r, buf);
    close(s); close(c); close(l2); unlink(path);

    int p[2];
    if (pipe(p)) return fail("pipe");
    if (fileport_makeport(p[1], &port)) return fail("fileport_makeport (pipe)");
    int w = fileport_makefd(port);
    if (w < 0) return fail("fileport_makefd (pipe)");
    write(w, "pipe", 4);
    char b2[8] = { 0 };
    r = read(p[0], b2, 4);
    printf("pipe through a fileport: read %ld: %s\n", (long)r, b2);
    return r == 4 ? 0 : 1;
}
