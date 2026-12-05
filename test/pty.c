// Pseudo-terminals (loader/pty.c), as Terminal.app uses them: forkpty() runs /bin/sh on the slave,
// the parent talks to it through the master. Checks the slave is a tty with a name and a size, that
// typed input is echoed and handed out a line at a time (canonical mode, CR -> NL), that output gets
// CR NL, and that ^C reaches the foreground process group.
typedef unsigned long size_t;
int printf(const char *, ...);
long read(int, void *, size_t);
long write(int, const void *, size_t);
void *dlsym(void *, const char *);
#define RTLD_DEFAULT ((void *)-2)

static int failures;
static void check(int ok, const char *what) { printf("  %s    %s\n", ok ? "ok" : "FAIL", what); if (!ok) failures++; }

static int (*forkpty_)(int *, char *, void *, void *);
static int (*execl_)(const char *, const char *, ...);
static int (*waitpid_)(int, int *, int);
static char *(*strstr_)(const char *, const char *);
static unsigned (*alarm_)(unsigned);
static void (*exit_)(int);

static char got[8192];
static int len;
// read the master until text shows up (or 20 reads)
static int expect(int m, const char *text) {
    for (int k = 0; k < 40; k++) {
        got[len] = 0;
        if (strstr_(got, text)) return 1;
        long r = read(m, got + len, sizeof got - 1 - len);
        if (r <= 0) return 0;
        len += (int)r;
    }
    return 0;
}

int main(void) {
    forkpty_ = dlsym(RTLD_DEFAULT, "forkpty"); execl_ = dlsym(RTLD_DEFAULT, "execl");
    waitpid_ = dlsym(RTLD_DEFAULT, "waitpid"); strstr_ = dlsym(RTLD_DEFAULT, "strstr");
    alarm_ = dlsym(RTLD_DEFAULT, "alarm"); exit_ = dlsym(RTLD_DEFAULT, "_exit");
    alarm_(30);
    int m = -1;
    char name[128] = { 0 };
    int pid = forkpty_(&m, name, 0, 0);
    if (pid == 0) {
        execl_("/bin/sh", "sh", "-c",
               "tty; stty size; echo hello; read x; echo got:$x; trap 'echo INT; exit 3' INT; echo ready; while :; do sleep 1; done", (char *)0);
        exit_(127);
    }
    check(pid > 0 && m >= 0, "forkpty gives a child and a master fd");
    printf("        slave %s\n", name);
    check(name[0] == '/' && strstr_(name, "/dev/ttys") != 0, "the slave is /dev/ttysNNN");
    check(expect(m, "hello"), "the shell's output arrives on the master");
    check(strstr_(got, name) != 0, "tty(1) names the slave");
    check(strstr_(got, "24 80") != 0, "stty size: 24 80");
    check(strstr_(got, "hello\r\n") != 0, "output NL becomes CR NL");
    write(m, "abc\r", 4);
    check(expect(m, "got:abc"), "a typed line (CR) reaches read");
    check(strstr_(got, "abc\r\n") != 0, "typed input is echoed");
    check(expect(m, "ready"), "the shell set its trap");
    write(m, "\x03", 1);
    check(expect(m, "INT"), "^C sends SIGINT to the foreground group");
    int st = 0;
    int w = waitpid_(pid, &st, 0);
    check(w == pid && ((st >> 8) & 0xff) == 3, "the shell exits 3 from its trap");
    printf("--- master saw:\n%s\n---\n", got);
    printf(failures ? "%d checks failed\n" : "all checks passed\n", failures);
    return failures != 0;
}
