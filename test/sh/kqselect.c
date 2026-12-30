// select, poll and an outer kqueue on a kqueue: ready only when it has an event, and looking takes nothing out.
extern int printf(const char *, ...);
typedef long L; typedef unsigned long UL;
extern int kqueue(void), pipe(int *), kill(int, int), getpid(void); extern L write(int, const void *, UL), read(int, void *, UL);
typedef struct { UL ident; short filter; unsigned short flags; unsigned fflags; L data; void *udata; } kev;
typedef struct { L s, ns; } ts; typedef struct { L s; int us; } tv; typedef struct { int fd; short ev, rev; } pfd;
extern int kevent(int, const kev *, int, kev *, int, const ts *), poll(pfd *, unsigned, int), select(int, void *, void *, void *, tv *);
static int bad; static void t(const char *w, int got, int want) { printf("%s %s: %d (want %d)\n", got == want ? "PASS" : "FAIL", w, got, want); bad += got != want; }
static int sel(int fd) { unsigned r[32] = { 0 }; r[fd / 32] |= 1u << fd % 32; tv z = { 0, 50000 }; return select(fd + 1, r, 0, 0, &z); }
static int pol(int fd) { pfd p = { fd, 1, 0 }; return poll(&p, 1, 50); }
static int take(int q) { kev e; ts z = { 0, 0 }; return kevent(q, 0, 0, &e, 1, &z); }
static int add(int q, UL id, short f, unsigned short fl, unsigned ff, L d) { kev e = { id, f, fl, ff, d, 0 }; return kevent(q, &e, 1, 0, 0, 0); }
int main(void) {
    int q = kqueue(), out = kqueue(), p[2]; char c; pipe(p);
    t("empty queue, select", sel(q), 0); t("empty queue, poll", pol(q), 0);
    add(q, 0, -9, 1 | 0x20, 1, 0);                          // EVFILT_FS (a disk comes): fseventsd's
    t("waiting for a disk", sel(q), 0);
    add(q, (UL)p[0], -1, 1, 0, 0); add(out, (UL)q, -1, 1, 0, 0);
    t("a pipe, nothing in it", sel(q), 0); t("...the outer queue", take(out), 0);
    write(p[1], "x", 1);
    t("something in it", sel(q), 1); t("...poll", pol(q), 1); t("...the outer queue", take(out), 1); t("...still there", take(q), 1);
    read(p[0], &c, 1); t("read", sel(q), 0);
    add(q, (UL)p[0], -1, 1 | 0x20, 0, 0); write(p[1], "x", 1);     // EV_CLEAR
    t("clear: new", sel(q), 1); t("clear: looked, still new", take(q), 1); t("clear: told", sel(q), 0); read(p[0], &c, 1);
    add(q, 7, -10, 1 | 0x20, 0, 0); t("user, not yet", sel(q), 0); add(q, 7, -10, 0, 0x01000000, 0); t("user, triggered", sel(q), 1); take(q); t("user, taken", sel(q), 0);
    add(q, 9, -7, 1 | 0x10, 0, 30); t("timer 30 ms", sel(q), 1); t("timer taken", take(q), 1); t("timer gone", sel(q), 0);
    printf("%s\n", bad ? "FAIL" : "ALL PASS"); return bad;
}
