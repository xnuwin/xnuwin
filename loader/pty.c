// Pseudo-terminals: /dev/ptmx (posix_openpt, grantpt, ptsname, unlockpt) and /dev/ttysNNN.
//
// A pty is a named section, Local\xnuwin-pty-<n>, that every process with one of its fds maps
// (fork and exec pass the section handle like any fd's handle). It holds what XNU's struct tty
// holds: the termios, the window size, the foreground process group and session, and two queues.
// As on XNU the line discipline runs when the master writes (ttyinput): CR/NL mapping, echo into
// the output queue, canonical line editing, and the signal characters, which signal the foreground
// group at once, whether or not anything reads the slave. The slave's read takes completed lines
// (canonical mode) or bytes (raw); its write does the output processing (OPOST ONLCR). The master
// reads what the slave wrote, as is (TIOCPKT puts a packet byte in front).
//
// Waiting: a manual-reset named event per queue is set while that queue has something to read,
// and waits go through sig_wait, so a signal ends them. A full queue makes a writer poll (rare: the
// master's reader is a terminal emulator that reads as fast as it can).
#include "bsd.h"

#define PTY_MAX 128
#define QN 32768                          // each queue's bytes
#define NLINES 256                        // completed canonical lines not read yet

typedef struct { uint64_t iflag, oflag, cflag, lflag; uint8_t cc[20]; uint32_t pad; uint64_t ispeed, ospeed; } p_termios;
typedef struct {
    volatile LONG lock;                   // a spinlock (processes share it)
    int32_t index, unlocked, pkt;
    p_termios t;
    uint16_t ws[4];                       // rows, cols, xpixel, ypixel
    volatile LONG fg_pgrp, sid;
    // master -> slave: processed input
    uint32_t in_r, in_w;                  // free-running indexes into in[]
    uint16_t lines[NLINES];               // canonical mode: the lengths of the completed lines in in[] (0: end of file)
    uint32_t line_r, line_w;
    uint8_t can[4096]; uint32_t can_len;  // the line being edited
    int32_t lnext;
    // slave -> master
    uint32_t out_r, out_w;
    uint8_t in[QN], out[QN];
    int32_t had_slave;                    // a slave was open: with none left, the master reads end of file
} pty_shared;

static const p_termios tio_default = {
    0x2B02, 0x3, 0x4B00, 0x5CF,
    { 4, 0xff, 0xff, 0x7f, 0x17, 0x15, 0x12, 0, 3, 0x1c, 0x1a, 0x19, 0x11, 0x13, 0x16, 0x0f, 1, 0, 0x14, 0 },
    0, 38400, 38400 };

// this process's views
static struct { int idx; pty_shared *s; HANDLE ev_in, ev_out; } views[PTY_MAX];
static SRWLOCK views_lock = SRWLOCK_INIT;

static void names(int idx, char *sec, char *ein, char *eout, size_t n) {
    snprintf(sec, n, "Local\\xnuwin-pty-%d", idx);
    snprintf(ein, n, "Local\\xnuwin-pty-%d-in", idx);
    snprintf(eout, n, "Local\\xnuwin-pty-%d-out", idx);
}

// Every open slave fd holds a handle to one named event, its h: the name is there as long as any program, however it
// ended, has the slave open.
static HANDLE slave_mark(int idx, int make) {
    char n[64];
    snprintf(n, sizeof n, "Local\\xnuwin-pty-%d-slave", idx);
    return make ? CreateEventA(NULL, TRUE, FALSE, n) : OpenEventA(SYNCHRONIZE, FALSE, n);
}
static int slave_open(int idx) { HANDLE h = slave_mark(idx, 0); if (h) CloseHandle(h); return h != NULL; }
static int hung_up(const pty_shared *s) { return s->had_slave && !slave_open(s->index); }

static int fd_index(fdent *e) {           // "/dev/ttys003" or "/dev/ptmx/3"
    const char *p = e->mac_path;
    if (!p) return -1;
    if (!strncmp(p, "/dev/ttys", 9)) return atoi(p + 9);
    if (!strncmp(p, "/dev/ptmx/", 10)) return atoi(p + 10);
    return -1;
}

static int view(int idx, HANDLE sec, pty_shared **s, HANDLE *ein, HANDLE *eout) {
    if (idx < 0 || idx >= PTY_MAX) return 0;
    AcquireSRWLockExclusive(&views_lock);
    if (!views[idx].s) {
        char sn[64], in[64], on[64];
        names(idx, sn, in, on, sizeof sn);
        HANDLE m = sec ? NULL : OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, sn);
        pty_shared *v = MapViewOfFile(sec ? sec : m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(pty_shared));
        if (m) CloseHandle(m);           // the fd's handle keeps the section
        if (v) {
            views[idx].s = v;
            views[idx].ev_in = CreateEventA(NULL, TRUE, FALSE, in);
            views[idx].ev_out = CreateEventA(NULL, TRUE, FALSE, on);
        }
    }
    *s = views[idx].s; *ein = views[idx].ev_in; *eout = views[idx].ev_out;
    ReleaseSRWLockExclusive(&views_lock);
    return *s != NULL;
}

static void lock(pty_shared *s) { for (int k = 0; InterlockedCompareExchange(&s->lock, 1, 0); k++) if (k > 64) Sleep(0); }
static void unlock(pty_shared *s) { InterlockedExchange(&s->lock, 0); }

// the events follow the queues (called with the lock held)
static void sync_events(pty_shared *s, HANDLE ein, HANDLE eout) {
    int canon = (s->t.lflag & 0x100) != 0;
    int in_ready = canon ? s->line_r != s->line_w : s->in_r != s->in_w;
    if (in_ready) SetEvent(ein); else ResetEvent(ein);
    if (s->out_r != s->out_w || hung_up(s)) SetEvent(eout); else ResetEvent(eout);
}

static void out_put(pty_shared *s, const void *p, uint32_t n) {        // to the master (echo drops what does not fit)
    const uint8_t *b = p;
    for (uint32_t i = 0; i < n && s->out_w - s->out_r < QN; i++) s->out[s->out_w++ % QN] = b[i];
}
static void in_put(pty_shared *s, uint8_t c) { if (s->in_w - s->in_r < QN) s->in[s->in_w++ % QN] = c; }

static void echo_char(pty_shared *s, uint8_t c) {
    uint64_t l = s->t.lflag;
    if (c == '\n') { if (l & (0x8 | 0x10)) out_put(s, "\r\n", 2); return; }
    if (!(l & 0x8)) return;
    if (c < 0x20 && c != '\t' && (l & 0x40)) { uint8_t e[2] = { '^', (uint8_t)(c + 64) }; out_put(s, e, 2); }
    else if (c == 0x7f && (l & 0x40)) out_put(s, "^?", 2);
    else out_put(s, &c, 1);
}
static void rubout(pty_shared *s) {
    if (!s->can_len) return;
    uint32_t i = s->can_len - 1;
    while (i > 0 && (s->can[i] & 0xC0) == 0x80) i--;
    int w = (s->can[i] & 0x80) ? 1 : ((s->can[i] < 0x20 && s->can[i] != '\t') || s->can[i] == 0x7f) ? 2 : 1;
    s->can_len = i;
    if (s->t.lflag & 0x8) for (int k = 0; k < w; k++) out_put(s, (s->t.lflag & 0x2) ? "\b \b" : "\b", (s->t.lflag & 0x2) ? 3 : 1);
}
static void line_done(pty_shared *s) {
    if (s->line_w - s->line_r >= NLINES) return;
    for (uint32_t i = 0; i < s->can_len; i++) in_put(s, s->can[i]);
    s->lines[s->line_w++ % NLINES] = (uint16_t)s->can_len;
    s->can_len = 0;
}
static void flush_in(pty_shared *s) { s->in_r = s->in_w; s->line_r = s->line_w; s->can_len = 0; s->lnext = 0; }

extern int sig_kill(int32_t pid, int sig);
extern int sig_takes(swapblk *b, int sig);

// ttyinput: one byte typed (the master wrote it). Returns a signal to send, or 0.
static int input_byte(pty_shared *s, uint8_t c) {
    const p_termios *t = &s->t;
    if (s->lnext) { s->lnext = 0; goto add; }
    if (c == '\r') { if (t->iflag & 0x80) return 0; if (t->iflag & 0x100) c = '\n'; }
    else if (c == '\n' && (t->iflag & 0x40)) c = '\r';
    if ((t->lflag & 0x80) && c != 0xff) {                  // ISIG
        int sig = c == t->cc[8] ? 2 : c == t->cc[9] ? 3 : c == t->cc[10] ? 18 : 0;   // VINTR VQUIT VSUSP
        if (sig) { if (!(t->lflag & 0x80000000u)) flush_in(s); echo_char(s, c); return sig; }
    }
    if (!(t->lflag & 0x100)) { in_put(s, c); echo_char(s, c); return 0; }   // raw
    if ((t->lflag & 0x400) && c == t->cc[14]) { s->lnext = 1; if (t->lflag & 0x8) out_put(s, "^\b", 2); return 0; }
    if (c == t->cc[3] || c == 0x08) { rubout(s); return 0; }                // VERASE
    if (c == t->cc[5]) { while (s->can_len) rubout(s); return 0; }          // VKILL
    if ((t->lflag & 0x400) && c == t->cc[4]) {                               // VWERASE
        while (s->can_len && (s->can[s->can_len - 1] == ' ' || s->can[s->can_len - 1] == '\t')) rubout(s);
        while (s->can_len && s->can[s->can_len - 1] != ' ' && s->can[s->can_len - 1] != '\t') rubout(s);
        return 0;
    }
    if ((t->lflag & 0x400) && c == t->cc[6]) {                               // VREPRINT
        echo_char(s, c); out_put(s, "\r\n", 2);
        for (uint32_t i = 0; i < s->can_len; i++) echo_char(s, s->can[i]);
        return 0;
    }
    if (c == t->cc[0]) { line_done(s); return 0; }                          // VEOF: the line so far (empty: end of file)
add:
    if (s->can_len < sizeof s->can - 1 || c == '\n') { s->can[s->can_len++] = c; echo_char(s, c); }
    if (c == '\n' || (c == t->cc[1] && c != 0xff) || (c == t->cc[2] && c != 0xff)) line_done(s);
    return 0;
}

// ---- open --------------------------------------------------------------------------------------
static int ctty = -2;                     // this process's controlling pty (-1: none; inherited through XNUWIN_CTTY)
static int get_ctty(void) {
    if (ctty == -2) { char v[16]; ctty = GetEnvironmentVariableA("XNUWIN_CTTY", v, sizeof v) ? atoi(v) : -1; }
    return ctty;
}
int pty_ctty_dev(void) { return get_ctty() >= 0 ? 16 << 24 | get_ctty() : 0; }
void pty_no_ctty(void) { ctty = -1; SetEnvironmentVariableA("XNUWIN_CTTY", NULL); }
int32_t pty_dev_fg(uint32_t dev) {
    char sn[64], in[64], on[64];
    if (dev >> 24 != 16) return 0;
    names((int)(dev & 0xffffff), sn, in, on, sizeof sn);
    HANDLE m = OpenFileMappingA(FILE_MAP_READ, FALSE, sn);
    const pty_shared *s = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, sizeof *s) : NULL;
    int32_t fg = s ? s->fg_pgrp : 0;
    if (s) UnmapViewOfFile(s);
    if (m) CloseHandle(m);
    return fg;
}

// 1: the path is a pty's (e is set up, or *err says why not); 0: not a pty path
int pty_open(const char *mac, int flags, fdent *e, int *err) {
    int idx = -1, master = 0;
    if (!strcmp(mac, "/dev/ptmx")) master = 1;
    else if (!strncmp(mac, "/dev/ttys", 9) && mac[9] >= '0' && mac[9] <= '9') idx = atoi(mac + 9);
    else if (!strcmp(mac, "/dev/tty") && get_ctty() >= 0) idx = get_ctty();
    else return 0;
    char sn[64], in[64], on[64];
    if (master) {
        for (idx = 0; idx < PTY_MAX; idx++) {
            if (slave_open(idx)) continue;                        // an earlier one's slave is still open
            names(idx, sn, in, on, sizeof sn);
            HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(pty_shared), sn);
            if (!m) continue;
            if (GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(m); continue; }
            pty_shared *s = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(pty_shared));
            if (!s) { CloseHandle(m); continue; }
            s->index = idx; s->t = tio_default; s->ws[0] = 24; s->ws[1] = 80;
            UnmapViewOfFile(s);
            AcquireSRWLockExclusive(&views_lock);                 // a stale view of an earlier pty of that number
            if (views[idx].s) { UnmapViewOfFile(views[idx].s); CloseHandle(views[idx].ev_in); CloseHandle(views[idx].ev_out); views[idx].s = NULL; }
            ReleaseSRWLockExclusive(&views_lock);
            HANDLE ei = CreateEventA(NULL, TRUE, FALSE, in), eo = CreateEventA(NULL, TRUE, FALSE, on);
            if (ei) ResetEvent(ei);
            if (eo) ResetEvent(eo);
            if (ei) CloseHandle(ei);
            if (eo) CloseHandle(eo);
            e->kind = FD_PTM; e->h = m; e->flags = flags;
            free(e->mac_path);
            char p[32]; snprintf(p, sizeof p, "/dev/ptmx/%d", idx); e->mac_path = _strdup(p);
            return 1;
        }
        *err = 35; return 1;                                      // EAGAIN: none free
    }
    names(idx, sn, in, on, sizeof sn);
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, sn);
    if (!m) { *err = D_ENOENT; return 1; }
    pty_shared *s; HANDLE ei, eo;
    if (!view(idx, m, &s, &ei, &eo)) { CloseHandle(m); *err = D_ENOENT; return 1; }
    if (!s->unlocked) { CloseHandle(m); *err = D_EPERM; return 1; }
    e->kind = FD_PTS; e->h = slave_mark(idx, 1); e->flags = flags;
    s->had_slave = 1;
    CloseHandle(m);                                               // (this process's view keeps the section)
    free(e->mac_path);
    char p[32]; snprintf(p, sizeof p, "/dev/ttys%03d", idx); e->mac_path = _strdup(p);
    return 1;
}

static pty_shared *fd_view(fdent *e, HANDLE *ei, HANDLE *eo) {
    pty_shared *s;
    return view(fd_index(e), e->kind == FD_PTM ? e->h : NULL, &s, ei, eo) ? s : NULL;
}

// ---- read / write ------------------------------------------------------------------------------
int64_t pty_read(fdent *e, uint8_t *buf, size_t n, int *err) {
    HANDLE ei, eo;
    pty_shared *s = fd_view(e, &ei, &eo);
    if (!s) { *err = 5; return -1; }                             // EIO
    if (!n) return 0;
    for (;;) {
        // a background job of this terminal may not read it: SIGTTIN stops it until fg. (Not a group no shell looks
        // after, nor one that ignores the signal: XNU fails those with EIO, here they read as before)
        int32_t fg = s->fg_pgrp, one; int orphaned;
        if (e->kind == FD_PTS && fg && fg != xnuwin_pgid && fg != xnuwin_pid && s->index == get_ctty() &&
            sig_takes(blk(), 21) && procs_members(xnuwin_pgid, &one, 1, &orphaned) && !orphaned) {
            sig_kill(0, 21);
            if (sig_wait(blk(), 0, NULL, 0) == -2) { *err = D_EINTR; return -1; }   // (a stop is waited out in there)
            continue;
        }
        lock(s);
        size_t got = 0;
        if (e->kind == FD_PTM) {
            if (s->out_r != s->out_w) {
                if (s->pkt) buf[got++] = 0;                     // TIOCPKT_DATA
                while (got < n && s->out_r != s->out_w) buf[got++] = s->out[s->out_r++ % QN];
            }
        } else if (s->t.lflag & 0x100) {                         // canonical: one line at most
            if (s->line_r != s->line_w) {
                uint16_t *len = &s->lines[s->line_r % NLINES];
                if (*len == 0) { s->line_r++; sync_events(s, ei, eo); unlock(s); return 0; }   // ^D: end of file
                while (got < n && *len) { buf[got++] = s->in[s->in_r++ % QN]; (*len)--; }
                if (!*len) s->line_r++;
            }
        } else {
            while (got < n && s->in_r != s->in_w) buf[got++] = s->in[s->in_r++ % QN];
            if (!got && s->t.cc[16] == 0) { sync_events(s, ei, eo); unlock(s); return 0; }   // VMIN 0: don't wait
        }
        sync_events(s, ei, eo);
        unlock(s);
        if (got) return (int64_t)got;
        if (e->flags & 0x4) { *err = 35; return -1; }            // O_NONBLOCK: EAGAIN
        if (e->kind == FD_PTM && hung_up(s) && s->out_r == s->out_w) return 0;   // no slave left: end of file
        HANDLE w = e->kind == FD_PTM ? eo : ei;                  // (a program that is killed closes its slave silently)
        if (sig_wait(blk(), 1, &w, e->kind == FD_PTM ? 200 : INFINITE) == -2) { *err = D_EINTR; return -1; }
    }
}

int64_t pty_write(fdent *e, const uint8_t *buf, size_t n, int *err) {
    HANDLE ei, eo;
    pty_shared *s = fd_view(e, &ei, &eo);
    if (!s) { *err = 5; return -1; }
    size_t done = 0;
    while (done < n) {
        int sig = 0;
        lock(s);
        if (e->kind == FD_PTM) {                                  // typed: the line discipline
            while (done < n && s->in_w - s->in_r < QN - 1 && s->out_w - s->out_r < QN - 8) {
                sig = input_byte(s, buf[done++]);
                if (sig) break;
            }
        } else {                                                  // output processing
            while (done < n && s->out_w - s->out_r < QN - 2) {
                uint8_t c = buf[done];
                if (c == '\n' && (s->t.oflag & 0x3) == 0x3) out_put(s, "\r\n", 2);   // OPOST ONLCR
                else s->out[s->out_w++ % QN] = c;
                done++;
            }
        }
        sync_events(s, ei, eo);
        int32_t fg = s->fg_pgrp;
        unlock(s);
        if (sig && fg) sig_kill(-fg, sig);
        if (done < n && !sig) {
            if (e->flags & 0x4) { if (done) break; *err = 35; return -1; }
            if (sig_wait(blk(), 0, NULL, 2) == -2) { if (done) break; *err = D_EINTR; return -1; }
        }
    }
    return (int64_t)done;
}

// ---- ioctl -------------------------------------------------------------------------------------
int pty_ioctl(fdent *e, uint32_t req, int64_t a3, int *err) {
    HANDLE ei, eo;
    pty_shared *s = fd_view(e, &ei, &eo);
    if (!s) { *err = 5; return 1; }
    void *arg = (void *)a3;
    switch (req) {
    case 0x20007454: return 1;                                    // TIOCPTYGRANT
    case 0x20007452: s->unlocked = 1; return 1;                   // TIOCPTYUNLK
    case 0x40807453: snprintf(arg, 128, "/dev/ttys%03d", s->index); return 1;   // TIOCPTYGNAME
    case 0x40487413: memcpy(arg, &s->t, sizeof s->t); return 1;   // TIOCGETA
    case 0x80487416: lock(s); flush_in(s); unlock(s);             // TIOCSETAF: fall through
    case 0x80487414: case 0x80487415: {                           // TIOCSETA, TIOCSETAW
        lock(s);
        int was_canon = (s->t.lflag & 0x100) != 0;
        memcpy(&s->t, arg, sizeof s->t);
        if (was_canon && !(s->t.lflag & 0x100)) {                // the line being edited becomes input
            for (uint32_t i = 0; i < s->can_len; i++) in_put(s, s->can[i]);
            s->can_len = 0; s->line_r = s->line_w;
        } else if (!was_canon && (s->t.lflag & 0x100) && s->in_r != s->in_w) {   // raw input left: one line
            uint32_t k = s->in_w - s->in_r; if (k > 4095) k = 4095;
            s->line_r = s->line_w; s->lines[s->line_w++ % NLINES] = (uint16_t)k;
        }
        sync_events(s, ei, eo);
        unlock(s);
        return 1;
    }
    case 0x40087468: memcpy(arg, s->ws, 8); return 1;             // TIOCGWINSZ
    case 0x80087467: {                                            // TIOCSWINSZ: SIGWINCH to the foreground group
        int changed = memcmp(s->ws, arg, 8) != 0;
        memcpy(s->ws, arg, 8);
        if (changed && s->fg_pgrp) sig_kill(-s->fg_pgrp, D_SIGWINCH);
        return 1;
    }
    case 0x40047477: *(int32_t *)arg = s->fg_pgrp ? s->fg_pgrp : xnuwin_pgid; return 1;   // TIOCGPGRP
    case 0x80047476: s->fg_pgrp = *(const int32_t *)arg; return 1;                        // TIOCSPGRP
    case 0x20007461: {                                            // TIOCSCTTY: our controlling terminal
        if (e->kind != FD_PTS) { *err = D_ENOTTY; return 1; }
        s->sid = xnuwin_pid; s->fg_pgrp = xnuwin_pgid;
        ctty = s->index;
        char v[16]; snprintf(v, sizeof v, "%d", ctty);
        SetEnvironmentVariableA("XNUWIN_CTTY", v);               // children inherit it (/dev/tty)
        procs_group(3, (uint32_t)pty_ctty_dev());
        return 1;
    }
    case 0x20007471: pty_no_ctty(); procs_group(3, 0); return 1;     // TIOCNOTTY
    case 0x40047478: *(int32_t *)arg = s->sid; return 1;          // TIOCGSID
    case 0x4004667f: {                                            // FIONREAD
        lock(s);
        *(int32_t *)arg = (int32_t)(e->kind == FD_PTM ? s->out_w - s->out_r
                                    : (s->t.lflag & 0x100) && s->line_r == s->line_w ? 0 : s->in_w - s->in_r);
        unlock(s);
        return 1;
    }
    case 0x8004667e:                                              // FIONBIO
        if (*(const int32_t *)arg) e->flags |= 0x4; else e->flags &= ~0x4;
        return 1;
    case 0x80047470: s->pkt = *(const int32_t *)arg != 0; return 1;   // TIOCPKT
    case 0x80047410: {                                            // TIOCFLUSH (FREAD 1, FWRITE 2; 0: both)
        int what = arg ? *(const int32_t *)arg : 0;
        lock(s);
        if (!what || (what & 1)) flush_in(s);
        if (!what || (what & 2)) s->out_r = s->out_w;
        sync_events(s, ei, eo);
        unlock(s);
        return 1;
    }
    case 0x40047473: *(int32_t *)arg = 0; return 1;               // TIOCOUTQ
    case 0x2000745e: case 0x2000740d: case 0x2000740e: return 1;  // TIOCDRAIN, TIOCEXCL, TIOCNXCL
    case 0x4004741a: *(int32_t *)arg = 0; return 1;               // TIOCGETD: TTYDISC
    case 0x8004741b: return 1;                                    // TIOCSETD
    case 0x2000745f: case 0x8004745f:                             // TIOCSIG: the master signals the foreground group
        if (s->fg_pgrp) sig_kill(-s->fg_pgrp, a3 > 0 && a3 < 32 ? (int)a3 : 2);
        return 1;
    default:
        *err = D_ENOTTY; return 1;
    }
}

int pty_rdev(fdent *e) { return (e->kind == FD_PTM ? 15 << 24 : 16 << 24) | (fd_index(e) & 0xffffff); }

// poll/select/kqueue: 1 when a read would not wait (writes never wait long)
int pty_readable(fdent *e) {
    HANDLE ei, eo;
    pty_shared *s = fd_view(e, &ei, &eo);
    if (!s) return 1;
    if (e->kind == FD_PTM) return s->out_r != s->out_w || hung_up(s);
    return (s->t.lflag & 0x100) ? s->line_r != s->line_w : s->in_r != s->in_w;
}
// a slave fd of this process was closed: the master, if it waits, looks whether it was the last
void pty_slave_closed(const char *mac_path) {
    char sn[64], in[64], on[64];
    if (!mac_path || strncmp(mac_path, "/dev/ttys", 9)) return;
    names(atoi(mac_path + 9), sn, in, on, sizeof sn);
    HANDLE h = slave_open(atoi(mac_path + 9)) ? NULL : OpenEventA(EVENT_MODIFY_STATE, FALSE, on);
    if (h) { SetEvent(h); CloseHandle(h); }
}
HANDLE pty_read_event(fdent *e) {
    HANDLE ei, eo;
    return fd_view(e, &ei, &eo) ? (e->kind == FD_PTM ? eo : ei) : NULL;
}

int pty_path(const char *mac, int *rdev) {
    if (!strcmp(mac, "/dev/ptmx")) { *rdev = 15 << 24; return 1; }
    if (strncmp(mac, "/dev/ttys", 9) || mac[9] < '0' || mac[9] > '9') return 0;
    int idx = atoi(mac + 9);
    char sn[64], in[64], on[64];
    names(idx, sn, in, on, sizeof sn);
    HANDLE m = OpenFileMappingA(FILE_MAP_READ, FALSE, sn);
    if (!m) return -1;
    CloseHandle(m);
    *rdev = 16 << 24 | idx;
    return 1;
}
