// Other processes, as ps, top and libproc ask about them: sysctl KERN_PROC and KERN_PROCARGS2, and proc_info's lists.
// Who they are comes from xnuwin-server (OP_PROC_LIST), their times and memory from Windows (common/winproc.h).
// A field nobody here knows stays 0.
#include "bsd.h"
#include "../common/winproc.h"

#define FILETIME_1970 116444736000000000ull

static xw_proc *plist(uint32_t pid, uint32_t *n) {     // every process (pid 0), or one; free() it
    uint64_t a[1] = { pid }, o[4];
    uint8_t *out = NULL; uint32_t len = 0;
    if (server_call(blk(), OP_PROC_LIST, a, 1, NULL, 0, o, &out, &len)) { free(out); out = NULL; len = 0; }
    *n = len / (uint32_t)sizeof(xw_proc);
    return (xw_proc *)out;
}

// at the program's start: its parent, group, terminal, path and arguments, for the list
void procs_announce(swapblk *b, DWORD ppid, const char *path, int argc, char **argv) {
    uint64_t a[3] = { ppid, (uint32_t)xnuwin_pgid, (uint32_t)pty_ctty_dev() }, o[4];
    if (!path) { server_call(b, OP_PROC_SET, a, 3, NULL, 0, o, NULL, NULL); return; }   // a fork child: as its parent
    size_t len = strlen(path) + 1 + 4;
    for (int i = 0; i < argc; i++) len += strlen(argv[i]) + 1;
    uint8_t *m = malloc(len), *p = m;
    p = (uint8_t *)memcpy(p, path, strlen(path) + 1) + strlen(path) + 1;
    memcpy(p, &argc, 4); p += 4;
    for (int i = 0; i < argc; i++) { size_t k = strlen(argv[i]) + 1; memcpy(p, argv[i], k); p += k; }
    server_call(b, OP_PROC_SET, a, 3, m, (uint32_t)len, o, NULL, NULL);
    free(m);
}
void procs_group(int what, uint32_t v) {               // what changed: see OP_PROC_GROUP
    uint64_t a[2] = { (uint64_t)what, v }, o[4];
    server_call(blk(), OP_PROC_GROUP, a, 2, NULL, 0, o, NULL, NULL);
}

int procs_members(int32_t pgid, int32_t *pids, int max, int *orphaned) {
    uint32_t n; int k = 0;
    xw_proc *l = plist(0, &n);
    *orphaned = 1;
    for (uint32_t i = 0; i < n; i++) {
        if (l[i].pgid != (uint32_t)pgid) continue;
        if (k < max) pids[k++] = (int32_t)l[i].pid;
        for (uint32_t j = 0; j < n; j++)
            if (l[j].pid == l[i].ppid && l[j].pgid != l[i].pgid && l[j].sid == l[i].sid) *orphaned = 0;
    }
    free(l);
    return k;
}
int32_t procs_of(int32_t pid, int session) {
    uint32_t n;
    xw_proc *l = plist((uint32_t)pid, &n);
    int32_t v = n ? (int32_t)(session ? l->sid : l->pgid) : 0;
    free(l);
    return v;
}

// ---- struct kinfo_proc (x86_64, 648 bytes): extern_proc, then eproc at 296 ----
enum { KINFO = 648 };
static void put32(uint8_t *u, int off, uint32_t v) { memcpy(u + off, &v, 4); }
static void put64(uint8_t *u, int off, uint64_t v) { memcpy(u + off, &v, 8); }
static void fill_kinfo(const xw_proc *p, uint8_t *u) {
    uint64_t us = p->start > FILETIME_1970 ? (p->start - FILETIME_1970) / 10 : 0;
    uint32_t gid = p->uid ? 20 : 0, rgid = p->ruid ? 20 : 0;
    memset(u, 0, KINFO);
    put64(u, 0, us / 1000000); put32(u, 8, (uint32_t)(us % 1000000));      // p_starttime
    put32(u, 32, 0x4 | 0x4000 | (p->tdev ? 0x2 : 0));                      // p_flag: P_LP64, P_EXEC, P_CONTROLT
    u[36] = sig_job_stopped((int32_t)p->pid) ? 4 : 2;                      // p_stat: SSTOP, or SRUN (XNU says so of every other live one)
    put32(u, 40, p->pid);
    memcpy(u + 243, p->comm, strnlen(p->comm, 16));                        // p_comm[17]
    uint8_t *e = u + 296;
    put32(e, 80, p->ruid); put32(e, 84, p->uid); put32(e, 88, rgid); put32(e, 92, gid);   // e_pcred: real, saved uid, gid
    put32(e, 120, 1); put32(e, 124, p->uid); e[128] = 1; put32(e, 132, gid);              // e_ucred: uid, one group
    put32(e, 264, p->ppid); put32(e, 268, p->pgid);
    put32(e, 276, p->tdev ? p->tdev : ~0u);                                // e_tdev (NODEV)
    put32(e, 280, p->tdev ? (uint32_t)pty_dev_fg(p->tdev) : 0);            // e_tpgid
    put32(e, 316, (p->tdev ? 1 : 0) | (p->sid == p->pid ? 2 : 0));         // e_flag: EPROC_CTTY, EPROC_SLEADER
}

// {CTL_KERN, KERN_PROC, which, value}
static int kern_proc(const int *mib, unsigned n, void *old, size_t *oldlenp) {
    int what = n > 2 ? mib[2] : 0;
    uint32_t v = n > 3 ? (uint32_t)mib[3] : 0, np;
    if (what < 0 || what > 7 || what == 7 || (what && n < 4)) return D_EINVAL;   // (KERN_PROC_LCID: no login contexts here)
    if (what == 1 && !v) { *oldlenp = 0; return 0; }                       // pid 0, the kernel: not here
    xw_proc *l = plist(what == 1 ? v : 0, &np);
    size_t need = 0, room = old ? *oldlenp : 0;
    int r = 0;
    for (uint32_t i = 0; i < np; i++) {
        const xw_proc *p = &l[i];
        if ((what == 2 && p->pgid != v) || (what == 3 && p->sid != v) || (what == 4 && p->tdev != v) ||
            (what == 5 && p->uid != v) || (what == 6 && p->ruid != v)) continue;   // PGRP, SESSION, TTY, UID, RUID
        if (old) {
            if (need + KINFO > room) { r = D_ENOMEM; break; }
            fill_kinfo(p, (uint8_t *)old + need);
        }
        need += KINFO;
    }
    free(l);
    *oldlenp = old || what == 1 ? need : need + 5 * KINFO;                 // asked for the size: some to spare, as XNU
    return r;
}

// {CTL_KERN, KERN_PROCARGS2, pid}: argc, the program's path, argv. (macOS puts the environment after it, for the
// process's owner. It is not kept here: a reader finds none.)
static int kern_procargs(uint32_t pid, int with_argc, void *old, size_t *oldlenp) {
    uint64_t a[1] = { pid }, o[4];
    uint8_t *args = NULL, *path = NULL; uint32_t al = 0, pl = 0;
    int r = D_EINVAL;                                                      // as XNU for a pid that isn't there
    if (!server_call(blk(), OP_PROC_ARGS, a, 1, NULL, 0, o, &args, &al) && al >= 4 &&
        !server_call(blk(), OP_PROC_INFO, a, 1, NULL, 0, o, &path, &pl)) {
        uint32_t head = with_argc ? 4 : 0, pad = (pl + 8) & ~7u;           // the path, NUL, padded to 8
        size_t need = head + pad + (al - 4);
        r = 0;
        if (old) {
            uint8_t *m = calloc(1, need);
            memcpy(m, args, head);
            memcpy(m + head, path, pl);
            memcpy(m + head + pad, args + 4, al - 4);
            if (need > *oldlenp) need = *oldlenp;                          // XNU gives what fits
            memcpy(old, m, need);
            free(m);
        }
        *oldlenp = need;
    }
    free(args); free(path);
    return r;
}

// kern.*'s part here: 1 when it was one of these, with its errno (0) in *r
int procs_sysctl(const int *mib, unsigned n, void *old, size_t *oldlenp, int *r) {
    if (n >= 3 && mib[1] == 14) { *r = kern_proc(mib, n, old, oldlenp); return 1; }
    if (n >= 3 && (mib[1] == 49 || mib[1] == 38)) { *r = kern_procargs((uint32_t)mib[2], mib[1] == 49, old, oldlenp); return 1; }
    return 0;
}

// ---- proc_info ----
static void fill_bsdinfo(const xw_proc *p, uint8_t *u) {                   // struct proc_bsdinfo, 136 bytes
    uint64_t us = p->start > FILETIME_1970 ? (p->start - FILETIME_1970) / 10 : 0;
    uint32_t w[12] = { 0x10 | (p->sid == p->pid ? 0x20 : 0) | (p->tdev ? 0xC0 : 0), sig_job_stopped((int32_t)p->pid) ? 4 : 2, 0,   // LP64, SLEADER, CTTY | CONTROLT; SSTOP, SRUN
                       p->pid, p->ppid, p->uid, p->uid ? 20 : 0, p->ruid, p->ruid ? 20 : 0, p->uid, p->uid ? 20 : 0, 0 };
    memset(u, 0, 136);
    memcpy(u, w, sizeof w);
    memcpy(u + 48, p->comm, strnlen(p->comm, 16));                         // pbi_comm[16]
    memcpy(u + 64, p->comm, strnlen(p->comm, 32));                         // pbi_name[32]
    put32(u, 96, fdinfo_count(p->pid)); put32(u, 100, p->pgid);
    put32(u, 108, p->tdev ? p->tdev : ~0u); put32(u, 112, p->tdev ? (uint32_t)pty_dev_fg(p->tdev) : 0);
    put64(u, 120, us / 1000000); put64(u, 128, us % 1000000);
}
static void fill_taskinfo(const xw_proc *p, uint8_t *u) {                  // struct proc_taskinfo, 96 bytes
    memset(u, 0, 96);
    put32(u, 48, 1);                                                       // pti_policy: POLICY_TIMESHARE
    put32(u, 84, p->nthreads);
    wp_proc *s = wp_snapshot();
    const wp_proc *w = wp_find(s, p->winpid);
    if (w) {
        uint64_t tu = 0, tk = 0; uint32_t running = 0, csw = 0;
        for (uint32_t i = 0; i < w->nthreads; i++) {
            tu += w->th[i].user; tk += w->th[i].kernel; csw += w->th[i].switches;
            running += w->th[i].state != 5 && w->th[i].state != 6;
        }
        put64(u, 0, w->vsize); put64(u, 8, w->rss);
        put64(u, 16, w->user * 100); put64(u, 24, w->kernel * 100);        // ns: all its threads', ended ones' too
        put64(u, 32, tu * 100); put64(u, 40, tk * 100);
        put32(u, 52, w->faults); put32(u, 80, csw);
        put32(u, 88, running); put32(u, 92, (uint32_t)w->base_prio);       // (Windows's priority)
    }
    free(s);
}
// proc_pid_rusage(pid, RUSAGE_INFO_V0 to _V6): struct rusage_info_v6 begins with the older ones. What Windows measures;
// the rest is 0 (instructions, energy, wakeups, the children's)
static int fill_rusage(const xw_proc *p, int64_t flavor, uint8_t *u) {
    static const uint16_t size[7] = { 96, 144, 160, 232, 296, 304, 464 };
    uint8_t v[464] = { 0 };
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p->winpid);
    if (!h) return 3;                                                      // ESRCH: it just ended
    FILETIME c, x, k = { 0 }, us = { 0 }; wp_mem m; IO_COUNTERS io; ULONG64 cycles = 0;
    GetProcessTimes(h, &c, &x, &k, &us);
    put64(v, 16, ((uint64_t)us.dwHighDateTime << 32 | us.dwLowDateTime) * 100);   // ns: Mach's time unit here
    put64(v, 24, ((uint64_t)k.dwHighDateTime << 32 | k.dwLowDateTime) * 100);
    if (wp_memory(h, &m)) { put64(v, 64, m.rss); put64(v, 72, m.private_rss); }   // the footprint: as in task_info
    if (GetProcessIoCounters(h, &io)) { put64(v, 144, io.ReadTransferCount); put64(v, 152, io.WriteTransferCount); }
    if (QueryProcessCycleTime(h, &cycles)) put64(v, 256, cycles);
    CloseHandle(h);
    memcpy(u, v, size[flavor]);
    return 0;
}
// 1: answered (or *err)
int procs_info(int64_t call, int64_t pid, int64_t flavor, int64_t arg, void *buf, int64_t size, int64_t *val, int *err) {
    (void)arg;
    if (call == 1) {                   // PROC_INFO_CALL_LISTPIDS: pid is what to list by, flavor its value
        uint32_t n, k = 0, v = (uint32_t)flavor, room = size > 0 ? (uint32_t)size / 4 : 0;
        if (pid < 1 || pid > 6) { *err = D_EINVAL; return 1; }
        xw_proc *l = plist(0, &n);
        if (!buf) { *val = (n + 20) * 4; free(l); return 1; }              // how much to bring, as XNU
        for (uint32_t i = 0; i < n && k < room; i++) {
            const xw_proc *p = &l[i];
            if (pid == 1 || (pid == 2 && p->pgid == v) || (pid == 3 && p->tdev == v) || (pid == 4 && p->uid == v) ||
                (pid == 5 && p->ruid == v) || (pid == 6 && p->ppid == v)) ((uint32_t *)buf)[k++] = p->pid;
        }
        free(l);
        *val = k * 4;
        return 1;
    }
    if (call == 2 && (flavor == 2 || flavor == 3 || flavor == 4)) {        // PROC_PIDTASKALLINFO, _PIDTBSDINFO, _PIDTASKINFO
        uint32_t need = flavor == 2 ? 232 : flavor == 3 ? 136 : 96, n;
        if (!buf || size < need) { *err = D_ENOMEM; return 1; }
        xw_proc *p = pid > 0 ? plist((uint32_t)pid, &n) : NULL;
        if (!p) { *err = 3; return 1; }                                    // ESRCH
        if (flavor != 4) fill_bsdinfo(p, buf);
        if (flavor != 3) fill_taskinfo(p, (uint8_t *)buf + (flavor == 2 ? 136 : 0));
        free(p);
        *val = need;
        return 1;
    }
    if (call == 9 && flavor >= 0 && flavor <= 6) {                         // PROC_INFO_CALL_PIDRUSAGE (it passes no size)
        uint32_t n;
        if (!buf) { *err = 14; return 1; }                                 // EFAULT
        xw_proc *p = pid > 0 ? plist((uint32_t)pid, &n) : NULL;
        *err = p ? fill_rusage(p, flavor, buf) : 3;                        // ESRCH
        free(p);
        return 1;
    }
    return 0;
}
