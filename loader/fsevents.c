// /dev/fsevents: the stream of file changes that fseventsd reads (and hands on to every FSEventStream), and
// coreservicesd. FSEVENTS_CLONE makes an fd of its own stream: its own queue, and a thread that listens to the whole
// root folder (ReadDirectoryChangesExW, Windows 10 1709 and later) and writes each change as XNU's records:
//   i32 type, i32 pid, then arguments {u16 kind, u16 length, bytes}: path, file information, ..., and u16 DONE
// Only changes of the root folder's files are there: the system volume is read-only. Windows doesn't say who made a
// change, so the pid is 0; a removed xattr is told as a changed status (Windows doesn't tell of it); and permissions in a record are the usual ones for its kind, not looked up.
#include "bsd.h"

#define FSE_CREATE_FILE 0
#define FSE_DELETE 1
#define FSE_STAT_CHANGED 2
#define FSE_RENAME 3
#define FSE_CONTENT_MODIFIED 4
#define FSE_CREATE_DIR 7
#define FSE_XATTR_MODIFIED 9
#define FSE_MAX_EVENTS 16
#define FSE_EVENTS_DROPPED 999
#define ARG_STRING 2
#define ARG_INT32 4
#define ARG_INT64 5
#define ARG_INO 7
#define ARG_UID 8
#define ARG_DEV 9
#define ARG_MODE 10
#define ARG_GID 11
#define ARG_FINFO 12
#define ARG_DONE 0xb33f
#define D_EAGAIN 35
#define D_ENXIO 6

typedef struct {                       // FILE_NOTIFY_EXTENDED_INFORMATION
    DWORD next, action;
    int64_t created, modified, changed, accessed, allocated, size;
    DWORD attrs, tag;
    int64_t id, parent;
    DWORD len; WCHAR name[1];
} change;
typedef BOOL (WINAPI *rdcx)(HANDLE, LPVOID, DWORD, BOOL, DWORD, LPDWORD, LPOVERLAPPED, LPOVERLAPPED_COMPLETION_ROUTINE, DWORD);

typedef struct rec { struct rec *next; int type; uint64_t ino; uint32_t len; uint8_t b[]; } rec;
typedef struct { int act; uint64_t ino; uint32_t mode; char path[LD_PATH]; } gone;   // a name that went; act 0: none
struct fse {
    volatile LONG refs, fds;           // its fds, its thread and reads under way; its fds alone
    SRWLOCK l;
    rec *first, *last;
    int n, max, dropped, off;    // off: this volume isn't wanted (FSEVENTS_DEVICE_FILTER)
    uint32_t bytes;
    uint8_t want[FSE_MAX_EVENTS];
    int compact;
    uint64_t id;                       // of the last event
    HANDLE dir, ready, end;            // ready: set while there is something to read
    gone held[2];                      // the thread's: names that went, until it is known whether they are a rename's
    uint8_t *buf;                      // what Windows writes the changes to
    OVERLAPPED ov;
    rdcx read;
};

static void fse_put(fse *f) {
    if (InterlockedDecrement(&f->refs)) return;
    while (f->first) { rec *r = f->first; f->first = r->next; free(r); }
    if (f->dir) CloseHandle(f->dir);
    if (f->ov.hEvent) CloseHandle(f->ov.hEvent);
    CloseHandle(f->ready); CloseHandle(f->end);
    if (f->buf) VirtualFree(f->buf, 0, MEM_RELEASE);
    free(f);
}

// ---- records --------------------------------------------------------------------------------------
typedef struct { uint8_t b[2 * LD_PATH + 256]; uint32_t n; } out;
static void arg(out *o, uint16_t kind, const void *p, uint16_t len) {
    memcpy(o->b + o->n, &kind, 2); memcpy(o->b + o->n + 2, &len, 2); memcpy(o->b + o->n + 4, p, len);
    o->n += 4u + len;
}
static void file_args(out *o, int compact, const char *path, uint64_t ino, uint32_t mode) {
    extern uint32_t vfs_group_dev(void);
    uint32_t dev = vfs_group_dev(), uid = 501, gid = 20;
    if (path) arg(o, ARG_STRING, path, (uint16_t)(strlen(path) + 1));
    if (compact) {
        struct { uint64_t ino; uint32_t dev, mode, uid, docid; } fi = { ino, dev, mode, uid, 0 };
        arg(o, ARG_FINFO, &fi, sizeof fi);
        return;
    }
    arg(o, ARG_DEV, &dev, 4); arg(o, ARG_INO, &ino, 8); arg(o, ARG_MODE, &mode, 4); arg(o, ARG_UID, &uid, 4); arg(o, ARG_GID, &gid, 4);
}
static void event(fse *f, int type, const char *path, uint64_t ino, uint32_t mode, const char *to, uint64_t over, uint32_t over_mode) {
    AcquireSRWLockExclusive(&f->l);
    if (!f->want[type] || f->off) goto done;
    if (type != FSE_RENAME && f->last && f->last->type == type && f->last->ino == ino && ino) goto done;   // one write, told in parts
    if (f->n >= f->max) { f->dropped = 1; goto done; }
    out o; o.n = 8;
    int32_t head[2] = { type, 0 };
    memcpy(o.b, head, 8);
    file_args(&o, f->compact, path, ino, mode);
    if (to) {                          // a rename: where to, and the file it replaced
        arg(&o, ARG_STRING, to, (uint16_t)(strlen(to) + 1));
        if (over) file_args(&o, f->compact, NULL, over, over_mode);
    }
    extern uint64_t commpage_mach_time(void);
    uint64_t now = commpage_mach_time();
    uint16_t end = ARG_DONE;
    arg(&o, ARG_INT64, &now, 8);
    memcpy(o.b + o.n, &end, 2); o.n += 2;
    rec *r = malloc(sizeof *r + o.n);
    r->next = NULL; r->type = type; r->ino = ino; r->len = o.n;
    memcpy(r->b, o.b, o.n);
    if (f->last) f->last->next = r; else f->first = r;
    f->last = r; f->n++; f->bytes += o.n; f->id++;
done:
    if (f->n || f->dropped) SetEvent(f->ready);
    ReleaseSRWLockExclusive(&f->l);
}

// ---- what Windows tells ------------------------------------------------------------------------------
static void flush(fse *f) {            // no rename came of them: they were deleted
    for (int i = 0; i < 2; i++) if (f->held[i].act) {
        event(f, FSE_DELETE, f->held[i].path, f->held[i].ino, f->held[i].mode, NULL, 0, 0);
        f->held[i].act = 0;
    }
}
static int skipped(const WCHAR *n, size_t len) {   // xnuwin's own, not macOS's files (and fseventsd's log of the events)
    static const WCHAR *top[] = { L".xnuwin", L".cryptex", L".system", L".fseventsd" };
    size_t t = 0;
    while (t < len && n[t] != '\\') t++;
    for (int i = 0; i < 4; i++) if (wcslen(top[i]) == t && !_wcsnicmp(n, top[i], t)) return 1;
    for (size_t i = 0; i + 8 < len; i++) if (!_wcsnicmp(n + i, L".xnuwin-", 8) && !(i + 12 <= len && !_wcsnicmp(n + i, L".xnuwin-link", 12))) return 1;
    return 0;
}
static void changed(fse *f, const change *c) {
    static const char data[] = "/System/Volumes/Data/";   // XNU names files without firmlinks; fseventsd turns them back
    size_t len = c->len / sizeof(WCHAR), base = 0, slash = 0;
    if (skipped(c->name, len)) return;
    for (size_t i = 0; i < len; i++) if (c->name[i] == '\\') slash = i;
    for (base = slash; base < len && c->name[base] != ':'; base++) { }   // "path:stream": an xattr, permissions
    int stream = base < len, link = base >= 12 && !_wcsnicmp(c->name + base - 12, L".xnuwin-link", 12);
    char path[LD_PATH];
    int pre = sizeof data - 1;
    memcpy(path, data, (size_t)pre);
    int k = WideCharToMultiByte(CP_UTF8, 0, c->name, (int)(link ? base - 12 : base), path + pre, LD_PATH - 1 - pre, NULL, NULL);
    if (k <= 0) { if (base) { AcquireSRWLockExclusive(&f->l); f->dropped = 1; SetEvent(f->ready); ReleaseSRWLockExclusive(&f->l); } return; }   // too long to say
    path[pre + k] = 0;
    for (char *p = path + pre; *p; p++) if (*p == '\\') *p = '/';
    if ((c->attrs & FILE_ATTRIBUTE_REPARSE_POINT) && c->tag == IO_REPARSE_TAG_SYMLINK) link = 1;
    int dir = !link && (c->attrs & FILE_ATTRIBUTE_DIRECTORY);
    uint32_t mode = link ? 0120755 : dir ? 040755 : 0100644;
    uint64_t ino = (uint64_t)c->id;
    if (stream) {
        flush(f);
        int xa = len - base >= 7 && !_wcsnicmp(c->name + base, L":xattr.", 7);
        event(f, xa ? FSE_XATTR_MODIFIED : FSE_STAT_CHANGED, path, ino, mode, NULL, 0, 0);
        return;
    }
    switch (c->action) {
    case FILE_ACTION_REMOVED: case FILE_ACTION_RENAMED_OLD_NAME: {
        if (f->held[1].act) flush(f);
        gone *g = &f->held[f->held[0].act != 0];
        g->act = 1; g->ino = ino; g->mode = mode;
        memcpy(g->path, path, sizeof path);
        return;
    }
    case FILE_ACTION_ADDED: case FILE_ACTION_RENAMED_NEW_NAME: {
        gone *g = f->held[1].act ? &f->held[1] : &f->held[0], *over = g == &f->held[1] ? &f->held[0] : NULL;
        if (g->act && g->ino == ino && ino) {
            uint64_t oi = 0; uint32_t om = 0;
            g->act = 0;
            if (over && over->act && !_stricmp(over->path, path)) { oi = over->ino; om = over->mode; over->act = 0; }
            flush(f);
            event(f, FSE_RENAME, g->path, ino, mode, path, oi, om);
            return;
        }
        flush(f);
        event(f, dir ? FSE_CREATE_DIR : FSE_CREATE_FILE, path, ino, mode, NULL, 0, 0);
        return;
    }
    case FILE_ACTION_MODIFIED:
        flush(f);
        if (dir || link) return;       // a folder's dates follow what is in it, told by itself
        event(f, c->changed > c->modified ? FSE_STAT_CHANGED : FSE_CONTENT_MODIFIED, path, ino, mode, NULL, 0, 0);
        return;
    }
}

#define BUF (256 * 1024)
static BOOL hear(fse *f)   {           // names, folder names, attributes, size, last write, stream names, sizes and writes
    HANDLE e = f->ov.hEvent;
    memset(&f->ov, 0, sizeof f->ov);
    f->ov.hEvent = e;
    return f->read(f->dir, f->buf, BUF, TRUE, 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x200 | 0x400 | 0x800, NULL, &f->ov, NULL, 2);
}
static DWORD WINAPI listener(LPVOID p) {
    fse *f = p;
    uint8_t *mine = VirtualAlloc(NULL, BUF, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);   // what is gone through while the next are gathered
    HANDLE w[2] = { f->ov.hEvent, f->end };
    int under_way = 1;                 // (the first read: started by fse_clone, so nothing after the clone is missed)
    while (mine) {
        DWORD r = WaitForMultipleObjects(2, w, FALSE, f->held[0].act ? 50 : INFINITE);
        if (r == WAIT_TIMEOUT) { flush(f); continue; }
        if (r != WAIT_OBJECT_0) break;
        DWORD n = 0;
        BOOL ok = GetOverlappedResult(f->dir, &f->ov, &n, FALSE);
        DWORD e = GetLastError();
        if (ok) memcpy(mine, f->buf, n);
        if ((!ok && e != ERROR_NOTIFY_ENUM_DIR) || !hear(f)) {
            LOG("fsevents: the root folder can't be listened to any more (error %lu)\n", ok ? GetLastError() : e);
            under_way = 0;
            break;
        }
        if (!ok || !n) {               // more happened than fits: fseventsd tells its clients to look for themselves
            AcquireSRWLockExclusive(&f->l); f->dropped = 1; SetEvent(f->ready); ReleaseSRWLockExclusive(&f->l);
            continue;
        }
        for (const uint8_t *q = mine;; q += ((const change *)q)->next) { changed(f, (const change *)q); if (!((const change *)q)->next) break; }
    }
    DWORD n;
    if (under_way) { CancelIoEx(f->dir, &f->ov); GetOverlappedResult(f->dir, &f->ov, &n, TRUE); }   // Windows lets go of buf
    if (mine) VirtualFree(mine, 0, MEM_RELEASE);
    fse_put(f);
    return 0;
}

// ---- the calls ------------------------------------------------------------------------------------------
// FSEVENTS_CLONE's fsevent_clone_args: {i8 *event_list; i32 num_events, event_queue_depth; i32 *fd}
int fse_clone(const uint8_t *a) {      // 0 or an errno
    int32_t num = *(const int32_t *)(a + 8), depth = *(const int32_t *)(a + 12);
    const int8_t *list = *(const int8_t *const *)a;
    if (num < 1 || num > 4096 || !list) return D_EINVAL;
    fse *f = calloc(1, sizeof *f);
    f->refs = f->fds = 1;
    InitializeSRWLock(&f->l);
    f->max = depth < 256 ? 256 : depth > 65536 ? 65536 : depth;
    for (int i = 0; i < num && i < FSE_MAX_EVENTS; i++) f->want[i] = list[i] == 1;   // FSE_REPORT
    f->ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    f->end = CreateEventA(NULL, TRUE, FALSE, NULL);
    f->ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    f->buf = VirtualAlloc(NULL, BUF, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    f->read = (rdcx)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReadDirectoryChangesExW");
    f->dir = CreateFileA(bsd_root(), FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                         FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (f->dir == INVALID_HANDLE_VALUE) f->dir = NULL;
    if (!f->dir || !f->buf || !f->read) {   // no stream, rather than one that never says anything
        LOG("fsevents: file changes can't be reported (error %lu)\n", GetLastError());
        fse_put(f);
        return D_ENXIO;
    }
    HANDLE nul = CreateFileA("NUL", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL);
    int fd = bsd_fd_new(FD_FSESTREAM, nul, 0);
    if (fd < 0) { CloseHandle(nul); fse_put(f); return D_EMFILE; }
    bsd_fd(fd)->priv = f;
    HANDLE t = CreateThread(NULL, 256 * 1024, listener, f, CREATE_SUSPENDED, NULL);
    if (!t || !hear(f)) {
        LOG("fsevents: file changes can't be reported (error %lu)\n", GetLastError());
        if (t) { TerminateThread(t, 0); CloseHandle(t); }   // (it never ran)
        bsd_fd_free(fd);
        return D_ENXIO;
    }
    InterlockedIncrement(&f->refs);    // the thread's
    ResumeThread(t); CloseHandle(t);
    **(int32_t *const *)(a + 16) = fd;
    return 0;
}
void fse_retain(void *p) { fse *f = p; if (f) { InterlockedIncrement(&f->refs); InterlockedIncrement(&f->fds); } }
void fse_close(void *p) {              // one of its fds
    fse *f = p;
    if (!f) return;
    if (!InterlockedDecrement(&f->fds)) SetEvent(f->end);   // the last: its thread ends
    fse_put(f);
}
int fse_pending(void *p) {             // bytes to read
    fse *f = p;
    if (!f) return 0;
    AcquireSRWLockExclusive(&f->l);
    int n = (int)f->bytes + (f->dropped ? 10 : 0);
    ReleaseSRWLockExclusive(&f->l);
    return n;
}
// read: whole events only; it waits when there are none
int64_t fse_read(void *p, int nonblock, uint8_t *b, uint64_t n, int *err) {
    fse *f = p;
    if (n < 2048 || !f) { *err = D_EINVAL; return -1; }
    InterlockedIncrement(&f->refs);    // another thread may close the fd meanwhile
    int64_t got = -1;
    for (;;) {
        uint64_t o = 0;
        AcquireSRWLockExclusive(&f->l);
        if (f->dropped) {              // first: some are missing
            int32_t head[2] = { FSE_EVENTS_DROPPED, 0 }; uint16_t end = ARG_DONE;
            memcpy(b, head, 8); memcpy(b + 8, &end, 2);
            o = 10; f->dropped = 0;
        }
        while (f->first && (o + f->first->len <= n || !o)) {
            rec *r = f->first;
            if (r->len <= n - o) { memcpy(b + o, r->b, r->len); o += r->len; }
            else f->dropped = 1;       // (longer than the whole buffer)
            f->first = r->next; if (!f->first) f->last = NULL;
            f->n--; f->bytes -= r->len;
            free(r);
        }
        if (!f->first && !f->dropped) ResetEvent(f->ready);
        ReleaseSRWLockExclusive(&f->l);
        if (o) { got = (int64_t)o; break; }
        if (nonblock) { *err = D_EAGAIN; break; }
        HANDLE w[2] = { f->ready, f->end };
        int r = sig_wait(blk(), 2, w, INFINITE);
        if (r == -2) { *err = D_EINTR; break; }
        if (r == 1) { *err = D_EBADF; break; }
    }
    fse_put(f);
    return got;
}
int fse_ioctl(void *p, uint32_t req, int64_t a) {   // 0 or an errno
    extern uint32_t vfs_group_dev(void);
    fse *f = p;
    if (!f) return D_EINVAL;
    int r = 0;
    AcquireSRWLockExclusive(&f->l);
    switch (req & 0xffff) {
    case 's' << 8 | 101: f->compact = !a || *(const int32_t *)a; break;                  // FSEVENTS_WANT_COMPACT_EVENTS
    case 's' << 8 | 102: break;                                                          // _WANT_EXTENDED_INFO: only combined events have any
    case 's' << 8 | 103: if (a) *(uint64_t *)a = f->id; else r = D_EINVAL; break;        // _GET_CURRENT_ID
    case 's' << 8 | 104: break;                                                          // _UNMOUNT_PENDING_ACK
    case 's' << 8 | 100: {                                                               // _DEVICE_FILTER: {u32 n; i32 *devs}, not to report
        if (!a) { r = D_EINVAL; break; }
        uint32_t n = *(const uint32_t *)a;
        const int32_t *d; memcpy(&d, (const uint8_t *)a + 4, sizeof d);
        f->off = 0;
        for (uint32_t i = 0; d && i < n && i < 256; i++) if ((uint32_t)d[i] == vfs_group_dev()) f->off = 1;
        break;
    }
    default: r = D_EINVAL;
    }
    ReleaseSRWLockExclusive(&f->l);
    return r;
}
