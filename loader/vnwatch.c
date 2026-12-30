// What happens to an open file or folder, for EVFILT_VNODE: libuv's and libdispatch's file watches (kqueue fds in
// bsd.c, kevent_qos in workq.c). A watch (vnw) belongs to one knote and gathers the NOTE_ bits of what happened.
//
// Windows tells about folders, not files (ReadDirectoryChangesW), so a watch listens to the folder its file is in, and
// a watched folder also to itself; watches of one folder share its handle. What Windows says is only a hint that
// something happened there: the notes come from comparing the file (its own handle) with how it was last seen.
//
// Windows says nothing of a write until the writer flushes or closes the file, though the file's handle shows it at
// once. So while regular files are watched, each is also looked at every 250 ms (a look is some 5 us; more than 200
// files: less often; 300 files took about 1 % of a core or less). Watched folders cost nothing while nothing happens.
//
// One thread per process, started by the first watch, does it all.
#include "bsd.h"

#define NOTE_DELETE 0x001
#define NOTE_WRITE  0x002
#define NOTE_EXTEND 0x004
#define NOTE_ATTRIB 0x008
#define NOTE_LINK   0x010
#define NOTE_RENAME 0x020

#define SHARE_ALL (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
// names, folder names, attributes, size, last write, creation, security, stream names, sizes and writes; not last access
#define WANTED (0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x40 | 0x100 | 0x200 | 0x400 | 0x800)

typedef struct wdir {                  // a folder listened to
    struct wdir *next;
    HANDLE h;
    OVERLAPPED ov;
    DWORD vol; uint64_t id;            // which folder it is
    int refs, pending;                 // watches using it; a read of its changes is under way (it uses this memory)
    DWORD buf[1024];                   // small: when it is too small for what happened, everything there is looked at
} wdir;
typedef struct { int64_t size, write, change; uint32_t links; int gone; } vstate;
struct vnw {
    struct vnw *next;
    HANDLE h;                          // the file, opened again to look at it; NULL once its fd is closed
    uint32_t gen;                      // the fd it belongs to (fdent.vgen)
    int dir;
    wdir *in, *self;                   // the folder it is in; itself (a folder)
    WCHAR *leaf;                       // its name there
    vstate was;
    uint32_t notes;                    // what happened since the last vnw_take
};

static SRWLOCK vlock = SRWLOCK_INIT;   // taken inside the kqueues' locks, never around them
static vnw *watches;
static wdir *dirs;
static HANDLE port;
static int nfiles;                     // regular files among the watches

static void look(HANDLE h, vstate *s) {
    FILE_BASIC_INFO b; FILE_STANDARD_INFO i;
    memset(s, 0, sizeof *s);
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof b) || !GetFileInformationByHandleEx(h, FileStandardInfo, &i, sizeof i)) { s->gone = 1; return; }
    s->size = i.EndOfFile.QuadPart; s->write = b.LastWriteTime.QuadPart; s->change = b.ChangeTime.QuadPart; s->links = i.NumberOfLinks;
    s->gone = i.DeletePending || !i.NumberOfLinks;
}

// ---- folders ------------------------------------------------------------------------------------
static void dir_arm(wdir *d) {
    memset(&d->ov, 0, sizeof d->ov);
    d->pending = ReadDirectoryChangesW(d->h, d->buf, sizeof d->buf, FALSE, WANTED, NULL, &d->ov, NULL) != 0;
}
static wdir *dir_get(const WCHAR *path) {   // lock held; NULL: it can't be listened to
    HANDLE h = CreateFileW(path, FILE_LIST_DIRECTORY, SHARE_ALL, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(h, &fi)) { CloseHandle(h); return NULL; }
    uint64_t id = (uint64_t)fi.nFileIndexHigh << 32 | fi.nFileIndexLow;
    for (wdir *d = dirs; d; d = d->next)
        if (d->id == id && d->vol == fi.dwVolumeSerialNumber && d->pending) { CloseHandle(h); d->refs++; return d; }
    wdir *d = calloc(1, sizeof *d);
    d->h = h; d->id = id; d->vol = fi.dwVolumeSerialNumber; d->refs = 1;
    if (CreateIoCompletionPort(h, port, (ULONG_PTR)d, 0)) dir_arm(d);
    if (!d->pending) { CloseHandle(h); free(d); return NULL; }
    d->next = dirs; dirs = d;
    return d;
}
static void dir_put(wdir *d) {         // lock held
    if (!d || --d->refs) return;
    for (wdir **p = &dirs; *p; p = &(*p)->next) if (*p == d) { *p = d->next; break; }
    CancelIoEx(d->h, NULL);
    CloseHandle(d->h);
    d->h = NULL;
    if (!d->pending) free(d);          // else by the thread, when Windows gives its memory back
}

// ---- watches ------------------------------------------------------------------------------------
static WCHAR *path_of(HANDLE h) {      // its whole path now, malloc'd
    DWORD n = GetFinalPathNameByHandleW(h, NULL, 0, 0);
    if (!n) return NULL;
    WCHAR *p = malloc((n + 1) * sizeof *p);
    DWORD k = GetFinalPathNameByHandleW(h, p, n + 1, 0);
    if (!k || k > n) { free(p); return NULL; }
    return p;
}
static void home(vnw *w, WCHAR *p) {   // lock held: listen to the folder p is in (p is freed)
    WCHAR *s = p ? wcsrchr(p, L'\\') : NULL;
    wdir *in = NULL; WCHAR *leaf = NULL;
    if (s && s[1]) {
        leaf = _wcsdup(s + 1);
        s[1] = 0;                      // with the backslash: a drive's root needs it
        in = dir_get(p);
    }
    dir_put(w->in); free(w->leaf);
    w->in = in; w->leaf = leaf;
    free(p);
}
static void compare(vnw *w, int links_told) {   // lock held: the file's own changes. links_told: its name went, already noted
    if (!w->h || w->was.gone) return;
    vstate s;
    look(w->h, &s);
    if (s.gone) { w->notes |= NOTE_DELETE | NOTE_LINK; w->was = s; return; }
    uint32_t n = 0;
    if (!w->dir) {
        if (s.size > w->was.size) n |= NOTE_WRITE | NOTE_EXTEND;
        else if (s.size < w->was.size) n |= NOTE_WRITE | NOTE_ATTRIB;
    }
    if (s.write != w->was.write) { if (!w->dir) n |= NOTE_WRITE; }      // (a folder's: from what is said of it, below)
    else if (s.change != w->was.change && s.links == w->was.links && !links_told && !n) n |= NOTE_ATTRIB;
    if (s.links != w->was.links) n |= NOTE_LINK;
    w->notes |= n;
    w->was = s;
}
static void renamed(vnw *w) {          // lock held: its name went from the folder it was in
    if (!w->h || w->was.gone) return;
    vstate s;
    look(w->h, &s);
    if (!s.gone) {
        if (s.links < w->was.links) w->notes |= NOTE_DELETE | NOTE_LINK;   // one of its names was removed, as unlink says it
        else {
            WCHAR *p = path_of(w->h);
            if (p && !wcsncmp(p, L"\\\\?\\", 4) && !wcsstr(p, L"\\$Extend\\$Deleted\\")) { w->notes |= NOTE_RENAME; home(w, p); }
            else free(p);
        }
    }
    compare(w, 1);
}

static int ours(const WCHAR *n, size_t len) {   // a name xnuwin makes for a moment (RENAME_SWAP's third)
    static const WCHAR t[] = L".xnuwin-";
    for (size_t i = 0; i + 8 < len; i++) if (!_wcsnicmp(n + i, t, 8)) return _wcsnicmp(n + i, L".xnuwin-link", 12) != 0;
    return 0;
}
static void heard(wdir *d, DWORD bytes) {   // lock held: what Windows said of d (0 bytes: too much to say)
    if (!bytes) {
        for (vnw *w = watches; w; w = w->next) {
            if (w->self == d) w->notes |= NOTE_WRITE;
            if (w->in == d) {
                WCHAR *p = path_of(w->h), *s = p ? wcsrchr(p, L'\\') : NULL;
                int moved = s && w->leaf && wcscmp(s + 1, w->leaf);
                free(p);
                if (moved) renamed(w); else compare(w, 0);
            }
        }
        return;
    }
    for (const uint8_t *p = (const uint8_t *)d->buf;;) {
        const FILE_NOTIFY_INFORMATION *f = (const FILE_NOTIFY_INFORMATION *)p;
        size_t len = f->FileNameLength / sizeof(WCHAR), base = 0;
        while (base < len && f->FileName[base] != ':') base++;   // "name:stream": an xattr, permissions
        int names = f->Action == FILE_ACTION_ADDED || f->Action == FILE_ACTION_REMOVED || f->Action == FILE_ACTION_RENAMED_OLD_NAME ||
                    f->Action == FILE_ACTION_RENAMED_NEW_NAME;
        for (vnw *w = watches; w; w = w->next) {
            if (w->self == d && names && !ours(f->FileName, len)) {
                w->notes |= NOTE_WRITE;
                if (w->h && !w->was.gone) { vstate s; look(w->h, &s); if (!s.gone) w->was = s; }   // its new dates are from this
            }
            if (w->in != d || !w->leaf || wcslen(w->leaf) != base || _wcsnicmp(w->leaf, f->FileName, base)) continue;
            if (w->dir && base < len) w->notes |= NOTE_ATTRIB;
            if (base == len && (f->Action == FILE_ACTION_REMOVED || f->Action == FILE_ACTION_RENAMED_OLD_NAME)) renamed(w);
            else compare(w, 0);
        }
        if (!f->NextEntryOffset) break;
        p += f->NextEntryOffset;
    }
}

static DWORD WINAPI watcher(LPVOID unused) {
    (void)unused;
    extern void workq_vnodes(void);
    ULONGLONG due = 0;
    AcquireSRWLockExclusive(&vlock);
    for (;;) {
        DWORD ms = INFINITE;
        if (nfiles) {
            DWORD every = nfiles > 200 ? (DWORD)nfiles * 5 / 4 : 250;
            ULONGLONG now = GetTickCount64();
            if (!due || due > now + every) due = now + every;
            ms = due > now ? (DWORD)(due - now) : 0;
        } else due = 0;
        ReleaseSRWLockExclusive(&vlock);
        DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        BOOL ok = GetQueuedCompletionStatus(port, &bytes, &key, &ov, ms);
        AcquireSRWLockExclusive(&vlock);
        if (ov) {
            wdir *d = (wdir *)key;
            d->pending = 0;
            if (!d->refs) { free(d); continue; }
            d->refs++;                 // a watch moving away from it must not free it under us
            if (ok) { heard(d, bytes); dir_arm(d); }
            else for (vnw *w = watches; w; w = w->next) if (w->in == d || w->self == d) compare(w, 0);   // the folder itself went
            dir_put(d);
        }
        if (due && GetTickCount64() >= due) {
            for (vnw *w = watches; w; w = w->next) if (!w->dir) compare(w, 0);
            due = 0;
        }
        int any = 0;
        for (vnw *w = watches; w && !any; w = w->next) any = w->notes != 0;
        if (any) {                     // the workqueue's knotes; a kqueue fd's reader looks for itself
            ReleaseSRWLockExclusive(&vlock);
            workq_vnodes();
            AcquireSRWLockExclusive(&vlock);
        }
    }
}

// A watch of fd's file, from now on. NULL with *err 0: nothing can happen to it (the read-only system volume, a device)
vnw *vnw_add(int64_t fd, int *err) {
    static volatile LONG seq;
    *err = 0;
    fdent *e = bsd_fd(fd);
    if (!e) { *err = D_EBADF; return NULL; }
    HANDLE h = INVALID_HANDLE_VALUE;
    if (e->kind == FD_FILE || e->kind == FD_DIR) {
        // opened again: a look through the fd's own handle would wait for a read or write under way on it
        h = ReOpenFile(e->h, FILE_READ_ATTRIBUTES, SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS | (e->linklen ? FILE_FLAG_OPEN_REPARSE_POINT : 0));
        if (h == INVALID_HANDLE_VALUE && !DuplicateHandle(GetCurrentProcess(), e->h, GetCurrentProcess(), &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) return NULL;
    } else if (e->kind == FD_VFS && e->mac_path) {         // a system folder: what is put over it is on NTFS
        char wp[LD_PATH]; WCHAR w[LD_PATH + 8] = L"\\\\?\\";
        bsd_win_path(e->mac_path, wp, sizeof wp);
        MultiByteToWideChar(CP_UTF8, 0, wp, -1, w + 4, LD_PATH);
        DWORD at = GetFileAttributesW(w);
        if (at == INVALID_FILE_ATTRIBUTES || !(at & FILE_ATTRIBUTE_DIRECTORY)) return NULL;
        h = CreateFileW(w, FILE_READ_ATTRIBUTES, SHARE_ALL, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h == INVALID_HANDLE_VALUE) return NULL;
    } else return NULL;
    FILE_STANDARD_INFO si;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof si)) { CloseHandle(h); return NULL; }
    AcquireSRWLockExclusive(&vlock);
    if (!port) {
        port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        HANDLE t = port ? CreateThread(NULL, 64 * 1024, watcher, NULL, 0, NULL) : NULL;
        if (!t) { if (port) CloseHandle(port); port = NULL; ReleaseSRWLockExclusive(&vlock); CloseHandle(h); *err = D_ENOMEM; return NULL; }
        CloseHandle(t);
    }
    vnw *w = calloc(1, sizeof *w);
    w->h = h; w->dir = si.Directory;
    if (!e->vgen) e->vgen = (uint32_t)InterlockedIncrement(&seq);
    w->gen = e->vgen;
    WCHAR *p = path_of(h);
    if (w->dir && p) w->self = dir_get(p);
    home(w, p);
    look(h, &w->was);                  // after the folders are listened to: what happens in between is seen twice, not missed
    w->next = watches; watches = w;
    if (!w->dir && nfiles++ == 0) PostQueuedCompletionStatus(port, 0, 0, NULL);   // the first file: start looking
    ReleaseSRWLockExclusive(&vlock);
    return w;
}

static void unwatch(vnw *w) {          // lock held: nothing more happens to it
    if (!w->h) return;
    dir_put(w->in); dir_put(w->self);
    CloseHandle(w->h); free(w->leaf);
    w->h = NULL; w->in = w->self = NULL; w->leaf = NULL;
    if (!w->dir) nfiles--;
}
void vnw_free(vnw *w) {
    if (!w) return;
    AcquireSRWLockExclusive(&vlock);
    for (vnw **p = &watches; *p; p = &(*p)->next) if (*p == w) { *p = w->next; break; }
    unwatch(w);
    ReleaseSRWLockExclusive(&vlock);
    free(w);
}
// The notes since the last call; *closed: its fd was closed, and the knote goes
uint32_t vnw_take(vnw *w, int *closed) {
    AcquireSRWLockExclusive(&vlock);
    uint32_t n = w->notes;
    w->notes = 0;
    *closed = !w->h;
    ReleaseSRWLockExclusive(&vlock);
    return n;
}
void vnw_fd_closed(uint32_t gen) {
    AcquireSRWLockExclusive(&vlock);
    for (vnw *w = watches; w; w = w->next) if (w->gen == gen) { w->notes = 0; unwatch(w); }
    ReleaseSRWLockExclusive(&vlock);
}
