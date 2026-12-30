// FIFOs (mkfifo), included by server.c; the big lock is held. A FIFO that is open somewhere is a Windows pipe, found by
// its file's NTFS identity. Both of its ends stay open here and each opener gets a duplicate of one, so readers and
// writers come and go as on macOS and the bytes stay while anyone has it open. Who is there is not reported by anyone:
// it is how many handles each end has (dup, fork, execve and a killed process count by themselves).
typedef struct fifo fifo;
struct fifo {
    fifo *next;
    uint64_t vol, idx, id;             // the file; this pipe's number
    HANDLE end[2];                     // 0 read, 1 write (never waits: PIPE_NOWAIT)
    uint64_t opens[2];                 // how often each end was opened
    int both;                          // opened O_RDWR: such an fd holds the read end and writes through here
};
static fifo *fifos;

static int fifo_users(fifo *f, int side) {             // is that end open in some process
    typedef LONG (NTAPI *query_t)(HANDLE, int, PVOID, ULONG, PULONG);
    static query_t query;
    if (!query) query = (query_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryObject");
    uint32_t b[14] = { 0 };            // PUBLIC_OBJECT_BASIC_INFORMATION: attributes, access, handles, ...
    return query && query(f->end[side], 0, b, sizeof b, NULL) >= 0 && b[2] > 1;
}
static int fifo_there(fifo *f, int side) { return fifo_users(f, side) || (side == 1 && f->both && fifo_users(f, 0)); }
static void fifo_sweep(void) {                         // those nobody has open any more: their bytes go with them
    for (fifo **p = &fifos; *p;) {
        fifo *f = *p;
        if (fifo_users(f, 0) || fifo_users(f, 1)) { p = &f->next; continue; }
        *p = f->next;
        CloseHandle(f->end[0]); CloseHandle(f->end[1]);
        free(f);
    }
}
// OP_FIFO_OPEN: 0 or a Darwin errno; o[0] the handle in t, o[1] the FIFO's number, o[2] how often the other end was opened
static int fifo_open(task *t, uint64_t vol, uint64_t idx, int acc, int nonblock, uint64_t *o) {
    static uint64_t ids;
    fifo_sweep();
    fifo *f = fifos;
    while (f && (f->vol != vol || f->idx != idx)) f = f->next;
    if (acc == 1 && nonblock && (!f || !fifo_there(f, 0))) return 6;       // ENXIO: nobody reads it
    if (!f) {
        DWORD mode = PIPE_NOWAIT;
        f = calloc(1, sizeof *f);
        if (!f || !CreatePipe(&f->end[0], &f->end[1], NULL, 65536)) { free(f); return 24; }   // EMFILE
        SetNamedPipeHandleState(f->end[1], &mode, NULL, NULL);
        f->vol = vol; f->idx = idx; f->id = ++ids;
        f->next = fifos; fifos = f;
    }
    int side = acc == 1;
    HANDLE h = NULL;
    if (!DuplicateHandle(GetCurrentProcess(), f->end[side], t->proc, &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) return 24;
    if (acc == 2) { f->both = 1; f->opens[1]++; }
    f->opens[side]++;
    o[0] = (uint64_t)(uintptr_t)h; o[1] = f->id; o[2] = f->opens[!side];
    return 0;
}
static fifo *fifo_by_id(uint64_t id) {
    fifo *f = fifos;
    while (f && f->id != id) f = f->next;
    return f;
}
// OP_FIFO_PEER: is that end open somewhere (or was it opened since: more than 'seen' times)
static int fifo_peer(uint64_t id, int side, uint64_t seen) {
    fifo *f = fifo_by_id(id);
    return f && (fifo_there(f, side) || f->opens[side] > seen);
}
