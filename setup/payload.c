// The macOS system volume from the installer's AssetData/payloadv2, kept as
// macOS's own installer format instead of as 255,000 loose files:
//   payload.NNN      pbzx (chunks of xz) holding one Apple Archive: decoded once,
//                    in order, into <root>\.system\system.aar
//   fixup.manifest   every entry with its type; symlinks are only here
//   links.txt        hard links: "=path" starts a group, "+path" lines join it
//   firmlinks_payload  the paths that belong to the data volume
// and <root>\.system\system.idx (common/sysidx.h): inodes, directories and
// where each file's bytes are in the archive. xnuwin-server mounts the two on /.
// The data volume is real files: /private/etc, /private/var, ... from
// System/Library/Templates/Data (as macOS fills it), and the firmlinked folders.
#include "setup.h"
#include "../common/sysidx.h"
#include <stdlib.h>
#include <string.h>

// ---- a byte stream over pbzx chunks (from tar pipes or a file), or over a buffer -----------------
#define AHEAD 16
typedef struct { uint8_t *in, *out; size_t icap, ocap, c, u; int failed; PTP_WORK work; } chunk;   // read in order, decoded on the thread pool
typedef struct {
    const WCHAR *zip;                   // payload.NNN members of this archive, in turn
    int next, count;
    HANDLE h, proc;                     // the current source
    uint8_t *buf;                       // decoded chunk
    size_t len, pos, cap;
    uint64_t total;                     // bytes decoded so far
    HANDLE out;                         // each decoded chunk is appended here (the archive), if set
    chunk *q; int nq, first, used, end; // the chunks being decoded ahead of the reader; end: what the source said (1, -1)
} pstream;

static int raw_read(HANDLE h, void *p, DWORD n) {
    uint8_t *b = p;
    while (n) {
        DWORD got = 0;
        if (!ReadFile(h, b, n, &got, NULL) || !got) return -1;
        b += got; n -= got;
    }
    return 0;
}
static uint64_t rbe64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }

static int ps_source(pstream *s) {                        // the next payload file; its pbzx header read
    if (s->h) { CloseHandle(s->h); s->h = NULL; if (s->proc && tar_wait(s->proc)) return -1; s->proc = NULL; }
    if (s->next >= s->count) return 1;
    char member[64];
    snprintf(member, sizeof member, "AssetData/payloadv2/payload.%03d", s->next++);
    if (!(s->h = tar_open(s->zip, member, &s->proc))) return -1;
    uint8_t hdr[12];
    if (raw_read(s->h, hdr, 12) || memcmp(hdr, "pbzx", 4)) { fprintf(stderr, "xnuwin-setup: %s is not pbzx\n", member); return -1; }
    if (verbose) SAY("  %s\n", member);
    return 0;
}

static void grow(uint8_t **b, size_t *cap, size_t n) { if (n > *cap) { free(*b); *b = malloc(n); *cap = *b ? n : 0; } }

static int ps_read(pstream *s, uint8_t **in, size_t *icap, size_t *c, size_t *u) {   // a chunk as it is packed: 0, 1 at the end, -1
    for (;;) {
        uint8_t ch[16];
        if (s->h && !raw_read(s->h, ch, 16)) {
            uint64_t un = rbe64(ch), cn = rbe64(ch + 8);
            if (un > (1u << 30) || cn > (1u << 30)) return -1;
            grow(in, icap, cn);
            if (!*in || raw_read(s->h, *in, (DWORD)cn)) return -1;
            *c = cn; *u = un;
            return 0;
        }
        if (!s->zip) return 1;                            // a single source: done
        int r = ps_source(s);
        if (r) return r;
    }
}
static void unpack(chunk *k) {
    grow(&k->out, &k->ocap, k->u);
    k->failed = !k->out;
    if (k->failed) return;
    if (k->c == k->u) memcpy(k->out, k->in, k->u);
    else k->failed = xz_decode(k->in, k->c, k->out, k->u) != 0;
}
static VOID CALLBACK unpack_work(PTP_CALLBACK_INSTANCE i, PVOID k, PTP_WORK w) { (void)i; (void)w; unpack(k); }

static int ps_fill(pstream *s) {                          // the next chunk: 0, 1 at the end, -1
    if (!s->q) {                                          // the payload: as many at once as there are processors
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        s->nq = !s->zip ? 1 : si.dwNumberOfProcessors < AHEAD ? (int)si.dwNumberOfProcessors : AHEAD;
        if (!(s->q = calloc((size_t)s->nq, sizeof *s->q))) return -1;
    }
    while (!s->end && s->used < s->nq) {
        chunk *k = &s->q[(s->first + s->used) % s->nq];
        if ((s->end = ps_read(s, &k->in, &k->icap, &k->c, &k->u))) break;
        if (!k->work) k->work = CreateThreadpoolWork(unpack_work, k, NULL);
        if (k->work) SubmitThreadpoolWork(k->work); else unpack(k);
        s->used++;
    }
    if (!s->used) return s->end;
    chunk *k = &s->q[s->first];
    if (k->work) WaitForThreadpoolWorkCallbacks(k->work, FALSE);
    if (k->failed) { fprintf(stderr, "xnuwin-setup: a payload chunk does not decode\n"); return -1; }
    uint8_t *b = s->buf; size_t cap = s->cap;             // the reader gets this buffer, the chunk the one just read
    s->buf = k->out; s->cap = k->ocap; k->out = b; k->ocap = cap;
    s->len = k->u; s->pos = 0; s->total += k->u;
    s->first = (s->first + 1) % s->nq; s->used--;
    if (s->out) { DWORD put; if (!WriteFile(s->out, s->buf, (DWORD)s->len, &put, NULL) || put != s->len) return -1; }
    return 0;
}
static uint64_t ps_offset(const pstream *s) { return s->total - (s->len - s->pos); }

static int ps_take(pstream *s, void *dst, uint64_t n) {   // n bytes into dst (NULL: skip them)
    uint8_t *d = dst;
    while (n) {
        if (s->pos == s->len) { int r = ps_fill(s); if (r) return -1; }
        size_t k = s->len - s->pos < n ? s->len - s->pos : (size_t)n;
        if (d) { memcpy(d, s->buf + s->pos, k); d += k; }
        s->pos += k; n -= k;
    }
    return 0;
}

// ---- Apple Archive entries ----------------------------------------------------------------------
// header: "AA01"/"YAA1", u16 size, then fields (3-char key + subtype): '*' flag, '1248' uints,
// 'ABC' blob sizes (u16/u32/u64; the blobs follow the header in field order), 'P' u16-length
// string, 'T' 12 bytes, 'S' 8, 'FGHIJ' digests of 4/20/32/48/64 bytes.
typedef struct {
    char pat[1024], lnk[1024];
    int typ;
    uint32_t mod, uid, gid;
    uint64_t mtime_ns;
    uint64_t blob[8]; char bkey[8][4]; int nblob;
} entry;

static int aa_next(pstream *s, entry *e) {
    uint8_t h[6];
    if (s->pos == s->len) { int r = ps_fill(s); if (r) return r; }   // 1: the end
    if (ps_take(s, h, 6)) return -1;
    if (memcmp(h, "AA01", 4) && memcmp(h, "YAA1", 4)) { fprintf(stderr, "xnuwin-setup: bad archive entry\n"); return -1; }
    uint16_t hs = (uint16_t)(h[4] | h[5] << 8);
    if (hs < 6) return -1;
    static uint8_t f[65536];
    if (ps_take(s, f, hs - 6u)) return -1;
    memset(e, 0, sizeof *e);
    e->mod = 0755; e->uid = 0; e->gid = 0;
    for (int i = 0; i + 4 <= hs - 6;) {
        const char *key = (const char *)f + i;
        char st = (char)f[i + 3];
        i += 4;
        uint64_t v = 0;
        int n = st == '1' ? 1 : st == '2' ? 2 : st == '4' ? 4 : st == '8' ? 8 : st == 'A' ? 2 : st == 'B' ? 4 : st == 'C' ? 8 :
                st == 'T' ? 12 : st == 'S' ? 8 : st == 'F' ? 4 : st == 'G' ? 20 : st == 'H' ? 32 : st == 'I' ? 48 : st == 'J' ? 64 : 0;
        if (st == '*') continue;
        if (st == 'P') {
            uint16_t l = (uint16_t)(f[i] | f[i + 1] << 8);
            char *to = !memcmp(key, "PAT", 3) ? e->pat : !memcmp(key, "LNK", 3) ? e->lnk : NULL;
            if (to) { size_t c = l < 1023 ? l : 1023; memcpy(to, f + i + 2, c); to[c] = 0; }
            i += 2 + l;
            continue;
        }
        if (!n) { fprintf(stderr, "xnuwin-setup: unknown archive field %.3s%c\n", key, st); return -1; }
        for (int k = 0; k < n && k < 8; k++) v |= (uint64_t)f[i + k] << (8 * k);
        if (st == 'A' || st == 'B' || st == 'C') {
            if (e->nblob < 8) { memcpy(e->bkey[e->nblob], key, 3); e->blob[e->nblob++] = v; }
        } else if (!memcmp(key, "TYP", 3)) e->typ = (int)v;
        else if (!memcmp(key, "MOD", 3)) e->mod = (uint32_t)v;
        else if (!memcmp(key, "UID", 3)) e->uid = (uint32_t)v;
        else if (!memcmp(key, "GID", 3)) e->gid = (uint32_t)v;
        else if (!memcmp(key, "MTM", 3) && st == 'T') {
            uint64_t sec = 0; uint32_t ns = 0;
            memcpy(&sec, f + i, 8); memcpy(&ns, f + i + 8, 4);
            e->mtime_ns = sec * 1000000000ull + ns;
        }
        i += n;
    }
    return 0;
}

// ---- the volume's entries -----------------------------------------------------------------------
typedef struct {
    char *path, *link;
    int typ;                            // 'F' 'D' 'L'
    uint32_t mode, uid, gid;
    uint64_t mtime, data, size;
    int has_data;
    int32_t alias;                      // a hard link: the entry whose inode this one shares, else -1
    int32_t ino;
} ent;
static ent *ents;
static int32_t nents, capents;
static int32_t *slots;                  // open addressing: path -> entry + 1
static uint32_t nslots;

static uint32_t fnv(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) { unsigned c = (unsigned char)*s; if (c >= 'A' && c <= 'Z') c += 32; h = (h ^ c) * 16777619u; }
    return h;
}
static int32_t find(const char *path) {
    for (uint32_t k = fnv(path) & (nslots - 1); slots[k]; k = (k + 1) & (nslots - 1))
        if (!sysidx_cmp(ents[slots[k] - 1].path, path)) return slots[k] - 1;
    return -1;
}
static int32_t add(const char *path, int typ) {
    int32_t i = find(path);
    if (i >= 0) return i;
    if (nents == capents) { capents = capents ? capents * 2 : 65536; ents = realloc(ents, sizeof *ents * (size_t)capents); }
    ents[nents] = (ent){ _strdup(path), NULL, typ, typ == 'D' ? 040755u : typ == 'L' ? 0120755u : 0100644u, 0, 0, 0, 0, 0, 0, -1, -1 };
    uint32_t k = fnv(path) & (nslots - 1);
    while (slots[k]) k = (k + 1) & (nslots - 1);
    slots[k] = nents + 1;
    return nents++;
}
static int32_t add_with_parents(const char *path, int typ) {   // parents as directories, if missing
    char p[1024];
    snprintf(p, sizeof p, "%s", path);
    for (char *c = p; *c; c++)
        if (*c == '/') { *c = 0; if (find(p) < 0) add(p, 'D'); *c = '/'; }
    return add(path, typ);
}
static void set_meta(int32_t i, const entry *e) {
    ent *x = &ents[i];
    unsigned type = x->typ == 'D' ? 040000u : x->typ == 'L' ? 0120000u : 0100000u;
    x->mode = type | (e->mod & 07777);
    x->uid = e->uid; x->gid = e->gid;
    if (e->mtime_ns) x->mtime = e->mtime_ns;
}

// ---- names, dents, the index file --------------------------------------------------------------
static char *names; static uint64_t nnames, capnames;
static uint32_t name_add(const char *s) {
    size_t l = strlen(s) + 1;
    if (nnames + l > capnames) { capnames = (capnames + l) * 2; names = realloc(names, capnames); }
    memcpy(names + nnames, s, l);
    nnames += l;
    return (uint32_t)(nnames - l);
}
typedef struct { int32_t parent; uint32_t name; int32_t ino; } dtmp;
static int dt_cmp(const void *a, const void *b) {
    const dtmp *x = a, *y = b;
    if (x->parent != y->parent) return x->parent < y->parent ? -1 : 1;
    return sysidx_cmp(names + x->name, names + y->name);
}

// ---- the data volume, out of the archive --------------------------------------------------------
static HANDLE aar_r;
static sysidx_inode *inodes; static sysidx_dent *dents;
static int copy_out(const WCHAR *dst, uint64_t off, uint64_t size) {
    HANDLE o = create_out(dst);
    if (o == INVALID_HANDLE_VALUE) return -1;
    static uint8_t buf[1 << 20];
    for (uint64_t done = 0; done < size;) {
        DWORD k = (DWORD)(size - done < sizeof buf ? size - done : sizeof buf), got = 0, put;
        OVERLAPPED ov = { 0 };
        ov.Offset = (DWORD)(off + done); ov.OffsetHigh = (DWORD)((off + done) >> 32);
        if (!ReadFile(aar_r, buf, k, &got, &ov) || got != k || !WriteFile(o, buf, k, &put, NULL)) { CloseHandle(o); return -1; }
        done += k;
    }
    CloseHandle(o);
    return 0;
}
static void materialize(uint32_t dir, const char *to, const WCHAR *root, int *files) {   // to: a path in the root ("" = it)
    const sysidx_inode *d = &inodes[dir];
    for (uint32_t i = d->first; i < d->first + d->count; i++) {
        const sysidx_inode *n = &inodes[dents[i].inode];
        char p[2048];
        snprintf(p, sizeof p, "%s%s%s", to, *to ? "/" : "", names + dents[i].name);
        if (!ntfs_name_ok(p)) continue;
        unsigned t = n->mode & 0170000;
        WCHAR *w = wpath(root, p);
        if (t == 040000) { make_parents(w); CreateDirectoryW(w, NULL); materialize(dents[i].inode, p, root, files); }
        else if (t == 0120000) link_add(p, names + n->link);
        else if (GetFileAttributesW(w) == INVALID_FILE_ATTRIBUTES && !copy_out(w, n->data, n->size)) (*files)++;
        free(w);
    }
}
static int32_t lookup_path(const char *path) {          // an inode by path, through the index
    uint32_t cur = 0;
    char part[256];
    while (*path) {
        size_t l = strcspn(path, "/");
        if (l >= sizeof part) return -1;
        memcpy(part, path, l); part[l] = 0;
        path += l + (path[l] == '/');
        const sysidx_inode *d = &inodes[cur];
        int32_t lo = (int32_t)d->first, hi = (int32_t)(d->first + d->count) - 1, hit = -1;
        while (lo <= hi) { int32_t m = (lo + hi) / 2, c = sysidx_cmp(names + dents[m].name, part); if (!c) { hit = m; break; } if (c < 0) lo = m + 1; else hi = m - 1; }
        if (hit < 0) return -1;
        cur = dents[hit].inode;
    }
    return (int32_t)cur;
}

static char *slurp(const WCHAR *path, size_t *n) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz; GetFileSizeEx(h, &sz);
    char *b = malloc((size_t)sz.QuadPart + 1);
    DWORD got = 0;
    ReadFile(h, b, (DWORD)sz.QuadPart, &got, NULL);
    CloseHandle(h);
    b[got] = 0; *n = got;
    return b;
}

int system_extract(const WCHAR *zip, const WCHAR *root, const WCHAR *tmp) {
    DWORD t0 = GetTickCount();
    WCHAR *sysdir = wpath(root, ".system");
    make_parents(sysdir); CreateDirectoryW(sysdir, NULL);
    // the metadata, small: into tmp
    const char *meta[4] = { "links.txt", "fixup.manifest", "payload_chunks.txt", "firmlinks_payload" };
    WCHAR mp[4][MAX_PATH];
    for (int i = 0; i < 4; i++) {
        char m[96];
        snprintf(m, sizeof m, "AssetData/payloadv2/%s", meta[i]);
        _snwprintf(mp[i], MAX_PATH, L"%ls\\%hs", tmp, meta[i]);
        HANDLE o = CreateFileW(mp[i], GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (o == INVALID_HANDLE_VALUE || tar_member(zip, m, o)) { if (o != INVALID_HANDLE_VALUE) CloseHandle(o); FAIL("cannot take %s out of the zip\n", m); }
        CloseHandle(o);
    }
    size_t n;
    char *chunks = slurp(mp[2], &n);
    int nchunks = 0;
    for (char *l = chunks; l && *l; l++) if (*l == '\n') nchunks++;
    if (chunks && n && chunks[n - 1] != '\n') nchunks++;
    free(chunks);
    if (nchunks <= 0) FAIL("payload_chunks.txt lists no chunks\n");
    nslots = 1u << 21;
    slots = calloc(nslots, sizeof *slots);
    add("", 'D');

    // 1. the payload, decoded into the archive; its entries and where their data is
    WCHAR aar[MAX_PATH], aarpart[MAX_PATH], idx[MAX_PATH], idxpart[MAX_PATH];
    _snwprintf(aar, MAX_PATH, L"%ls\\system.aar", sysdir); _snwprintf(aarpart, MAX_PATH, L"%ls.part", aar);
    _snwprintf(idx, MAX_PATH, L"%ls\\system.idx", sysdir); _snwprintf(idxpart, MAX_PATH, L"%ls.part", idx);
    HANDLE out = CreateFileW(aarpart, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (out == INVALID_HANDLE_VALUE) FAIL("cannot create %ls\n", aarpart);
    SAY("system volume: %d payload chunks into one archive\n", nchunks);
    pstream s = { zip, 0, nchunks, NULL, NULL, NULL, 0, 0, 0, 0, out };
    entry e;
    int r, files = 0;
    while (!(r = aa_next(&s, &e))) {
        int32_t i = -1;
        if (e.pat[0] && (e.typ == 'F' || e.typ == 'D' || e.typ == 'L')) {
            i = add_with_parents(e.pat, e.typ);
            set_meta(i, &e);
            if (e.typ == 'L' && e.lnk[0]) ents[i].link = _strdup(e.lnk);
        }
        for (int b = 0; b < e.nblob; b++) {
            if (i >= 0 && e.typ == 'F' && !memcmp(e.bkey[b], "DAT", 3)) {
                ents[i].data = ps_offset(&s); ents[i].size = e.blob[b]; ents[i].has_data = 1;
                if (++files % 50000 == 0) SAY("  %d files, %.1f GB decoded\n", files, (double)s.total / (1 << 30));
            }
            if (ps_take(&s, NULL, e.blob[b])) { CloseHandle(out); FAIL("the payload ends early, in %s\n", e.pat); }
        }
    }
    while (!r) r = ps_fill(&s);                           // nothing should follow, but the archive is whole
    CloseHandle(out);
    if (r < 0) return -1;
    uint64_t aar_size = s.total;
    SAY("  %d files, %.1f GB\n", files, (double)aar_size / (1 << 30));

    // 2. symlinks, empty directories and metadata from the manifest (pbzx too, in a file)
    HANDLE mf = CreateFileW(mp[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    uint8_t hdr[12];
    if (mf == INVALID_HANDLE_VALUE || raw_read(mf, hdr, 12) || memcmp(hdr, "pbzx", 4)) FAIL("fixup.manifest is not pbzx\n");
    pstream m = { NULL, 0, 0, mf, NULL, NULL, 0, 0, 0, 0, NULL };
    int links = 0;
    while (!(r = aa_next(&m, &e))) {
        for (int b = 0; b < e.nblob; b++) if (ps_take(&m, NULL, e.blob[b])) FAIL("fixup.manifest ends early\n");
        if (!e.pat[0] || (e.typ != 'F' && e.typ != 'D' && e.typ != 'L')) continue;
        int32_t i = find(e.pat);
        if (i < 0) i = add_with_parents(e.pat, e.typ);
        if (ents[i].typ != e.typ) continue;
        set_meta(i, &e);
        if (e.typ == 'L' && !ents[i].link) { ents[i].link = _strdup(e.lnk); links++; }
    }
    CloseHandle(mf);
    if (r < 0) return -1;

    // 3. hard links: each member shares the inode of the one whose data the payload has
    char *lt = slurp(mp[0], &n);
    int hard = 0;
    int32_t group[4096]; int ng = 0;
    for (char *line = lt ? strtok(lt, "\n") : NULL; ; line = strtok(NULL, "\n")) {
        size_t l = line ? strlen(line) : 0;
        if (line && l && line[l - 1] == '\r') line[--l] = 0;
        if (!line || line[0] == '=') {                    // the group so far is complete
            int32_t holder = -1;
            for (int k = 0; k < ng; k++) if (ents[group[k]].has_data) { holder = group[k]; break; }
            for (int k = 0; holder >= 0 && k < ng; k++)
                if (group[k] != holder && !ents[group[k]].has_data) { ents[group[k]].alias = holder; hard++; }
            ng = 0;
            if (!line) break;
        }
        if ((line[0] == '=' || line[0] == '+') && ng < 4096) {
            int32_t i = find(line + 1);
            if (i < 0) i = add_with_parents(line + 1, 'F');
            group[ng++] = i;
        }
    }
    free(lt);

    // 4. the index: inodes (hard links share one), entries per directory, names
    int32_t nino = 0;
    for (int32_t i = 0; i < nents; i++) if (ents[i].alias < 0) ents[i].ino = nino++;
    for (int32_t i = 0; i < nents; i++) if (ents[i].alias >= 0) ents[i].ino = ents[ents[i].alias].ino;
    inodes = calloc((size_t)nino, sizeof *inodes);
    name_add("");
    for (int32_t i = 0; i < nents; i++) {
        if (ents[i].alias >= 0) continue;
        sysidx_inode *x = &inodes[ents[i].ino];
        x->data = ents[i].data; x->size = ents[i].typ == 'F' ? ents[i].size : 0;
        x->mtime_ns = ents[i].mtime; x->mode = ents[i].mode; x->uid = ents[i].uid; x->gid = ents[i].gid;
        if (ents[i].typ == 'L') { x->link = name_add(ents[i].link ? ents[i].link : ""); x->size = strlen(ents[i].link ? ents[i].link : ""); }
    }
    dtmp *dt = malloc(sizeof *dt * (size_t)nents);
    int32_t nd = 0;
    for (int32_t i = 1; i < nents; i++) {
        char *sl = strrchr(ents[i].path, '/');
        int32_t parent = 0;
        if (sl) { *sl = 0; parent = find(ents[i].path); *sl = '/'; }
        if (parent < 0) continue;
        dt[nd++] = (dtmp){ ents[parent].ino, name_add(sl ? sl + 1 : ents[i].path), ents[i].ino };
        inodes[ents[i].ino].nlink++;
    }
    qsort(dt, (size_t)nd, sizeof *dt, dt_cmp);
    dents = malloc(sizeof *dents * (size_t)(nd ? nd : 1));
    for (int32_t k = 0; k < nd; k++) {
        dents[k] = (sysidx_dent){ dt[k].name, (uint32_t)dt[k].ino };
        sysidx_inode *p = &inodes[dt[k].parent];
        if (!p->count) p->first = (uint32_t)k;
        p->count++;
    }
    for (int32_t i = 0; i < nino; i++) if ((inodes[i].mode & 0170000) == 040000) inodes[i].nlink = 2 + inodes[i].count;
    free(dt);
    // the firmlinks: the data volume's paths (firmlinks_payload: an Apple Archive, uncompressed)
    size_t fl;
    char *fb = slurp(mp[3], &fl);
    pstream f = { NULL, 0, 0, NULL, NULL, (uint8_t *)fb, fl, 0, 0, 0, NULL };
    uint32_t nfirm = 0, firm_off = 0;
    while (fb && !(r = aa_next(&f, &e))) {
        for (int b = 0; b < e.nblob; b++) if (ps_take(&f, NULL, e.blob[b])) break;
        if (!e.pat[0]) continue;
        uint32_t o = name_add(e.pat);
        if (!nfirm++) firm_off = o;
    }
    sysidx_header ih = { SYSIDX_MAGIC, (uint32_t)nino, (uint32_t)nd, 0, 0, 0, 0, aar_size, nfirm, firm_off };
    ih.inodes_off = sizeof ih;
    ih.dents_off = ih.inodes_off + sizeof(sysidx_inode) * (uint64_t)nino;
    ih.names_off = ih.dents_off + sizeof(sysidx_dent) * (uint64_t)nd;
    ih.names_size = nnames;
    HANDLE io = CreateFileW(idxpart, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put;
    if (io == INVALID_HANDLE_VALUE || !WriteFile(io, &ih, sizeof ih, &put, NULL) ||
        !WriteFile(io, inodes, (DWORD)(sizeof(sysidx_inode) * (size_t)nino), &put, NULL) ||
        !WriteFile(io, dents, (DWORD)(sizeof(sysidx_dent) * (size_t)nd), &put, NULL) ||
        !WriteFile(io, names, (DWORD)nnames, &put, NULL)) FAIL("cannot write the index\n");
    CloseHandle(io);
    links = 0;
    for (int32_t i = 0; i < nents; i++) if (ents[i].typ == 'L' && ents[i].alias < 0) links++;
    SAY("  index: %d inodes, %d entries (%d hard links, %d symlinks), %u firmlinks, %.0f MB of names\n",
        nino, nd, hard, links, nfirm, (double)nnames / 1048576);

    // 5. the data volume: its template, as real files, and the firmlinked folders
    aar_r = CreateFileW(aarpart, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    int32_t tpl = lookup_path("System/Library/Templates/Data");
    int copied = 0;
    if (tpl >= 0) materialize((uint32_t)tpl, "", root, &copied);
    for (uint32_t k = 0, o = firm_off; k < nfirm; k++, o += (uint32_t)strlen(names + o) + 1) {
        WCHAR *w = wpath(root, names + o);
        make_parents(w); CreateDirectoryW(w, NULL); free(w);
    }
    // root's per-user folders (its fixed UUID gives the name; every booted Mac has them). Without
    // them, opendirectoryd's start-up asks dirhelper to make them, and dirhelper asks opendirectoryd
    // who root is: neither answers.
    // The same for _windowserver (uid 88): WindowServer exits when dirhelper is slow to make it.
    for (const char **u = (const char *[]){ "zyxvpxvq6csfxvn_n0000000000000", "zyxvpxvq6csfxvn_n00000b000002r", NULL }; *u; u++)
        for (const char **d = (const char *[]){ "0", "C", "T", NULL }; *d; d++) {
            char rel[96];
            snprintf(rel, sizeof rel, "private/var/folders/zz/%s/%s/", *u, *d);
            WCHAR *w = wpath(root, rel);
            make_parents(w); free(w);
            if (strstr(*u, "b000002r")) {          // _windowserver's: its per-daemon subfolders (WindowServer sets a suffix)
                snprintf(rel, sizeof rel, "private/var/folders/zz/%s/%s/WindowServer/", *u, *d);
                w = wpath(root, rel);
                make_parents(w); free(w);
            }
        }
    CloseHandle(aar_r);
    if (links_make(root)) fprintf(stderr, "xnuwin-setup: some of the data volume's symlinks could not be made\n");
    if (!MoveFileExW(aarpart, aar, MOVEFILE_REPLACE_EXISTING) || !MoveFileExW(idxpart, idx, MOVEFILE_REPLACE_EXISTING))
        FAIL("cannot put the archive and index in place\n");
    SAY("  data volume: %d files from System/Library/Templates/Data\n", copied);
    SAY("system volume done in %lu s: %ls\n", (GetTickCount() - t0) / 1000, sysdir);
    return 0;
}
