// IOSurface (included by iokit.c): the IOSurfaceRoot service and its user client, as IOSurface.framework of macOS 15
// talks to it (the selectors, the limits and the creation reply were read from its code with tools/dev/disasm.ps1).
// A surface's memory is a pagefile section of xnuwin-server's, mapped into each task that creates or looks it up
// (MapViewOfFileNuma2), so every process sees the same pixels, as with the kext.
// One made around memory its task already has (IOSurfaceAddress: Core Image does so with pictures it is given, and got an empty
// one: every such picture was blank) is that memory in the task itself. Windows cannot share it afterwards, so other tasks have
// the section, brought up to date whenever one of them or the task locks it, and what they write goes back at their unlock.
//
// The creation reply (also lookups'): a 0x88-byte header and plane records of 0x98 bytes (the framework copies the
// header and at least one plane record into its client object, at +0x70):
//   +0x00 u64 the mapping's address in the task   +0x08 u64 the shared page (the seed at +0xc)
//   +0x10 u64 the surface's timestamps (in the shared page, at +0x800)
//   +0x18 u32 surface id      +0x20 u64 allocation size   +0x28 u64 width   +0x30 u64 height
//   +0x38 u64 bytes per row   +0x40 u64 offset of the pixels in the mapping   +0x48 u32 pixel format
//   +0x58 u32 plane count     +0x60 u16 bytes per element   +0x62 u8, +0x63 u8 element width, height
//   +0x64 u32 cache mode      +0x6c u8 subsampling   +0x80 u64 protection options
// A plane record (planar pixel buffers: video, HEIC pictures; read from the framework's ...OfPlane functions):
//   +0x00 u64 width, +0x08 u64 height   +0x18 u64 offset of its pixels from the mapping's start   +0x20 u64 bytes per row
//   +0x28 u64 size   +0x30 u16 bytes per element, +0x32 u8, +0x33 u8 element width, height   +0x34 u8 component count
//   +0x35 u8 address format   +0x38 +0x3c +0x40 +0x44 +0x48 u8[4] the components' bit depths, bit offsets, names, types, ranges
#define IOS_REPLY_SIZE 0xC68

#define IOS_PLANES 4
typedef struct iosplane {
    uint64_t width, height, offset, bpr, size, bpe, ew, eh;
    uint8_t ncomp, comp[5][4];         // the components' bit depths, bit offsets, names, types, ranges
} iosplane;
typedef struct iosuse {                // what one task holds of a surface
    task *t;
    int refs, use[2];                  // creations and lookups; whether it uses it, per category (0 the usual one)
} iosuse;
typedef struct iosurf {
    uint32_t id;
    int refs;                          // creations and lookups, less releases
    HANDLE sec, page;                  // the memory; the shared page: +0xc u32 the seed (it changes when the pixels were
    uint8_t *shared;                   //   written), +0x18 u32[2] how many tasks use it; and its view here
    iosuse *uses; int nuses, cuses;
    uint64_t alloc, width, height, bpr, bpe, ew, eh;
    uint32_t format, cache, subsampling;
    int nplanes; iosplane planes[IOS_PLANES];
    ioval *values;                     // IOSurfaceSetValue's
    port *port;                        // IOSurfaceCreateMachPort's
    task *wrapper; uint64_t wrap, wraplen; int shown;   // made around this task's memory at wrap; shown: another task has it too
    struct iosurf *next;
} iosurf;
static iosurf *ios_list;
static uint32_t ios_next_id = 0x10;

// ---- OSSerializeBinary (IOCFSerialize with kIOCFSerializeToBinary): what the framework sends properties in ----
enum { OSB_DICT = 0x01000000, OSB_ARRAY = 0x02000000, OSB_SET = 0x03000000, OSB_NUMBER = 0x04000000,
       OSB_SYMBOL = 0x08000000, OSB_STRING = 0x09000000, OSB_DATA = 0x0A000000, OSB_BOOL = 0x0B000000,
       OSB_OBJECT = 0x0C000000, OSB_TYPE = 0x7F000000, OSB_LEN = 0x00FFFFFF, OSB_END = 0x80000000u };
static ioval *ossb_parse(const uint8_t *p, uint32_t n) {
    if (n < 8 || *(const uint32_t *)p != 0xD3) return NULL;
    ioval *objs[512]; int nobjs = 0;
    ioval *stack[64]; int sp = 0;
    ioval *parent = NULL, *top = NULL;
    char key[256]; int havekey = 0;
    uint32_t o = 4;
    while (o + 4 <= n) {
        uint32_t k = *(const uint32_t *)(p + o); o += 4;
        uint32_t len = k & OSB_LEN, type = k & OSB_TYPE;
        int end = (k & OSB_END) != 0, collect = 0;
        ioval *v = NULL;
        const char *str = NULL; uint32_t slen = 0;
        switch (type) {
        case OSB_DICT: v = iv_new(IV_DICT); collect = len != 0; break;
        case OSB_ARRAY: case OSB_SET: v = iv_new(IV_ARRAY); collect = len != 0; break;
        case OSB_NUMBER:
            if (o + 8 > n) return top;
            v = iv_num(*(const uint64_t *)(p + o), (int)(len ? len : 64)); o += 8;
            break;
        case OSB_SYMBOL: case OSB_STRING: {
            if (o + len > n) return top;
            str = (const char *)p + o; slen = len;
            if (type == OSB_SYMBOL && slen && !str[slen - 1]) slen--;   // its NUL
            char tmp[1024]; uint32_t c = slen < sizeof tmp - 1 ? slen : (uint32_t)sizeof tmp - 1;
            memcpy(tmp, str, c); tmp[c] = 0;
            v = iv_str(tmp);
            o += (len + 3) & ~3u;
            break;
        }
        case OSB_DATA:
            if (o + len > n) return top;
            v = iv_data(p + o, len); o += (len + 3) & ~3u;
            break;
        case OSB_BOOL: v = iv_bool(len != 0); break;
        case OSB_OBJECT: if (len < (uint32_t)nobjs) v = iv_copy(objs[len]); break;
        default: return top;
        }
        if (!v) return top;
        // a reference takes no number of its own (OSUnserializeBinary: only new objects are listed). Counted, every later
        // reference meant the wrong object: a planar surface's second plane had its values under the wrong names.
        if (type != OSB_OBJECT && nobjs < 512) objs[nobjs++] = v;
        if (!top) top = v;
        if (parent && parent->t == IV_DICT) {
            if (!havekey) {                        // a key (symbol or string)
                snprintf(key, sizeof key, "%s", v->t == IV_STR && v->s ? v->s : "");
                havekey = 1;
            } else { iv_add(parent, key, v); havekey = 0; }              // the parent owns it (a collection fills later)
        } else if (parent) iv_add(parent, NULL, v);
        if (collect) {
            // a collection's own end flag: it is its parent's last element, so its end is the parent's too (as the
            // kernel, the parent isn't kept to come back to)
            if (!end) { if (sp == 64) return top; stack[sp++] = parent; }
            parent = v; havekey = 0;
            end = 0;
        }
        if (end) {
            parent = sp ? stack[--sp] : NULL; havekey = 0;
            if (!parent) break;                     // the outermost one ended
        }
    }
    return top;
}
// The properties a client sent: binary, or XML
static ioval *ios_props(const uint8_t *p, uint32_t n) {
    if (n >= 4 && *(const uint32_t *)p == 0xD3) return ossb_parse(p, n);
    return n ? xml_parse((const char *)p, n) : NULL;
}
static uint64_t ios_num(ioval *d, const char *k, uint64_t dflt) {
    ioval *v = d ? iv_get(d, k) : NULL;
    return v && (v->t == IV_NUM || v->t == IV_BOOL) ? v->n : dflt;
}

// ---- surfaces --------------------------------------------------------------------------------------------
static iosurf *ios_find(uint32_t id) { for (iosurf *s = ios_list; s; s = s->next) if (s->id == id) return s; return NULL; }

// What task t holds of s (made when it holds nothing yet)
static iosuse *ios_use(iosurf *s, task *t) {
    for (int i = 0; i < s->nuses; i++) if (s->uses[i].t == t) return &s->uses[i];
    for (int i = 0; i < s->nuses; i++) if (!s->uses[i].t) { s->uses[i] = (iosuse){ t, 0, { 0, 0 } }; return &s->uses[i]; }
    if (s->nuses == s->cuses) {
        iosuse *n = realloc(s->uses, sizeof *n * (size_t)(s->cuses + 4));
        if (!n) return NULL;
        s->uses = n; s->cuses += 4;
    }
    s->uses[s->nuses] = (iosuse){ t, 0, { 0, 0 } };
    return &s->uses[s->nuses++];
}
// IOSurface{Increment,Decrement}UseCount: the framework counts within a process and says when its count leaves 0 or is 0
// again. IOSurfaceIsInUse reads the sum: a pool of picture buffers (CVPixelBufferPool) hands one out again only when no
// process uses it. (Not counted, the video decoder wrote the next tiles of a HEIC picture over ones not read yet.)
static void ios_count(iosurf *s, task *t, uint32_t cat, int d) {
    if (cat > 1 || !s->shared) return;
    iosuse *u = ios_use(s, t);
    if (!u || (d < 0 && !u->use[cat])) return;
    u->use[cat] += d;
    InterlockedAdd((volatile LONG *)(s->shared + 0x18 + 4 * cat), d);
}

static uint64_t ios_made, ios_freed;   // bytes (statistics)
// The planes the client asked for (IOSurfacePlaneInfo: a dictionary each); returns the bytes they need
static uint64_t ios_planes(iosurf *s, ioval *props) {
    static const char *comps[5] = { "IOSurfacePlaneComponentBitDepths", "IOSurfacePlaneComponentBitOffsets", "IOSurfacePlaneComponentNames",
                                    "IOSurfacePlaneComponentTypes", "IOSurfacePlaneComponentRanges" };
    ioval *a = props ? iv_get(props, "IOSurfacePlaneInfo") : NULL;
    uint64_t end = 0;
    if (!a || a->t != IV_ARRAY) return 0;
    for (int i = 0; i < a->cnt && i < IOS_PLANES; i++) {
        ioval *d = a->v[i];
        iosplane *p = &s->planes[s->nplanes++];
        p->width = ios_num(d, "IOSurfacePlaneWidth", s->width);
        p->height = ios_num(d, "IOSurfacePlaneHeight", s->height);
        p->bpe = ios_num(d, "IOSurfacePlaneBytesPerElement", 1);
        p->ew = ios_num(d, "IOSurfacePlaneElementWidth", 1); if (!p->ew) p->ew = 1;
        p->eh = ios_num(d, "IOSurfacePlaneElementHeight", 1); if (!p->eh) p->eh = 1;
        uint64_t row = (p->width + p->ew - 1) / p->ew * p->bpe;
        p->bpr = ios_num(d, "IOSurfacePlaneBytesPerRow", (row + 63) & ~63ull);
        if (p->bpr < row) p->bpr = (row + 63) & ~63ull;
        uint64_t need = p->bpr * ((p->height + p->eh - 1) / p->eh);
        p->offset = ios_num(d, "IOSurfacePlaneOffset", (end + 63) & ~63ull);
        p->size = ios_num(d, "IOSurfacePlaneSize", need);
        if (p->size < need) p->size = need;
        if (p->offset + p->size > end) end = p->offset + p->size;
        for (int k = 0; k < 5; k++) {
            ioval *c = d && d->t == IV_DICT ? iv_get(d, comps[k]) : NULL;
            if (!c || c->t != IV_ARRAY) continue;
            if (c->cnt > p->ncomp) p->ncomp = (uint8_t)(c->cnt < 4 ? c->cnt : 4);
            for (int j = 0; j < c->cnt && j < 4; j++) p->comp[k][j] = (uint8_t)c->v[j]->n;
        }
    }
    return end;
}
// debugging: a property list's text on the log's line (numbers, and dictionaries inside)
static void ios_show(ioval *v, char *o, size_t n) {
    size_t l = strlen(o);
    if (!v || l + 40 > n) return;
    if (v->t == IV_NUM || v->t == IV_BOOL) snprintf(o + l, n - l, "%llu", (unsigned long long)v->n);
    else if (v->t == IV_STR) snprintf(o + l, n - l, "'%.60s'", v->s ? v->s : "");
    else if (v->t == IV_DICT || v->t == IV_ARRAY) {
        snprintf(o + l, n - l, "{");
        for (int i = 0; i < v->cnt; i++) {
            l = strlen(o); if (l + 90 > n) break;
            snprintf(o + l, n - l, "%s%.60s%s", i ? ", " : "", v->t == IV_DICT ? v->keys[i] : "", v->t == IV_DICT ? "=" : "");
            ios_show(v->v[i], o, n);
        }
        l = strlen(o); snprintf(o + l, n - l, "}");
    }
}
static iosurf *ios_create(ioval *props) {
    iosurf *s = calloc(1, sizeof *s);
    s->width = ios_num(props, "IOSurfaceWidth", 1);
    s->height = ios_num(props, "IOSurfaceHeight", 1);
    s->bpe = ios_num(props, "IOSurfaceBytesPerElement", 4);
    s->ew = ios_num(props, "IOSurfaceElementWidth", 1);
    s->eh = ios_num(props, "IOSurfaceElementHeight", 1);
    s->format = (uint32_t)ios_num(props, "IOSurfacePixelFormat", 0);
    s->cache = (uint32_t)ios_num(props, "IOSurfaceCacheMode", 0);
    if (!s->bpe) s->bpe = 4;
    if (!s->ew) s->ew = 1;
    if (!s->eh) s->eh = 1;
    uint64_t row = (s->width + s->ew - 1) / s->ew * s->bpe;
    s->bpr = ios_num(props, "IOSurfaceBytesPerRow", (row + 63) & ~63ull);
    if (s->bpr < row) s->bpr = (row + 63) & ~63ull;
    uint64_t need = s->bpr * ((s->height + s->eh - 1) / s->eh);
    s->alloc = ios_num(props, "IOSurfaceAllocSize", 0);
    if (s->alloc < need) s->alloc = need;
    s->subsampling = (uint32_t)ios_num(props, "IOSurfaceSubsampling", 0);
    uint64_t planes = ios_planes(s, props);
    if (s->alloc < planes) s->alloc = planes;
    static int shown;
    if (s->nplanes && shown < 3) { shown++; char t[4096] = ""; ios_show(props, t, sizeof t); LOG("iokit: a planar IOSurface: %s\n", t); }
    s->wrap = ios_num(props, "IOSurfaceAddress", 0); s->wraplen = s->alloc;
    s->alloc = (s->alloc + 0xFFFF) & ~0xFFFFull;    // whole 64 KB: views of it are
    if (!s->alloc) s->alloc = 0x10000;
    ios_made += s->alloc;                          // a line at every 256 MB made: made, and still not released
    if ((ios_made - s->alloc) >> 28 != ios_made >> 28)
        LOG("IOSurfaces: %llu MB made, %llu MB not released\n", (unsigned long long)(ios_made >> 20), (unsigned long long)((ios_made - ios_freed) >> 20));
    s->sec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, (DWORD)(s->alloc >> 32), (DWORD)s->alloc, NULL);
    s->page = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x10000, NULL);
    if (!s->sec || !s->page) {
        if (s->sec) CloseHandle(s->sec);
        if (s->page) CloseHandle(s->page);
        free(s); return NULL;
    }
    s->shared = MapViewOfFile(s->page, FILE_MAP_ALL_ACCESS, 0, 0, 0x10000);
    s->values = iv_new(IV_DICT);
    s->id = ios_next_id++;
    s->refs = 0;
    s->next = ios_list; ios_list = s;
    VLOG("iokit: IOSurface %u: %llux%llu, %llu bytes a row, %llu bytes an element, format %08x, %llu bytes\n", s->id,
         (unsigned long long)s->width, (unsigned long long)s->height, (unsigned long long)s->bpr, (unsigned long long)s->bpe,
         s->format, (unsigned long long)s->alloc);
    return s;
}

// A view of section sec in task t: its address there, or 0
static uint64_t ios_map(task *t, HANDLE sec, uint64_t size) {
    static PVOID (WINAPI *map2)(HANDLE, HANDLE, ULONG64, PVOID, SIZE_T, ULONG, ULONG, ULONG);
    if (!map2) map2 = (PVOID (WINAPI *)(HANDLE, HANDLE, ULONG64, PVOID, SIZE_T, ULONG, ULONG, ULONG))
        (void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "MapViewOfFileNuma2");
    if (!map2 || !t || !t->proc) return 0;
    PVOID v = map2(sec, t->proc, 0, NULL, (SIZE_T)size, 0, PAGE_READWRITE, 0xffffffffu);
    if (!v) VLOG("iokit: IOSurface: mapping into pid %lu failed (error %lu)\n", t->pid, GetLastError());
    return (uint64_t)(uintptr_t)v;
}

// A wrapped surface's pixels between its task's memory and the section (back: from the section into the task). Pages the task has
// not touched yet are not there in Windows: they are zero
static void ios_wrap_copy(iosurf *s, int back) {
    if (!s->wrap || !s->shown || !s->wrapper || !s->wrapper->proc) return;
    if (WaitForSingleObject(s->wrapper->proc, 0) == WAIT_OBJECT_0) return;     // it ended: its memory reads as nothing, not as zeros
    uint8_t *v = MapViewOfFile(s->sec, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!v) return;
    for (uint64_t at = 0, n; at < s->wraplen; at += n) {
        void *m = (void *)(uintptr_t)(s->wrap + at); SIZE_T did = 0;
        n = s->wraplen - at < 0x100000 ? s->wraplen - at : 0x100000;
        if (back ? WriteProcessMemory(s->wrapper->proc, m, v + at, (SIZE_T)n, &did) : ReadProcessMemory(s->wrapper->proc, m, v + at, (SIZE_T)n, &did)) continue;
        for (uint64_t k = 0, w; k < n; k += w) {              // page by page
            w = 0x1000 - ((s->wrap + at + k) & 0xFFF); if (w > n - k) w = n - k;
            if (back) WriteProcessMemory(s->wrapper->proc, (uint8_t *)m + k, v + at + k, (SIZE_T)w, &did);
            else if (!ReadProcessMemory(s->wrapper->proc, (uint8_t *)m + k, v + at + k, (SIZE_T)w, &did)) memset(v + at + k, 0, (size_t)w);
        }
    }
    UnmapViewOfFile(v);
}

// The creation/lookup reply for task t (mapping the surface there)
static int32_t ios_reply(task *t, iosurf *s, iocall *c) {
    if (c->maxiout < 0x120) return kIOReturnBadArgument;
    int own = s->wrap && s->wrapper == t;
    if (s->wrap && !own) { s->shown = 1; ios_wrap_copy(s, 0); }
    uint64_t base = own ? s->wrap : ios_map(t, s->sec, s->alloc), page = ios_map(t, s->page, 0x10000);
    if (!base || !page) return kIOReturnNoMemory;
    uint32_t n = c->maxiout < IOS_REPLY_SIZE ? c->maxiout : IOS_REPLY_SIZE;
    uint8_t *r = c->iout;
    memset(r, 0, n);
    memcpy(r + 0x00, &base, 8);
    memcpy(r + 0x08, &page, 8);
    // the surface's timestamps (IOSurfaceClient{Get,Set}IndexedTimestamp: u64s from +0, written up to +0x28), shared by
    // every task as the kext's are: in the shared page, clear of the seed. WindowServer's compositor reads them for a
    // CAMetalLayer's image queue (CAShmemImageQueueCopyImageInfo), and a NULL here crashed it.
    uint64_t stamps = page + 0x800;
    memcpy(r + 0x10, &stamps, 8);
    memcpy(r + 0x18, &s->id, 4);
    memcpy(r + 0x20, &s->alloc, 8);
    memcpy(r + 0x28, &s->width, 8);
    memcpy(r + 0x30, &s->height, 8);
    memcpy(r + 0x38, &s->bpr, 8);
    memcpy(r + 0x48, &s->format, 4);
    uint16_t bpe = (uint16_t)s->bpe; memcpy(r + 0x60, &bpe, 2);
    r[0x62] = (uint8_t)s->ew; r[0x63] = (uint8_t)s->eh;
    memcpy(r + 0x64, &s->cache, 4);
    r[0x6c] = (uint8_t)s->subsampling;
    uint32_t np = 0;
    for (; np < (uint32_t)s->nplanes && 0x88 + 0x98 * (np + 1) <= n; np++) {
        const iosplane *q = &s->planes[np]; uint8_t *o = r + 0x88 + 0x98 * np;
        memcpy(o + 0x00, &q->width, 8); memcpy(o + 0x08, &q->height, 8);
        memcpy(o + 0x18, &q->offset, 8); memcpy(o + 0x20, &q->bpr, 8); memcpy(o + 0x28, &q->size, 8);
        uint16_t b2 = (uint16_t)q->bpe; memcpy(o + 0x30, &b2, 2);
        o[0x32] = (uint8_t)q->ew; o[0x33] = (uint8_t)q->eh; o[0x34] = q->ncomp;
        for (int k = 0; k < 5; k++) memcpy(o + 0x38 + 4 * k, q->comp[k], 4);
    }
    memcpy(r + 0x58, &np, 4);
    c->niout = n;
    s->refs++;
    iosuse *u = ios_use(s, t);
    if (u) u->refs++;
    return 0;
}

static void ios_release(iosurf *s) {
    if (--s->refs > 0) return;
    // the memory stays mapped where it was (views are not tracked per task); the section goes with the last view
    for (iosurf **pp = &ios_list; *pp; pp = &(*pp)->next) if (*pp == s) { *pp = s->next; break; }
    VLOG("iokit: IOSurface %u released\n", s->id);
    ios_freed += s->alloc;
    CloseHandle(s->sec); CloseHandle(s->page);
    if (s->shared) UnmapViewOfFile(s->shared);
    free(s->uses);
    if (s->port) s->port->io = NULL;
    iv_free(s->values);
    free(s);
}

// A task ended: what it held of every surface goes (its uses; the surfaces only it had)
static void ios_task_gone(task *t) {
    for (iosurf *s = ios_list, *next; s; s = next) {
        next = s->next;
        if (s->wrapper == t) s->wrapper = NULL;               // its memory is gone: others keep the pixels of the last lock
        for (int i = 0; i < s->nuses; i++) {
            iosuse *u = &s->uses[i];
            if (u->t != t) continue;
            for (int k = 0; k < 2; k++) if (u->use[k] && s->shared) InterlockedAdd((volatile LONG *)(s->shared + 0x18 + 4 * k), -u->use[k]);
            int n = u->refs;
            u->t = NULL; u->refs = u->use[0] = u->use[1] = 0;
            if (n > 0) { s->refs -= n - 1; ios_release(s); }
            break;
        }
    }
}
// Nobody holds a send right to a surface's port any more: the port's hold on the surface goes
void ios_port_unused(port *p) {
    iosurf *s = p->io;
    if (!s) return;
    p->io = NULL; s->port = NULL;
    ios_release(s);
}

// IOSurfaceRootUserClient: the selectors IOSurface.framework calls (0 create, 4 lookup, 0xd limits, 9/0xa/0xb values,
// 0x22/0x23 Mach ports, ...); the rest are logged and succeed with zeroed outputs
static int32_t ios_method(ioconn *cn, iocall *c) {
    const uint64_t *in = c->sin;
    switch (c->sel) {
    case 0: {                                                           // create(parent id; properties) -> the reply
        ioval *props = ios_props(c->iin, c->niin);
        iosurf *s = ios_create(props);
        if (props) iv_free(props);
        if (!s) return kIOReturnNoMemory;
        if (s->wrap) s->wrapper = cn->owner;
        int32_t kr = ios_reply(cn->owner, s, c);
        if (kr) { s->refs = 1; ios_release(s); }
        return kr;
    }
    case 4: {                                                           // lookup(id) -> the reply
        iosurf *s = c->nsin ? ios_find((uint32_t)in[0]) : NULL;
        if (!s) return kIOReturnNotFound;
        return ios_reply(cn->owner, s, c);
    }
    case 0xD: {                                                         // the limits (0x28 bytes)
        uint8_t l[0x28] = { 0 };
        uint32_t offalign = 16, rowalign = 64 - 1;                      // offset alignment; bytes-per-row alignment - 1
        uint64_t maxrow = 0x40000, maxw = 16384, maxh = 16384;
        uint16_t version = 1;                                           // the framework requires 1
        memcpy(l + 0x00, &offalign, 4); memcpy(l + 0x04, &rowalign, 4);
        memcpy(l + 0x08, &maxrow, 8); memcpy(l + 0x10, &maxw, 8); memcpy(l + 0x18, &maxh, 8);
        memcpy(l + 0x22, &version, 2);
        c->niout = c->maxiout < sizeof l ? c->maxiout : (uint32_t)sizeof l;
        memcpy(c->iout, l, c->niout);
        return 0;
    }
    case 9: {                                                           // set value(id; serialized [value, key] or dict)
        iosurf *s = c->nsin ? ios_find((uint32_t)in[0]) : NULL;
        ioval *v = ios_props(c->iin, c->niin);
        if (s && v && v->t == IV_DICT) for (int i = 0; i < v->cnt; i++) iv_add(s->values, v->keys[i], iv_copy(v->v[i]));
        if (v) iv_free(v);
        return s ? 0 : kIOReturnNotFound;
    }
    case 0x22: {                                                        // lookup from a Mach port (its name in the caller)
        entry *e = c->nsin ? ent_get(cn->owner, (uint32_t)in[0]) : NULL;
        iosurf *s = e && e->p && e->p->ko == KO_IOSURFACE ? e->p->io : NULL;
        if (!s) return kIOReturnNotFound;
        return ios_reply(cn->owner, s, c);
    }
    case 0x23: {                                                        // create a Mach port for surface id -> its name
        iosurf *s = c->nsin ? ios_find((uint32_t)in[0]) : NULL;
        if (!s) return kIOReturnNotFound;
        if (!s->port) { s->port = port_new(KO_IOSURFACE); s->port->io = s; s->refs++; }   // the port holds it: sent on, then released here
        c->sout[0] = insert_right(cn->owner, (right){ s->port, PORT_SEND }); c->nsout = 1;
        return 0;
    }
    }
    // 0x2D, IOSurfaceClientSetDetachModeCode: for a GPU's memory. WindowServer sends it for each layer of each update it draws, 750 for a picture of a playing video
    if (c->sel == 0x2D && !c->maxsout && !c->maxiout) { c->noeffect = 1; return 0; }
    VLOG("iokit: IOSurfaceRootUserClient selector 0x%x (%u scalars, %u bytes in, %u scalars and %u bytes out wanted): zeros\n",
         c->sel, c->nsin, c->niin, c->maxsout, c->maxiout);
    c->nsout = c->maxsout < 16 ? c->maxsout : 16;
    memset(c->sout, 0, sizeof c->sout);
    c->niout = c->maxiout < sizeof c->iout ? c->maxiout : (uint32_t)sizeof c->iout;
    memset(c->iout, 0, c->niout);
    return 0;
}

// Its traps: 0 and 1 use count up and down (id, category); 2 lock, 3 unlock (id, options, &seed: the memory is always
// there, only the seed changes, when a lock for writing ends); 5 release(id); the rest succeed
static int ios_page_want; static uint64_t ios_page_out, ios_seed_out;    // OP_IOCONNECT_TRAP: the caller would like the shared page of the surface it locks, to do that itself
static int32_t ios_trap(ioconn *cn, uint32_t index, const uint64_t *a) {
    if (index <= 3 || index == 5) {
        iosurf *s = ios_find((uint32_t)a[0]);
        if (!s) return index == 5 ? 0 : kIOReturnNotFound;
        if (s->wrap && index <= 3 && index != 1) {               // brought up to date, or written back
            int own = s->wrapper == cn->owner;
            if (index == 3 && !own && !(a[1] & 1)) ios_wrap_copy(s, 1); else if (index != 3 ? !own : own && !(a[1] & 1)) ios_wrap_copy(s, 0);
        }
        if (index <= 1) ios_count(s, cn->owner, (uint32_t)a[1], index ? -1 : 1);
        else if (index == 5) {
            iosuse *u = ios_use(s, cn->owner);
            if (u && u->refs > 0) u->refs--;
            ios_release(s);
        } else if (s->shared) {
            volatile LONG *seed = (volatile LONG *)(s->shared + 0xc);
            uint32_t now = (uint32_t)(index == 3 && !(a[1] & 1) ? InterlockedIncrement(seed) : *seed);   // 1: kIOSurfaceLockReadOnly
            ios_seed_out = 1ull << 32 | now;                        // the loader stores it at a[2]
            HANDLE h = NULL;
            if (ios_page_want && !s->wrap && cn->owner->proc && DuplicateHandle(GetCurrentProcess(), s->page, cn->owner->proc, &h, 0, FALSE, DUPLICATE_SAME_ACCESS)) ios_page_out = (uint64_t)(uintptr_t)h;
        }
        return 0;
    }
    VLOG("iokit: IOSurfaceRootUserClient trap %u (0x%llx, 0x%llx, 0x%llx): accepted\n", index,
                                       (unsigned long long)a[0], (unsigned long long)a[1], (unsigned long long)a[2]);
    return 0;
}

static void ios_registry(void) {
    ionode *r = io_add(io_resources, "IOSurfaceRoot", "IOSurfaceRoot", NULL);
    iv_add(r->props, "IOClass", iv_str("IOSurfaceRoot"));
    iv_add(r->props, "IOProviderClass", iv_str("IOResources"));
    iv_add(r->props, "IOUserClientClass", iv_str("IOSurfaceRootUserClient"));
    iv_add(r->props, "CFBundleIdentifier", iv_str("com.apple.iokit.IOSurface"));
    iv_add(io_resources->props, "IOSurfaceRoot", iv_str("IOSurfaceRoot"));
}
