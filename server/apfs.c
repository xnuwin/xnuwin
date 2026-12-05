// A read-only APFS reader (see apfs.h), after Apple's "Apple File System
// Reference". Layout used here, bottom up:
//   container: block 0 holds a copy of the superblock (NXSB); the newest one
//     is in the checkpoint descriptor area. Its object map (omap) turns
//     virtual object ids into block addresses.
//   volume: nx_fs_oid[] (virtual) -> the volume superblock (APSB), with its own
//     omap and the file-system B-tree (records keyed by object id and type:
//     inodes, directory entries, extended attributes, file extents). Sealed
//     volumes (the OS cryptex) keep file extents in a separate tree.
//   B-tree nodes: a table of contents, keys from its end, values from the
//     node's end (the root also ends in a 40-byte btree_info). Sealed volumes
//     (the OS cryptex) have "hashed" file-system tree nodes with a zeroed object
//     header: a child pointer is a 32-byte hash and a virtual id relative to the
//     root tree's oid (as 7-Zip reads them; Apple's reference doesn't say).
// Checksums are not verified: the image is a local file we just built.
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "apfs.h"

#define OBJ_PHYSICAL 0x40000000u
#define BTNODE_ROOT 1
#define BTNODE_LEAF 2
#define BTNODE_FIXED 4
#define T_INODE 3
#define T_XATTR 4
#define T_FILE_EXTENT 8
#define T_DIR_REC 9
#define INCOMPAT_CASE_INSENSITIVE 1
#define INCOMPAT_NORM_INSENSITIVE 8
#define INCOMPAT_SEALED 0x20

static uint16_t u16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t u32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t u64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

#define CACHE 2048
struct apfs {
    HANDLE f;
    uint32_t bs;                       // block size
    uint64_t nblocks;
    uint64_t nx_omap_tree;             // physical root of the container omap's tree
    uint64_t vol_omap_tree;            // ... and the volume's
    uint64_t root_tree;                // physical block of the file-system tree's root
    int root_virtual;                  // its child pointers are virtual (resolved through the volume omap)
    uint64_t root_oid;                 // hashed (sealed) trees store child ids relative to the root tree's oid
    uint64_t fext_tree;                // sealed volumes: physical root of the file-extent tree, else 0
    uint64_t incompat;
    uint64_t sb_xid, sb_blk, vol_xid, desc_base;   // which checkpoint was used (debugging)
    uint32_t desc_blocks, dbg_root_type, dbg_fext_type;
    char volname[256];
    SRWLOCK lock;                      // the block cache
    struct { uint64_t blk; uint8_t *data; } cache[CACHE];
};

static const uint8_t *block(apfs *a, uint64_t blk) {
    uint32_t slot = (uint32_t)(blk * 2654435761u) % CACHE;
    AcquireSRWLockExclusive(&a->lock);
    if (a->cache[slot].data && a->cache[slot].blk == blk) { const uint8_t *d = a->cache[slot].data; ReleaseSRWLockExclusive(&a->lock); return d; }
    ReleaseSRWLockExclusive(&a->lock);
    if (blk >= a->nblocks && a->nblocks) return NULL;
    uint8_t *d = malloc(a->bs);
    OVERLAPPED o = { 0 };
    uint64_t at = blk * a->bs;
    o.Offset = (DWORD)at; o.OffsetHigh = (DWORD)(at >> 32);
    DWORD got = 0;
    if (!d || !ReadFile(a->f, d, a->bs, &got, &o) || got != a->bs) { free(d); return NULL; }
    AcquireSRWLockExclusive(&a->lock);
    // the old block stays allocated (a caller may still read it): blocks are small and few
    a->cache[slot].blk = blk; a->cache[slot].data = d;
    ReleaseSRWLockExclusive(&a->lock);
    return d;
}

// ---- B-trees ---------------------------------------------------------------------------
typedef struct { const uint8_t *k; uint32_t kl; const uint8_t *v; uint32_t vl; } entry;

// entry i of a node; fixed-size trees pass their key and value sizes
static int node_entry(apfs *a, const uint8_t *n, uint32_t i, uint32_t fk, uint32_t fv, entry *e) {
    uint16_t flags = u16(n + 32);
    uint32_t nkeys = u32(n + 36);
    if (i >= nkeys) return -1;
    const uint8_t *data = n + 56, *toc = data + u16(n + 40);
    const uint8_t *keys = toc + u16(n + 42), *vend = n + a->bs - ((flags & BTNODE_ROOT) ? 40 : 0);
    int leaf = (flags & BTNODE_LEAF) != 0;
    if (flags & BTNODE_FIXED) {
        e->k = keys + u16(toc + 4 * i); e->kl = fk;
        e->v = vend - u16(toc + 4 * i + 2); e->vl = leaf ? fv : 8;
    } else {
        e->k = keys + u16(toc + 8 * i); e->kl = u16(toc + 8 * i + 2);
        e->v = vend - u16(toc + 8 * i + 4); e->vl = u16(toc + 8 * i + 6);
    }
    return 0;
}

// container or volume omap: virtual oid -> block (newest version)
static uint64_t omap_lookup(apfs *a, uint64_t tree, uint64_t oid) {
    uint64_t blk = tree;
    for (int depth = 0; depth < 16; depth++) {
        const uint8_t *n = block(a, blk);
        if (!n) return 0;
        uint32_t nkeys = u32(n + 36);
        int leaf = (u16(n + 32) & BTNODE_LEAF) != 0;
        int best = -1;
        for (uint32_t i = 0; i < nkeys; i++) {     // keys: (oid, xid) ascending
            entry e;
            node_entry(a, n, i, 16, 16, &e);
            uint64_t ko = u64(e.k);
            if (ko < oid || (ko == oid)) best = (int)i;   // last key <= (oid, newest)
            if (ko > oid) break;
        }
        if (best < 0) return 0;
        entry e;
        node_entry(a, n, (uint32_t)best, 16, 16, &e);
        if (leaf) return u64(e.k) == oid ? u64(e.v + 8) : 0;    // omap_val: flags, size, paddr
        blk = u64(e.v);                                          // child: physical
    }
    return 0;
}

// Visit every leaf record for which cmp(key) == 0 (cmp: <0 below, >0 above the range).
// virt: child pointers are virtual (resolved through the volume omap).
typedef int (*cmpfn)(const entry *e, const void *target);
typedef int (*visitfn)(void *ctx, const entry *e);
static int bt_visit(apfs *a, uint64_t blk, int virt, uint32_t fk, uint32_t fv, cmpfn cmp, const void *target, visitfn cb, void *ctx, int depth) {
    const uint8_t *n = block(a, blk);
    if (!n || depth > 16) return 0;
    uint32_t nkeys = u32(n + 36);
    int leaf = (u16(n + 32) & BTNODE_LEAF) != 0;
    for (uint32_t i = 0; i < nkeys; i++) {
        entry e;
        node_entry(a, n, i, fk, fv, &e);
        int c = cmp(&e, target);
        if (leaf) {
            if (c == 0 && cb(ctx, &e)) return 1;
            if (c > 0) return 0;
            continue;
        }
        if (c > 0) return 0;                       // this child and the rest start above the range
        if (i + 1 < nkeys) {                       // the range must reach into this child
            entry nx;
            node_entry(a, n, i + 1, fk, fv, &nx);
            if (cmp(&nx, target) < 0) continue;    // the next child still starts below: skip this one
        }
        uint64_t child = u64(e.v);
        // a hashed node's child id is relative to the root tree's oid (sealed volumes;
        // not in Apple's published reference: 7-Zip's ApfsHandler.cpp does the same)
        if (virt && (u16(n + 32) & 0x8)) child += a->root_oid;
        if (virt) child = omap_lookup(a, a->vol_omap_tree, child);
        if (child && bt_visit(a, child, virt, fk, fv, cmp, target, cb, ctx, depth + 1)) return 1;
    }
    return 0;
}

// file-system tree keys: obj_id_and_type (type in the top 4 bits), compared as (id, type)
typedef struct { uint64_t id; uint32_t type; } fskey;
static int cmp_fs(const entry *e, const void *t) {
    const fskey *k = t;
    uint64_t h = u64(e->k), id = h & 0x0FFFFFFFFFFFFFFFull;
    uint32_t type = (uint32_t)(h >> 60);
    if (id != k->id) return id < k->id ? -1 : 1;
    if (type != k->type) return type < k->type ? -1 : 1;
    return 0;
}
static int fs_visit(apfs *a, uint64_t id, uint32_t type, visitfn cb, void *ctx) {
    fskey k = { id, type };
    return bt_visit(a, a->root_tree, a->root_virtual, 0, 0, cmp_fs, &k, cb, ctx, 0);
}

// ---- opening --------------------------------------------------------------------------
apfs *apfs_open(const char *image_path, const char *volume, char *err, size_t errlen) {
    apfs *a = calloc(1, sizeof *a);
    InitializeSRWLock(&a->lock);
    char lp[2048];                                 // a full path past MAX_PATH needs the \\?\ form
    if (image_path[0] && image_path[1] == ':' && image_path[2] == '\\' && strlen(image_path) < sizeof lp - 4)
        snprintf(lp, sizeof lp, "\\\\?\\%s", image_path), image_path = lp;
    a->f = CreateFileA(image_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (a->f == INVALID_HANDLE_VALUE) { snprintf(err, errlen, "cannot open %s", image_path); free(a); return NULL; }
    uint8_t first[4096];
    DWORD got = 0;
    if (!ReadFile(a->f, first, sizeof first, &got, NULL) || got < 4096 || memcmp(first + 32, "NXSB", 4)) {
        snprintf(err, errlen, "not an APFS container (no NXSB)"); goto fail;
    }
    a->bs = u32(first + 36);
    a->nblocks = u64(first + 40);
    if (a->bs < 4096 || a->bs > 65536) { snprintf(err, errlen, "unexpected block size %u", a->bs); goto fail; }
    // the newest superblock in the checkpoint descriptor area (contiguous unless the top bit is set)
    const uint8_t *sb = block(a, 0);
    uint32_t desc_blocks = u32(first + 104);
    uint64_t desc_base = u64(first + 112), best_xid = u64(first + 16);
    if (!(desc_blocks & 0x80000000u))
        for (uint32_t i = 0; i < desc_blocks; i++) {
            const uint8_t *b = block(a, desc_base + i);
            if (b && (u32(b + 24) & 0xFFFF) == 1 && !memcmp(b + 32, "NXSB", 4) && u64(b + 16) >= best_xid) {
                best_xid = u64(b + 16); sb = b; a->sb_blk = desc_base + i;
            }
        }
    a->sb_xid = best_xid; a->desc_base = desc_base; a->desc_blocks = desc_blocks;
    const uint8_t *om = block(a, u64(sb + 160));            // nx_omap_oid (physical)
    if (!om) { snprintf(err, errlen, "no container object map"); goto fail; }
    a->nx_omap_tree = u64(om + 48);
    uint32_t maxfs = u32(sb + 180);
    for (uint32_t i = 0; i < maxfs && i < 100; i++) {
        uint64_t voi = u64(sb + 184 + 8 * i);
        if (!voi) continue;
        const uint8_t *v = block(a, omap_lookup(a, a->nx_omap_tree, voi));
        if (!v || memcmp(v + 32, "APSB", 4)) continue;
        if (volume && *volume && strcmp((const char *)v + 704, volume)) continue;
        snprintf(a->volname, sizeof a->volname, "%s", (const char *)v + 704);
        a->incompat = u64(v + 56);
        a->vol_xid = u64(v + 16);
        const uint8_t *vom = block(a, u64(v + 128));        // apfs_omap_oid (physical)
        if (!vom) continue;
        a->vol_omap_tree = u64(vom + 48);
        uint32_t root_type = u32(v + 116);
        a->dbg_root_type = root_type; a->dbg_fext_type = u32(v + 1040);
        uint64_t root = u64(v + 136);
        a->root_virtual = !(root_type & OBJ_PHYSICAL);
        a->root_oid = root;
        a->root_tree = a->root_virtual ? omap_lookup(a, a->vol_omap_tree, root) : root;
        if (a->incompat & INCOMPAT_SEALED) {
            uint64_t fx = u64(v + 1032);
            uint32_t ft = u32(v + 1040);
            a->fext_tree = (ft & OBJ_PHYSICAL) ? fx : omap_lookup(a, a->vol_omap_tree, fx);
        }
        if (!a->root_tree) { snprintf(err, errlen, "volume %s: no file-system tree", a->volname); goto fail; }
        return a;
    }
    snprintf(err, errlen, volume && *volume ? "no volume named %s" : "no volume%s", volume ? volume : "");
fail:
    CloseHandle(a->f);
    free(a);
    return NULL;
}

// diagnostics (apfs-tool info): which checkpoint and trees are in use
void apfs_debug(apfs *a) {
    printf("container superblock: block %llu xid %llu (checkpoint area %llu +%u); volume xid %llu\n",
           (unsigned long long)a->sb_blk, (unsigned long long)a->sb_xid, (unsigned long long)a->desc_base, a->desc_blocks,
           (unsigned long long)a->vol_xid);
    const uint8_t *n = block(a, a->root_tree);
    printf("file-system tree: oid %llu at block %llu (%s), tree type 0x%x; extent tree %llu (type 0x%x); incompat 0x%llx%s; block size %u\n",
           (unsigned long long)a->root_oid, (unsigned long long)a->root_tree, a->root_virtual ? "virtual" : "physical",
           a->dbg_root_type, (unsigned long long)a->fext_tree, a->dbg_fext_type, (unsigned long long)a->incompat,
           (a->incompat & INCOMPAT_SEALED) ? " (sealed)" : "", a->bs);
    if (n) printf("  root node: flags 0x%x level %u, %u keys\n", u16(n + 32), u16(n + 34), u32(n + 36));
}
void apfs_close(apfs *a) {
    if (!a) return;
    CloseHandle(a->f);
    for (int i = 0; i < CACHE; i++) free(a->cache[i].data);
    free(a);
}
const char *apfs_volume_name(apfs *a) { return a->volname; }

// ---- inodes -----------------------------------------------------------------------------
typedef struct { apfs_inode *out; int found; } inode_ctx;
static int inode_cb(void *ctx, const entry *e) {
    inode_ctx *c = ctx;
    const uint8_t *v = e->v;
    if (e->vl < 92) return 1;
    apfs_inode *o = c->out;
    o->parent = u64(v); o->private_id = u64(v + 8);
    o->create_ns = u64(v + 16); o->mod_ns = u64(v + 24); o->change_ns = u64(v + 32); o->access_ns = u64(v + 40);
    o->internal_flags = u64(v + 48);
    o->nlink = u32(v + 56);
    o->bsd_flags = u32(v + 68); o->uid = u32(v + 72); o->gid = u32(v + 76); o->mode = u16(v + 80);
    o->size = 0;
    if (e->vl > 92 + 4) {                          // xfields: the data stream's size
        const uint8_t *xf = v + 92;
        uint16_t num = u16(xf);
        const uint8_t *hdr = xf + 4, *data = hdr + 4 * num;
        for (uint16_t i = 0; i < num && data < v + e->vl; i++) {
            uint8_t type = hdr[4 * i];
            uint16_t size = u16(hdr + 4 * i + 2);
            if (type == 8 && size >= 8) o->size = u64(data);            // INO_EXT_TYPE_DSTREAM
            data += (size + 7) & ~7u;
        }
    }
    c->found = 1;
    return 1;
}
int apfs_inode_get(apfs *a, uint64_t id, apfs_inode *out) {
    memset(out, 0, sizeof *out);
    inode_ctx c = { out, 0 };
    fs_visit(a, id, T_INODE, inode_cb, &c);
    out->id = id;
    return c.found ? 0 : -1;
}

// ---- directories ------------------------------------------------------------------------
typedef struct { apfs *a; int (*cb)(void *, const char *, uint64_t, int); void *ctx; } dir_ctx;
static int drec_cb(void *ctx, const entry *e) {
    dir_ctx *c = ctx;
    const char *name;
    if (c->a->incompat & (INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORM_INSENSITIVE)) name = (const char *)e->k + 12;   // hashed key
    else name = (const char *)e->k + 10;                                                                            // u16 length
    return c->cb(c->ctx, name, u64(e->v), (int)(u16(e->v + 16) & 0xF));
}
int apfs_readdir(apfs *a, uint64_t dir, int (*cb)(void *, const char *, uint64_t, int), void *ctx) {
    dir_ctx c = { a, cb, ctx };
    fs_visit(a, dir, T_DIR_REC, drec_cb, &c);
    return 0;
}

typedef struct { const char *name; uint64_t id; int found, ci; } find_ctx;
static int find_cb(void *ctx, const char *name, uint64_t id, int dtype) {
    (void)dtype;
    find_ctx *f = ctx;
    if (f->ci ? !_stricmp(name, f->name) : !strcmp(name, f->name)) { f->id = id; f->found = 1; return 1; }
    return 0;
}
int apfs_dir_lookup(apfs *a, uint64_t dir, const char *name, uint64_t *id) {
    find_ctx f = { name, 0, 0, (a->incompat & INCOMPAT_CASE_INSENSITIVE) != 0 };
    apfs_readdir(a, dir, find_cb, &f);
    if (f.found) *id = f.id;
    return f.found ? 0 : -1;
}

int apfs_path(apfs *a, const char *path, apfs_inode *out) {
    uint64_t id = APFS_ROOT_INO;
    char part[256];
    while (*path) {
        while (*path == '/') path++;
        if (!*path) break;
        size_t n = strcspn(path, "/");
        if (n >= sizeof part) return -1;
        memcpy(part, path, n); part[n] = 0;
        path += n;
        if (!strcmp(part, ".")) continue;
        if (!strcmp(part, "..")) { apfs_inode d; if (apfs_inode_get(a, id, &d)) return -1; if (id != APFS_ROOT_INO) id = d.parent; continue; }
        if (apfs_dir_lookup(a, id, part, &id)) return -1;
    }
    return apfs_inode_get(a, id, out);
}

// ---- data -------------------------------------------------------------------------------
typedef struct { uint64_t off, len; uint8_t *buf; uint64_t done_max; } read_ctx;
static int fill_extent(apfs *a, read_ctx *r, uint64_t logical, uint64_t len, uint64_t phys) {
    uint64_t lo = logical > r->off ? logical : r->off, hi = logical + len < r->off + r->len ? logical + len : r->off + r->len;
    for (uint64_t p = lo; p < hi;) {               // block by block (cached reads)
        uint64_t bi = (p - logical) / a->bs, bo = (p - logical) % a->bs;
        uint64_t n = a->bs - bo < hi - p ? a->bs - bo : hi - p;
        if (phys) {
            const uint8_t *b = block(a, phys + bi);
            if (!b) return -1;
            memcpy(r->buf + (p - r->off), b + bo, n);
        }                                          // phys 0: a hole (the buffer is zeroed)
        p += n;
    }
    if (hi > r->done_max) r->done_max = hi;
    return 0;
}
typedef struct { apfs *a; read_ctx *r; uint64_t id; } ext_ctx;
static int fsext_cb(void *ctx, const entry *e) {           // j_file_extent: key + logical_addr; val: len|flags, phys
    ext_ctx *c = ctx;
    uint64_t logical = u64(e->k + 8), len = u64(e->v) & 0x00FFFFFFFFFFFFFFull, phys = u64(e->v + 8);
    if (logical >= c->r->off + c->r->len) return 1;
    if (logical + len > c->r->off) fill_extent(c->a, c->r, logical, len, phys);
    return 0;
}
typedef struct { uint64_t id; } fxkey;
static int cmp_fext(const entry *e, const void *t) {        // fext_tree_key: private_id, logical_addr
    uint64_t id = u64(e->k), want = ((const fxkey *)t)->id;
    return id == want ? 0 : id < want ? -1 : 1;
}
int64_t apfs_stream_read(apfs *a, uint64_t stream_id, uint64_t size, uint64_t off, void *buf, uint64_t len) {
    if (off >= size) return 0;
    if (len > size - off) len = size - off;
    memset(buf, 0, (size_t)len);
    read_ctx r = { off, len, buf, off };
    ext_ctx c = { a, &r, stream_id };
    if (a->fext_tree) { fxkey k = { stream_id }; bt_visit(a, a->fext_tree, 0, 16, 16, cmp_fext, &k, fsext_cb, &c, 0); }
    else fs_visit(a, stream_id, T_FILE_EXTENT, fsext_cb, &c);
    return (int64_t)len;
}

typedef struct { apfs *a; const char *name; uint8_t **data; uint64_t *len; int found; } xattr_ctx;
static int xattr_cb(void *ctx, const entry *e) {            // key: hdr, u16 name_len, name; val: u16 flags, u16 len, data
    xattr_ctx *c = ctx;
    if (strcmp((const char *)e->k + 10, c->name)) return 0;
    uint16_t flags = u16(e->v), xl = u16(e->v + 2);
    const uint8_t *x = e->v + 4;
    if (flags & 2) {                                        // XATTR_DATA_EMBEDDED
        *c->data = malloc(xl ? xl : 1); memcpy(*c->data, x, xl); *c->len = xl;
    } else if (flags & 1) {                                 // XATTR_DATA_STREAM: obj id, j_dstream (size first)
        uint64_t id = u64(x), size = u64(x + 8);
        *c->data = malloc(size ? (size_t)size : 1);
        *c->len = size;
        if (apfs_stream_read(c->a, id, size, 0, *c->data, size) < 0) { free(*c->data); return 1; }
    } else return 1;
    c->found = 1;
    return 1;
}
int apfs_xattr(apfs *a, uint64_t id, const char *name, uint8_t **data, uint64_t *len) {
    xattr_ctx c = { a, name, data, len, 0 };
    fs_visit(a, id, T_XATTR, xattr_cb, &c);
    return c.found ? 0 : -1;
}
