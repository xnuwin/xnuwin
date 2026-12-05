// The macOS system volume as xnuwin keeps it: the installer's payload, decoded
// once into one Apple Archive (<root>\.system\system.aar), and this index of it
// (<root>\.system\system.idx). xnuwin-setup writes both; xnuwin-server mounts
// them read-only on / (server/sysvol.c). File data is served straight out of
// the archive, at the offsets recorded here.
//
// index: header, inodes, directory entries, names (NUL-terminated strings)
//   inode 0 is the volume's root directory. A directory's entries are
//   dents[first .. first + count), sorted by name, ignoring ASCII case (the
//   volume, like macOS's, is case-insensitive). Hard links: several entries,
//   one inode. A symlink's target is a name.
#pragma once
#include <stdint.h>

#define SYSIDX_MAGIC "XNWSYS01"

typedef struct {
    char magic[8];
    uint32_t ninodes, ndents;
    uint64_t inodes_off, dents_off, names_off, names_size;
    uint64_t aar_size;                 // the archive this index is for
    uint32_t nfirm, firm_off;          // firmlinks: names (paths), consecutive from firm_off
} sysidx_header;

typedef struct {
    uint64_t data, size;               // a file's bytes: system.aar[data .. data + size)
    uint64_t mtime_ns;
    uint32_t mode, uid, gid, nlink;    // mode with the S_IFMT type bits
    uint32_t link;                     // a symlink's target (a name offset), else 0
    uint32_t first, count;             // a directory's entries
    uint32_t pad;
} sysidx_inode;

typedef struct { uint32_t name, inode; } sysidx_dent;

// ASCII-case-insensitive byte order: what the entries are sorted by, and how they are looked up
static inline int sysidx_cmp(const char *a, const char *b) {
    for (;; a++, b++) {
        unsigned ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb || !ca) return (int)ca - (int)cb;
    }
}
