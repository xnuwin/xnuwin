// A read-only APFS reader: what XNU's apfs.kext is to a mounted volume, for
// the parts xnuwin needs (lookup, directories, file data, extended
// attributes). Follows Apple's "Apple File System Reference". Transparent
// compression (decmpfs) is not handled here; the caller decodes it.
#pragma once
#include <stdint.h>
#include <stddef.h>

typedef struct apfs apfs;

typedef struct {
    uint64_t id;                       // inode number (2: the root directory)
    uint64_t parent;
    uint64_t private_id;               // the data stream's id (file extents)
    uint64_t size;                     // data stream size (0 for compressed files: see decmpfs)
    uint64_t create_ns, mod_ns, change_ns, access_ns;   // ns since 1970
    uint64_t internal_flags;
    uint32_t bsd_flags;                // UF_COMPRESSED 0x20: data is in com.apple.decmpfs / com.apple.ResourceFork
    uint32_t uid, gid;
    uint32_t nlink;                    // for directories: the number of children
    uint16_t mode;
} apfs_inode;

#define APFS_ROOT_INO 2
#define APFS_UF_COMPRESSED 0x20

// Opens the container in an image file and its first volume (or the one named).
apfs *apfs_open(const char *image_path, const char *volume, char *err, size_t errlen);
void apfs_close(apfs *a);
const char *apfs_volume_name(apfs *a);

int apfs_inode_get(apfs *a, uint64_t id, apfs_inode *out);                  // 0, or -1
// One path component in a directory: 0 and *id, or -1 (not there)
int apfs_dir_lookup(apfs *a, uint64_t dir, const char *name, uint64_t *id);
// A '/'-separated path from the root (no symlinks followed): 0, or -1
int apfs_path(apfs *a, const char *path, apfs_inode *out);
// Each entry of a directory; cb returns nonzero to stop
int apfs_readdir(apfs *a, uint64_t dir, int (*cb)(void *ctx, const char *name, uint64_t id, int dtype), void *ctx);
// Bytes of a data stream (a file's private_id, or an xattr's stream): read, or -1
int64_t apfs_stream_read(apfs *a, uint64_t stream_id, uint64_t size, uint64_t off, void *buf, uint64_t len);
// An extended attribute's value (embedded or in a stream): malloc'd in *data, or -1
int apfs_xattr(apfs *a, uint64_t id, const char *name, uint8_t **data, uint64_t *len);
