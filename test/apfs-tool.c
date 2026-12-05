// apfs-tool: try server/apfs.c on an image without the rest of xnuwin.
//   apfs-tool <image> info | ls <path> | stat <path> | xattrs-of <path> <name> | cat <path>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "../server/apfs.h"

static int ls_cb(void *ctx, const char *name, uint64_t id, int dtype) {
    apfs *a = ctx;
    apfs_inode n;
    if (apfs_inode_get(a, id, &n)) { printf("  ? %s (inode %llu missing)\n", name, (unsigned long long)id); return 0; }
    printf("  %06o %5u %12llu %s%s%s\n", n.mode, n.uid, (unsigned long long)n.size, name, dtype == 4 ? "/" : "",
           (n.bsd_flags & APFS_UF_COMPRESSED) ? "  (compressed)" : "");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: apfs-tool <image> info | ls <path> | stat <path> | xattr <path> <name> | cat <path>\n"); return 2; }
    char err[256];
    apfs *a = apfs_open(argv[1], NULL, err, sizeof err);
    if (!a) { fprintf(stderr, "apfs: %s\n", err); return 1; }
    const char *cmd = argv[2], *path = argc > 3 ? argv[3] : "/";
    if (!strcmp(cmd, "info")) { void apfs_debug(apfs *); printf("volume \"%s\"\n", apfs_volume_name(a)); apfs_debug(a); return 0; }
    apfs_inode n;
    if (apfs_path(a, path, &n)) { fprintf(stderr, "%s: not found\n", path); return 1; }
    if (!strcmp(cmd, "ls")) { apfs_readdir(a, n.id, ls_cb, a); return 0; }
    if (!strcmp(cmd, "stat")) {
        printf("inode %llu parent %llu mode %06o uid %u gid %u nlink %u size %llu flags 0x%x stream %llu\n",
               (unsigned long long)n.id, (unsigned long long)n.parent, n.mode, n.uid, n.gid, n.nlink,
               (unsigned long long)n.size, n.bsd_flags, (unsigned long long)n.private_id);
        return 0;
    }
    if (!strcmp(cmd, "xattr") && argc > 4) {
        uint8_t *d; uint64_t len;
        if (apfs_xattr(a, n.id, argv[4], &d, &len)) { fprintf(stderr, "no xattr %s\n", argv[4]); return 1; }
        printf("%llu bytes:", (unsigned long long)len);
        for (uint64_t i = 0; i < len && i < 32; i++) printf(" %02x", d[i]);
        printf("\n");
        return 0;
    }
    if (!strcmp(cmd, "cat")) {
        static uint8_t buf[1 << 20];
        for (uint64_t off = 0; off < n.size; off += sizeof buf) {
            int64_t got = apfs_stream_read(a, n.private_id, n.size, off, buf, sizeof buf);
            if (got <= 0) break;
            fwrite(buf, 1, (size_t)got, stdout);
        }
        return 0;
    }
    fprintf(stderr, "unknown command %s\n", cmd);
    return 2;
}
