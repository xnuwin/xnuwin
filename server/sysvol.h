// The macOS system volume from the installer's archive (server/sysvol.c), read-only.
#pragma once
#include <windows.h>
#include <stdint.h>
#include "apfs.h"                      // apfs_inode: the same shape for both kinds of volume

typedef struct sysvol sysvol;
#define SYSVOL_ROOT 2                  // as APFS: the root folder is 2, its parent 1 (CoreServices builds its file-id tree on that)

sysvol *sysvol_open(const WCHAR *dir, char *err, size_t errlen);      // dir: <root>\.system
void sysvol_close(sysvol *v);
int sysvol_inode_get(sysvol *v, uint64_t id, apfs_inode *out);
int sysvol_dir_lookup(sysvol *v, uint64_t dir, const char *name, uint64_t *id);
int sysvol_readdir(sysvol *v, uint64_t dir, int (*cb)(void *, const char *, uint64_t, int), void *ctx);
int sysvol_link(sysvol *v, uint64_t id, char *out, size_t n);
// the archive's section (a new handle); the file is [*offset, *offset + *size) of it
HANDLE sysvol_section(sysvol *v, uint64_t id, uint64_t *size, uint64_t *offset);
int64_t sysvol_read(sysvol *v, uint64_t id, uint64_t off, void *buf, uint64_t len);
uint32_t sysvol_firmlinks(sysvol *v, const char **first);            // consecutive NUL-terminated paths
int sysvol_path(sysvol *v, uint64_t id, char *out, size_t n);       // id's path in the volume, "/a/b" ("" the root): 0, or -1
