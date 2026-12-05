// Mounted file systems for xnuwin-server: the mount table, lookups, directory
// listings, and file contents handed to loaders as read-only sections.
#pragma once
#include <windows.h>
#include <stdint.h>
#include "../common/proto.h"

void vfs_init(DWORD session);          // creates (and clears) the shared mount table
void vfs_automount(const char *root);  // the system volume on /, then the OS cryptex, if the root has them
DWORD vfs_helper_pid(void);            // the decoder's pid (0: none): not a reason to stay up
// Serves the OP_MOUNT .. OP_VFS_OPEN requests of the process client_pid. Runs without the
// server's big lock: decoding goes through a helper that is itself an xnuwin process.
void vfs_request(DWORD client_pid, const xw_req *q, const uint8_t *payload, uint32_t plen,
                 xw_resp *r, uint8_t **out, uint32_t *outlen);

// a file's contents as a section (a new handle): [*offset, *offset + *size) of it
HANDLE vfs_file_section(uint64_t mid, uint64_t ino, uint64_t *size, uint64_t *offset, int *err);
int vfs_mounted(void);                 // any mounts: the server stays up

// server/shreg.c: the shared region (dyld's shared cache)
void shreg_request(DWORD client_pid, const xw_req *q, const uint8_t *payload, uint32_t plen,
                   xw_resp *r, uint8_t **out, uint32_t *outlen);
