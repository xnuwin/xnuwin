// xnuwin-setup: builds a macOS root from Apple's installer on a plain Windows
// (no WSL, containers or third-party tools; tar.exe is Windows' own).
#pragma once
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include "decode.h"

extern int verbose;
extern FILE *say_to;                   // stdout, or stderr when stdout carries the output (dmg ... -)
#define SAY(...) do { fprintf(say_to, __VA_ARGS__); fflush(say_to); } while (0)
#define FAIL(...) do { fprintf(stderr, "xnuwin-setup: " __VA_ARGS__); return -1; } while (0)

// "\\?\<root>\<macOS path with / as \>": a wide path that may pass MAX_PATH. Free it.
WCHAR *wpath(const WCHAR *root, const char *mac);
WCHAR *wide(const char *s);
int ntfs_name_ok(const char *mac);         // no ':' '*' '?' ..., no part ending in '.' or ' '
int make_parents(WCHAR *path);              // the directories above path
HANDLE create_out(const WCHAR *path);       // a new file (parents made, read-only cleared)

// symlinks, made at the end: Windows needs to know whether the target is a directory
void link_add(const char *path, const char *target);
void link_add_prefixed(const char *from_prefix, const char *to_prefix);   // copies of links under a prefix
int links_make(const WCHAR *root);          // NTFS symlinks (unprivileged: Developer Mode or the right)

// tar.exe (Windows' own) writes one member of an archive to a handle; 0 or -1
int tar_member(const WCHAR *archive, const char *member, HANDLE out);
// ... or gives a pipe to read it from (CloseHandle it, then tar_wait)
HANDLE tar_open(const WCHAR *archive, const char *member, HANDLE *proc);
int tar_wait(HANDLE proc);

// commands
int dmg_extract(const WCHAR *dmg, const char *suffix, const WCHAR *out);          // hfs.c
int system_extract(const WCHAR *zip, const WCHAR *root, const WCHAR *tmp);        // payload.c
int apfs_extract(const char *image, const WCHAR *root);                            // xnuwin-setup.c
