#pragma once
#include <stdint.h>
#include <stddef.h>

enum { MR_ANON = 1, MR_STACK, MR_CODE };
typedef struct { uint64_t addr, size; int kind; uint32_t lazy; } mregion;   // lazy: committed on first touch, with this protection
#define MEM_MAX_REGIONS 8192

void mem_track(uint64_t addr, uint64_t size, int kind);
void mem_track_lazy(uint64_t addr, uint64_t size, uint32_t winprot);   // reserved only: mem_fault commits it as it is touched
int mem_fault(uint64_t addr);          // the exception handler: a touch of a lazy region's uncommitted page (1: committed)
void mem_prepare(uint64_t addr, uint64_t len, int write);   // Windows itself is about to read (or write) [addr, addr+len)
void mem_commit_range(uint64_t addr, uint64_t len);        // mprotect: commit a lazy region's pages there first
int mem_protect_none(uint64_t addr, uint64_t len);   // to no access: committed pages only, reserved ones stay so
void mem_untrack(uint64_t addr);
void mem_release_all(void);            // execve: free the old image's memory (other threads stopped)
int mem_snapshot(mregion *out, int max);
