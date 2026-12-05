// Services on demand: launchd's job files served without their start-by-themselves settings (ondemand.c)
#pragma once
#include <stddef.h>
#include <stdint.h>

void ondemand_init(const char *root);   // the boot list; XNUWIN_FULL_BOOT
int ondemand_active(void);              // 0 with XNUWIN_FULL_BOOT=1
// Edits a job file's bytes in place, keeping its size (buf has a NUL past n); its Label into label. Returns the
// number of settings removed, 0 when it stays as it is (on the boot list, nothing to remove, not understood).
int ondemand_edit(uint8_t *buf, size_t n, char *label, size_t ln);
