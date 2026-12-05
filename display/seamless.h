// xnuwin-display's seamless mode (seamless.c): each macOS window as a Windows window
#pragma once
#include <stdint.h>
#include "../common/display.h"

typedef void (*seamless_push_fn)(uint32_t type, uint32_t code, int32_t x, int32_t y, int32_t dx, int32_t dy, uint32_t down);
int seamless_init(const char *list_path, xwd_header *hdr, uint8_t *view, seamless_push_fn push);
void seamless_tick(void);              // the window list, if it changed; then every window's pixels again
