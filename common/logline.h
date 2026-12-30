// One log line, one write. The C runtime writes to an unbuffered stderr a character at a time: with stderr a file that
// was 1 ms each in Windows Sandbox, 80 to 200 ms a line, often with xnuwin-server's big lock held (each program start
// logs a line there or two). "\n" stays "\n".
#pragma once
#include <windows.h>
#include <io.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
__attribute__((format(printf, 1, 2))) static inline void log_line(const char *fmt, ...) {
    char s[1024], *p = s;
    DWORD e = GetLastError(), wrote;                       // a caller may still want it
    va_list a;
    va_start(a, fmt); int n = vsnprintf(s, sizeof s, fmt, a); va_end(a);
    if (n >= (int)sizeof s) {
        if ((p = malloc((size_t)n + 1))) { va_start(a, fmt); vsnprintf(p, (size_t)n + 1, fmt, a); va_end(a); }
        else { p = s; n = sizeof s - 1; }
    }
    if (n > 0) WriteFile((HANDLE)_get_osfhandle(2), p, (DWORD)n, &wrote, NULL);
    if (p != s) free(p);
    SetLastError(e);
}
