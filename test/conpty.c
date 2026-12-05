// conpty: run a command in a Windows pseudoconsole and drive it like a person
// at a terminal, for testing interactive programs (bash, readline, Ctrl-C).
//
//   conpty [-c COLS] [-r ROWS] [-t MS] [-p] STEP... -- COMMAND LINE...
//
// Steps run in order:
//   s:TEXT     type TEXT (escapes: \r \n \t \e \\ \xHH; ^C is \x03)
//   w:MS       wait MS milliseconds
//   e:TEXT     wait (up to -t, default 15000 ms) until the output so far contains TEXT
//   z:COLSxROWS  resize the pseudoconsole
// -p prints the output with VT escape sequences removed (else raw).
// Exit code: the command's exit code; 124 if an e: step timed out.
#define _WIN32_WINNT 0x0A00                    // pseudoconsoles: Windows 10 1809+
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static HANDLE out_rd;
static char *buf;
static size_t len, cap;
static CRITICAL_SECTION lock;
static int plain;

static DWORD WINAPI reader(LPVOID p) {
    (void)p;
    char tmp[4096];
    DWORD got;
    while (ReadFile(out_rd, tmp, sizeof tmp, &got, NULL) && got) {
        EnterCriticalSection(&lock);
        if (len + got + 1 > cap) { cap = (len + got + 1) * 2; buf = realloc(buf, cap); }
        memcpy(buf + len, tmp, got); len += got; buf[len] = 0;
        LeaveCriticalSection(&lock);
    }
    return 0;
}

static size_t unescape(const char *s, char *o) {
    size_t n = 0;
    for (; *s; s++) {
        if (*s != '\\' || !s[1]) { o[n++] = *s; continue; }
        s++;
        switch (*s) {
        case 'r': o[n++] = '\r'; break;
        case 'n': o[n++] = '\n'; break;
        case 't': o[n++] = '\t'; break;
        case 'e': o[n++] = 27; break;
        case 'x': { char h[3] = { s[1], s[1] ? s[2] : 0, 0 }; o[n++] = (char)strtol(h, NULL, 16); s += 2; break; }
        default: o[n++] = *s;
        }
    }
    return n;
}

static void print_plain(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 27 && i + 1 < n && s[i + 1] == '[') {          // CSI ... final byte
            i += 2;
            while (i < n && !((unsigned char)s[i] >= 0x40 && (unsigned char)s[i] <= 0x7e)) i++;
            continue;
        }
        if (c == 27 && i + 1 < n && s[i + 1] == ']') {          // OSC ... BEL or ST
            i += 2;
            while (i < n && s[i] != 7 && !(s[i] == 27 && i + 1 < n && s[i + 1] == '\\')) i++;
            if (i < n && s[i] == 27) i++;
            continue;
        }
        if (c == 27 && i + 1 < n) { i++; continue; }
        if (c == '\r') continue;
        putchar(c);
    }
}

int main(int argc, char **argv) {
    int cols = 100, rows = 30, timeout = 15000, i = 1;
    for (; i < argc && argv[i][0] == '-' && strcmp(argv[i], "--"); i++) {
        if (!strcmp(argv[i], "-c")) cols = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-r")) rows = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-t")) timeout = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-p")) plain = 1;
    }
    int first_step = i;
    while (i < argc && strcmp(argv[i], "--")) i++;
    if (i >= argc - 1) { fprintf(stderr, "usage: conpty [-c COLS] [-r ROWS] [-t MS] [-p] STEP... -- COMMAND...\n"); return 2; }
    int last_step = i;
    char cmd[32768] = "";
    for (int k = i + 1; k < argc; k++) {
        if (k > i + 1) strcat(cmd, " ");
        if (strchr(argv[k], ' ')) { strcat(cmd, "\""); strcat(cmd, argv[k]); strcat(cmd, "\""); }
        else strcat(cmd, argv[k]);
    }
    InitializeCriticalSection(&lock);

    HANDLE in_rd, in_wr, out_wr;
    CreatePipe(&in_rd, &in_wr, NULL, 0);
    CreatePipe(&out_rd, &out_wr, NULL, 0);
    HPCON pc;
    COORD size = { (SHORT)cols, (SHORT)rows };
    if (CreatePseudoConsole(size, in_rd, out_wr, 0, &pc) != S_OK) { fprintf(stderr, "CreatePseudoConsole failed\n"); return 2; }
    CloseHandle(in_rd); CloseHandle(out_wr);

    STARTUPINFOEXA si;
    memset(&si, 0, sizeof si);
    si.StartupInfo.cb = sizeof si;
    // no std handles of ours: the child must get the pseudoconsole's, not our (pipe) ones
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    SIZE_T asz = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &asz);
    si.lpAttributeList = malloc(asz);
    InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &asz);
    UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pc, sizeof pc, NULL, NULL);
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi)) {
        fprintf(stderr, "cannot start: %s (error %lu)\n", cmd, GetLastError()); return 2;
    }
    CreateThread(NULL, 0, reader, NULL, 0, NULL);

    int rc = 0;
    for (int k = first_step; k < last_step; k++) {
        const char *s = argv[k];
        if (!strncmp(s, "s:", 2)) {
            char t[8192]; size_t n = unescape(s + 2, t); DWORD w;
            WriteFile(in_wr, t, (DWORD)n, &w, NULL);
        } else if (!strncmp(s, "w:", 2)) Sleep((DWORD)atoi(s + 2));
        else if (!strncmp(s, "z:", 2)) {
            COORD z = { (SHORT)atoi(s + 2), (SHORT)atoi(strchr(s, 'x') ? strchr(s, 'x') + 1 : "30") };
            ResizePseudoConsole(pc, z);
        } else if (!strncmp(s, "e:", 2)) {
            char t[8192]; size_t n = unescape(s + 2, t); t[n] = 0;
            DWORD start = GetTickCount();
            int found = 0;
            static size_t from = 0;                 // each e: looks only after the previous match
            while (GetTickCount() - start < (DWORD)timeout) {
                EnterCriticalSection(&lock);
                char *m = buf && len > from ? strstr(buf + from, t) : NULL;
                if (m) { found = 1; from = (size_t)(m - buf) + n; }
                LeaveCriticalSection(&lock);
                if (found) break;
                if (WaitForSingleObject(pi.hProcess, 20) == WAIT_OBJECT_0) { Sleep(200); break; }
            }
            if (!found) {
                EnterCriticalSection(&lock);
                found = buf && len > from && strstr(buf + from, t);
                LeaveCriticalSection(&lock);
            }
            if (!found) { fprintf(stderr, "\n[conpty] timed out waiting for \"%s\"\n", s + 2); rc = 124; break; }
        }
    }
    DWORD code = 0;
    if (rc == 0) {
        if (WaitForSingleObject(pi.hProcess, (DWORD)timeout) == WAIT_TIMEOUT) { fprintf(stderr, "\n[conpty] still running after the steps; killed\n"); rc = 124; }
        else { GetExitCodeProcess(pi.hProcess, &code); rc = (int)code; }
    }
    Sleep(300);
    TerminateProcess(pi.hProcess, 1);
    ClosePseudoConsole(pc);
    Sleep(100);
    EnterCriticalSection(&lock);
    if (plain) print_plain(buf ? buf : "", len); else fwrite(buf ? buf : "", 1, len, stdout);
    LeaveCriticalSection(&lock);
    printf("\n[conpty] exit %d\n", rc);
    return rc;
}
