// Debugging: who writes into a string? XNUWIN_WATCH_STR=<text> (and XNUWIN_WATCH_OFF=<n>, default 0)
// starts a thread that looks for "<text>\0" in this process's private read-write memory, then puts a
// hardware write breakpoint (DR0-DR3) on byte n of each copy it finds, in every thread. The writer's
// rip and frame-pointer chain are logged when it hits (the breakpoint traps after the write).
#include <stdarg.h>
#include "xnuwin.h"
#include <tlhelp32.h>

static char wtext[256];
static size_t wlen, woff;
static uint64_t waddr[4];
static volatile int nwatch;
// what each slot watches: a byte written, a pointer (8 bytes) written, an instruction run, or off
enum { WK_BYTE, WK_PTR, WK_EXEC, WK_OFF };
static volatile int wkind[4];
// XNUWIN_WATCH_EXEC=<hex pc>: when the instruction there runs with rax pointing at "<text>"
// (XNUWIN_WATCH_STR), watch byte n of that string and the pointer slot [r14 + 0x10]
// (launchd's mov %rax, 0x10(%r14) after strdup'ing a job's program path)
static uint64_t wexec, exec_str, exec_obj;
static uint64_t exe_lo, exe_hi;        // xnuwin.exe's image
static int wptr;                       // XNUWIN_WATCH_PTR: watch the pointers to the string
static uint64_t strs[64];
static int nstr;
static volatile LONG hits;
static struct { uint64_t pcs[16]; int n; DWORD tid; uint64_t addr; } hit[8];
// XNUWIN_BREAK=<hex>[,<hex>...] (up to 4; XNUWIN_BREAK_ONLY=<text>: only processes whose command line has it):
// execution breakpoints that count. Each second the counts that changed are logged with the first callers.
static int brk_mode;
static volatile LONG bcount[4];
static uint64_t bcaller[4][4];
// XNUWIN_BREAK_LOG=n: also the last n hits, each with its registers, what rdi/rsi point at, and 8 callers (frame
// pointers), as break-<pid>.log's "hit" lines; written every second and at exit (with XNUWIN_WATCH_DIR).
typedef struct { uint64_t t, rip, r[8], at_di, at_si, pc[8]; uint32_t tid; } bhit;   // r: rdi rsi rdx rcx r8 r9 rax rbx
static bhit *blog; static LONG blog_n, blog_shown; static volatile LONG blog_i;

// DR0-3 and DR7 from the slots (no Win32 calls: also used from the exception handler)
static void set_drs(CONTEXT *c) {
    uint64_t *dr[4] = { &c->Dr0, &c->Dr1, &c->Dr2, &c->Dr3 };
    uint64_t dr7 = 0;
    for (int i = 0; i < nwatch; i++) {
        int k = wkind[i];
        if (k == WK_OFF) continue;
        *dr[i] = waddr[i];
        dr7 |= 1ull << (2 * i);                                 // local enable
        if (k != WK_EXEC) dr7 |= 1ull << (16 + 4 * i);          // RW = 01: data writes (00: execution, LEN 00)
        if (k == WK_PTR) dr7 |= 2ull << (18 + 4 * i);           // LEN = 10: 8 bytes; 00: one byte
    }
    c->Dr7 = dr7;
}

static void arm_all_threads(void) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te = { sizeof te };
    DWORD me = GetCurrentThreadId(), pid = GetCurrentProcessId();
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te)) {
        if (te.th32OwnerProcessID != pid || te.th32ThreadID == me) continue;
        HANDLE t = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, te.th32ThreadID);
        if (!t) continue;
        if (SuspendThread(t) != (DWORD)-1) {
            CONTEXT c = { 0 };
            c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            if (GetThreadContext(t, &c)) {
                set_drs(&c);
                SetThreadContext(t, &c);
            }
            ResumeThread(t);
        }
        CloseHandle(t);
    }
    CloseHandle(snap);
}

static int known(uint64_t a) {
    for (int i = 0; i < nwatch; i++) if (waddr[i] == a) return 1;
    return 0;
}

static uint64_t cut_seen[8];
static int ncut;
static uint64_t wlo = 0x10000, whi = ~0ull;   // XNUWIN_WATCH_LO / _HI (hex): only this address range
static uint8_t *sbuf;                          // a private copy of each chunk (memory can go away mid-scan)
#define SCHUNK (1u << 20)
static void scan_chunk(const uint8_t *b, const uint8_t *e, DWORD type, DWORD protect);
static void scan(void) {
    MEMORY_BASIC_INFORMATION mbi;
    if (!sbuf) sbuf = VirtualAlloc(NULL, SCHUNK + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (uint8_t *p = (uint8_t *)wlo; (uint64_t)p < whi && VirtualQuery(p, &mbi, sizeof mbi); p = (uint8_t *)mbi.BaseAddress + mbi.RegionSize) {
        DWORD pr = mbi.Protect & 0xff;
        if (mbi.State != MEM_COMMIT || mbi.Type == MEM_IMAGE || (mbi.Protect & PAGE_GUARD) || mbi.RegionSize > (4ull << 30) ||
            !(pr == PAGE_READWRITE || pr == PAGE_EXECUTE_READWRITE || pr == PAGE_WRITECOPY || pr == PAGE_EXECUTE_WRITECOPY ||
              pr == PAGE_READONLY || pr == PAGE_EXECUTE_READ)) continue;
        const uint8_t *b = mbi.BaseAddress, *e = b + mbi.RegionSize;
        if ((uint64_t)b < wlo) b = (const uint8_t *)wlo;
        if ((uint64_t)e > whi) e = (const uint8_t *)whi;
        for (const uint8_t *c = b; c < e; c += SCHUNK) {
            size_t n = (size_t)(e - c) < SCHUNK + 256 ? (size_t)(e - c) : SCHUNK + 256, got = 0;
            if (!ReadProcessMemory(GetCurrentProcess(), c, sbuf, n, &got) || got < wlen + 1) continue;
            scan_chunk(c, c + got, mbi.Type, mbi.Protect);
        }
    }
}

// b..e: the chunk's addresses in the process; sbuf holds the same bytes (s: our copy, at: its address)
static void scan_chunk(const uint8_t *b, const uint8_t *e, DWORD type, DWORD protect) {
    const uint8_t *sb = sbuf, *se = sbuf + (e - b);
#define AT(s) ((uint64_t)(b + ((s) - sb)))
    for (const uint8_t *s = sb; s + wlen + 1 <= se; s++) {
        if (*s != (uint8_t)wtext[0]) continue;
        uint64_t at = AT(s);
        if (type == MEM_MAPPED && !memcmp(s, wtext, woff ? woff : wlen)) {   // in a file view: where, and what follows
            int seen = 0;
            for (int i = 0; i < ncut; i++) seen |= cut_seen[i] == at;
            if (!seen && ncut < 8) {
                cut_seen[ncut++] = at;
                LOG("watch: in a mapped view (protect 0x%lx) at %p: \"%.*s\" then %02x %02x\n", protect, (void *)at,
                    (int)wlen, (const char *)s, s[wlen], s[wlen + 1]);
            }
        }
        // already cut: the text with a NUL at the watched byte (where it is, for comparing)
        if (woff && woff < wlen && !s[woff] && !memcmp(s, wtext, woff) && !memcmp(s + woff + 1, wtext + woff + 1, wlen - woff - 1)) {
            int seen = 0;
            for (int i = 0; i < ncut; i++) seen |= cut_seen[i] == at;
            if (!seen && ncut < 8) { cut_seen[ncut++] = at; LOG("watch: cut copy at %p\n", (void *)at); }
            continue;
        }
        if (memcmp(s, wtext, wlen) || s[wlen] || at == (uint64_t)wtext) continue;
        if (wptr) {                        // XNUWIN_WATCH_PTR: the pointers to it are what gets watched
            int seen = 0;
            for (int i = 0; i < nstr; i++) seen |= strs[i] == at;
            if (!seen && nstr < 64) { strs[nstr++] = at; LOG("watch: \"%s\" at %p\n", wtext, (void *)at); }
            continue;
        }
        if (nwatch >= 4) continue;
        uint64_t a = at + woff;
        if (known(a)) continue;
        waddr[nwatch] = a; wkind[nwatch] = WK_BYTE; nwatch++;
        LOG("watch: \"%s\" at %p, watching byte %zu (%p)\n", wtext, (void *)at, woff, (void *)a);
    }
    // pointer slots holding one of those strings' addresses (aligned qwords)
    if (wptr && nstr)
        for (const uint8_t *s = sb + ((8 - ((uint64_t)b & 7)) & 7); s + 8 <= se && nwatch < 4; s += 8) {
            uint64_t v; memcpy(&v, s, 8);
            for (int i = 0; i < nstr; i++)
                if (v == strs[i] && !known(AT(s))) {
                    waddr[nwatch] = AT(s); wkind[nwatch] = WK_PTR; nwatch++;
                    LOG("watch: pointer to %p at %p (watching its 8 bytes)\n", (void *)strs[i], (void *)AT(s));
                    break;
                }
        }
#undef AT
}

static void report(int i) {
    extern const char *shreg_symbolize(uint64_t pc, char *out, size_t n);
    extern const char *bsd_mapping_at(uint64_t addr, uint64_t *off);
    int ptr = wptr;
    for (int s = 0; s < nwatch; s++) if (waddr[s] == hit[i].addr) ptr = wkind[s] == WK_PTR;
    if (ptr) {
        const char *now = *(const char **)hit[i].addr;
        LOG("watch: write to pointer %p, now %p \"%.60s\"\n", (void *)hit[i].addr, (void *)now, !IsBadReadPtr(now, 1) ? now : "?");
    } else LOG("watch: write to %p, now \"%s\"\n", (void *)hit[i].addr, (const char *)(hit[i].addr - woff));
    for (int k = 0; k < hit[i].n; k++) {
        uint64_t pc = hit[i].pcs[k], off = 0, exe = (uint64_t)GetModuleHandleA(NULL);
        char sym[256];
        const char *f = bsd_mapping_at(pc, &off);
        if (!f && shreg_symbolize(pc, sym, sizeof sym)) fprintf(stderr, "  #%-2d 0x%llX %s\n", k, (unsigned long long)pc, sym);
        else if (!f && pc >= exe && pc < exe + 0x400000) fprintf(stderr, "  #%-2d 0x%llX xnuwin.exe+0x%llX\n", k, (unsigned long long)pc, (unsigned long long)(pc - exe));
        else fprintf(stderr, "  #%-2d 0x%llX %s @file+0x%llX\n", k, (unsigned long long)pc, f ? f : "?", (unsigned long long)off);
    }
    fflush(stderr);
}

static DWORD WINAPI watcher(void *arg) {
    (void)arg;
    int reported = 0, told = 0;
    for (;;) {
        int before = nwatch;
        if (!wexec) scan();
        else if (exec_str && !told) {
            told = 1;
            LOG("watch: %p ran with \"%s\" at %p (object %p): watching byte %zu and the pointer [%p]\n", (void *)wexec,
                wtext, (void *)exec_str, (void *)exec_obj, woff, (void *)(exec_obj + 0x10));
        }
        if (nwatch) arm_all_threads();     // new threads too
        LONG h = hits;
        for (; reported < h && reported < 8; reported++) report(reported);
        Sleep(nwatch > before ? 0 : 20);
    }
    return 0;
}

// from the exception handler, on EXCEPTION_SINGLE_STEP: ours? Record it (no CRT here) and go on.
int watch_hit(EXCEPTION_POINTERS *ep) {
    if (!nwatch || ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) return 0;
    CONTEXT *c = ep->ContextRecord;
    if (!(c->Dr6 & 0xf)) return 0;
    int which = (int)(c->Dr6 & 1 ? 0 : c->Dr6 & 2 ? 1 : c->Dr6 & 4 ? 2 : 3);
    if (brk_mode) {                    // XNUWIN_BREAK: count, keep the first callers ([rsp] at a function's entry)
        LONG n = InterlockedIncrement(&bcount[which]);
        if (n <= 4) bcaller[which][n - 1] = *(uint64_t *)c->Rsp;
        if (blog) {
            bhit *h = &blog[(uint32_t)(InterlockedIncrement(&blog_i) - 1) % (uint32_t)blog_n];
            LARGE_INTEGER q; QueryPerformanceCounter(&q);
            h->t = (uint64_t)q.QuadPart; h->rip = c->Rip; h->tid = (uint32_t)which;
            uint64_t v[8] = { c->Rdi, c->Rsi, c->Rdx, c->Rcx, c->R8, c->R9, c->Rax, c->Rbx };
            memcpy(h->r, v, sizeof v);
            // (what a register points at: only where it looks like the heap or the stack)
            h->at_di = c->Rdi > 0x10000000000ull && c->Rdi < 0x7f0000000000ull && !(c->Rdi & 3) ? *(uint64_t *)c->Rdi : 0;
            h->at_si = c->Rsi > 0x10000000000ull && c->Rsi < 0x7f0000000000ull && !(c->Rsi & 3) ? *(uint64_t *)c->Rsi : 0;
            uint64_t fp = c->Rbp, lo = c->Rsp; int m = 0;
            h->pc[m++] = *(uint64_t *)c->Rsp;
            while (m < 8 && fp >= lo && fp < c->Rsp + (8u << 20) && !(fp & 7)) { h->pc[m++] = ((uint64_t *)fp)[1]; lo = fp + 16; fp = ((uint64_t *)fp)[0]; }
            while (m < 8) h->pc[m++] = 0;
        }
        c->Dr6 = 0;
        c->EFlags |= 0x10000;          // RF
        return 1;
    }
    if (wkind[which] == WK_EXEC) {     // the instruction: is rax our string? Then watch it and its slot
        const char *s = (const char *)c->Rax;
        size_t k = 0;
        if (s) while (k < wlen && s[k] == wtext[k]) k++;
        if (s && k == wlen && !s[wlen] && !exec_str) {
            exec_str = c->Rax; exec_obj = c->R14;
            waddr[1] = exec_str + woff; wkind[1] = WK_BYTE;
            waddr[2] = exec_obj + 0x10; wkind[2] = WK_PTR;
            wkind[0] = WK_OFF;
            nwatch = 3;
            set_drs(c);                // this thread now; the watcher thread arms the others
        }
        c->Dr6 = 0;
        c->EFlags |= 0x10000;          // RF: run the instruction instead of trapping on it again
        return 1;
    }
    LONG i = InterlockedIncrement(&hits) - 1;
    if (i < 8) {
        hit[i].addr = waddr[which];
        hit[i].tid = 0;                // the TEB may be macOS-shaped here: no Win32 calls
        uint64_t pc = c->Rip, fp = c->Rbp, lo = c->Rsp;
        int n = 0;
        while (n < 16 && pc) {         // frames only within 8 MB above rsp, growing
            hit[i].pcs[n++] = pc;
            if (!fp || (fp & 7) || fp < lo || fp > c->Rsp + (8u << 20)) break;
            lo = fp + 16;
            pc = ((uint64_t *)fp)[1];
            fp = ((uint64_t *)fp)[0];
        }
        // a write from Windows code (the CRT has no frame chain): our return addresses on the stack
        if (c->Rip >= 0x7FF000000000ull && c->Rip < 0x7FFF00000000ull)
            for (uint64_t *s = (uint64_t *)c->Rsp; s < (uint64_t *)c->Rsp + 1024 && n < 16; s++)
                if (*s >= exe_lo && *s < exe_hi) hit[i].pcs[n++] = *s;
        hit[i].n = n;
    }
    c->Dr6 = 0;
    return 1;
}

static void brk_name(uint64_t pc, char *out, size_t n) {
    uint64_t off = 0;
    const char *f = bsd_mapping_at(pc, &off);
    if (!f && shreg_symbolize(pc, out, n)) return;
    snprintf(out, n, "%s @file+0x%llx", f ? f : "?", (unsigned long long)off);
}
// The report: to stderr, or with XNUWIN_WATCH_DIR to break-<pid>.log there (a daemon's stderr may be /dev/null)
static LONG seen[4];
static void brk_out(const char *fmt, ...) {
    char line[2000];
    va_list ap; va_start(ap, fmt); int n = vsnprintf(line, sizeof line, fmt, ap); va_end(ap);
    if (n < 0) return;
    if (n >= (int)sizeof line) n = sizeof line - 1;
    char dir[MAX_PATH];
    if (GetEnvironmentVariableA("XNUWIN_WATCH_DIR", dir, sizeof dir)) {
        char fn[MAX_PATH + 64];
        snprintf(fn, sizeof fn, "%s\\break-%lu.log", dir, (unsigned long)GetCurrentProcessId());
        HANDLE f = CreateFileA(fn, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, line, (DWORD)n, &w, NULL); CloseHandle(f); return; }
    }
    LOG("%s", line);
}
static void brk_log(void) {
    if (!blog) return;
    LONG end = blog_i, i = blog_shown;
    if (end - i > blog_n) i = end - blog_n;
    for (; i < end; i++) {
        bhit *h = &blog[(uint32_t)i % (uint32_t)blog_n];
        char b[1800]; int n = snprintf(b, sizeof b, "hit %ld bp%u di %llx si %llx dx %llx cx %llx r8 %llx r9 %llx ax %llx bx %llx [di] %llx [si] %llx", (long)i, h->tid,
            (unsigned long long)h->r[0], (unsigned long long)h->r[1], (unsigned long long)h->r[2], (unsigned long long)h->r[3], (unsigned long long)h->r[4],
            (unsigned long long)h->r[5], (unsigned long long)h->r[6], (unsigned long long)h->r[7], (unsigned long long)h->at_di, (unsigned long long)h->at_si);
        for (int k = 0; k < 8 && h->pc[k] && n < 1500; k++) n += snprintf(b + n, sizeof b - n, " %llx", (unsigned long long)h->pc[k]);
        brk_out("%s\n", b);
    }
    blog_shown = end;
}
static void brk_report(void) {
    brk_log();
    for (int i = 0; i < nwatch; i++) {
        LONG c = bcount[i];
        if (c == seen[i]) continue;
        seen[i] = c;
        char s[256], cs[256];
        brk_name(waddr[i], s, sizeof s);
        brk_out("break: %s ran %ld times\n", s, (long)c);
        for (int k = 0; k < 4 && k < c; k++) {
            brk_name(bcaller[i][k], cs, sizeof cs);
            brk_out("  called from 0x%llx %s\n", (unsigned long long)bcaller[i][k], cs);   // (a noreturn call: the next function)
        }
    }
}
void watch_flush(void) { if (brk_mode) brk_report(); }   // at exit (kern.c): what ran since the last report
static DWORD WINAPI breaker(void *arg) {
    (void)arg;
    for (int tick = 0;; tick++) {
        if (tick % 25 == 0) arm_all_threads();   // new threads too (every 0.5 s: suspending every thread is not free)
        if (tick % 50 == 0) brk_report();
        Sleep(20);
    }
    return 0;
}

void watch_init(void) {
    char bl[256], only[256];
    if (GetEnvironmentVariableA("XNUWIN_BREAK", bl, sizeof bl) &&
        (!GetEnvironmentVariableA("XNUWIN_BREAK_ONLY", only, sizeof only) || strstr(GetCommandLineA(), only))) {
        char *p = bl;
        while (*p && nwatch < 4) {
            waddr[nwatch] = strtoull(p, &p, 16);
            wkind[nwatch] = WK_EXEC;
            nwatch++;
            while (*p == ',' || *p == ' ') p++;
        }
        char ln[16];
        if (GetEnvironmentVariableA("XNUWIN_BREAK_LOG", ln, sizeof ln) && atoi(ln) > 0) { blog_n = atoi(ln); blog = calloc((size_t)blog_n, sizeof *blog); }
        brk_mode = 1;
        LOG("break: %d execution breakpoints\n", nwatch);
        CreateThread(NULL, 0, breaker, NULL, 0, NULL);
        return;
    }
    DWORD k = GetEnvironmentVariableA("XNUWIN_WATCH_STR", wtext, sizeof wtext);
    if (!k || k >= sizeof wtext) return;
    wlen = k;
    exe_lo = (uint64_t)GetModuleHandleA(NULL);
    exe_hi = exe_lo + ((IMAGE_NT_HEADERS *)(exe_lo + ((IMAGE_DOS_HEADER *)exe_lo)->e_lfanew))->OptionalHeader.SizeOfImage;
    char o[16];
    if (GetEnvironmentVariableA("XNUWIN_WATCH_OFF", o, sizeof o)) woff = (size_t)strtoul(o, NULL, 0);
    wptr = GetEnvironmentVariableA("XNUWIN_WATCH_PTR", o, sizeof o) != 0;
    char r[32];
    if (GetEnvironmentVariableA("XNUWIN_WATCH_LO", r, sizeof r)) wlo = strtoull(r, NULL, 16);
    if (GetEnvironmentVariableA("XNUWIN_WATCH_HI", r, sizeof r)) whi = strtoull(r, NULL, 16);
    if (GetEnvironmentVariableA("XNUWIN_WATCH_EXEC", r, sizeof r)) {
        wexec = strtoull(r, NULL, 16);
        waddr[0] = wexec; wkind[0] = WK_EXEC; nwatch = 1;
    }
    CreateThread(NULL, 0, watcher, NULL, 0, NULL);
}
