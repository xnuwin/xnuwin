// xnuwin: runs one macOS process.
//
// The shim does what XNU does for a process and nothing more:
//   - exec: map the executable and Apple's /usr/lib/dyld, build the kernel's
//     initial stack, enter dyld (dyldboot.c). dyld does all loading and linking.
//   - syscalls and Mach traps (kern.c, bsd.c), through the gate that each
//     mapped Mach-O's syscall stubs are exchanged for (patch.c)
//   - Mach IPC through xnuwin-server (server/)
//   - the TEB swap that gives macOS code its %gs thread storage (xnuwin.h)

#include "xnuwin.h"
#include <ctype.h>
#include "../common/timeres.h"
#include <psapi.h>
#include "mem.h"
#include "../common/proto.h"

int verbose;
DWORD tls_idx;
static char root_dir[LD_PATH];
static uint64_t fork_section;          // --fork: we are a fork child
int xnuwin_windows_start;             // started from Windows: not an execve's new image, not a fork child

static int file_exists(const char *p) {
    DWORD a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

uint64_t prof_start, prof_mmap, prof_patch, prof_fork_copy, prof_mmap_bytes;
int prof_maps;

void xnuwin_at_exit(void) {
    extern void bsd_at_exit(void), shreg_dump_syms(void);
    bsd_at_exit();                     // the console as we found it
    shreg_dump_syms();                 // XNUWIN_DUMP_SYMS (debugging)
    extern volatile LONG fault_data, fault_lazy;
    if (getenv("XNUWIN_FAULT_STATS")) LOG("faults: %ld first writes to the shared cache's data, %ld first touches of lazy memory\n", fault_data, fault_lazy);
    if (verbose && prof_start) {
        LARGE_INTEGER f; QueryPerformanceFrequency(&f);
        double ms = 1000.0 / (double)f.QuadPart;
        LOG("time: %.0f ms in all; %d file maps (%.1f MB) %.0f ms, of which patching %.0f ms; fork copy %.0f ms\n",
            (double)(prof_now() - prof_start) * ms, prof_maps, (double)prof_mmap_bytes / 1048576.0,
            (double)prof_mmap * ms, (double)prof_patch * ms, (double)prof_fork_copy * ms);
    }
    fflush(stdout); fflush(stderr);
}

// ---- crash reporting ----------------------------------------------------------
// the frame-pointer chain from pc/fp, symbolized (crashes; abort_with_payload)
void xnuwin_backtrace(uint64_t pc, uint64_t fp) {
    for (int depth = 0; depth < 24 && pc; depth++) {
        uint64_t foff = 0;
        const char *f = bsd_mapping_at(pc, &foff);
        extern const char *shreg_symbolize(uint64_t pc, char *out, size_t n);
        char sym[256];
        if (!f && shreg_symbolize(pc, sym, sizeof sym)) fprintf(stderr, "  #%-2d 0x%llX %s\n", depth, (unsigned long long)pc, sym);
        else fprintf(stderr, "  #%-2d 0x%llX %s @file+0x%llX\n", depth, (unsigned long long)pc, f ? f : "?", (unsigned long long)foff);
        char dir[MAX_PATH];             // XNUWIN_CRASH_CODE=dir: the code around each frame, for a disassembler
        if (depth < 4 && GetEnvironmentVariableA("XNUWIN_CRASH_CODE", dir, sizeof dir)) {
            char fn[MAX_PATH + 64];
            snprintf(fn, sizeof fn, "%s\\frame%d-%llx.bin", dir, depth, (unsigned long long)(pc - 0x400));
            FILE *cf = fopen(fn, "wb");
            if (cf) { fwrite((void *)(pc - 0x400), 1, 0x440, cf); fclose(cf); }
        }
        MEMORY_BASIC_INFORMATION mbi;
        if (!fp || (fp & 7) || !VirtualQuery((void *)fp, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT) break;
        pc = ((uint64_t *)fp)[1];
        fp = ((uint64_t *)fp)[0];
    }
}

int watch_hit(EXCEPTION_POINTERS *ep);
void watch_init(void);
// What the macOS libraries say about a crash themselves: each has a __crash_info section (crashreporter_annotations_t:
// u64 version, message, signature, backtrace, message2), as a Mac's crash report shows. Swift's fatalError, SwiftUI's
// "attribute failed to set an initial value: ..." and CFRelease(NULL) are only there.
void xnuwin_crash_info(void) {
    extern uint64_t xnuwin_dyld_info_addr;
    const uint8_t *ai = (const uint8_t *)(uintptr_t)xnuwin_dyld_info_addr;
    if (!ai || IsBadReadPtr(ai, 16)) return;
    uint32_t cnt = *(const uint32_t *)(ai + 4);
    const uint64_t *arr = *(const uint64_t *const *)(ai + 8);
    if (cnt > 5000 || !arr || IsBadReadPtr(arr, cnt * 24ull)) return;
    for (uint32_t i = 0; i < cnt; i++) {
        const uint8_t *h = (const uint8_t *)(uintptr_t)arr[3 * i];
        if (IsBadReadPtr(h, 32) || *(const uint32_t *)h != 0xfeedfacf) continue;
        uint32_t nc = *(const uint32_t *)(h + 16), sz = *(const uint32_t *)(h + 20);
        if (IsBadReadPtr(h + 32, sz)) continue;
        uint64_t text = 0, at = 0;
        for (const uint8_t *c = h + 32, *end = c + sz; nc-- && c + 8 <= end; c += *(const uint32_t *)(c + 4)) {
            if (*(const uint32_t *)(c + 4) < 8) break;
            if (*(const uint32_t *)c != 0x19) continue;                        // LC_SEGMENT_64
            if (!strncmp((const char *)c + 8, "__TEXT", 16)) text = *(const uint64_t *)(c + 24);
            uint32_t ns = *(const uint32_t *)(c + 64);
            for (uint32_t k = 0; k < ns && c + 72 + 80 * (k + 1) <= end; k++)
                if (!strncmp((const char *)c + 72 + 80 * k, "__crash_info", 16)) at = *(const uint64_t *)(c + 72 + 80 * k + 32);
        }
        if (!at) continue;
        const uint64_t *n = (const uint64_t *)(uintptr_t)(at + ((uint64_t)(uintptr_t)h - text));
        if (IsBadReadPtr(n, 40)) continue;
        for (int k = 1; k <= 4; k += 3) {                                      // message, message2
            const char *t = (const char *)(uintptr_t)n[k];
            if (!t || IsBadReadPtr(t, 1) || !*t) continue;
            const char *path = (const char *)(uintptr_t)arr[3 * i + 1], *b = path && !IsBadReadPtr(path, 1) ? strrchr(path, '/') : NULL;
            fprintf(stderr, "  %s says: %.600s\n", b ? b + 1 : "?", t);
        }
    }
}
static LONG CALLBACK veh(PEXCEPTION_POINTERS ep) {
    // first: a first write to a page of the shared cache's data, from any code (shreg.c: "the data"). Nothing here
    // may touch the TEB, which may hold macOS's TSD.
    extern int shreg_first_write(uint64_t a);
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && ep->ExceptionRecord->ExceptionInformation[0] == 1 &&
        shreg_first_write(ep->ExceptionRecord->ExceptionInformation[1])) return EXCEPTION_CONTINUE_EXECUTION;
    // a first touch of lazily committed memory (mem.c), likewise
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && mem_fault(ep->ExceptionRecord->ExceptionInformation[1]))
        return EXCEPTION_CONTINUE_EXECUTION;
    if (watch_hit(ep)) return EXCEPTION_CONTINUE_EXECUTION;   // XNUWIN_WATCH_STR (debugging, watch.c)
    swapblk *b = blk();
    if (!b || !b->in_mac) {
        // a fault in the loader's own code (a syscall handler, say): report where, then let it die
        uint64_t rip = ep->ContextRecord->Rip, exe = 0;
        HMODULE mod = NULL;
        char mname[MAX_PATH] = "?";
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)rip, &mod) && mod) {
            GetModuleFileNameA(mod, mname, sizeof mname);
            exe = (uint64_t)mod;
        }
        if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
            const char *base = strrchr(mname, '\\') ? strrchr(mname, '\\') + 1 : mname;
            LOG("loader crashed in pid %lu thread %lu: %s+0x%llX %s address 0x%llX (rsp 0x%llX rcx 0x%llX rdx 0x%llX)\n",
                GetCurrentProcessId(), GetCurrentThreadId(), base, (unsigned long long)(rip - exe),
                ep->ExceptionRecord->ExceptionInformation[0] ? "writing" : "reading",
                (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1],
                (unsigned long long)ep->ContextRecord->Rsp,
                (unsigned long long)ep->ContextRecord->Rcx, (unsigned long long)ep->ContextRecord->Rdx);
            // the callers: words on the stack that point into xnuwin.exe (tools/dev/exesym.sh <offset> names them)
            HMODULE self = GetModuleHandleA(NULL);
            MODULEINFO mi;
            if (GetModuleInformation(GetCurrentProcess(), self, &mi, sizeof mi)) {
                const uint64_t *sp = (const uint64_t *)ep->ContextRecord->Rsp, lo = (uint64_t)mi.lpBaseOfDll, hi = lo + mi.SizeOfImage;
                char line[512]; int n = snprintf(line, sizeof line, "  xnuwin.exe return addresses on the stack:");
                for (int i = 0, k = 0; i < 256 && k < 12 && n < (int)sizeof line - 24; i++)
                    if (sp[i] > lo && sp[i] < hi) { n += snprintf(line + n, sizeof line - n, " +0x%llX", (unsigned long long)(sp[i] - lo)); k++; }
                LOG("%s\n", line);
            }
            fflush(stderr);
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    swap_to_windows(b);                // restore the TEB before anything else
    char cdir[MAX_PATH];               // XNUWIN_STRACE_DIR: the report goes there too (stderr may be a pty)
    if (GetEnvironmentVariableA("XNUWIN_STRACE_DIR", cdir, sizeof cdir)) {
        char fn[MAX_PATH + 64];
        snprintf(fn, sizeof fn, "%s\\crash-%lu.log", cdir, GetCurrentProcessId());
        freopen(fn, "a", stderr);
    }
    CONTEXT *c = ep->ContextRecord;
    uint64_t rip = c->Rip, off = 0, exe = (uint64_t)GetModuleHandleA(NULL);
    const char *where = bsd_mapping_at(rip, &off);   // file and offset: tools/dev/macsym.sh names it
    if (!where && rip >= exe && rip < exe + 0x400000) { where = "xnuwin.exe (loader)"; off = rip - exe; }
    LOG("macOS code crashed in pid %lu thread %lu%s: exception 0x%08lX at rip 0x%llX (%s @file+0x%llX)",
        GetCurrentProcessId(), GetCurrentThreadId(), fork_section ? " (fork child)" : "",
        ep->ExceptionRecord->ExceptionCode, (unsigned long long)rip, where ? where : "?", (unsigned long long)off);
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)
        fprintf(stderr, ", %s address 0x%llX",
                ep->ExceptionRecord->ExceptionInformation[0] ? "writing" : "reading",
                (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1]);
    fprintf(stderr, "\n");
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && ep->ExceptionRecord->ExceptionInformation[1] > 0xFFFF) {
        // the memory around the bad address: a guard, a hole, or a block's end (state 1000 committed, 2000 reserved, 10000 free)
        uint64_t at = ep->ExceptionRecord->ExceptionInformation[1];
        MEMORY_BASIC_INFORMATION m;
        for (int k = -1; k <= 1; k++) {
            uint64_t q = k < 0 ? (at & ~0xFFFull) - 0x1000 : k == 0 ? at : (at & ~0xFFFull) + 0x1000;
            if (VirtualQuery((void *)(uintptr_t)q, &m, sizeof m))
                fprintf(stderr, "  memory %s: 0x%llX+0x%llX state %lx protection %lx, allocation 0x%llX\n", k < 0 ? "before" : k ? "after " : "there ",
                        (unsigned long long)(uintptr_t)m.BaseAddress, (unsigned long long)m.RegionSize, m.State, m.Protect, (unsigned long long)(uintptr_t)m.AllocationBase);
        }
    }
    {                                  // which program (the end of the command line: the macOS path and its arguments)
        const char *cl = GetCommandLineA(), *ep = strstr(cl, "--exec-path");
        const char *show = ep ? ep : (strlen(cl) > 200 ? cl + strlen(cl) - 200 : cl);
        fprintf(stderr, "  command: %.300s\n", show);
    }
    if (b->async_armed) {              // stopped for a signal (signal.c): where it was
        uint64_t aoff = 0;
        const char *af = bsd_mapping_at(b->async_ctx.Rip, &aoff);
        fprintf(stderr, "  sent to a signal handler from rip 0x%llX (%s @file+0x%llX), rsp 0x%llX\n",
                (unsigned long long)b->async_ctx.Rip, af ? af : "?", (unsigned long long)aoff, (unsigned long long)b->async_ctx.Rsp);
    }
    fprintf(stderr, "  rax %llx rbx %llx rcx %llx rdx %llx rsi %llx rdi %llx rsp %llx rbp %llx\n"
                    "  r8 %llx r9 %llx r10 %llx r11 %llx r12 %llx r13 %llx r14 %llx r15 %llx\n"
                    "  TSD[0] %llx TSD[3] %llx (tsd at %p)\n",
            (unsigned long long)c->Rax, (unsigned long long)c->Rbx, (unsigned long long)c->Rcx, (unsigned long long)c->Rdx,
            (unsigned long long)c->Rsi, (unsigned long long)c->Rdi, (unsigned long long)c->Rsp, (unsigned long long)c->Rbp,
            (unsigned long long)c->R8, (unsigned long long)c->R9, (unsigned long long)c->R10, (unsigned long long)c->R11,
            (unsigned long long)c->R12, (unsigned long long)c->R13, (unsigned long long)c->R14, (unsigned long long)c->R15,
            (unsigned long long)b->mac[0], (unsigned long long)b->mac[3], (void *)b->mac);
    // Apple's deliberate crashes (DISPATCH_CLIENT_CRASH, os_crash, ...) are `lea msg(%rip), %reg;
    // mov %reg, <crash-reporter message>; ud2`: show the message
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION && !IsBadReadPtr((void *)(rip - 48), 50) &&
        ((uint8_t *)rip)[0] == 0x0f && (((uint8_t *)rip)[1] == 0x0b || ((uint8_t *)rip)[1] == 0xb9)) {   // ud2, ud1 (os_crash)
        const uint8_t *p = (const uint8_t *)rip;
        for (int back = 7; back <= 48; back++) {
            const uint8_t *q = p - back;
            if ((q[0] & 0xfb) != 0x48 || q[1] != 0x8d || (q[2] & 0xc7) != 0x05) continue;   // lea rel32(%rip), %reg
            const char *s = (const char *)(q + 7 + *(int32_t *)(q + 3));
            if (IsBadReadPtr(s, 8)) continue;
            int ok = 1, len = 0;
            while (len < 200 && s[len] && ok) { ok = s[len] >= 0x20 && s[len] < 0x7f; len++; }
            if (ok && len >= 6) { fprintf(stderr, "  crash message: \"%.*s\"\n", len, s); break; }
        }
    }
    xnuwin_crash_info();
    xnuwin_backtrace(rip, c->Rbp);
    xnuwin_at_exit();
    // the parent sees what XNU would report: death by the matching signal
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    int sig = code == EXCEPTION_ILLEGAL_INSTRUCTION || code == EXCEPTION_PRIV_INSTRUCTION ? 4 :     // SIGILL (also __builtin_trap)
              code == EXCEPTION_INT_DIVIDE_BY_ZERO || code == EXCEPTION_FLT_DIVIDE_BY_ZERO ? 8 :     // SIGFPE
              code == EXCEPTION_BREAKPOINT ? 5 : code == EXCEPTION_DATATYPE_MISALIGNMENT ? 10 : 11;  // SIGTRAP, SIGBUS, SIGSEGV
    ExitProcess((UINT)sig_exit_code(sig));
    return EXCEPTION_CONTINUE_SEARCH;
}

// ---- the process's environment ----------------------------------------------------------
static char *g_envp_default[] = { "TERM=xterm-256color", "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root",
                                  "USER=root", "SHELL=/bin/sh", "LANG=en_US.UTF-8", NULL, NULL, NULL };
static char **g_envp = g_envp_default;

// The account install-macos.ps1 made for uid 501: the Windows user name, lowercase,
// with a home in /Users. Without one (an older root), root's home.
static void default_user(void) {
    char w[128], name[64], home[MAX_PATH + 96];
    DWORD k = GetEnvironmentVariableA("USERNAME", w, sizeof w);
    size_t n = 0;
    for (DWORD j = 0; j < k && n < sizeof name - 1; j++) {
        char c = (char)tolower((unsigned char)w[j]);
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') name[n++] = c;
    }
    name[n] = 0;
    snprintf(home, sizeof home, "%s\\Users\\%s", root_dir, name);
    if (!n || GetFileAttributesA(home) == INVALID_FILE_ATTRIBUTES) return;
    static char h[96], u[80], l[88], sh[32];
    snprintf(h, sizeof h, "HOME=/Users/%s", name);
    snprintf(u, sizeof u, "USER=%s", name);
    snprintf(l, sizeof l, "LOGNAME=%s", name);
    snprintf(sh, sizeof sh, "SHELL=/bin/zsh");
    g_envp_default[2] = h; g_envp_default[3] = u; g_envp_default[4] = sh; g_envp_default[6] = l;
}

const char *xnuwin_root(void) { return root_dir; }

// What a child (execve, fork) needs to run under the same root and options.
void xnuwin_child_cmdline(char *out, size_t n) {
    snprintf(out, n, "\"%s\" --root \"%s\"%s", xnuwin_exe(), root_dir, verbose ? " -v" : "");
}

// ---- a program runs under its own name ---------------------------------------------------------
// Windows names a process by its file, so all of macOS was "xnuwin.exe". A program is started by a hard link to it with
// the program's name, run\\Finder.exe beside xnuwin.exe (no copy: one file with many names); its command line stays as it
// was. Not possible (another file system, over 1023 links): started as xnuwin.exe.
const char *xnuwin_exe(void) {         // ...\\xnuwin.exe, also in a process started by another name
    static char self[MAX_PATH];
    if (!self[0]) {
        char p[MAX_PATH];
        DWORD n = GetModuleFileNameA(NULL, p, MAX_PATH);
        while (n && p[n - 1] != '\\') n--;
        if (n > 5 && !_strnicmp(p + n - 5, "\\run\\", 5) && n + 8 < MAX_PATH) strcpy(p + n - 4, "xnuwin.exe");
        strcpy(self, p);
    }
    return self;
}
static uint64_t file_number(const char *path) {
    BY_HANDLE_FILE_INFORMATION i; uint64_t r = 0;
    HANDLE h = CreateFileA(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    if (GetFileInformationByHandle(h, &i)) r = (uint64_t)i.nFileIndexHigh << 32 | i.nFileIndexLow;
    CloseHandle(h);
    return r;
}
static int listens(const char *name) {
    static const char *const l[] = { "netbiosd", "replicatord", "mDNSResponder", "rapportd", "sharingd", "ControlCenter", "AirPlayXPCHelper" };
    for (int i = 0; i < (int)(sizeof l / sizeof *l); i++) if (!strcmp(name, l[i])) return 1;
    return 0;
}
// sock.c: this process is one of Apple's services that take connections from other Macs and iPhones (AirPlay, Handoff,
// AirDrop): nothing for them here, and Windows' firewall asks the user about each. They listen inside the PC only;
// XNUWIN_LAN=1: on the network. Programs of the user's own always do as they ask.
static int apple_listener;
int xnuwin_local_only(void) { return apple_listener; }
// The file to start macOS's program prog by. (prog NULL, a fork's child: the one this process runs from)
static const char *exe_for(const char *prog, char *out, size_t n) {
    // These take connections from the network from the start: Windows' firewall asks once for each file name, so they
    // share xnuwin.exe's answer
    const char *exe = xnuwin_exe(), *b = strrchr(exe, '\\');
    if (!prog) { DWORD k = (DWORD)n; return QueryFullProcessImageNameA(GetCurrentProcess(), 0, out, &k) ? out : exe; }
    if (!b || _stricmp(b, "\\xnuwin.exe")) return exe;      // another loader, tried beside it
    const char *s = strrchr(prog, '/');
    char name[128]; size_t k = 0;
    for (s = s ? s + 1 : prog; *s && k < 100; s++) name[k++] = (unsigned char)*s < 32 || (unsigned char)*s >= 127 || strchr("<>:\"\\|?*", *s) ? '_' : *s;
    name[k] = 0;
    if (!k) return exe;
    if (listens(name)) return exe;
    int d = (int)(b - exe), l = snprintf(out, n, "%.*s\\run\\%s.exe", d, exe, name);
    if (l < 0 || l >= (int)n || l >= MAX_PATH - 24) return exe;
    uint64_t have = file_number(out), want = file_number(exe);
    if (have && have == want) return out;
    if (have) {                        // xnuwin.exe was replaced: a running one's name can be changed, not deleted
        char old[MAX_PATH + 32];
        snprintf(old, sizeof old, "%.*s\\run\\old-%lu-%llu", d, exe, GetCurrentProcessId(), (unsigned long long)GetTickCount64());
        if (MoveFileExA(out, old, 0)) DeleteFileA(old);
    }
    if (!CreateHardLinkA(out, exe, NULL) && GetLastError() == ERROR_PATH_NOT_FOUND) {
        char dir[MAX_PATH];
        snprintf(dir, sizeof dir, "%.*s\\run", d, exe);
        CreateDirectoryA(dir, NULL);
        CreateHardLinkA(out, exe, NULL);
    }
    return file_number(out) == want ? out : exe;           // (another process may have made it just now)
}
BOOL xnuwin_start(const char *prog, char *cmd, DWORD flags, void *env, const char *cwd, STARTUPINFOA *si, PROCESS_INFORMATION *pi) {
    char name[MAX_PATH];
    const char *exe = exe_for(prog, name, sizeof name);
    if (CreateProcessA(exe, cmd, NULL, NULL, TRUE, flags, env, cwd, si, pi)) return TRUE;
    return exe != xnuwin_exe() && CreateProcessA(xnuwin_exe(), cmd, NULL, NULL, TRUE, flags, env, cwd, si, pi);   // (its name changed hands just now)
}

// --envfile: the macOS environment from execve, NUL-separated (the file is deleted after reading)
static char **read_envfile(const char *path) {
    HANDLE h = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h == INVALID_HANDLE_VALUE) return g_envp_default;
    DWORD size = GetFileSize(h, NULL), got = 0;
    char *buf = calloc(size + 2, 1);
    ReadFile(h, buf, size, &got, NULL);
    CloseHandle(h);
    int count = 0;
    for (DWORD i = 0; i < got; i++) if (!buf[i]) count++;
    char **env = calloc((size_t)count + 1, sizeof *env);
    int k = 0;
    for (char *p = buf; p < buf + got && k < count; p += strlen(p) + 1) env[k++] = p;
    return env;
}

// A program at a path with a symlink in it, written over the system volume: the overlay's copy is on NTFS at the
// path with the symlinks followed (Metadata.framework/Support/mds is Versions/A/Support/mds), not at the one given
static void ntfs_program(char *exe, size_t n, const char *mac) {
    if (mac[0] != '/' || GetFileAttributesA(exe) != INVALID_FILE_ATTRIBUTES) return;
    extern const char *vfs_realpath(const char *, char *, size_t);
    extern void bsd_win_path(const char *, char *, size_t);
    char rp[LD_PATH], w[LD_PATH];
    if (!vfs_realpath(mac, rp, sizeof rp) || !strcmp(rp, mac)) return;
    bsd_win_path(rp, w, sizeof w);
    DWORD at = GetFileAttributesA(w);
    if (at != INVALID_FILE_ATTRIBUTES && !(at & FILE_ATTRIBUTE_DIRECTORY)) snprintf(exe, n, "%s", w);
}

static void usage(void) {
    fprintf(stderr,
        "usage: xnuwin [-v] [--root DIR] <mach-o executable> [args...]\n"
        "  --root DIR            the macOS root (/): must hold /usr/lib/dyld and the dylibs;\n"
        "                        default: %USERPROFILE%\\.macos, else <directory of xnuwin.exe>\\root\n"
        "  env XNUWIN_STRACE=1   trace every syscall and Mach trap (2: also on entry;\n"
        "                        with f: fork children only; with c: show the callers)\n");
    ExitProcess(2);
}

void tmark(const char *what) {
    static int on = -1;
    if (on < 0) on = GetEnvironmentVariableA("XNUWIN_TIMES", NULL, 0) != 0;
    if (!on) return;
    FILETIME ft; GetSystemTimePreciseAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime) / 10 % 1000000000ull;
    char s[128]; DWORD n;
    int k = snprintf(s, sizeof s, "[t] %llu %lu %s\n", (unsigned long long)t, GetCurrentProcessId(), what);
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), s, (DWORD)k, &n, NULL);
}

int main(int argc, char **argv) {
    prof_start = prof_now();
    tmark("main");
    timer_resolution_1ms();            // common/timeres.h
    int i = 1;
    const char *argv0 = NULL, *exec_path = NULL, *sigstate = NULL, *vfs_stdio[3];
    int nvfs = 0, npty = 0, nfd = 0;
    DWORD exec_from = 0;
    const char *pty_stdio[3];
    if (argc > 1) for (int k = 1; k + 1 < argc && argv[k][0] == '-'; k++) {   // --args-from FILE: the rest of the command line (bsd.c, arg_cmdline)
        if (!strcmp(argv[k], "--root")) { k++; continue; }
        if (strcmp(argv[k], "--args-from")) continue;
        char **more = read_envfile(argv[k + 1]);
        int m = 0;
        if (more == g_envp_default) DIE("--args-from: cannot read %s\n", argv[k + 1]);
        while (more[m]) m++;
        char **all = calloc((size_t)(k + m + 1), sizeof *all);
        memcpy(all, argv, (size_t)k * sizeof *all); memcpy(all + k, more, (size_t)m * sizeof *all);
        argv = all; argc = k + m;
        break;
    }
    const char **fd_specs = calloc((size_t)argc + 1, sizeof *fd_specs);
    const char **kids = calloc((size_t)argc + 1, sizeof *kids); int nkids = 0;
    // the default root: %USERPROFILE%\.macos (tools/install-macos.ps1 makes it), else <xnuwin.exe's folder>\root
    {
        char prof[MAX_PATH], dyld[MAX_PATH + 32], sys[MAX_PATH + 32];
        DWORD k = GetEnvironmentVariableA("USERPROFILE", prof, sizeof prof);
        snprintf(dyld, sizeof dyld, "%s\\.macos\\usr\\lib\\dyld", prof);
        snprintf(sys, sizeof sys, "%s\\.macos\\.system\\system.idx", prof);   // the system volume, mounted on /
        if (k && k < sizeof prof && (GetFileAttributesA(dyld) != INVALID_FILE_ATTRIBUTES || GetFileAttributesA(sys) != INVALID_FILE_ATTRIBUTES))
            snprintf(root_dir, sizeof root_dir, "%s\\.macos", prof);
        else {
            snprintf(root_dir, sizeof root_dir, "%s", xnuwin_exe());
            char *sl = strrchr(root_dir, '\\'); if (sl) *sl = 0;
            strncat(root_dir, "\\root", sizeof root_dir - strlen(root_dir) - 1);
        }
    }
    for (; i < argc && argv[i][0] == '-'; i++) {
        if (!strcmp(argv[i], "-v")) verbose = 1;
        else if (!strcmp(argv[i], "-vv")) verbose = 2;     // and every kevent change and delivery
        else if (!strcmp(argv[i], "--root") && i + 1 < argc) {
            if (!GetFullPathNameA(argv[++i], sizeof root_dir, root_dir, NULL)) usage();
        } else if (!strcmp(argv[i], "--envfile") && i + 1 < argc) g_envp = read_envfile(argv[++i]);   // from execve
        else if (!strcmp(argv[i], "--argv0") && i + 1 < argc) argv0 = argv[++i];
        else if (!strcmp(argv[i], "--exec-path") && i + 1 < argc) exec_path = argv[++i];
        else if (!strcmp(argv[i], "--sig") && i + 1 < argc) sigstate = argv[++i];               // from execve
        else if (!strcmp(argv[i], "--child") && i + 1 < argc) { if (nkids < argc) kids[nkids++] = argv[i + 1]; i++; }   // execve: our children
        else if (!strcmp(argv[i], "--from") && i + 1 < argc) exec_from = strtoul(argv[++i], NULL, 10);   // execve: the old image's process
        else if (!strcmp(argv[i], "--vfs-fd") && i + 1 < argc) { if (nvfs < 3) vfs_stdio[nvfs++] = argv[i + 1]; i++; }   // from execve
        else if (!strcmp(argv[i], "--pty-fd") && i + 1 < argc) { if (npty < 3) pty_stdio[npty++] = argv[i + 1]; i++; }   // from execve
        else if (!strcmp(argv[i], "--fd") && i + 1 < argc) fd_specs[nfd++] = argv[++i];        // from execve, posix_spawn
        else if (!strcmp(argv[i], "--fork") && i + 1 < argc) fork_section = _strtoui64(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--pid") && i + 1 < argc) { xnuwin_pid = atoi(argv[++i]); xnuwin_pgid = xnuwin_pid; }   // launchd: --pid 1        else usage();
    }
    // debugging: XNUWIN_VERBOSE_ONLY=<text>, -v for processes whose command line holds the text (one daemon)
    {
        char vo[256];
        if (!verbose && GetEnvironmentVariableA("XNUWIN_VERBOSE_ONLY", vo, sizeof vo) && vo[0] && strstr(GetCommandLineA(), vo)) verbose = 1;
    }
    // debugging: XNUWIN_MAC_ENV=NAME=value[;NAME=value...], more variables (e.g. MallocScribble=1,
    // OS_ACTIVITY_DT_MODE=1), in every image: also those launchd spawns and execve starts (their environment comes
    // in --envfile, and a variable already in it stays as it is)
    static char extra[1024];
    char *add[8]; int nadd = 0;
    if (GetEnvironmentVariableA("XNUWIN_MAC_ENV", extra, sizeof extra))
        for (char *s = extra, *e; s && *s && nadd < 8; s = e) {
            if ((e = strchr(s, ';'))) *e++ = 0;
            if (strchr(s, '=')) add[nadd++] = s;
        }
    if (g_envp == g_envp_default) default_user();
    if (nadd) {
        int count = 0;
        while (g_envp[count]) count++;
        char **env = calloc((size_t)count + nadd + 1, sizeof *env);
        memcpy(env, g_envp, (size_t)count * sizeof *env);
        for (int k = 0; k < nadd; k++) {
            size_t klen = (size_t)(strchr(add[k], '=') - add[k]) + 1;
            int j = 0;
            while (env[j] && strncmp(env[j], add[k], klen)) j++;
            if (!env[j]) env[count++] = add[k];
        }
        g_envp = env;
    }
    if (fork_section) {                // first: hold the parent's addresses before anything else takes them
        extern int fork_child_reserve(uint64_t);
        if (!fork_child_reserve(fork_section)) DIE("--fork: bad fork handoff\n");
    } else if (i >= argc) usage();
    size_t n = strlen(root_dir);
    if (n && (root_dir[n - 1] == '\\' || root_dir[n - 1] == '/')) root_dir[n - 1] = 0;
    char dyld[LD_PATH];
    snprintf(dyld, sizeof dyld, "%s\\usr\\lib\\dyld", root_dir);
    int dyld_on_ntfs = file_exists(dyld);

    tmark("arguments read, addresses held");
    tls_idx = TlsAlloc();
    if (tls_idx >= 64) DIE("TLS index %lu outside TEB TlsSlots\n", tls_idx);
    AddVectoredExceptionHandler(1, veh);
    watch_init();
    kern_init();
    if (sigstate) sig_set_exec_state(sigstate);   // execve: our pid etc. (before the server hears from us)
    xnuwin_windows_start = !exec_path && !fork_section;
    tmark("kern_init");
    swapblk *b = thread_attach(0);     // connects to xnuwin-server
    tmark("server connected");
    sig_init();
    extern void commpage_init(void);
    extern void bsd_init(const char *root_dir);
    commpage_init();
    tmark("commpage");
    bsd_init(root_dir);
    tmark("bsd_init");
    { extern int vfs_exists(const char *); if (!dyld_on_ntfs && !vfs_exists("/usr/lib/dyld")) DIE("no /usr/lib/dyld under the root %s (--root)\n", root_dir); }
    for (int k = 0; k < nvfs; k++) { extern void bsd_stdio_vfs(const char *); bsd_stdio_vfs(vfs_stdio[k]); }
    for (int k = 0; k < npty; k++) { extern void bsd_stdio_pty(const char *); bsd_stdio_pty(pty_stdio[k]); }
    for (int k = 0; k < nfd; k++) { extern void bsd_exec_fd(const char *); bsd_exec_fd(fd_specs[k]); }
    for (int k = 0; k < nkids; k++) { extern void xnuwin_child_take(const char *); xnuwin_child_take(kids[k]); }
    inject_init(root_dir);             // before anything is mapped (fork children map more later)
    tmark("inject_init");

    if (fork_section) {                // a fork child: the parent's memory has everything dyld built (never returns)
        extern void fork_child_finish(swapblk *);
        fork_child_finish(b);
    }

    char exe[LD_PATH], mac[LD_PATH];
    if (argv[i][0] == '/' && argv[i][1] != '/') {      // a macOS path: under the root (xnuwin /bin/bash)
        snprintf(exe, sizeof exe, "%s%s", root_dir, argv[i]);
        for (char *c = exe; *c; c++) if (*c == '/') *c = '\\';
    } else if (!GetFullPathNameA(argv[i], sizeof exe, exe, NULL)) usage();
    if (exec_path) snprintf(mac, sizeof mac, "%s", exec_path);
    else {                             // the macOS path of a file under the root (else its Windows path, /-separated)
        size_t rn = strlen(root_dir);
        snprintf(mac, sizeof mac, "%s", !_strnicmp(exe, root_dir, rn) && exe[rn] == '\\' ? exe + rn : exe);
        for (char *c = mac; *c; c++) if (*c == '\\') *c = '/';
    }
    // An app bundle started from Windows begins in "/", as launchd and LaunchServices start every app. A Windows
    // folder outside the root has no macOS path, so getcwd() fails, and code that doesn't check it breaks: OpenCL
    // builds a CFString of the buffer for its -I options, and CoreImage's kernels crashed in CFRelease(NULL).
    // Command-line programs keep the Windows folder, so their relative arguments still work.
    if (!exec_path && mac[0] == '/' && strstr(mac, ".app/Contents/MacOS/")) {
        char cwd[LD_PATH];
        size_t rn = strlen(root_dir);
        DWORD k = GetCurrentDirectoryA(sizeof cwd, cwd);
        if (k && k < sizeof cwd && (_strnicmp(cwd, root_dir, rn) || (cwd[rn] && cwd[rn] != '\\')))
            SetCurrentDirectoryA(root_dir);
    }
    int ac = argc - i;
    char **av = calloc((size_t)ac + 1, sizeof *av);
    for (int k = 0; k < ac; k++) av[k] = k == 0 ? (char *)(argv0 ? argv0 : mac) : argv[i + k];

    // "#!interpreter [arg]", as XNU's exec does: the interpreter runs, with the script's path
    // in place of argv[0]'s program (scripts of scripts, a few levels)
    for (int hop = 0; hop < 4; hop++) {
        char line[512] = "";
        ntfs_program(exe, sizeof exe, mac);
        HANDLE h = CreateFileA(exe, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
        DWORD got = 0;
        if (h != INVALID_HANDLE_VALUE) { ReadFile(h, line, sizeof line - 1, &got, NULL); CloseHandle(h); }
        else {                                             // in the system volume
            extern const uint8_t *vfs_slurp(const char *, uint64_t *);
            uint64_t sz = 0;
            const uint8_t *b = vfs_slurp(mac, &sz);
            if (b) { got = (DWORD)(sz < sizeof line - 1 ? sz : sizeof line - 1); memcpy(line, b, got); }
        }
        line[got] = 0;
        if (got < 3 || line[0] != '#' || line[1] != '!') break;
        char *nl = strpbrk(line, "\r\n"); if (nl) *nl = 0;
        char *interp = line + 2;
        while (*interp == ' ' || *interp == '\t') interp++;
        char *arg = interp + strcspn(interp, " \t");
        if (*arg) { *arg++ = 0; while (*arg == ' ' || *arg == '\t') arg++; }
        if (interp[0] != '/') break;
        char **nav = calloc((size_t)ac + 3, sizeof *nav);
        int k = 0;
        nav[k++] = _strdup(interp);
        if (*arg) { char *e = arg + strlen(arg); while (e > arg && (e[-1] == ' ' || e[-1] == '\t')) *--e = 0; nav[k++] = _strdup(arg); }
        nav[k++] = _strdup(mac);                                 // the script, by its path
        for (int j = 1; j < ac; j++) nav[k++] = av[j];
        av = nav; ac = k;
        snprintf(mac, sizeof mac, "%s", interp);
        snprintf(exe, sizeof exe, "%s%s", root_dir, interp);
        for (char *c = exe; *c; c++) if (*c == '/') *c = '\\';
    }

    // apple[]: what XNU's exec passes besides argv and envp
    static char exec_s[LD_PATH + 32], munge_s[48], entropy_s[96], th_port_s[32];
    uint64_t rnd[3] = { 0 };
    extern NTSTATUS WINAPI BCryptGenRandom(void *, unsigned char *, ULONG, ULONG);
    BCryptGenRandom(NULL, (unsigned char *)rnd, sizeof rnd, 2 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */);
    rnd[0] |= 1;                       // never 0: libpthread refuses a zero token
    snprintf(exec_s, sizeof exec_s, "executable_path=%s", mac);
    snprintf(munge_s, sizeof munge_s, "ptr_munge=0x%llx", (unsigned long long)rnd[0]);
    snprintf(entropy_s, sizeof entropy_s, "malloc_entropy=0x%llx,0x%llx", (unsigned long long)rnd[1], (unsigned long long)rnd[2]);
    snprintf(th_port_s, sizeof th_port_s, "th_port=0x%x", b->thread_port);   // libpthread's main thread port
    char *apple[] = { exec_s, munge_s, entropy_s, th_port_s, NULL };

    {   // who we are, for the process list (procs.c) and proc_info (launchd identifies its callers so)
        extern DWORD xnuwin_ppid(void);
        procs_announce(b, xnuwin_ppid(), mac, ac, av);
        if (exec_from) bsd_exec_ready(exec_from);
    }
    extern void xnuwin_dyld_boot(swapblk *, const char *, const char *, const char *, int, char **, char **, char **);
    tmark("to dyld");
    { const char *s = strrchr(mac, '/'), *lan = getenv("XNUWIN_LAN"); apple_listener = listens(s ? s + 1 : mac) && !(lan && *lan == '1'); }
    xnuwin_dyld_boot(b, root_dir, exe, mac, ac, av, g_envp, apple);   // never returns
}
