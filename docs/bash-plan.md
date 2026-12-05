# Plan: Apple's `/bin/bash` on xnuwin

Goal: run the unmodified x86_64 `/bin/bash` (bash 3.2.57) from macOS 26, with Apple's own system libraries, natively on Windows. The repo ships no Apple files; they come from the user's own Mac.

## The ladder (acceptance tests, in order)
| Step | Command | Proves |
|---|---|---|
| 1 | `/usr/bin/true` → exit 0 | Apple's libSystem initializes on xnuwin: dyld services, malloc, pthread, the commpage |
| 2 | `/bin/echo hello` | stdout, argv, exit |
| 3 | `/bin/cat <file>` | open/read/fstat, path mapping |
| 4 | `/bin/ls -la /usr/lib` | directory enumeration, stat, (user-name lookup failing gracefully) |
| 5 | `bash -c 'echo $((6*7))'` | bash starts; builtins only, no processes |
| 6 | `bash -c 'ls \| cat'` | fork, exec, pipes, wait |
| 7 | `bash script.sh` with `$(...)`, subshells, `trap` | real fork, SIGCHLD, signals |
| 8 | interactive `bash` in Windows Terminal | termios over the console, readline, Ctrl+C, job control |

Every step gets a scripted test that compares output with the same command on the Mac.

## Work packages

### A. Inputs and tooling (first; no Apple code involved)
- **`tools/collect-from-mac.sh`**, run by the user on their Mac. It packs a tarball with:
  - `/bin/bash`, `/bin/echo`, `/bin/cat`, `/bin/ls`, `/usr/bin/true`
  - the x86_64 dyld shared cache: main file plus subcaches, from the OS cryptex `…/System/Library/dyld/`
  - the `xterm-256color` terminfo entry
  - `sw_vers` output
  
  It unpacks into a git-ignored `apple/` folder.
- **Syscall trace (`XNUWIN_STRACE=1`):** every BSD syscall, Mach trap and MIG id with arguments and result. This drives the "run, hit the next missing call, implement it" loop.
- **Fat (universal) binaries:** pick the x86_64 slice. `/bin/*` on macOS 26 is universal.

### B. Apple's dyld shared cache
- **Reader:** cache header, mappings, subcaches, image list, finding a dylib by install name, export tries.
- **Server maps the cache as the shared region** at our base, instead of the per-dylib linking we have now:
  - Code and LINKEDIT come straight from the cache files as read-only/executable file mappings, shared through the Windows file cache at no extra memory cost.
  - The DATA mappings are copied into a pagefile section and re-slid once using the cache's slide info. That takes the slide from the cache's 0x7FF8… base, which collides with Windows' system DLLs, to 0x6000….
- **Syscalls inside Apple's real `libsystem_kernel`**, prepared once in the server so the pages stay shared:
  - Its syscall stubs are 10 bytes: `mov eax,N` + `mov r10,rcx` + `syscall`, in either order.
  - Each one becomes `mov eax,N` + `call <trampoline next to the region>`, which enters our gate. Same length, and only at these exact byte patterns.
  - This keeps Apple's own wrappers, `cerror` and MIG stubs, instead of reimplementing roughly 1,500 exports. Our own `libsystem_kernel` stays for our freestanding tests.
  - `%gs` is unaffected: the TEB swap still needs no patching.
- **Commpage at 0x7FFFFFE00000** (Apple's fixed address, read directly by cache code): CPU capabilities, page size, timebase and the time-of-day fields used by `mach_absolute_time` and `gettimeofday`.
- **Being dyld:**
  - Run `libSystem.B.dylib`'s initializer the way dyld does, with `ProgramVars`.
  - Supply the `apple[]` strings: `executable_path=`, `ptr_munge=`, `main_stack=`, `malloc_entropy=` and so on.
  - Provide the dyld4 runtime API object that libdyld calls into: `_dyld_get_image_header`, `dladdr`, `_dyld_register_func_for_add_image`, thread-local variable bootstrap, `_NSGetExecutablePath` and the rest. Its layout comes from Apple's open-source dyld release that matches macOS 26.
- **Verification:**
  - Check libpthread's TSD slot numbers against our TEB-swap keep-list (slot 6 = NT Self, slot 12 = NT PEB) before the first run.
  - Refuse binaries with `LC_ENCRYPTION_INFO` `cryptid != 0`. We never decrypt Apple-protected code.

### C. Kernel surface for steps 1–5
- **Identity and limits:** `getuid`/`geteuid`/`getgid`/`getegid`, `issetugid`, `getrlimit`/`setrlimit`.
- **System information:** `sysctl` and `sysctlbyname` (`hw.ncpu`, `hw.pagesize`, `hw.memsize`, `kern.osversion`, `kern.argmax` and so on), `getentropy`.
- **Process inspection:** `csops` (report "not restricted"), `proc_info`.
- **Memory:** `mprotect`, `madvise`, and file-backed `mmap`.
  - Task-local MIG calls (`mach_vm_map`, `mach_vm_region`, `mach_vm_read`, …) sent to our own task port are handled **in the loader**, because only the process itself can change its address space.
  - That also means tracking every macOS allocation, which fork needs anyway.
- **Files:**
  - `open`/`openat` with Darwin flag values, `close`, `read`/`write`/`pread`/`pwrite`, `lseek`, `dup`/`dup2`, `fcntl` (`F_GETPATH`, `F_SETFD`, …)
  - `stat64`/`fstat64`/`lstat64`/`fstatat64` in Darwin's struct layout, `access`, `readlink`, `getdirentries64`, `statfs64`, `getattrlist` where it's needed
  - `chdir`/`fchdir`, `umask`
- **Per-process fd table:** Darwin fds map to Windows handles. It is inherited by child processes.
- **Path mapping:**
  - `/` maps to the root folder, `/tmp` to `%TEMP%`, and `/dev/null` to `NUL`.
  - `/dev/tty` and stdio map to the console.
  - The home folder mapping is configurable.
- **Console:** `ioctl` `TIOCGWINSZ`/`TIOCGETA`, so `isatty` works and the window size is right. The console runs in VT mode.
- **Time:** `gettimeofday` fallback, `mach_timebase_info`.
- **User lookups:** `getpwuid` goes to opendirectoryd over XPC. Unknown services must fail cleanly (bootstrap lookup error), so `ls -l` prints numeric ids instead of hanging.

### D. Processes, for steps 6–7
- **`posix_spawn`, `execve` and `wait4`:**
  - New processes are new `xnuwin.exe` instances, inheriting the fd table and environment.
  - `execve` keeps the pid as Cygwin does: the old process becomes a stub that waits and forwards the exit status and signals.
  - `wait4` returns Darwin-encoded status.
- **`fork`**, Cygwin-style:
  1. The parent starts a new loader in fork-child mode.
  2. The child maps the shared region and host page at the same fixed addresses, which is free thanks to the fixed layout.
  3. It recreates every tracked private allocation at the same address and copies the contents: images' private pages, heaps, the calling thread's stack and its TSD.
  4. It duplicates the fd handles and resumes from the parent's saved register state with `rax = 0`.
  
  Only the forking thread survives, as POSIX requires. The child gets a fresh Mach task in the server, with only its special ports.
- **Pipes:** anonymous pipes, `SIGPIPE` and `EPIPE`.
- **Signals:**
  - `sigaction` records the handler and libsystem_platform's `_sigtramp`.
  - Delivery suspends the target thread, writes a Darwin signal frame on its macOS stack and redirects `rip` to the trampoline. `sigreturn` restores the context.
  - A thread currently inside the gate (Windows code) receives the signal on its way back to macOS code.
  - `kill` between processes goes through xnuwin-server, and Ctrl+C becomes `SIGINT` for the foreground group.
  - `SIGCHLD` fires on child exit.

### E. Interactive shell, for step 8
- termios on the Windows console: raw/cooked mode, echo, `VT` input sequences for readline.
- Process groups and `tcsetpgrp` for job control.
- Window-size changes become `SIGWINCH`.

## Order
1. **A**, then **B**: the riskiest unknowns are in the cache and dyld emulation, and step 1 (`true`) proves them.
2. **C**: steps 2–5.
3. **D**: steps 6–7. `fork` is the largest single piece, and it can be built and tested with our own freestanding binaries before Apple's libraries even load.
4. **E**: step 8.

## Risks
| Risk | Mitigation |
|---|---|
| Cache mappings not aligned to Windows' 64 KB granularity | Copy the affected mappings into pagefile sections. This costs memory, so measure it. |
| x86_64 cache slide-info version differs from what we expect (v2) | Read the header first; implement whichever version is used. |
| dyld4 API object layout | Take it from the matching open-source dyld release; fail loudly on unknown entries. |
| TSD slot 6/12 assumptions wrong | Verify against libpthread before step 1; the keep-list is one table. |
| Commpage or host page address taken by a Windows DLL | Reserve both first thing at startup; report clearly if it fails. |
| Fork correctness (missed allocations, handles) | All macOS memory goes through one tracked VM layer; fork tests with our own binaries first. |
| Syscall gate cost: every call copies 2 × 2 KB of TSD | Swap only the slots macOS actually uses once they are known. |

## Not in scope
GUI, WindowServer and AppKit. Also Apple's launchd/XPC protocol, beyond failing cleanly.
