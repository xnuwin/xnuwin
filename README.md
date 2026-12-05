# xnuwin

Run unmodified x86_64 macOS programs on Windows, natively, with no virtual machine. xnuwin does for each macOS
process what Apple's XNU kernel would do (its system calls, Mach IPC, memory, signals) and leaves everything else to
Apple's own code: dyld, libSystem, the frameworks, launchd, WindowServer. Each macOS window can be its own Windows
window.

You bring macOS Sequoia's installer from Apple; xnuwin builds a macOS root from it and runs it. No Apple file is in
this repository or needed to build it.

![Safari on Windows under xnuwin, showing Wikipedia's article on Darwin](docs/images/safari.png)

*Apple's Safari 18.6, unmodified, in a window of its own on Windows 11. Each macOS app gets its own taskbar button
with its own icon:*

<img src="docs/images/taskbar.png" alt="Finder, Safari and Terminal on the Windows taskbar" width="216">

## What works

- **The command line:** zsh and bash (line editing, job control, signals), and the tools of a macOS install.
- **The network:** `curl`, and NSURLSession over HTTPS (HTTP/2, certificates checked by macOS's own trustd), with
  host names from Windows.
- **A desktop session, seamless:** Finder, Terminal and Safari as Windows windows, with keyboard and mouse. Safari
  loads and draws web pages.

It is a research project: expect crashes and missing pieces. [docs/internals.md](docs/internals.md) says in detail
what works, what doesn't yet, and why.

## 3D and Metal

Windows are drawn by the CPU today, as WindowServer does on a Mac without a usable GPU. The groundwork for the GPU is
in place: a macOS process is a Windows process, so macOS code can call Windows' own Vulkan driver directly, in the
same address space and with the same memory, with no protocol or copies in between (`test/vkhost.c` fills a buffer
on the GPU that way). That is the way to Apple's Metal: a Metal plugin whose device runs on Vulkan, and xnuwin
already publishes the GPU to Metal as a Mac's kernel would. The plugin is being developed separately and is not part
of this release; with it, Metal finds the PC's GPU (an NVIDIA RTX 4070 in testing), compute kernels run on it, and an
AppKit app's Metal layer draws at 60 frames a second. See "The GPU" in [docs/internals.md](docs/internals.md).

## No driver, no admin rights

xnuwin is a user-mode shim: every macOS process is an ordinary Windows process running as you, and the kernel's
part is done in that process and in a server beside it. Nothing is installed into Windows: no driver, no service, no
administrator rights, not even Developer Mode. Removing it is deleting two folders.

A kernel driver could catch macOS system calls directly, but Windows loads only drivers signed through Microsoft, so
it would be a project in itself, and a driver bug takes the whole machine down. The shim is lighter and easier to
try. A signed driver may come later, to let macOS programs run with no changes made to their code in memory.

## Compared with a virtual machine

- **The CPU:** macOS code runs directly on the processor, as it would on an Intel Mac: no emulation, no hypervisor.
  Every macOS thread is a Windows thread, which Windows schedules on all cores along with everything else.
- **Memory:** nothing is set aside for a guest. Each macOS process takes what it uses and gives it back when it
  exits. Apple's shared libraries (the dyld shared cache, several GB) are mapped once and shared by every macOS
  process, as on a Mac, and Windows pages them in only as they are used.
- **Files:** the macOS root is a folder on your disk. The files macOS programs write (in your macOS home folder, for
  example) are ordinary Windows files.
- **Windows:** each macOS window is a Windows window, on the taskbar and in Alt+Tab, beside your other apps.
- **The costs:** each macOS process is a whole Windows process; a desktop session runs about 130 of them, 4 to 6 GB
  in all. There is no macOS kernel, so nothing that needs a kernel extension or a driver of its own works, and
  graphics are drawn by the CPU for now.

## Requirements

- Windows 11 x64. Developer Mode is optional: with it, macOS's symlinks in the root are Windows symlinks; without it
  they are xnuwin's own links, which xnuwin follows itself. Both work the same.
- macOS Sequoia's `InstallAssistant.pkg`, from Apple (about 15 GB). It must be Sequoia (macOS 15), the last macOS
  for Intel Macs.
- About 40 GB of free disk while installing (20 GB after), and 16 GB of RAM or more: a desktop session takes about
  4 to 6 GB of memory.

## Quick start

Download the latest zip from [Releases](https://github.com/xnuwin/xnuwin/releases), unzip it, and in PowerShell,
in the unzipped folder:

```powershell
# 1. make the macOS root from Apple's installer (about 10 minutes, into %USERPROFILE%\.macos)
powershell -ExecutionPolicy Bypass -File tools\install-macos.ps1 -Installer $env:USERPROFILE\Downloads\InstallAssistant.pkg

# 2. a macOS shell, in this console
.\out\xnuwin.exe /bin/zsh -i

# 3. or a desktop session: the apps as Windows windows
powershell -ExecutionPolicy Bypass -File tools\start-session.ps1 -Apps Finder,Safari
powershell -ExecutionPolicy Bypass -File tools\stop-session.ps1

# more apps, from Windows, while a session runs
.\out\xnuwin.exe /System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal

# to remove it: stops the session and deletes the macOS root (it asks first)
powershell -ExecutionPolicy Bypass -File tools\uninstall-macos.ps1
```

`install-macos.ps1` can be run again after it stopped: each step is skipped when its result is there.
`start-session.ps1` stops the session if Windows runs low on memory (`-MinFreeGB`, 3 by default); its logs are in
`out\logs`. xnuwin changes nothing on Windows outside the root and its own folder, so `uninstall-macos.ps1` and then
deleting the folder remove it all.

## Building

With [Docker](https://www.docker.com/) only (the `mstorsjo/llvm-mingw` image; nothing is installed on Windows), in a
clone of this repository:

```powershell
docker run --rm -v "${PWD}:/src" -w /src mstorsjo/llvm-mingw:latest sh build.sh
```

The programs land in `out\`, where the scripts look for them, so a clone works as an unzipped release does. After a
rebuild, `tools\setup-session.ps1` refreshes what the session uses in the root. `release.sh` packs `out\` into a
release zip; [docs/releasing.md](docs/releasing.md) says how a release is made.

## Layout

| Folder | What |
|---|---|
| `loader/` | `xnuwin.exe`, one per macOS process: maps the program and dyld, and serves its system calls |
| `server/` | `xnuwin-server.exe`: Mach IPC, the mounted macOS volumes, IOKit, host names; it starts the display |
| `display/` | `xnuwin-display.exe`: the screen, or each window as its own Windows window (seamless) |
| `setup/`, `prep/` | the native steps of the install: Apple's archive and disk image formats, APFS, the injection index |
| `session/` | macOS programs of our own a session needs (the login, a Spotlight stand-in), and the lean service list: [docs/session.md](docs/session.md) |
| `helper/`, `hid/` | more of our own macOS programs: host names for Network.framework, decmpfs, keyboard and pointer |
| `tools/` | install and uninstall, session start and stop; `tools/dev/` has the developers' helpers |
| `.github/` | the pipeline: builds a release zip for each tag |
| `test/` | test programs and scripts |
| `docs/` | how it works, notes per macOS daemon, plans |

## Legal

xnuwin contains no Apple code and ships none: you download macOS from Apple yourself, and the install happens on your
machine. Apple's macOS license allows running macOS only on Apple-branded hardware; whether your use is allowed is
yours to check.

xnuwin is released under the [MIT license](LICENSE).
