# The whole macOS desktop in one window

The menu bar, the Dock, widgets, wallpaper, Finder and the apps, with sound and with OpenGL on the PC's graphics card,
in one Windows window that you can resize. (`tools\start-session.ps1`, each Mac window as a Windows window, is still there.)

## Install

You need 64-bit Windows, about 40 GB of free disk space (it keeps 25 GB), 16 GB of RAM or more, and Apple's `InstallAssistant.pkg`.
We test macOS Sequoia 15.8.3 (24H241) on Windows 10 22H2. In PowerShell, in the unzipped folder:

```powershell
powershell -ExecutionPolicy Bypass -File tools\install-macos.ps1 -Installer $env:USERPROFILE\Downloads\InstallAssistant.pkg
powershell -ExecutionPolicy Bypass -File tools\setup-desktop.ps1
powershell -ExecutionPolicy Bypass -File tools\start-desktop.ps1
powershell -ExecutionPolicy Bypass -File tools\stop-session.ps1
```

The last one stops the Mac. With another place, give every script the same `-Root`.

## Settings

| Setting | What it does |
|---|---|
| `-Mode fit`, `full`, `1440x900` | the window's size; `fit` follows the window when you resize it |
| `-Retina` | twice the pixels, for a sharp screen with a high resolution |
| `-Apps Finder,Terminal` | what opens at the start |
| `$env:XNUWIN_PROCESS_GB = '12'` | the most memory one Mac program may take (0: no limit) |
| `$env:XNUWIN_NCPU = '12'` | tells macOS of fewer processors than the PC has |
| `$env:XNUWIN_GL = '0'` | OpenGL on the processor instead of the graphics card |

## What does not work

- Finder's search finds names, kinds, dates, sizes, tags and the text of plain-text files, not text in PDF or Word files.
- No Bluetooth of its own: Windows keeps the adapter.
- The picture stands still while you drag the window's edge.
- `git`, `clang` and Swift are only Apple's placeholders; we did not test Apple's developer tools.
- An app or one of Apple's helpers may crash. `nslookup` hangs.
- OpenGL was only tried with an NVIDIA card (RTX 3060). Metal is xnuwin's own separate download; we did not test it with this build.

It does not protect you as a Mac does: use no accounts or files in it that matter to you.
