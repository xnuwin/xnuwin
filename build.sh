#!/bin/sh
# Builds everything into out/. Runs inside the mstorsjo/llvm-mingw Docker image; from PowerShell, in this folder:
#   docker run --rm -v "${PWD}:/src" -w /src mstorsjo/llvm-mingw:latest sh build.sh
# No SDK and no Apple files: the macOS programs link against test/libSystem.tbd, a text list of the symbols they
# use, and run against Apple's real libSystem in the root.
set -e
mkdir -p out /tmp/ldbin
ln -sf "$(command -v lld)" /tmp/ldbin/ld64.lld
export PATH="/tmp/ldbin:$PATH"

# Windows side
WIN="x86_64-w64-mingw32-clang -O2 -Wall -Wextra"
$WIN -o out/xnuwin.exe loader/xnuwin.c loader/dyldboot.c loader/kern.c loader/bsd.c loader/inject.c \
     loader/fork.c loader/procs.c loader/fdinfo.c loader/signal.c loader/psynch.c loader/psynch_rw.c loader/pty.c loader/vfs.c loader/shreg.c loader/mem.c loader/workq.c loader/commpage.c loader/names.c loader/watch.c loader/vnwatch.c loader/fsevents.c loader/hostcall.c loader/sock.c loader/necp.c common/inject_scan.c \
     -lbcrypt -lsynchronization -lpsapi -lwinmm -lws2_32                    # the shim: one per macOS process
$WIN -o out/xnuwin-server.exe server/server.c server/vfs.c server/ondemand.c server/shreg.c server/sysvol.c server/apfs.c server/dnssd.c -ladvapi32 -luser32 -lwinmm -lws2_32   # Mach IPC, mounts, host names
$WIN -o out/xnuwin-display.exe display/xnuwin-display.c display/seamless.c display/sound.c -lole32 -ld3d12 -ldxgi -ldxguid -luser32 -lgdi32 -lwinmm   # the screen, or each window (seamless)
$WIN -o out/xnuwin-setup.exe setup/xnuwin-setup.c setup/hfs.c setup/payload.c setup/inflate.c setup/xz.c server/apfs.c   # builds a root from the installer
$WIN -o out/xnuwin-prep.exe prep/xnuwin-prep.c common/inject_scan.c    # prepares a root once (injection index)
$WIN -o out/conpty.exe test/conpty.c                                    # tests: interactive programs in a pseudoconsole
$WIN -o out/apfs-tool.exe test/apfs-tool.c server/apfs.c               # tests: the APFS reader on its own

# macOS side
MAC="clang -target x86_64-apple-macos13 -O1 -Wall -ffreestanding -fno-builtin \
     -fno-stack-protector -fno-stack-check -nostdlib -fuse-ld=lld"
# what tools/setup-session.ps1 puts in the root
mkdir -p out/XnuwinHID.plugin/Contents/MacOS
$MAC -bundle -o out/XnuwinHID.plugin/Contents/MacOS/XnuwinHID hid/XnuwinHID.c test/libSystem.tbd   # keyboard and pointer
cp hid/Info.plist out/XnuwinHID.plugin/Contents/Info.plist
mkdir -p out/XnuwinSound.driver/Contents/MacOS; cp sound/Info.plist out/XnuwinSound.driver/Contents/Info.plist
$MAC -bundle -Wl,-adhoc_codesign -o out/XnuwinSound.driver/Contents/MacOS/XnuwinSound sound/XnuwinSound.c test/libSystem.tbd   # sound output: /Library/Audio/Plug-Ins/HAL
CLANG=clang LD64=ld64.lld bash gl/build.sh out/gl && cp out/gl/XnuwinGL.dylib out/          # OpenGL on the PC's graphics card
$MAC -Wl,-e,_main -o out/xnuwin-dnssd helper/dnssd.c test/libSystem.tbd          # host names for Network.framework
$MAC -Wl,-e,_main -o out/xnuwin-mds session/mds.c test/libSystem.tbd             # Spotlight's server: no results
cc -O1 -Wall -o /tmp/entitle tools/entitle.c                                     # (runs here: adds entitlements)
$MAC -Wl,-e,_main -Wl,-adhoc_codesign -o out/xnuwin-session session/session.c test/libSystem.tbd   # the login
/tmp/entitle out/xnuwin-session com.apple.private.SkyLight.loginwindow com.apple.private.skylight.unconditional-activation
# helpers the Windows side runs under xnuwin
$MAC -Wl,-e,_main -o out/xnuwin-winlist display/winlist.c test/libSystem.tbd     # the on-screen windows (seamless)
$MAC -Wl,-e,_main -o out/xnuwin-decmpd helper/decmpd.c test/libSystem.tbd        # decmpfs, with Apple's libcompression
# test programs (rawpatch: Apple's RawImagePatch, for building the cryptexes)
for t in hello mach ipc bench sidt rawpatch psynch rwlock xpc portset svcping uidraw symdump objcimp fileport surface pty strfind locks opencl hidsys dtimer appstate homenode vkhost kproc nosenders; do $MAC -Wl,-e,_main -o out/$t test/$t.c test/libSystem.tbd; done
echo "built: out/"
