#!/bin/sh
# Builds the plugin and the tests into gpu/out/, in gpu/. Docker only, nothing installed locally:
#   docker run --rm -v "${PWD}:/src" -w /src mstorsjo/llvm-mingw:latest sh build.sh
# No SDK and no Apple files: macOS code links against libSystem.tbd and runs against Apple's real libraries.
# The bridge (bridge/, metal2vulkan's runtime) is built apart, in its own image: .\scripts\rust.ps1 scripts\build-bridge.sh
set -e
mkdir -p out /tmp/ldbin
ln -sf "$(command -v lld)" /tmp/ldbin/ld64.lld; export PATH="/tmp/ldbin:$PATH"
MAC="clang -target x86_64-apple-macos13 -O1 -Wall -ffreestanding -fno-builtin -fno-stack-protector -fno-stack-check -nostdlib -fuse-ld=lld"
B=out/XnuwinMetal.bundle/Contents
mkdir -p $B/MacOS $B/Frameworks
cp metal/Info.plist $B/Info.plist
$MAC -bundle -o $B/MacOS/XnuwinMetal metal/plugin.c metal/objc.c metal/host.c metal/buffer.c metal/queue.c metal/library.c metal/texture.c libSystem.tbd
# the Vulkan loader the bridge runs on: Windows' own, through xnuwin's host calls
$MAC -dynamiclib -install_name @loader_path/libvulkan.1.dylib -o $B/Frameworks/libvulkan.1.dylib metal/vkfwd.c libSystem.tbd
if [ -f out/libxnuwin_m2v.dylib ]; then cp out/libxnuwin_m2v.dylib $B/Frameworks/; else echo "note: no out/libxnuwin_m2v.dylib yet (scripts/build-bridge.sh)"; fi
$MAC -Wl,-e,_main -o out/mtldev test/mtldev.c libSystem.tbd
$MAC -Wl,-e,_main -o out/mtlblit test/mtlblit.c libSystem.tbd
$MAC -Wl,-e,_main -o out/mtladd test/mtladd.c libSystem.tbd
$MAC -Wl,-e,_main -o out/mtltri test/mtltri.c libSystem.tbd
A=out/MtlWin.app/Contents
mkdir -p $A/MacOS
$MAC -Wl,-e,_main -o $A/MacOS/mtlwin test/mtlwin.c libSystem.tbd
cp test/MtlWin-Info.plist $A/Info.plist
echo "built: out/XnuwinMetal.bundle out/mtldev out/mtlblit out/mtladd out/mtltri out/MtlWin.app"
