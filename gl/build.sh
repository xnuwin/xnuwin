#!/bin/bash
# Builds XnuwinGL.dylib and its test, with no SDK and no Apple files:   CLANG=clang LD64=ld64.lld PY=python build.sh OUT
set -e; mkdir -p "$1"; O=$(cd "$1" && pwd); cd "$(dirname "$0")"; ${PY:-python3} gen.py gltable.txt > "$O/stubs.h"
printf -- '--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos ]\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ x86_64-macos ]\n    symbols: [ dyld_stub_binder, _exit, _printf ]\n...\n' > "$O/libSystem.tbd"
F="--target=x86_64-apple-macos12 -O2 -ffreestanding -fno-stack-protector -Wall -Wno-misleading-indentation -Wno-incompatible-library-redeclaration -Wno-unused -Wno-deprecated-non-prototype"
L="-arch x86_64 -platform_version macos 12.0 15.0 -undefined dynamic_lookup -adhoc_codesign"
"${CLANG:-clang}" $F -I"$O" -c glbridge.c -o "$O/glbridge.o" && "${LD64:-ld64.lld}" $L -dylib -install_name /Library/Xnuwin/XnuwinGL.dylib -o "$O/XnuwinGL.dylib" "$O/glbridge.o" OpenGL.tbd "$O/libSystem.tbd"
for t in test/*.c; do n=$(basename $t .c); "${CLANG:-clang}" $F -c $t -o "$O/$n.o" && "${LD64:-ld64.lld}" $L -o "$O/$n" "$O/$n.o" OpenGL.tbd "$O/libSystem.tbd"; done
