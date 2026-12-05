#!/bin/sh
# In mstorsjo/llvm-mingw, /src = xnuwin: disassemble around a file offset of a
# Mach-O under apple/root ("@file+0x..." in crash reports).
#   dis-off.sh /usr/lib/system/libsystem_malloc.dylib 0x25299 [bytes before, default 32]
f=/src/apple/root$1; off=$(($2)); back=${3:-32}
base=$(llvm-objdump --macho --private-headers "$f" | awk '/segname __TEXT$/ {getline; print $2; exit}')
va=$((base + off))
llvm-objdump --macho -d --no-show-raw-insn --start-address=$((va - back)) --stop-address=$((va + 16)) "$f" | tail -n +2
