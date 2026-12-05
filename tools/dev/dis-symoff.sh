#!/bin/sh
# In mstorsjo/llvm-mingw, /r = macOS root: disassemble a window around symbol+offset (what crash reports print)
#   dis-symoff.sh System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface ____ioSurfaceConnectInternal_block_invoke 0xf0a [before] [after]
f="/r/$1"; sym="$2"; off="$3"
a=$(llvm-nm --defined-only "$f" | awk -v s="$sym" '$3 == s {print $1; exit}')
[ -z "$a" ] && { echo "symbol $sym not found"; exit 1; }
sh "$(dirname "$0")/dis-at.sh" "$1" $((0x$a + off)) "${4:-30}" "${5:-6}"
