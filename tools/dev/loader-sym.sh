#!/bin/sh
# Name an offset in out/xnuwin.exe (a "loader crashed ... xnuwin.exe+0x..." report), in the llvm-mingw image:
#   sh tools/dev/loader-sym.sh 0x69B0
base=$(llvm-objdump -p out/xnuwin.exe | awk '/ImageBase/ {print $2}')
llvm-symbolizer --obj=out/xnuwin.exe "$(printf '0x%x' $(( 0x$base + $1 )))"
