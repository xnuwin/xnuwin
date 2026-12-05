#!/bin/sh
# In mstorsjo/llvm-mingw, /src = xnuwin: disassemble out/xnuwin.exe at offsets
# that crash reports print ("xnuwin.exe (loader) @file+0x..."); the function's
# label shows in the listing.
#   exesym.sh 0xEF60 ...
f=/src/out/xnuwin.exe
base=$(llvm-objdump -p "$f" | awk '/^ImageBase/ {print $2}')
for off in "$@"; do
  va=$(( 0x$base + off ))
  echo "== @file+$off"
  llvm-objdump -d --no-show-raw-insn --start-address=$((va - 48)) --stop-address=$((va + 8)) "$f" | tail -n +6
done
