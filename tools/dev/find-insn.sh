#!/bin/sh
# In mstorsjo/llvm-mingw, /src = xnuwin: list every instruction matching a
# pattern (e.g. sidt) in Mach-Os under apple/root, with the lines after it.
#   find-insn.sh sidt 4 /usr/lib/system/*.dylib /usr/lib/dyld
pat=$1; after=$2; shift 2
for m in "$@"; do
  for f in /src/apple/root$m; do
    llvm-objdump --macho -d --no-show-raw-insn "$f" 2>/dev/null | grep -A"$after" -E "	$pat" | sed "s|^|${f#/src/apple/root}: |"
  done
done
