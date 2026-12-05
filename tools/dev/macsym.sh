#!/bin/sh
# In mstorsjo/llvm-mingw, /src = xnuwin: name the functions at file offsets of a
# Mach-O under apple/root (what --dyld crash reports print as "@file+0x...").
#   macsym.sh /usr/lib/dyld 0x84196 0x29BD9 ...
f=/src/apple/root$1; shift
# __TEXT starts at file offset 0, so vmaddr = __TEXT vmaddr + file offset
base=$(llvm-objdump --macho --private-headers "$f" | awk '/segname __TEXT$/ {getline; print $2; exit}')
syms=$(llvm-nm --numeric-sort --defined-only "$f" 2>/dev/null | grep -E ' [tT] ')
for off in "$@"; do
  va=$(printf '%016x' $((base + off)))
  best=$(echo "$syms" | awk -v va="$va" '$1 <= va { b = $1 " " $3 } END { print b }')
  printf '%s  %s+0x%x\n' "$off" "${best#* }" $((0x$va - 0x${best%% *}))
done
