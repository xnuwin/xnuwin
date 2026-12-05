#!/bin/sh
# In mstorsjo/llvm-mingw, /r = macOS root: disassemble one symbol (by exact nm name)
#   dis-sym.sh usr/lib/libobjc.A.dylib _initializeNonMetaClass [lines]
f="/r/$1"; sym="$2"; n=${3:-80}
addr=$(llvm-nm --defined-only "$f" | awk -v s="$sym" '$3 == s {print $1; exit}')
[ -z "$addr" ] && { echo "symbol $sym not found; similar:"; llvm-nm --defined-only "$f" | grep -i "$sym" | head; exit 1; }
start=$(printf '%x' $((0x$addr)))
echo "== $sym at 0x$start"
llvm-objdump --macho -d --no-show-raw-insn "$f" | awk -v a="$start" -v n="$n" '
  { split($1, p, ":"); x = p[1]; sub(/^ */, "", x) }
  x == a { on = 1 }
  on && c++ < n { print }'
