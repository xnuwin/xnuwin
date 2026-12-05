#!/bin/sh
# In mstorsjo/llvm-mingw, /r = macOS root: disassemble a window around an address
#   dis-at.sh bin/bash 0x100066A47 [lines-before] [lines-after]
f="/r/$1"; a=$(printf '%x' $(($2))); b=${3:-30}; c=${4:-10}
llvm-objdump --macho -d --no-show-raw-insn "$f" | awk -v a="$a" -v b="$b" -v c="$c" '
  { line[NR] = $0; split($1, p, ":"); x = p[1]; sub(/^ */, "", x); if (x == a) hit = NR }
  END { if (!hit) { print "address not found"; exit } for (i = hit - b; i <= hit + c; i++) if (i > 0) print (i == hit ? ">" : " ") line[i] }'
