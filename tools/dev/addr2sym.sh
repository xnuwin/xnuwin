#!/bin/sh
# In mstorsjo/llvm-mingw, /src = xnuwin: which loader function holds xnuwin.exe+RVA
#   addr2sym.sh 0x5011
va=$(printf '%016x' $((0x140000000 + $1)))
llvm-nm --numeric-sort --defined-only /src/out/xnuwin.exe | awk -v va="$va" '
  { a = sprintf("%16s", $1); gsub(/ /, "0", a) }
  a <= va && ($2 == "t" || $2 == "T") { best = $3; ba = a }
  END { print best, "(starts at " ba ", crash at " va ")" }'
