#!/bin/sh
# In mstorsjo/llvm-mingw, /r = macOS root: which functions use an immediate
#   find-imm.sh 0xd4b usr/lib/dyld usr/lib/system/libsystem_kernel.dylib ...
imm=$1; shift
for f in "$@"; do
  llvm-objdump -d --no-show-raw-insn "/r/$f" | awk -v imm="\$$imm," -v f="$f" '
    /^[0-9a-f]+ <.*>:$/ { fn = $2 }
    /^_.*:$/ { fn = $1 }
    index($0, imm) { print f ": " fn ": " $0 }'
done
