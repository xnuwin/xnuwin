#!/bin/sh
# In mstorsjo/llvm-mingw, /r = macOS root: every %gs access with a negative
# offset (fields of struct _pthread just before tsd[], read relative to the
# TSD base) in the given files, counted by offset.
for f in "$@"; do
  llvm-objdump -d --no-show-raw-insn "/r/$f" 2>/dev/null | grep -o '%gs:-0x[0-9a-f]*' | sort | uniq -c | sed "s|^|$f: |"
done
