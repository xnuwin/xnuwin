#!/bin/sh
# In mstorsjo/llvm-mingw, /r = an extracted macOS root: show each dylib's
# dependencies with their load-command kind (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, ...).
for f in "$@"; do
  echo "== $f"
  llvm-objdump --macho --private-headers "/r/$f" | awk '
    /^ *cmd LC_/ {cmd=$2}
    /^ *name / && cmd ~ /DYLIB|DYLINKER/ && cmd != "LC_ID_DYLIB" {print "  " cmd, $2}'
done
