#!/bin/sh
# In mstorsjo/llvm-mingw, /r = macOS root: disassemble FILE around VMADDR
#   dis.sh usr/lib/system/libsystem_pthread.dylib 0x90E6 [before] [after]
f=$1; a=$(($2)); b=${3:-200}; c=${4:-40}
llvm-objdump --macho -d --no-show-raw-insn --start-address=$((a - b)) --stop-address=$((a + c)) "/r/$f" | tail -n +3
