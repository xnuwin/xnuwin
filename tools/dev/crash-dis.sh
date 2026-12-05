#!/bin/sh
# Disassemble code saved by XNUWIN_CRASH_CODE (crash frames) or XNUWIN_DUMP_SYMS (named functions),
# in the llvm-mingw image:  sh tools/dev/crash-dis.sh out/crash/<name>-<address>.bin [lines] [head]
# A frame dump ends at the frame's address: by default the last lines; "head" shows the start.
f="$1"; n="${2:-80}"
base=0x$(basename "$f" .bin | sed 's/.*-//')
llvm-objcopy -I binary -O elf64-x86-64 --rename-section .data=.text,code "$f" /tmp/f.o
if [ "$3" = head ]; then
    llvm-objdump -d --no-show-raw-insn --adjust-vma=$base /tmp/f.o | sed -n '8,$p' | head -n "$n"
else
    llvm-objdump -d --no-show-raw-insn --adjust-vma=$base /tmp/f.o | tail -n "$n"
fi
