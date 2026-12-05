#!/usr/bin/env python3
"""Peek into a RIDIFF10 image patch on stdin: print its header fields and the
start of the first decompressed pbzx chunks, to tell what the patch produces
(an AEA1 archive, a dmg/APFS image, ...). Reads only the first few chunks.
usage: ... | ridiff-peek.py [chunks]
"""
import lzma, struct, sys

f = sys.stdin.buffer
head = f.read(0x3e)
print('magic', head[:8], 'header', head[8:].hex())
want = int(sys.argv[1]) if len(sys.argv) > 1 else 3
if f.read(4) != b'pbzx':
    raise SystemExit('no pbzx after the header')
print('pbzx chunk size', struct.unpack('>Q', f.read(8))[0])
for i in range(want):
    h = f.read(16)
    if len(h) < 16:
        break
    usize, csize = struct.unpack('>QQ', h)
    data = f.read(csize)
    out = data if usize == csize else lzma.decompress(data)
    print(f'chunk {i}: {usize} bytes ({csize} compressed)')
    for off in range(0, 128, 16):
        row = out[off:off + 16]
        print(f'  {off:04x}  {row.hex(" ")}  {"".join(chr(c) if 32 <= c < 127 else "." for c in row)}')
    for tag in (b'AEA1', b'NXSB', b'koly', b'H+', b'encrdmg', b'cdsaencr'):
        k = out.find(tag)
        if k >= 0:
            print(f'  contains {tag!r} at 0x{k:x}')
