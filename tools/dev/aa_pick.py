#!/usr/bin/env python3
"""Stream macOS payloadv2 chunks (pbzx -> xz -> Apple Archive) and extract
only the requested paths. Nothing else is written to disk.

usage: aa_pick.py OUTDIR PAYLOAD_FILE... -- PATH...
  PATH is relative to the volume root, e.g. bin/sh

pbzx: "pbzx" + u64be chunk size, then chunks of
      u64be uncompressed size, u64be compressed size, data
      (data is an xz stream, or stored when both sizes are equal)
Apple Archive: entries of  magic "AA01"/"YAA1", u16le header size, fields,
      then the blobs of the blob fields in field order.
      field = 3-char key + 1-char subtype:
        '*' flag  '1' '2' '4' '8' uint  'A' 'B' 'C' blob size (u16/u32/u64)
        'P' string (u16 length + bytes)  'T' timespec (12)  'S' seconds (8)
        'F' 'G' 'H' 'I' 'J' digests (4/20/32/48/64)
"""
import lzma, os, struct, sys

def pbzx_chunks(path):
    """Chunks of one pbzx file, or of several pbzx files concatenated on stdin ('-')."""
    f = sys.stdin.buffer if path == '-' else open(path, 'rb')
    if f.read(4) != b'pbzx':
        raise SystemExit(f'{path}: not pbzx')
    f.read(8)
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        if h[:4] == b'pbzx':               # next file's header (sizes never start with these bytes)
            h = h[12:] + f.read(12)
            if len(h) < 16:
                return
        usize, csize = struct.unpack('>QQ', h)
        data = f.read(csize)
        yield data if csize == usize else lzma.decompress(data)

class Stream:
    """Byte stream over all payload files, with read/skip."""
    def __init__(self, files):
        self.it = (c for p in files for c in pbzx_chunks(p))
        self.buf = b''
        self.pos = 0
        self.total = 0
    def _fill(self, n):
        while len(self.buf) - self.pos < n:
            try:
                c = next(self.it)
            except StopIteration:
                return False
            self.buf = self.buf[self.pos:] + c
            self.pos = 0
            self.total += len(c)
        return True
    def read(self, n):
        if not self._fill(n):
            raise EOFError
        b = self.buf[self.pos:self.pos + n]
        self.pos += n
        return b
    def copy(self, n, out):
        while n:
            if len(self.buf) - self.pos == 0 and not self._fill(1):
                raise EOFError
            k = min(n, len(self.buf) - self.pos)
            if out:
                out.write(self.buf[self.pos:self.pos + k])
            self.pos += k
            n -= k

SIZES = {'1': 1, '2': 2, '4': 4, '8': 8, 'T': 12, 'S': 8, 'F': 4, 'G': 20, 'H': 32, 'I': 48, 'J': 64}
BLOB = {'A': 2, 'B': 4, 'C': 8}

def parse_header(h):
    fields, blobs, i = {}, [], 0
    while i < len(h):
        key, st = h[i:i + 3].decode('latin1'), chr(h[i + 3])
        i += 4
        if st == '*':
            fields[key] = True
        elif st == 'P':
            n = struct.unpack_from('<H', h, i)[0]
            fields[key] = h[i + 2:i + 2 + n].decode('utf-8', 'replace')
            i += 2 + n
        elif st in BLOB:
            n = BLOB[st]
            size = int.from_bytes(h[i:i + n], 'little')
            blobs.append((key, size))
            i += n
        elif st in SIZES:
            n = SIZES[st]
            fields[key] = int.from_bytes(h[i:i + n], 'little') if st in '1248' else h[i:i + n]
            i += n
        else:
            raise ValueError(f'unknown field subtype {key}{st!r}')
    return fields, blobs

def main():
    args = sys.argv[1:]
    out, sep = args[0], args.index('--')
    files, wanted = args[1:sep], set(p.strip('/') for p in args[sep + 1:])
    s = Stream(files)
    found, entries = {}, 0
    while wanted - set(found):
        try:
            magic = s.read(4)
        except EOFError:
            break
        if magic not in (b'AA01', b'YAA1'):
            raise SystemExit(f'bad entry magic {magic!r} at entry {entries}')
        hsize = struct.unpack('<H', s.read(2))[0]
        fields, blobs = parse_header(s.read(hsize - 6))
        entries += 1
        path = fields.get('PAT', '').strip('/')
        typ = fields.get('TYP', 0)
        typ = chr(typ) if isinstance(typ, int) else '?'
        take = path in wanted
        for key, size in blobs:
            if take and key == 'DAT' and typ == 'F':
                dest = os.path.join(out, path)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, 'wb') as f:
                    s.copy(size, f)
            else:
                s.copy(size, None)
        if take:
            found[path] = typ
            info = {'F': 'file', 'L': 'symlink -> ' + str(fields.get('LNK')), 'D': 'directory'}.get(typ, typ)
            print(f'found {path}: {info}, mode {oct(fields.get("MOD", 0))}', flush=True)
            if typ == 'L':
                dest = os.path.join(out, path + '.symlink')
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, 'w') as f:
                    f.write(str(fields.get('LNK')))
        if entries % 20000 == 0:
            print(f'... {entries} entries, {s.total >> 20} MB decompressed, last {path}', flush=True)
    print(f'done: {entries} entries scanned, {s.total >> 20} MB decompressed')
    missing = wanted - set(found)
    if missing:
        print('not found:', ' '.join(sorted(missing)))

main()
