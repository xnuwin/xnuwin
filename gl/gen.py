# Writes the bridge's stubs from the jump table (gltable.txt: name, place, return, arguments; made by entries.rb and table.py):
#   python gen.py gltable.txt > stubs.h
# One stub a place in the context's table: void s123(void *rend, args). Its arguments go into the context's queue (glbridge.c).
# A call that returns something or hands over memory waits until the Windows side has done it; the ones below need not.
import sys, re, collections
T = {'v': 'void', 'I': 'unsigned', 'i': 'int', 'f': 'float', 'd': 'double', 'C': 'unsigned char', 'c': 'signed char', 'B': 'unsigned char',
     's': 'short', 'S': 'unsigned short', 'q': 'long', 'Q': 'unsigned long', 'l': 'long', 'L': 'unsigned long'}
ty = lambda t: 'void *' if t[0] in '^*' else T[t]
SIZE = {'f': 4, 'd': 8, 's': 2, 'i': 4, 'ui': 4, 'b': 1, 'ub': 1, 'us': 2}
def copied(n, a):
    """bytes behind the call's last pointer, when they are few and known: they travel in the queue"""
    m = re.match(r'gl(Vertex|TexCoord|MultiTexCoord|Color|SecondaryColor|Normal|RasterPos|WindowPos|VertexAttrib)([1-4])(d|f|s|i|b|ub|us|ui)v(ARB|EXT)?$', n)
    if m: return str(int(m[2]) * SIZE[m[3]])
    m = re.match(r'gl(LoadMatrix|MultMatrix|LoadTransposeMatrix|MultTransposeMatrix)([fd])(ARB)?$', n)
    if m: return str(16 * SIZE[m[2]])
    m = re.match(r'glUniform([1-4])(f|i|ui)v(ARB|EXT)?$', n)
    if m: return '4 * %s * a1' % m[1]
    m = re.match(r'glUniformMatrix([2-4])(?:x([2-4]))?fv(ARB)?$', n)
    if m: return '4 * %s * %s * a1' % (m[1], m[2] or m[1])
    if n in ('glMaterialfv', 'glLightfv', 'glTexEnvfv', 'glTexParameterfv', 'glTexGenfv', 'glMaterialiv', 'glLightiv', 'glTexEnviv', 'glTexGeniv', 'glTexParameteriv'): return 'pcount(a1) * 4'
    if n in ('glLightModelfv', 'glFogfv', 'glLightModeliv', 'glFogiv'): return 'pcount(a0) * 4'
    if n in ('glClipPlane',): return '32'
    if n in ('glBufferSubData', 'glBufferSubDataARB'): return 'a2'
    return None
# their pointer is only kept by the driver, or it is an offset into a buffer
KEEP = re.compile(r'gl(Vertex|Normal|Color|SecondaryColor|TexCoord|FogCoord|Index|EdgeFlag|VertexAttrib|VertexAttribI|VertexAttribL)Pointer(EXT|ARB)?$')
DRAW = re.compile(r'gl(DrawElements|DrawArrays|DrawRangeElements|DrawArraysInstanced|DrawElementsInstanced|DrawElementsBaseVertex|DrawRangeElementsBaseVertex|DrawElementsInstancedBaseVertex|ArrayElement)(ARB|EXT)?$')
TEX = re.compile(r'gl(Compressed)?Tex(Sub)?Image[123]D(ARB|EXT)?$')

place = collections.OrderedDict()
for l in open(sys.argv[1]):
    if l[0] == '#' or not l.strip(): continue
    n, o, r, a = l.split(); place.setdefault(int(o, 16), []).append((n, r, [] if a == '-' else a.split(',')))
place.pop(0x1278, None)                                    # the swap: glbridge.c's own
print('// made by gen.py from gltable.txt: do not edit')
rows = []
for k, (o, fs) in enumerate(sorted(place.items())):
    fs.sort(key=lambda f: (bool(re.search(r'[A-Z]{2,}$', re.sub(r'[123]D$', '', f[0]))), len(f[0])))    # the core name first
    n, r, a = fs[0]
    par = ''.join(', %s a%d' % (ty(t), i) for i, t in enumerate(a)); size = copied(n, a); ptr = [i for i, t in enumerate(a) if t[0] in '^*']
    sync = r != 'v' or bool(ptr); cond = None
    if KEEP.match(n): sync = False
    elif DRAW.match(n): cond = 'c->client' + ''.join(' || real(a%d)' % i for i in ptr)
    elif TEX.match(n) and ptr: cond = 'real(a%d)' % ptr[-1]
    print('static %s s%d(void *r%s) {  // %s' % (ty(r), k, par, n))
    print('    bctx *c = of(r);', end=' ')
    if KEEP.match(n): print('if (real(a%d)) c->client = 1;' % ptr[-1], end=' ')
    if size: print('long z = %s; if (z >= 0 && z <= 4096 && a%d) { u64 *q = room(c, %d + (z + 7) / 8); u64 *data = q + 1 + %d; copy(data, a%d, z); a%d = data; ' % (size, ptr[-1], len(a) + 1, len(a), ptr[-1], ptr[-1])
        + ' '.join('put_%s(q + %d, a%d);' % ('f' if t == 'f' else 'd' if t == 'd' else 'p' if t[0] in '^*' else 'i', i + 1, i) for i, t in enumerate(a)) + ' q[0] = head(%d, %d, (z + 7) / 8); sent(c, %d + (z + 7) / 8); return; }' % (k, len(a), len(a) + 1), end=' ')
    print('u64 *q = room(c, %d);' % (len(a) + 1), ' '.join('put_%s(q + %d, a%d);' % ('f' if t == 'f' else 'd' if t == 'd' else 'p' if t[0] in '^*' else 'i', i + 1, i) for i, t in enumerate(a)),
          'q[0] = head(%d, %d, 0); sent(c, %d);' % (k, len(a), len(a) + 1), end=' ')
    if r != 'v': print('wait(c); return (%s)c->ret; }' % ty(r) if r not in 'fd' else 'wait(c); return 0; }')
    elif cond: print('if (%s) wait(c); }' % cond)
    else: print('wait(c); }' if sync else '}')
    alts = []
    for f in fs:
        b = re.sub(r'(APPLE|EXT|ARB|NV|ATI|SGIS)$', '', f[0])
        for x in (f[0], b, b + 'ARB', b + 'EXT', b + 'NV'):
            if x not in alts: alts.append(x)
    rows.append('{0x%x, (void *)s%d, "%s"}' % (o, k, ' '.join(alts)))
print('static const struct { int at; void *stub; const char *names; } stubs[] = {\n    ' + ',\n    '.join(rows) + '\n};')
print('#define NSTUBS %d' % len(rows))
