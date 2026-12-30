# From entries.rb's list to the jump table: name, offset in the context, return type, argument types.  table.py ENTRIES > gltable.txt
import sys,re,collections
off={}; odd=[]
for l in open(sys.argv[1]):
    n,a,ret,args,hx=l.rstrip('\n').split('\t')
    if not n.startswith('gl') or n.startswith(('glu','glut')): continue
    b=bytes.fromhex(hx); g=re.search(rb'\x65[\x48\x4c]\x8b[\x04-\x3c]\x25\xf0\0\0\0',b); i=g.start() if g else -1
    if i<0: odd.append((n,args,hx)); continue
    t=b[i+9:]; found=[]                                    # the first jump or call after it:
    e=re.search(rb'(\x41?)\xff([\xe0-\xe7])',t,re.S)       #   jmp *reg, and what was loaded into that register
    if e:
        r=e.group(2)[0]-0xe0+(8 if e.group(1) else 0); c=t[:e.start()]
        for k in range(len(c)-2):
            if c[k] in (0x48,0x4c) and c[k+1]==0x8b and c[k+2]&7==0 and (c[k+2]>>3&7)+(8 if c[k]==0x4c else 0)==r:
                if c[k+2]>>6==1: found.append((e.start(),c[k+3]))
                elif c[k+2]>>6==2: found.append((e.start(),int.from_bytes(c[k+3:k+7],'little')))
    for q,w in ((rb'\x41?\xff[\x90-\x97\xa0-\xa7](....)',4),(rb'\x41?\xff[\x50-\x57\x60-\x67](.)',1)):   # call or jmp *place(reg)
        for x in re.finditer(q,t,re.S):
            v=int.from_bytes(x.group(1),'little')
            if 8<=v<0x2000 and v%8==0: found.append((x.start(),v)); break
    o=min(found)[1] if found else 0
    if not o: odd.append((n,args,hx)); continue
    print(n,hex(o),ret,args.replace(' ',',') or '-'); off.setdefault(o,[]).append(n)
print('#',sum(map(len,off.values())),'functions,',len(off),'places',hex(min(off)),hex(max(off)),'odd:',len(odd),file=sys.stderr)
for n,a,h in odd[:12]: print('#',n,a,h[:90],file=sys.stderr)
