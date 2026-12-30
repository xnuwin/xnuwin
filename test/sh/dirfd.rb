# folders by descriptor: openat(fd,"."), reading, rewinding with lseek, the position shared by dup
require "fiddle"; L=Fiddle::Handle::DEFAULT; V=Fiddle::TYPE_VOIDP; I=Fiddle::TYPE_INT; J=Fiddle::TYPE_LONG
OP=Fiddle::Function.new(L["open"],[V,I,I],I); OA=Fiddle::Function.new(L["openat"],[I,V,I,I],I); SK=Fiddle::Function.new(L["lseek"],[I,J,I],J)
GD=Fiddle::Function.new(L["__getdirentries64"],[I,V,J,V],J); DU=Fiddle::Function.new(L["dup"],[I],I)
def names(fd); b=Fiddle::Pointer.malloc(65536); p=Fiddle::Pointer.malloc(8); r=[]; while (n=GD.call(fd,b,65536,p))>0; o=0; while o<n; l=b[o+16,2].unpack1("S"); r<<b[o+21,b[o+18,2].unpack1("S")]; o+=l; end; end; (r-[".",".."]).sort; end
ok=->(n,c){ puts "#{c ? 'PASS' : 'FAIL'}  #{n}" }
d="/private/tmp/dirfd#{$$}"; Dir.mkdir(d); %w[a b c].each{|x| File.write("#{d}/#{x}","")}; Dir.mkdir("#{d}/sub"); File.write("#{d}/sub/z","")
f=OP.call(d,0x100000,0); all=%w[a b c sub]
ok["open and read", names(f)==all]; ok["at the end nothing more", names(f)==[]]
ok["lseek to the start is allowed", SK.call(f,0,0)==0]; ok["and it reads again", names(f)==all]
g=OA.call(f,".",0x100000,0); ok["openat(fd, .)", names(g)==all]
h=OA.call(f,"sub/..",0x100000,0); ok["openat(fd, sub/..)", names(h)==all]
k=OA.call(f,"./sub/.",0x100000,0); ok["openat(fd, ./sub/.)", names(k)==["z"]]
m=DU.call(f); SK.call(m,0,0); ok["dup, rewound, reads", names(m)==all]
s=OP.call("/System",0x100000,0); t=OA.call(s,".",0x100000,0); a=names(s); ok["system volume: openat(fd, .)", a.size>3 && names(t)==a]; SK.call(s,0,0); ok["system volume: again after lseek", names(s)==a]
