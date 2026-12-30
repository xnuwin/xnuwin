# mach_vm_region of our own memory: ruby region.rb. Private memory rw/7, a read-only file mapping 1, after a hole the next region
require "fiddle"; D=Fiddle::Handle::DEFAULT; P=Fiddle::TYPE_VOIDP; I=Fiddle::TYPE_INT; L=Fiddle::TYPE_LONG
F=Fiddle::Function.new(D["mach_vm_region"],[I,P,P,I,P,P,P],I); T=Fiddle::Pointer.new(D["mach_task_self_"])[0,4].unpack1("L")
def reg(a); ad=Fiddle::Pointer.malloc(8); ad[0,8]=[a].pack("Q"); sz=Fiddle::Pointer.malloc(8); inf=Fiddle::Pointer.malloc(64); n=Fiddle::Pointer.malloc(4); n[0,4]=[9].pack("L"); o=Fiddle::Pointer.malloc(4)
  k=F.call(T,ad,sz,9,inf,n,o); [k,ad[0,8].unpack1("Q"),sz[0,8].unpack1("Q"),*inf[0,16].unpack("l4")]; end
mm=Fiddle::Function.new(D["mmap"],[P,L,I,I,I,L],L); ok=0; bad=0
t=->(n,c,v){ c ? ok+=1 : bad+=1; puts "#{c ? "ok " : "BAD"} #{n} #{v.map{|x| x.to_s(16)}.join(" ")}" }
a=mm.call(0,0x20000,3,0x1002,-1,0); r=reg(a+0x5000); t["private",r[0]==0&&r[1]<=a+0x5000&&r[1]+r[2]>=a+0x20000&&r[3]==3&&r[4]==7,r]
Fiddle::Pointer.new(a+0x10000)[0,1]="x"; r=reg(a); t["touched",r[0]==0&&r[1]<=a&&r[1]+r[2]>=a+0x20000&&r[3]==3,r]
f=File.open("/bin/ls"); b=mm.call(0,0x4000,1,1,f.fileno,0); r=reg(b); t["file, read-only",r[0]==0&&r[3]==1,r]
r=reg(0x1000); t["next after a hole",r[0]==0&&r[1]>0x1000,r]
r=reg(0x7ffffffff000); t["none left",r[0]==1,r]; puts "#{ok} ok, #{bad} bad"
