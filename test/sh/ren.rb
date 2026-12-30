# rename(2) with files in use: source or target open, mapped shared, mapped then closed; and a FIFO of the calls LaunchServices uses
require "fiddle"; require "fcntl"
L=Fiddle::Handle::DEFAULT; V=Fiddle::TYPE_VOIDP; I=Fiddle::TYPE_INT; Z=Fiddle::TYPE_SIZE_T; J=Fiddle::TYPE_LONG
MM=Fiddle::Function.new(L["mmap"],[V,Z,I,I,I,J],V); NP=Fiddle::Function.new(L["renamex_np"],[V,V,I],I)
map=->(f,prot,fl){ a=MM.call(nil,16384,prot,fl,f.fileno,0); a.to_i==-1||a.to_i==2**64-1 ? raise("mmap failed") : a }
d="/private/tmp/ren#{$$}"; Dir.mkdir(d); a="#{d}/a"; b="#{d}/b"
mk=->{ File.binwrite(a,"A"*16384); File.binwrite(b,"B"*16384) }
t=->(n,&k){ mk[]; begin; k.call; r=File.binread(b,1)=="A" && !File.exist?(a) ? "PASS" : "FAIL wrong result"; rescue => e; r="FAIL #{e.class}"; end; puts "#{r}  #{n}" }
t["plain"]{ File.rename(a,b) }
t["source open"]{ f=File.open(a,"r+"); File.rename(a,b); f.close }
t["target open"]{ f=File.open(b); File.rename(a,b); f.close }
t["source mapped shared, writable"]{ f=File.open(a,"r+"); map[f,3,1]; File.rename(a,b) }
t["source mapped, file closed"]{ f=File.open(a,"r+"); map[f,3,1]; f.close; File.rename(a,b) }
t["target mapped read, shared"]{ f=File.open(b); map[f,1,1]; File.rename(a,b) }
t["target mapped read, closed"]{ f=File.open(b); map[f,1,1]; f.close; File.rename(a,b) }
t["target mapped private"]{ f=File.open(b); map[f,1,2]; f.close; File.rename(a,b) }
t["both mapped"]{ f=File.open(a,"r+"); map[f,3,1]; g=File.open(b); map[g,1,1]; File.rename(a,b) }
t["target mapped by another process"]{ r,w=IO.pipe; p=fork{ g=File.open(b); map[g,1,1]; w.write "x"; w.close; sleep 3 }; r.read(1); begin File.rename(a,b) ensure Process.kill(9,p); Process.wait(p) end }
t["replaced while mapped, old text still readable"]{ g=File.open(b); m=map[g,1,1]; File.rename(a,b); raise "old text lost" unless m[0,1]=="B" }
