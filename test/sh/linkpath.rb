# Every common call by path, on a file reached through a link on the way (/tmp, /var), a folder's own link, and the file's link
require "fiddle"; require "fileutils"
V=Fiddle::TYPE_VOIDP; I=Fiddle::TYPE_INT; L=Fiddle::TYPE_LONG
def f(n,a,*v) r=Fiddle::Function.new(Fiddle::Handle::DEFAULT[n],a,I).call(*v); r<0 ? raise("errno #{Fiddle.last_error}") : r end
$bad=0
def t(n) begin; r=yield; raise "wrong: #{r.inspect}" if r==false; puts "ok   #{n}"; rescue => e; $bad+=1; puts "FAIL #{n}: #{e.message[0,110]}"; end end
Dir.mkdir("/Users/Shared/lk.#{$$}"); File.symlink("/Users/Shared/lk.#{$$}","/Users/Shared/ln.#{$$}")
["/tmp/lt.#{$$}","/var/tmp/lt.#{$$}","/Users/Shared/ln.#{$$}/lt"].each do |d|
  k=d.split("/")[1,2].join("/")[0,14]+": "
  t(k+"mkdir"){Dir.mkdir(d)}; a="#{d}/a"; b="#{d}/b"; buf="\0"*4096
  t(k+"write, read"){File.write(a,"hello"); File.read(a)=="hello"}
  t(k+"chmod"){File.chmod(0600,a); File.stat(a).mode&0777==0600}
  t(k+"utimes"){File.utime(1e9,1e9,a); File.mtime(a).to_i==1_000_000_000}
  t(k+"truncate"){File.truncate(a,3); File.size(a)==3}
  t(k+"access"){File.writable?(a)&&File.readable?(a)}
  t(k+"link"){File.link(a,b); File.read(b)=="hel"}
  t(k+"symlink, readlink"){File.symlink("a","#{d}/s"); File.readlink("#{d}/s")=="a"&&File.read("#{d}/s")=="hel"}
  t(k+"rename"){File.rename(b,"#{d}/c"); File.exist?("#{d}/c")&&!File.exist?(b)}
  t(k+"renamex_np"){f("renamex_np",[V,V,I],"#{d}/c",b,4); File.exist?(b)}
  t(k+"clonefile"){(f("clonefile",[V,V,I],a,"#{d}/k",0) rescue $!.message=="errno 45")}
  t(k+"copyfile"){f("copyfile",[V,V,V,I],a,"#{d}/k2",nil,15); File.read("#{d}/k2")=="hel"}
  t(k+"chflags"){f("chflags",[V,I],a,0x8000); x=File.exist?(a); f("chflags",[V,I],a,0); x}
  t(k+"statfs"){f("statfs$INODE64",[V,V],a,buf); buf.unpack1("L")>0}
  t(k+"pathconf"){f("pathconf",[V,I],a,4)>0}
  t(k+"setxattr"){f("setxattr",[V,V,V,L,I,I],a,"n","v",1,0,0); f("getxattr",[V,V,V,L,I,I],a,"n",buf,9,0,0)==1}
  t(k+"listxattr"){f("listxattr",[V,V,L,I],a,buf,99,0)==2}
  t(k+"xattr by link"){f("getxattr",[V,V,V,L,I,I],"#{d}/s","n",buf,9,0,0)==1}
  t(k+"removexattr"){f("removexattr",[V,V,I],a,"n",0); f("listxattr",[V,V,L,I],a,buf,99,0)==0}
  t(k+"getattrlist"){f("getattrlist",[V,V,V,L,L],a,[5,0,1,0,0,0,0].pack("SSLLLLL"),buf,999,0); buf.unpack1("L")>8}
  t(k+"setattrlist"){f("setattrlist",[V,V,V,L,L],a,[5,0,0x400,0,0,0,0].pack("SSLLLLL"),[1_100_000_000,0].pack("QQ"),16,0); File.mtime(a).to_i==1_100_000_000}
  t(k+"exchangedata"){File.write("#{d}/x","xx"); f("renamex_np",[V,V,I],a,"#{d}/x",2); File.read(a)=="xx"}
  t(k+"mkstemp, mkdtemp"){require "tempfile"; Tempfile.create("q",d){|q| q.write "1"; File.exist?(q.path)}}
  t(k+"realpath"){File.realpath(a).end_with?("/a")}
  t(k+"chdir, relative"){Dir.chdir(d){File.write("r","1"); File.read("r")=="1"&&File.exist?("#{d}/r")}}
  t(k+"mkfifo"){File.mkfifo("#{d}/p"); File.ftype("#{d}/p")=="fifo"}
  t(k+"unix socket"){require "socket"; UNIXServer.open("#{d}/u"){|s| c=UNIXSocket.new("#{d}/u"); c.close; File.socket?("#{d}/u")}}
  t(k+"list, remove"){Dir.children(d).size>5&&(FileUtils.rm_r(d);!File.exist?(d))}
end
File.unlink("/Users/Shared/ln.#{$$}"); Dir.rmdir("/Users/Shared/lk.#{$$}"); puts $bad==0 ? "all ok" : "#{$bad} failed"
