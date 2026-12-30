# setxattr/getxattr by path: a plain path, one through /var (a link), a doubled slash, a long one
require "fiddle"; require "fileutils"
S=Fiddle::Function.new(Fiddle::Handle::DEFAULT["setxattr"],[Fiddle::TYPE_VOIDP]*3+[Fiddle::TYPE_SIZE_T,Fiddle::TYPE_INT,Fiddle::TYPE_INT],Fiddle::TYPE_INT)
def try(what,p) r=S.call(p,"xn.test","v",1,0,0); puts "#{r==0 ? 'ok  ' : 'FAIL'} #{p.size} #{what}#{r==0 ? '' : ' errno '+Fiddle.last_error.to_s}" end
t=ENV["TMPDIR"]||"/tmp/"; t=t.chomp("/"); puts t
d="#{t}/xa.#{$$}"; FileUtils.mkdir_p(d); f="#{d}/f"; File.write(f,"x"); try("tmp",f); try("tmp, doubled slash","#{t}//xa.#{$$}//f")
try("tmp through /private",f.sub(%r{^/var/},"/private/var/"))
l="#{d}/#{'a'*60}/#{'b'*60}"; FileUtils.mkdir_p(l); g="#{l}/#{'c'*90}"; File.write(g,"x"); try("long",g); try("long, doubled slash",g.sub("/xa.","//xa."))
FileUtils.rm_r(d)
