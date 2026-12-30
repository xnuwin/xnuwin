# "/.nofollow/PATH" names PATH, and no symlink on the way is followed (Finder's copying uses it).  ruby nofollow.rb
require 'fiddle'; require 'fileutils'; $bad = 0
def ok(n, c) $bad += 1 unless c; puts "#{c ? 'ok  ' : 'FAIL'} #{n}" end
def err; yield; nil; rescue SystemCallError => e; e.class; end
d = "/private/tmp/nofollow#{$$}"; FileUtils.mkdir_p("#{d}/real"); File.write("#{d}/real/a", 'hello'); File.symlink("#{d}/real", "#{d}/link"); n = "/.nofollow#{d}"
ok 'stat', File.stat("#{n}/real/a").ino == File.stat("#{d}/real/a").ino
ok 'open and read', File.read("#{n}/real/a") == 'hello'
ok 'create', (File.write("#{n}/real/b", 'new'); File.read("#{d}/real/b") == 'new')
ok 'rename, both names so', (File.rename("#{n}/real/b", "#{n}/real/c"); File.exist?("#{d}/real/c"))
ok 'a list', Dir.children("#{n}/real").sort == %w[a c]
ok 'a missing file is missing', err { File.stat("#{n}/real/zz") } == Errno::ENOENT
ok 'a symlink on the way: ELOOP', err { File.read("#{n}/link/a") } == Errno::ELOOP
ok 'the link itself: lstat', File.lstat("#{n}/link").symlink?
L = Fiddle.dlopen(nil); g = Fiddle::Function.new(L['getattrlist'], [1, 1, 1, 5, 5], 4); b = "\0" * 1100
r = g.call("#{n}/real/a", [5, 0, 0x08000000, 0, 0, 0, 0].pack('SSLLLLL'), b, 1100, 0); ok 'getattrlist says the plain path', r == 0 && b[12..].unpack1('Z*') == "#{d}/real/a"
cl = Fiddle::Function.new(L['copyfile'], [1, 1, 1, 4], 4); ok 'copyfile', cl.call("#{n}/real/a", "#{n}/real/copy", nil, 15) == 0 && File.read("#{d}/real/copy") == 'hello'
FileUtils.rm_r(d); exit $bad
