# fgetattrlist and getattrlist: a file's path without firmlinks (what Spotlight's clients ask before a file's properties).  ruby nofirmlink.rb
require 'fiddle'; L = Fiddle.dlopen(nil); V = Fiddle::TYPE_VOIDP; I = Fiddle::TYPE_INT; N = Fiddle::TYPE_LONG
fg = Fiddle::Function.new(L['fgetattrlist'], [I, V, V, N, N], I); g = Fiddle::Function.new(L['getattrlist'], [V, V, V, N, N], I)
Dir.mkdir('/tmp/nf') rescue nil; File.write('/tmp/nf/a b.txt', 'x'); File.symlink('/tmp/nf', '/tmp/nflink') rescue nil
al = [5, 0, 0x80000000, 0, 0, 0, 0x20].pack('SSLLLLL'); bad = 0
ck = lambda { |what, r, b| off, len = b[24, 8].unpack('lL'); got = r == 0 ? b[24 + off, len - 1] : "error #{Fiddle.last_error}"; ok = got == '/System/Volumes/Data/private/tmp/nf/a b.txt' && b[20, 4].unpack1('L') == 0x20
  bad += 1 unless ok; puts "#{ok ? 'ok  ' : 'FAIL'} #{what}: #{got}" }
['/tmp/nf/a b.txt', '/tmp/nflink/a b.txt'].each { |p| f = File.open(p); b = "\0" * 1200; ck.("open #{p}", fg.call(f.fileno, al, b, 1200, 0x20), b); b = "\0" * 1200; ck.("path #{p}", g.call(p, al, b, 1200, 0x20), b) }
{ '/tmp/nf/a b.txt' => '/System/Volumes/Data/private/tmp/nf/a b.txt', '/Users' => '/System/Volumes/Data/Users', '/System/Library/CoreServices' => '/System/Library/CoreServices' }.each { |p, w| b = "\0" * 1024
  r = File.open(p).fcntl(102, b) rescue r = $!; got = b.unpack1('Z*'); bad += 1 unless got == w; puts "#{got == w ? 'ok  ' : 'FAIL'} fcntl #{p}: #{got} #{r unless r == 0}" }
exit bad
