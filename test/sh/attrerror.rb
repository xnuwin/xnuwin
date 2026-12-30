# getattrlist and getattrlistbulk with ATTR_CMN_ERROR and ATTR_CMN_RETURNED_ATTRS, as Finder asks: what isn't marked returned takes no room.  ruby attrerror.rb
require 'fiddle'; require 'fileutils'; L = Fiddle.dlopen(nil); V = Fiddle::TYPE_VOIDP; I = Fiddle::TYPE_INT; N = Fiddle::TYPE_LONG
g = Fiddle::Function.new(L['getattrlist'], [V, V, V, N, N], I); bulk = Fiddle::Function.new(L['getattrlistbulk'], [I, V, V, N, N], I)
D = '/tmp/attrerror'; FileUtils.rm_rf(D); FileUtils.mkdir_p(D + '/folder'); File.write(D + '/file', 'x' * 1234); $bad = 0
AL = [5, 0, 0xE2000009, 0, 5, 0x201, 0x10].pack('SSLLLLL')      # returned, protection, error, file id, type, name; link count, mount status; link count, length; link id
def entry(b, how)
  len = b[0, 4].unpack1('L'); c, v, d, f, x = b[4, 20].unpack('L5'); o = 24; take = lambda { |n, t| r = b[o, n].unpack1(t); o += n; r }
  at = o; off = take.(4, 'l'); nl = take.(4, 'L'); name = b[at + off, nl - 1]; type = take.(4, 'L'); id = take.(8, 'Q'); err = c & 0x20000000 != 0 ? take.(4, 'L') : 0; take.(4, 'L') if c & 0x40000000 != 0
  links = d & 1 != 0 || f & 1 != 0 ? take.(4, 'L') : nil; mnt = d & 4 != 0 ? take.(4, 'L') : 0; size = f & 0x200 != 0 ? take.(8, 'Q') : nil; lid = take.(8, 'Q')
  st = File.lstat(D + '/' + name); ok = err == 0 && id == st.ino && lid == st.ino && mnt == 0 && (st.directory? ? type == 2 : size == 1234 && links == 1)
  $bad += 1 unless ok; puts "#{ok ? 'ok  ' : 'FAIL'} #{how} #{name}: id #{id}, link id #{lid}, links #{links}, mount status #{mnt}, size #{size}"; len
end
%w[folder file].each { |n| b = "\0" * 1000; r = g.call(D + '/' + n, AL, b, 1000, 0x20); r == 0 ? entry(b, 'one ') : ($bad += 1; puts "FAIL #{n}: #{Fiddle.last_error}") }
b = "\0" * 4000; n = bulk.call(Dir.new(D).fileno, AL, b, 4000, 0x20); o = 0; n.times { o += entry(b[o..], 'bulk') }; $bad += 1 if n != 2
Dir.open('/Users/Shared') { |d| }
ids = `ls -aif #{D}`.lines.map(&:split).reject { |i, nm| nm == '..' }; ids.each { |i, nm| r = File.lstat(D + '/' + nm).ino; ok = r == i.to_i; $bad += 1 unless ok; puts "#{ok ? 'ok  ' : 'FAIL'} readdir #{nm}: #{i}, stat #{r}" }
exit $bad
