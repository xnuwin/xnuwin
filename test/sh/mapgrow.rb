# A shared mapping longer than its file, the file made longer afterwards (QuickLook's thumbnail store).  ruby mapgrow.rb
require 'fiddle'; L = Fiddle.dlopen(nil); V = Fiddle::TYPE_VOIDP; N = Fiddle::TYPE_LONG; I = Fiddle::TYPE_INT
M = Fiddle::Function.new(L['mmap'], [V, N, I, I, I, N], V); U = Fiddle::Function.new(L['munmap'], [V, N], I); $bad = 0
def ok(n, c) $bad += 1 unless c; puts "#{c ? 'ok  ' : 'FAIL'} #{n}" end
SZ = 500 << 20
[0, 70000].each { |start|
  p = "/tmp/mapgrow#{start}"; File.write(p, 'a' * start); f = File.open(p, 'r+b')
  a = M.call(nil, SZ, 3, 1, f.fileno, 0); m = Fiddle::Pointer.new(a.to_i, SZ); w = "file of #{start} bytes"
  ok "#{w}: mapped, its length kept", a.to_i > 0 && File.size(p) == start
  ok "#{w}: its contents there", start == 0 || m[start - 5, 5] == 'aaaaa'
  f.truncate(200_000); m[0, 5] = 'first'; m[199_990, 4] = 'last'; ok "#{w}: longer: written there, read from the file", File.binread(p, 5) == 'first' && File.binread(p, 4, 199_990) == 'last'
  f.truncate(30 << 20); m[(30 << 20) - 9, 3] = 'end'; ok "#{w}: longer again", File.binread(p, 3, (30 << 20) - 9) == 'end'
  f.seek(20 << 20); f.write('by write'); f.flush; ok "#{w}: written by write(2), seen there", m[20 << 20, 8] == 'by write'
  f.truncate(40 << 20); s = File.open('/bin/ls', 'rb'); rd = Fiddle::Function.new(L['read'], [I, V, N], N); ok "#{w}: read(2) into a new page", rd.call(s.fileno, a.to_i + (35 << 20), 100_000) > 30_000 && m[35 << 20, 4] == File.binread('/bin/ls', 4)
  ok "#{w}: unmapped, and whole", U.call(a, SZ) == 0 && File.size(p) == 40 << 20 && File.binread(p, 3, (30 << 20) - 9) == 'end'
  f.truncate(10); ok "#{w}: shorter again", File.size(p) == 10; f.close; File.delete(p) }
exit $bad
