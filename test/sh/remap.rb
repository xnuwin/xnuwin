# mach_vm_remap with copy = FALSE: one memory at two addresses, growing twice as AttributeGraph's table does.
# ruby remap.rb: prints ok/FAIL per check
require "fiddle"
D = Fiddle::Handle::DEFAULT; V, I, L = Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT, Fiddle::TYPE_LONG_LONG
MMAP = Fiddle::Function.new(D["mmap"], [V, L, I, I, I, L], L)
REMAP = Fiddle::Function.new(D["mach_vm_remap"], [I, V, L, L, I, I, L, I, V, V, I], I)
SELF = Fiddle::Pointer.new(D["mach_task_self_"])[0, 4].unpack1("L")
def w(a, v); Fiddle::Pointer.new(a)[0, 4] = [v].pack("L"); end
def rd(a); Fiddle::Pointer.new(a)[0, 4].unpack1("L"); end
$bad = 0
def t(what, ok); puts "#{ok ? "ok  " : "FAIL"} #{what}"; $bad += 1 unless ok; end
def grow(old, size)
  new = MMAP.call(nil, size * 4, 3, 0x1002, -1, 0); a = [new].pack("Q"); c = "\0" * 4; m = "\0" * 4
  kr = REMAP.call(SELF, a, size, 0, 0x4000, SELF, old, 0, c, m, 2)
  t "remap #{size >> 20} MB into #{size >> 18} MB: #{kr}, protection #{c.unpack1("L")}", kr == 0 && a.unpack1("Q") == new
  new
end
M = 1 << 20
a = MMAP.call(nil, M, 3, 0x1002, -1, 0); w(a, 1); w(a + M - 4, 2)
b = grow(a, M)
t "the old contents at the new address", rd(b) == 1 && rd(b + M - 4) == 2
w(a + 100, 3); t "a write at the old address shows at the new", rd(b + 100) == 3
w(b + 200, 4); t "and the other way", rd(a + 200) == 4
t "the rest is zero", rd(b + M) == 0 && rd(b + 4 * M - 4) == 0
w(b + 3 * M, 5)
c = grow(b, 4 * M)
t "grown again: the contents", rd(c + 100) == 3 && rd(c + 200) == 4 && rd(c + 3 * M) == 5
w(a + 300, 6); w(b + 2 * M, 7); w(c + 400, 8); w(c + 2 * M + 4, 9)
t "all three addresses are one memory", rd(c + 300) == 6 && rd(b + 300) == 6 && rd(c + 2 * M) == 7 && rd(a + 400) == 8 && rd(b + 2 * M + 4) == 9
w(c + 16 * M - 4, 10); t "the rest is writable", rd(c + 16 * M - 4) == 10
x = [0].pack("Q"); kr = REMAP.call(SELF, x, M, 0, 1, SELF, a, 0, "\0" * 4, "\0" * 4, 2); x = x.unpack1("Q")
w(a + 500, 11); t "anywhere: #{kr}", kr == 0 && rd(x + 500) == 11
x = [0].pack("Q"); kr = REMAP.call(SELF, x, M, 0, 1, SELF, a, 1, "\0" * 4, "\0" * 4, 2); x = x.unpack1("Q")
w(a + 500, 12); t "copy = TRUE stays a copy: #{kr}", kr == 0 && rd(x + 500) == 11
puts($bad == 0 ? "all ok" : "#{$bad} FAILED")
