# A page shared with xpc_shmem (LaunchServices' page with the front application's number): what its owner writes later is
# seen in the shared view, however the page was made, and the other way round:  ruby shmem.rb
require "fiddle"
$bad = 0
def is(what, got, want) $bad += 1 if got != want; puts "#{got == want ? "ok  " : "FAIL"} #{what}: #{got.inspect}#{" (want #{want.inspect})" if got != want}" end
P = Fiddle::TYPE_VOIDP; I = Fiddle::TYPE_INT; L = Fiddle::TYPE_LONG; H = Fiddle::Handle::DEFAULT
def f(n, a, r) Fiddle::Function.new(H[n], a, r) end
MMAP = f("mmap", [P, L, I, I, I, L], L); CREATE = f("xpc_shmem_create", [P, L], P); MAP = f("xpc_shmem_map", [P, P], L)
VMA = f("mach_vm_allocate", [I, P, L, I], I); PROT = f("mprotect", [P, L, I], I); SELF = Fiddle::Pointer.new(H["mach_task_self_"])[0, 4].unpack1("L")
FREE = f("munmap", [P, L], I); VMAP = f("vm_allocate", [I, P, L, I], I)
def ptr(a) Fiddle::Pointer.new(a) end
make = {
  "mmap shared"          => ->(n) { MMAP.call(nil, n, 3, 0x1001, -1, 0) },
  "mmap private"         => ->(n) { MMAP.call(nil, n, 3, 0x1002, -1, 0) },
  "mach_vm_allocate"     => ->(n) { b = "\0" * 8; VMA.call(SELF, b, n, 1); b.unpack1("q") },
  "vm_allocate"          => ->(n) { b = "\0" * 8; VMAP.call(SELF, b, n, 1); b.unpack1("q") },
}
make.each { |how, m| [0x1000, 0x4000, 0x10000].each { |n|
  a = m.call(n); ptr(a)[0, 5] = "first"
  x = CREATE.call(ptr(a), n); if x.null? then is("#{how}, #{n} bytes: an object", nil, "one"); next end
  b = "\0" * 8; len = MAP.call(x, b); v = b.unpack1("q"); is "#{how}, #{n} bytes: length", len, n; next if len == 0
  ptr(a)[0, 5] = "later"; is "  the owner writes, the view reads", ptr(v)[0, 5], "later"
  y = CREATE.call(ptr(a), n); b2 = "\0" * 8; MAP.call(y, b2); v2 = b2.unpack1("q"); ptr(a)[8, 5] = "again"
  is "  shared a second time: the first view", ptr(v)[8, 5], "again"; is "  shared a second time: the second view", ptr(v2)[8, 5], "again" } }
# launchservicesd's way: a twin of the page (vm_remap, not a copy), made read-only, is what is shared
REMAP = f("vm_remap", [I, P, L, L, I, I, L, I, P, P, I], I); VPROT = f("vm_protect", [I, L, L, I, I], I)
[0x1000, 0xf000, 0x10000, 0x13000].each { |n|
  b = "\0" * 8; VMAP.call(SELF, b, n, 1); a = b.unpack1("q"); ptr(a)[0, 5] = "first"
  t = "\0" * 8; r = REMAP.call(SELF, t, n, 0, 1, SELF, a, 0, "\0" * 4, "\0" * 4, 1); is "a twin of #{n} bytes", r, 0; next if r != 0
  w = t.unpack1("q"); VPROT.call(SELF, w, n, 0, 1); x = CREATE.call(ptr(w), n); c = "\0" * 8; is "  shared", MAP.call(x, c), n; v = c.unpack1("q")
  ptr(a)[n - 5, 5] = "later"; is "  the owner writes: the twin", ptr(w)[n - 5, 5], "later"; is "  and the shared view", ptr(v)[n - 5, 5], "later"
  is "  the twin unmapped, the rest stays", [FREE.call(ptr(w), n), ptr(a)[n - 5, 5], ptr(v)[n - 5, 5]], [0, "later", "later"] }
puts $bad == 0 ? "all ok" : "#{$bad} FAILED"; exit $bad == 0 ? 0 : 1
