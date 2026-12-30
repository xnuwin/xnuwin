# POSIX shared memory: seen by a forked child at the same address, both ways, and still there after its maker is gone:  ruby shmfork.rb
require "fiddle"
h = Fiddle.dlopen("/usr/lib/libSystem.B.dylib"); I = Fiddle::TYPE_INT; P = Fiddle::TYPE_VOIDP; L = Fiddle::TYPE_LONG
f = ->(n, a, r = I) { Fiddle::Function.new(h[n], a, r) }
O = f["shm_open", [P, I, I]]; M = f["mmap", [L, L, I, I, I, L], P]; T = f["ftruncate", [I, L]]; U = f["shm_unlink", [P]]
name = "/shmfork.#{$$}"; bad = 0; say = ->(n, ok) { puts "#{ok ? 'ok  ' : 'FAIL'} #{n}"; bad += 1 unless ok }
map = -> { fd = O.call(name, 0x202, 0600); T.call(fd, 20000); m = M.call(0, 20000, 3, 1, fd, 0); IO.for_fd(fd).close rescue nil; m }
m = map.call; m[0, 6] = "parent"
pid = fork { ok = m[0, 6] == "parent"; m[100, 5] = "child"; exit!(ok ? 0 : 1) }; Process.wait(pid)
say["the child reads what the parent wrote", $?.exitstatus == 0]; say["the parent reads what the child wrote", m[100, 5] == "child"]
n2 = name + "b"; pid = fork { fd = O.call(n2, 0x202, 0600); T.call(fd, 4096); M.call(0, 4096, 3, 1, fd, 0)[0, 4] = "left"; exit!(0) }; Process.wait(pid)
fd = O.call(n2, 0, 0); say["it outlives its maker", fd >= 0 && M.call(0, 4096, 1, 1, fd, 0)[0, 4] == "left"]
say["unlinked, the name is gone", U.call(n2) == 0 && O.call(n2, 0, 0) < 0]; U.call(name)
exit bad
