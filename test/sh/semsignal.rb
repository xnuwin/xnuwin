# Mach semaphores with a signal and a wait in one step (traps 37 and 39), between two threads:  ruby semsignal.rb
require "fiddle"
h = Fiddle.dlopen("/usr/lib/libSystem.B.dylib"); I = Fiddle::TYPE_INT; P = Fiddle::TYPE_VOIDP
f = ->(n, a) { Fiddle::Function.new(h[n], a, I) }
self_ = h["mach_task_self_"]; TASK = Fiddle::Pointer.new(self_)[0, 4].unpack1("I")
mk = f["semaphore_create", [I, P, I, I]]; sem = -> { b = Fiddle::Pointer.malloc(4); mk.call(TASK, b, 0, 0); b[0, 4].unpack1("I") }
sig = f["semaphore_signal", [I]]; ws = f["semaphore_wait_signal", [I, I]]; tws = f["semaphore_timedwait_signal", [I, I, Fiddle::TYPE_LONG_LONG]]
bad = 0; say = ->(n, ok, x = "") { puts "#{ok ? 'ok  ' : 'FAIL'} #{n} #{x}"; bad += 1 unless ok }
a, b = sem[], sem[]
t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC); r = tws.call(a, b, 20_000_000 << 32); ms = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000
say["the wait times out after 20 ms", r == 49 && ms.between?(19, 60), "(#{r}, #{ms.round(1)} ms)"]
r = tws.call(b, a, 0); say["the signal of that step arrived", r == 0, "(#{r})"]
r = tws.call(a, b, 0); say["and so did this one", r == 0, "(#{r})"]
pid = nil; sig.call(a); r = ws.call(a, b); say["wait_signal without a limit", r == 0, "(#{r})"]
say["a name that is no semaphore", ws.call(0x1234567, b) != 0]
exit bad
