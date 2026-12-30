# Event links (mach_eventlink_*): signal and wait at both ends, a time limit, another process's end, the end of the link
require "fiddle"
H = Fiddle.dlopen("/usr/lib/system/libsystem_kernel.dylib"); I = Fiddle::TYPE_INT; Q = Fiddle::TYPE_LONG_LONG; V = Fiddle::TYPE_VOIDP
F = ->(n, a, r = I) { Fiddle::Function.new(H[n], a, r) }
NOW = F["mach_absolute_time", [], Q]; SELF = Fiddle::Pointer.new(H["mach_task_self_"])[0, 4].unpack1("L")
SIG = F["mach_eventlink_signal", [I, Q]]; WAIT = F["mach_eventlink_wait_until", [I, V, I, I, Q]]; SW = F["mach_eventlink_signal_wait_until", [I, V, Q, I, I, Q]]
$bad = 0
def check(what, got, want) ok = got == want; $bad += 1 unless ok; puts "#{ok ? 'ok ' : 'BAD'} #{what}: #{got.inspect}#{ok ? '' : " instead of #{want.inspect}"}" end
def wait(p, seen, opt = 0, ns = 0) c = [seen].pack("Q"); r = WAIT.call(p, c, opt, 0, ns == 0 ? 0 : NOW.call + ns); [r & 0xff, c.unpack1("Q")] end
pair = "\0" * 8
check "create", F["mach_eventlink_create", [I, I, V]].call(SELF, 0, pair), 0
a, b = pair.unpack("LL")
check "nothing yet", wait(b, 0, 1), [49, 0]
t = Time.now; check "a time limit", wait(b, 0, 0, 200_000_000), [49, 0]; check "  that long", (0.18..0.4).cover?(Time.now - t), true
SIG.call(a, 0); check "one signal", wait(b, 0), [0, 1]
SIG.call(a, 7); check "a given count", wait(b, 1), [0, 7]
th = Thread.new { n = 0; 500.times { n = wait(b, 7 + n)[1] - 7; SIG.call(b, 0) }; n }
t = Time.now; c = [0].pack("Q"); 500.times { SW.call(a, c, 0, 0, 0, 0) }; us = (Time.now - t) * 1e6 / 500
check "500 times there and back", [th.value, c.unpack1("Q")], [500, 500]; puts "    #{us.round} us each"
th = Thread.new { wait(b, 1000) }; sleep 0.2
check "destroy", F["mach_eventlink_destroy", [I]].call(a), 0
check "a waiter hears of it", th.value[0], 37
puts $bad == 0 ? "all ok" : "#{$bad} wrong"
