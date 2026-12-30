# EVFILT_USER on a kqueue: one thread wakes another that waits on it, at once (mio, tokio):  ruby kquser.rb
require "fiddle"
$stdout.sync = true; $bad = 0
def is(what, got, want) $bad += 1 if got != want; puts "#{got == want ? "ok  " : "FAIL"} #{what}: #{got.inspect}#{" (want #{want.inspect})" if got != want}" end
P = Fiddle::TYPE_VOIDP; I = Fiddle::TYPE_INT
KQ = Fiddle::Function.new(Fiddle::Handle::DEFAULT["kqueue"], [], I); KE = Fiddle::Function.new(Fiddle::Handle::DEFAULT["kevent"], [I, P, I, P, I, P], I)
def ch(q, flags, ff, id = 7) KE.call(q, [id, -10, flags, ff, 0, 99].pack("QsSLqQ"), 1, nil, 0, nil) end
def news(q, s) b = "\0" * 32; n = KE.call(q, nil, 0, b, 1, [0, (s * 1e9).to_i].pack("q2")); n > 0 ? b.unpack("QsSLqQ").values_at(0, 1, 3, 5) : nil end
TR = 0x01000000; q = KQ.call
is "added", ch(q, 0x21, 0), 0
is "nothing yet", news(q, 0.05), nil
ch(q, 0, TR | 0xC0000005); is "triggered, flags copied", news(q, 0.5), [7, -10, 5, 99]
is "once (EV_CLEAR)", news(q, 0.05), nil
ch(q, 0, 0x80000001); ch(q, 0, 0x80000002); is "flags alone do not trigger", news(q, 0.05), nil
ch(q, 1, TR); is "triggered with EV_ADD again, flags or-ed", news(q, 0.5), [7, -10, 3, 99]
r, w = IO.pipe; ms = []
10.times { t = Thread.new { sleep 0.05; $t = Time.now; ch(q, 0, TR) }; news(q, 0.9); ms << (Time.now - $t) * 1000; t.join }
is "another thread's trigger ends a wait at once (median %.1f ms)" % ms.sort[5], ms.sort[5] < 5, true
ch(q, 8, 0); ch(q, 0, TR); is "disabled", news(q, 0.05), nil
ch(q, 4, 0); is "enabled again", !news(q, 0.5).nil?, true
is "deleted", ch(q, 2, 0), 0; is "gone", ch(q, 0, TR), -1
puts $bad == 0 ? "all ok" : "#{$bad} FAILED"
