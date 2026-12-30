# I/O policies are kept per thread and per process, and a thread can suspend itself:  ruby iopolicy.rb
require "fiddle"
$stdout.sync = true
I = Fiddle::TYPE_INT
def f(n, a, r) Fiddle::Function.new(Fiddle::Handle::DEFAULT[n], a, r) end
SET = f("setiopolicy_np", [I, I, I], I); GET = f("getiopolicy_np", [I, I], I)
$bad = 0
def is(what, got, want) $bad += 1 if got != want; puts "#{got == want ? "ok  " : "FAIL"} #{what}: #{got}#{" (want #{want})" if got != want}" end
is "materialize, thread, at first", GET.call(3, 1), 0
is "set it off", SET.call(3, 1, 1), 0
is "read back", GET.call(3, 1), 1
is "the process has its own", GET.call(3, 0), 0
is "a wrong type", GET.call(99, 1), -1
if (pid = fork) then sleep 1.5; done = Process.wait(pid, Process::WNOHANG); is "a thread that suspended itself waits", done, nil; Process.kill(:KILL, pid); Process.wait(pid) if !done
else f("thread_suspend", [I], I).call(f("mach_thread_self", [], I).call); exit!(1) end
# and another thread wakes it
RESUME = f("thread_resume", [I], I); SELF = f("mach_thread_self", [], I)
port = nil; after = nil
t = Thread.new { port = SELF.call; after = Fiddle::Function.new(Fiddle::Handle::DEFAULT["thread_suspend"], [I], I).call(port) }
sleep 1
is "a thread of this process suspended itself", [t.alive?, after], [true, nil]
is "resumed by another", RESUME.call(port), 0
t.join(5)
is "it went on, and its call had worked", [t.alive?, after], [false, 0]
puts $bad == 0 ? "all ok" : "#{$bad} FAILED"
