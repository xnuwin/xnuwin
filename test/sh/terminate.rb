# proc_terminate and proc_signal_with_audittoken, with which launchd ends its jobs:   ruby terminate.rb
require 'fiddle'
C = Fiddle.dlopen(nil); P, I = Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT
T = Fiddle::Function.new(C['proc_terminate'], [I, P], I); S = Fiddle::Function.new(C['proc_signal_with_audittoken'], [P, I], I) rescue nil
$bad = 0; def is(w, got, want) $bad += 1 if got != want; puts "#{got == want ? 'ok  ' : 'FAIL'} #{w}: #{got.inspect}, want #{want.inspect}" end
def child(code) r, w = IO.pipe; pid = spawn('/usr/bin/ruby', '-rfiddle', '-e', "D=Fiddle::Function.new(Fiddle.dlopen(nil)['proc_track_dirty'],[4,4],4); E=Fiddle::Function.new(Fiddle.dlopen(nil)['proc_set_dirty'],[4,1],4); #{code}; $stdout.puts 'up'; $stdout.flush; sleep 30", out: w); w.close; r.gets; pid end
def ended(pid) st = nil; 40.times { x, st = Process.wait2(pid, Process::WNOHANG); break if x; sleep 0.1 }; st ? st.termsig : :alive end
sig = Fiddle::Pointer.malloc(4)
{ 'an ordinary one' => ['', 15], 'tracked and clean' => ['D.call($$,1)', 9], 'tracked and busy' => ['D.call($$,1); E.call($$,1)', 15] }.each { |n, (code, want)|
  pid = child(code); sig[0, 4] = [0].pack('i'); is n, T.call(pid, sig), 0; is '  the signal', sig[0, 4].unpack1('i'), want; is '  it ended by', ended(pid), want }
is 'nobody there', T.call(99_999, sig), 3; is 'itself: not allowed', T.call($$, sig), 1
if S then pid = child(''); tok = [0, 501, 20, 501, 20, pid, 0, 0].pack('I8'); is 'by audit token', S.call(tok, 15), 0; is '  it ended by', ended(pid), 15 else puts 'no proc_signal_with_audittoken here' end
puts $bad == 0 ? 'all ok' : "#{$bad} bad"; exit $bad
