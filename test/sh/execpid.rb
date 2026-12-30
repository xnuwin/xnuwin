# What a program that execs another keeps, seen by its parent: its pid, its exit code, signals, stops, locks.   ruby execpid.rb
$ok = $bad = 0; L = "/tmp/execpid-#{$$}.lock"
def t(what, good, got = nil) good ? $ok += 1 : $bad += 1; puts "#{good ? 'ok  ' : 'FAIL'} #{what}#{good ? '' : ": #{got.inspect}"}" end
sh = '/bin/sh'
r, w = IO.pipe
pid = fork { r.close; $stdout.reopen(w); exec(sh, '-c', "echo $$; exec #{sh} -c 'echo $$; exec /bin/sh -c \"echo \\$\\$; exit 9\"'") }
w.close; pids = r.read.split.map(&:to_i); _, st = Process.wait2(pid)
t 'three images, one pid', pids == [pid] * 3, [pid, pids]
t 'the last one\'s exit code', st.exitstatus == 9, st
n = (ARGV[0] || 40).to_i; bad = n.times.map { |i| p = fork { exec('/usr/bin/true') }; p2 = Process.spawn(sh, '-c', "exec #{sh} -c 'exit #{i}'"); Process.wait(p); a = $?.exitstatus; Process.wait(p2); [a, i, $?] unless a == 0 && $?.exitstatus == i }.compact
t "#{n} times: exit codes of programs that end at once", bad.empty?, bad
got = 0; trap('CHLD') { got += 1 }
pid = fork { exec(sh, '-c', 'exec /bin/sleep 2') }; sleep 1
t 'no SIGCHLD for the exec', got == 0, got
t 'not waited for before it ends', Process.wait(pid, Process::WNOHANG).nil?
Process.wait(pid); sleep 0.1
t 'one SIGCHLD when it ends', got == 1, got
trap('CHLD', 'DEFAULT')
%w[TERM KILL].each { |s| pid = fork { exec(sh, '-c', 'exec /bin/sleep 20') }; sleep 1; Process.kill(s, pid); _, st = Process.wait2(pid); t "SIG#{s} after the exec", st.termsig == Signal.list[s], st }
pid = fork { exec(sh, '-c', 'exec /bin/sleep 20') }; sleep 1
Process.kill('STOP', pid); _, st = Process.wait2(pid, Process::WUNTRACED); t 'stopped, after the exec', st.stopped?, st
Process.kill('CONT', pid); Process.kill('KILL', pid); _, st = Process.wait2(pid); t 'and ended', st.termsig == 9, st
f = File.open(L, 'w'); f.close_on_exec = false
pid = fork { f.flock(File::LOCK_EX); exec('/bin/sleep', '2') }; sleep 1
g = File.open(L, 'w'); f.close
t 'a file lock lives through the exec', !g.flock(File::LOCK_EX | File::LOCK_NB)
Process.wait(pid); t 'and ends with the program', g.flock(File::LOCK_EX | File::LOCK_NB) == 0
r, w = IO.pipe                                             # its parent ends first
pid = fork { r.close; p = fork { sleep 0.5; $stdout.reopen(w); exec(sh, '-c', 'exec /bin/sh -c "sleep 1; echo alive"') }; exit!(0) }
w.close; Process.wait(pid); t 'an orphan that execs goes on', r.read == "alive\n"
r, w = IO.pipe                                             # children of a program that execs are still its children
pid = fork { r.close; $stdout.reopen(w); fork { sleep 0.6; exit!(5) }; exec('/usr/bin/ruby', '-e', 'begin; _, s = Process.wait2; puts s.exitstatus; rescue => e; puts e.class; end') }
w.close; x = r.read.strip; Process.wait(pid); t 'its earlier children, after the exec', x == '5', x
File.delete(L); puts "#{$ok} ok, #{$bad} bad"
