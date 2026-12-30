# A program that takes more and more memory is stopped at XNUWIN_PROCESS_GB, and so is one it starts; this one goes on.   XNUWIN_PROCESS_GB=1 ... ruby memlimit.rb
# env: XNUWIN_PROCESS_GB=1
# Each takes 64 MB at a time, up to 2 GB, and says how much it has. (A page that Windows refuses is a crash of the program, not an error it could handle.)
def take(w) kept = []; 32.times { kept << ("x" * (64 << 20)); w.puts kept.size * 64; w.flush }; end
def last(what)
  r, w = IO.pipe; pid = fork { r.close; $stderr.reopen("/dev/null"); yield w; Process.exit!(0) }
  w.close; n = r.read.split.last.to_i; Process.wait(pid); ok = n > 0 && n < 1024
  puts "#{ok ? 'ok  ' : 'FAIL'} #{what} got #{n} MB (limit 1024)"; ok ? 0 : 1
end
$stdout.sync = true
bad = last("a program") { |w| take(w) }
bad += last("a program it starts") { |w| pid = fork { take(w); Process.exit!(0) }; Process.wait(pid) }
puts "ok   this one goes on"; exit bad
