# EV_CLEAR tells of data that came after all was read, however much it is and however soon:  ruby kqclear.rb
require "fiddle"; require "socket"; require "io/nonblock"
$stdout.sync = true; $bad = 0
def is(what, got, want) $bad += 1 if got != want; puts "#{got == want ? "ok  " : "FAIL"} #{what}: #{got.inspect}#{" (want #{want.inspect})" if got != want}" end
P = Fiddle::TYPE_VOIDP; I = Fiddle::TYPE_INT
def f(n, a, r) Fiddle::Function.new(Fiddle::Handle::DEFAULT[n], a, r) end
KQ = f("kqueue", [], I); KE = f("kevent", [I, P, I, P, I, P], I)
def add(q, fd, filter) KE.call(q, [fd, filter, 0x21, 0, 0, 0].pack("QsSLqQ"), 1, nil, 0, nil) end                 # EV_ADD | EV_CLEAR
def news(q, s) b = "\0" * 32; n = KE.call(q, nil, 0, b, 1, [0, (s * 1e9).to_i].pack("q2")); n > 0 ? b.unpack("QsSLqQ")[4] : nil end
[["socket", UNIXSocket.pair], ["pipe", IO.pipe.reverse]].each do |name, (w, r)|
  q = KQ.call; add(q, r.fileno, -1); w.syswrite "12345"
  is "#{name}: five bytes came", news(q, 0.5), 5
  is "#{name}: nothing new", news(q, 0.1), nil
  is "#{name}: 10 times five more, each right after a read", (1..10).count { r.sysread(5); w.syswrite "abcde"; news(q, 0.2) == 5 }, 10
  r.sysread 5; w.close; is "#{name}: its end", news(q, 0.5), 0
end
l = TCPServer.new("127.0.0.1", 0); l.nonblock = true; q = KQ.call; add(q, l.fileno, -1)
c = [TCPSocket.new("127.0.0.1", l.addr[1])]; is "a connection", !news(q, 0.5).nil?, true
is "5 more, each right after the one before was taken", (1..5).count { l.accept; c << TCPSocket.new("127.0.0.1", l.addr[1]); !news(q, 0.3).nil? }, 5
a, b = UNIXSocket.pair; q = KQ.call; add(q, a.fileno, -2); news(q, 0.5)
n = 0; begin; 10000.times { n += a.write_nonblock("x" * 8192) }; rescue IO::WaitWritable; end
b.nonblock = true; m = 0; begin; loop { m += b.read_nonblock(65536).size }; rescue IO::WaitReadable; end
is "full, then emptied before the next look: room again", [n > 0, !news(q, 0.5).nil?], [true, true]
puts $bad == 0 ? "all ok" : "#{$bad} FAILED"
