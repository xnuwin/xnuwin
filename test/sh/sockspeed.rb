# how long a question and its answer take over a socket, waiting with select and with kevent:  ruby sockspeed.rb
require "socket"; require "fiddle"
P = Fiddle::TYPE_VOIDP; I = Fiddle::TYPE_INT
KQ = Fiddle::Function.new(Fiddle::Handle::DEFAULT["kqueue"], [], I); KE = Fiddle::Function.new(Fiddle::Handle::DEFAULT["kevent"], [I, P, I, P, I, P], I)
s = TCPServer.new("127.0.0.1", 0)
if !(pid = fork) then c = s.accept; loop { IO.select([c]); m = c.recv(64); exit!(0) if m.empty?; c.send(m, 0) } end
c = TCPSocket.new("127.0.0.1", s.addr[1]); c.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
q = KQ.call; KE.call(q, [c.fileno, -1, 0x21, 0, 0, 0].pack("QsSLqQ"), 1, nil, 0, nil); b = "\0" * 32
{ "select" => -> { IO.select([c]) }, "kevent" => -> { KE.call(q, nil, 0, b, 1, nil) } }.each do |n, w|
  t = Time.now; 100.times { c.send("x", 0); w.call; c.recv(64) }
  ms = (Time.now - t) * 10; puts "#{ms < 5 ? "ok  " : "SLOW"} #{n}: %.2f ms a round" % ms
end
c.close; Process.wait pid
