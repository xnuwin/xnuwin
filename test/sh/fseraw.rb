# What /dev/fsevents itself reports, without fseventsd: ruby fseraw.rb (as root). PASS when making, writing and removing a file show.
require 'timeout'
want = [1] * 12 + [0] * 4                                   # FSE_REPORT for each type
f = File.open('/dev/fsevents'); out = [-1].pack('l')
args = want.pack('C*'); clone = [args, 16, 200, out].pack('pllx0p')
# struct fsevent_clone_args { int8_t *event_list; int32_t num_events; int32_t event_queue_depth; int32_t *fd; }
f.ioctl(0x80187301, clone); fd = out.unpack1('l'); puts "stream fd #{fd}"
s = IO.for_fd(fd); s.binmode; p1 = "/private/tmp/fseraw-#{$$}"
File.write(p1, 'a'); sleep 0.5; File.write(p1, 'bb'); sleep 0.5; File.unlink(p1); sleep 0.5
got = ''.b; begin; Timeout.timeout(4) { loop { got << s.readpartial(65536) } }; rescue Timeout::Error, EOFError; end
n = got.scan(p1).size; puts "#{n >= 2 ? 'PASS' : 'FAIL'} #{got.size} bytes, our file named #{n} times"
