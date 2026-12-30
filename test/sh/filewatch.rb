# File watching, inside macOS, with the Ruby it comes with: /usr/bin/ruby filewatch.rb
# Two parts: a kqueue with EVFILT_VNODE (what node's fs.watch on a file and tail -f use), and an FSEventStream (what
# watchman, Vite and node's fs.watch on a folder use: it needs fseventsd and /dev/fsevents). One line per change made.
$stdout.sync = true
require 'fiddle'
require 'fileutils'
C = Fiddle.dlopen(nil)
CS = Fiddle.dlopen('/System/Library/Frameworks/CoreServices.framework/CoreServices')
P, I, L, D, V = Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT, Fiddle::TYPE_LONG, Fiddle::TYPE_DOUBLE, Fiddle::TYPE_VOID
def fn(lib, name, args, ret) Fiddle::Function.new(lib[name], args, ret) end

dir = "/private/tmp/filewatch-#{$$}"
FileUtils.mkdir_p(dir)

# ---- kqueue
NOTES = { 1 => 'DELETE', 2 => 'WRITE', 4 => 'EXTEND', 8 => 'ATTRIB', 16 => 'LINK', 32 => 'RENAME' }
kqueue = fn(C, 'kqueue', [], I)
kevent = fn(C, 'kevent', [I, P, I, P, I, P], I)
file = "#{dir}/a"
File.write(file, "one\n")
kq = kqueue.call
[file, dir].each do |p|
  f = File.open(p); (@keep ||= []) << f
  ch = [f.fileno, -4, 0x21, 0x7f, 0, 0].pack('QsSLqQ')            # EVFILT_VNODE, EV_ADD | EV_CLEAR, all notes
  puts "kevent add #{p}: #{kevent.call(kq, ch, 1, nil, 0, nil)} (want 0)"
end
names = { @keep[0].fileno => 'file', @keep[1].fileno => 'folder' }
seen = lambda do |what, want|
  got = Hash.new(0); out = "\0" * 256; ms = 1000
  loop do
    n = kevent.call(kq, nil, 0, out, 8, [ms / 1000, ms % 1000 * 1_000_000].pack('qq'))
    break if n <= 0
    n.times { |i| id, _, _, ff = out[i * 32, 32].unpack('QsSL'); got[names[id]] |= ff }
    ms = 400
  end
  s = got.sort.map { |k, v| "#{k} " + NOTES.select { |b, _| v & b != 0 }.values.join('|') }.join(', ')
  puts "#{s == want ? 'ok  ' : 'FAIL'} kqueue, #{what}: #{s.empty? ? 'nothing' : s}#{s == want ? '' : " (want #{want})"}"
end
w = File.open(file, 'a'); w.sync = true
w.write("two\n");                       seen.call('append, still open', 'file WRITE|EXTEND')
w.close
File.chmod(0600, file);                 seen.call('chmod', 'file ATTRIB')
File.write("#{dir}/b", 'x');            seen.call('a new file', 'folder WRITE')
File.rename(file, "#{dir}/c");          seen.call('rename', 'file RENAME, folder WRITE')
File.unlink("#{dir}/c");                seen.call('delete', 'file DELETE|LINK, folder WRITE')
@keep.each(&:close)

# ---- FSEvents
str = fn(CS, 'CFStringCreateWithCString', [P, P, I], P)
arr = fn(CS, 'CFArrayCreate', [P, P, L, P], P)
create = fn(CS, 'FSEventStreamCreate', [P, P, P, P, Fiddle::TYPE_LONG_LONG, D, I], P)
heard = []
cb = Class.new(Fiddle::Closure) do
  define_method(:call) do |_s, _i, n, paths, _f, _ids|
    n.times { |k| heard << Fiddle::Pointer.new(Fiddle::Pointer.new(paths.to_i + 8 * k)[0, 8].unpack1('Q')).to_s }
  end
end.new(V, [P, P, L, P, P, P])
path = str.call(nil, dir, 0x08000100)
stream = create.call(nil, cb, nil, arr.call(nil, [path.to_i].pack('Q'), 1, CS['kCFTypeArrayCallBacks']), -1, 0.1, 0x12)   # since now; no defer, file events
mode = Fiddle::Pointer.new(CS['kCFRunLoopDefaultMode'])[0, 8].unpack1('Q')
fn(CS, 'FSEventStreamScheduleWithRunLoop', [P, P, P], V).call(stream, fn(CS, 'CFRunLoopGetCurrent', [], P).call, mode)
puts "FSEventStreamStart: #{fn(CS, 'FSEventStreamStart', [P], Fiddle::TYPE_CHAR).call(stream)} (want 1)"
run = fn(CS, 'CFRunLoopRunInMode', [P, D, Fiddle::TYPE_CHAR], I)
run.call(mode, 1.0, 0)
{ 'a new file' => ["#{dir}/n", -> { File.write("#{dir}/n", 'x') }],
  'a new folder' => ["#{dir}/s", -> { Dir.mkdir("#{dir}/s") }],
  'a file in it' => ["#{dir}/s/m", -> { File.write("#{dir}/s/m", 'x') }],
  'a file deleted' => ["#{dir}/n", -> { File.unlink("#{dir}/n") }] }.each do |what, (want, act)|
  heard.clear; act.call; t = Time.now
  run.call(mode, 0.2, 0) while heard.none? { |p| p.chomp('/') == want } && Time.now - t < 5
  puts "#{heard.any? { |p| p.chomp('/') == want } ? 'ok  ' : 'FAIL'} FSEvents, #{what}: #{heard.uniq.join(' ')} (#{((Time.now - t) * 1000).round} ms)"
end
FileUtils.rm_rf(dir)
