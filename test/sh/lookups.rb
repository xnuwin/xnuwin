# How long lookups of macOS's own files take, which are only in the archive (milliseconds, the second round):   ruby lookups.rb
l = Dir.glob("/System/Applications/*.app/Contents/{Info.plist,MacOS/*,_CodeSignature/*,Resources/*.icns}")
def t(what) a = Process.clock_gettime(Process::CLOCK_MONOTONIC); yield; "#{what} #{((Process.clock_gettime(Process::CLOCK_MONOTONIC) - a) * 1000).round}"; end
r = nil
2.times do
  r = [t("stat") { 5.times { l.each { |f| File.stat(f) } } }, t("missing") { 5.times { l.each { |f| File.exist?(f + ".x") } } },
       t("open and read") { l.each { |f| File.open(f, "rb") { |h| h.read(4096) } } }, t("glob") { Dir.glob("/System/Applications/*.app/Contents/Resources/*").size }]
end
# a folder made meanwhile is seen at once, though its place was looked up before
d = "/Users/Shared/lookups-#{$$}"; File.exist?(d + "/a/b"); Dir.mkdir(d); Dir.mkdir(d + "/a"); File.write(d + "/a/b", "x")
seen = File.exist?(d + "/a/b"); File.delete(d + "/a/b"); Dir.rmdir(d + "/a"); Dir.rmdir(d)
puts "#{seen ? 'ok  ' : 'FAIL'} a new folder is seen at once", "#{l.size} files, ms: #{r.join(', ')}"
exit seen ? 0 : 1
