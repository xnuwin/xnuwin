# getattrlist answers every attribute of a file, folder or cryptex, one by one and all together:  ruby attrs.rb [PATH...]
require "fiddle"
P, I, L = Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT, Fiddle::TYPE_LONG
G = Fiddle::Function.new(Fiddle::Handle::DEFAULT["getattrlist"], [P, P, P, L, I], I)
BUF = Fiddle::Pointer.malloc(4096); $bad = 0
def ask(path, set, opt) G.call(path, [5, 0, *set].pack("SSLLLLL"), BUF, 4096, opt) == 0 ? nil : Fiddle.last_error end
ASKS = { "Finder's first" => [0xd81f9e0d, 0, 5, 1, 0x240], "Finder's second" => [0xd83fde0d, 0, 5, 0x3601, 0x240], "CoreFoundation's" => [0xd61f9e0d, 0, 5, 1, 0x350] }
paths = ARGV.empty? ? ["/", "/Applications", "/usr/bin/true", "/System/Volumes/Preboot/Cryptexes/App", "/System/Volumes/Preboot/Cryptexes/OS", "/System/Cryptexes/App", "/System/Cryptexes/App/System/Applications/Safari.app", "/System/Volumes/Data", "/etc"] : ARGV
paths.each { |p| [0x20, 0x21].each { |opt| ASKS.each { |who, set|
  e = ask(p, set, opt) or next
  $bad += 1; one = []
  set.each_with_index { |w, k| 32.times { |b| next if w[b] == 0; s = [0x80000000, 0, 0, 0, 0]; s[k] |= 1 << b; one << "%s %08x" % [%w(common volume dir file fork)[k], 1 << b] if ask(p, s, opt) } }
  puts "FAIL #{p} (options %x), #{who}: errno #{e}; refused alone: #{one.join(", ")}" % opt } } }
puts $bad == 0 ? "ok   #{paths.size} paths, every attribute" : "#{$bad} FAILED"
