# The Mac screen's modes, and choosing one:  ruby modes.rb [INDEX|retina]      (XNUWIN_DISPLAY_SCALE=2 and
# DisplayResolutionEnabled in /Library/Preferences/com.apple.windowserver give the Retina one)      points, pixels, * = in use; retina: only with 1280 points or more, or all looks zoomed
require "fiddle"
P = Fiddle::TYPE_VOIDP; I = Fiddle::TYPE_INT; L = Fiddle::TYPE_LONG; V = Fiddle::TYPE_VOID
CG = Fiddle.dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"); CF = Fiddle.dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
def f(h, n, a, r) Fiddle::Function.new(h[n], a, r) end
def ref(h, n) Fiddle::Pointer.new(h[n])[0, 8].unpack1("Q") end
d = f(CG, "CGMainDisplayID", [], I).call
k = [ref(CG, "kCGDisplayShowDuplicateLowResolutionModes")].pack("Q"); v = [ref(CF, "kCFBooleanTrue")].pack("Q")
o = f(CF, "CFDictionaryCreate", [P, P, P, L, P, P], P).call(0, k, v, 1, CF["kCFTypeDictionaryKeyCallBacks"], CF["kCFTypeDictionaryValueCallBacks"])
m = f(CG, "CGDisplayCopyAllDisplayModes", [I, P], P).call(d, o); abort "no screen yet" if m.null?
cur = f(CG, "CGDisplayCopyDisplayMode", [I], P).call(d)
g = %w[Width Height PixelWidth PixelHeight].map { |x| f(CG, "CGDisplayModeGet" + x, [P], L) }
now = g.map { |x| x.call(cur) }; at = f(CF, "CFArrayGetValueAtIndex", [P, L], P)
f(CF, "CFArrayGetCount", [P], L).call(m).times do |i|
  x = at.call(m, i); a = g.map { |y| y.call(x) }
  puts "#{i}: #{a[0]}x#{a[1]} points, #{a[2]}x#{a[3]} pixels#{' *' if a == now}"
  next unless ARGV[0] == i.to_s || (ARGV[0] == 'retina' && a[2] == 2 * a[0] && a[0] >= 1280 && a != now)     # kept (2: permanently), also after this program and a restart
  c = Fiddle::Pointer.malloc(8); f(CG, "CGBeginDisplayConfiguration", [P], I).call(c); c = Fiddle::Pointer.new(c[0, 8].unpack1("Q"))
  e = f(CG, "CGConfigureDisplayWithDisplayMode", [P, I, P, P], I).call(c, d, x, 0)
  puts "set: #{e} #{f(CG, 'CGCompleteDisplayConfiguration', [P, I], I).call(c, 2)}"
end
