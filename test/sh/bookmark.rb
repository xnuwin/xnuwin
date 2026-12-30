# Bookmarks (Finder's sidebar, aliases, recent files): made of each folder and followed back to it:   ruby bookmark.rb [FOLDER...]
require 'fiddle'
CF = Fiddle.dlopen('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation'); P, L, I = Fiddle::TYPE_VOIDP, Fiddle::TYPE_LONG, Fiddle::TYPE_INT
F = ->(n, a, r) { Fiddle::Function.new(CF[n], a, r) }; bad = 0
s = ->(u) { b = Fiddle::Pointer.malloc(1024); F['CFURLGetFileSystemRepresentation', [P, I, P, L], I].call(u, 1, b, 1024) == 0 ? '?' : b.to_s }
(ARGV.empty? ? %w[/Applications /Users /Library /private /Volumes /System /opt /usr /usr/local /Library/Fonts /private/tmp /System/Applications/Calculator.app] + [Dir.home, Dir.home + '/Documents'] : ARGV).each { |p|
  next puts "     #{p}: not there" unless File.exist?(p)
  u = F['CFURLCreateFromFileSystemRepresentation', [P, P, L, I], P].call(nil, p, p.bytesize, 1); b = F['CFURLCreateBookmarkData', [P, P, L, P, P, P], P].call(nil, u, 0, nil, nil, nil)
  r = b.null? ? b : F['CFURLCreateByResolvingBookmarkData', [P, P, L, P, P, P, P], P].call(nil, b, 0x300, nil, nil, nil, nil); got = b.null? ? 'no bookmark' : r.null? ? 'not found again' : s[r]
  bad += 1 if got != p; puts "#{got == p ? 'ok  ' : 'FAIL'} #{p}: #{got}" }
puts bad == 0 ? 'all ok' : "#{bad} bad"; exit bad
