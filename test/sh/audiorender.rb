# Sound as Safari's streams (YouTube) play it: a file's samples through AVSampleBufferAudioRenderer:   ruby audiorender.rb FILE [SECONDS]
require 'fiddle'; P, L, I, D = Fiddle::TYPE_VOIDP, Fiddle::TYPE_LONG, Fiddle::TYPE_INT, Fiddle::TYPE_DOUBLE
O = Fiddle.dlopen('/usr/lib/libobjc.A.dylib'); Fiddle.dlopen('/System/Library/Frameworks/AVFoundation.framework/AVFoundation')
CL = Fiddle::Function.new(O['objc_getClass'], [P], P); SE = Fiddle::Function.new(O['sel_registerName'], [P], P)
def m(o, s, r = P, t = [], *a) Fiddle::Function.new(O['objc_msgSend'], [P, P] + t, r).call(o, SE.call(s), *a) end
def c(n) CL.call(n) end
def str(s) m(c('NSString'), 'stringWithUTF8String:', P, [P], s) end
def desc(o) o.null? ? 'none' : m(m(o, 'description'), 'UTF8String').to_s end
POOL = m(c('NSAutoreleasePool'), 'new')
u = m(c('NSURL'), 'fileURLWithPath:', P, [P], str(ARGV[0])); as = m(c('AVURLAsset'), 'URLAssetWithURL:options:', P, [P, P], u, nil)
tr = m(m(as, 'tracksWithMediaType:', P, [P], str('soun')), 'firstObject'); abort 'no sound in it' if tr.null?
rd = m(c('AVAssetReader'), 'assetReaderWithAsset:error:', P, [P, P], as, nil); ou = m(c('AVAssetReaderTrackOutput'), 'assetReaderTrackOutputWithTrack:outputSettings:', P, [P, P], tr, nil)
m(rd, 'addOutput:', P, [P], ou); m(rd, 'startReading')
rn = m(m(c('AVSampleBufferAudioRenderer'), 'alloc'), 'init'); sy = m(m(c('AVSampleBufferRenderSynchronizer'), 'alloc'), 'init')
m(sy, 'addRenderer:', P, [P], rn); n = 0
200.times { break if m(rn, 'isReadyForMoreMediaData', Fiddle::TYPE_CHAR) == 0; b = m(ou, 'copyNextSampleBuffer'); break if b.null?; m(rn, 'enqueueSampleBuffer:', P, [P], b); n += 1 }
puts "#{n} buffers handed over, status #{m(rn, 'status', L)} (0 unknown, 1 plays, 2 failed), error: #{desc(m(rn, 'error'))}"
m(sy, 'setRate:', P, [Fiddle::TYPE_FLOAT], 1.0)

rl = Fiddle.dlopen('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation'); run = Fiddle::Function.new(rl['CFRunLoopRunInMode'], [P, D, I], I); mode = Fiddle::Pointer.new(rl['kCFRunLoopDefaultMode']).ptr
(ARGV[1] || 3).to_i.times { run.call(mode, 1.0, 0); while m(rn, 'isReadyForMoreMediaData', Fiddle::TYPE_CHAR) != 0 && !(b = m(ou, 'copyNextSampleBuffer')).null? do m(rn, 'enqueueSampleBuffer:', P, [P], b) end
  puts "status #{m(rn, 'status', L)}, rate #{m(sy, 'rate', Fiddle::TYPE_FLOAT)}, error: #{desc(m(rn, 'error'))}" }
exit m(rn, 'status', L) == 1 ? 0 : 1
