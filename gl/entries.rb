# First 160 bytes of every OpenGL entry point, to find its place in the context's jump table:  ruby entries.rb OUT
require 'fiddle'
x=File.read('/System/Library/Frameworks/OpenGL.framework/Versions/A/Resources/BridgeSupport/OpenGL.bridgesupport')
h=Fiddle.dlopen('/System/Library/Frameworks/OpenGL.framework/OpenGL'); fs=x.split("<function name='")[1..-1]||[]; none=0
File.open(ARGV[0],'w'){|o|
 fs.each{|f| n=f[/\A[^']+/]; body=f.split('</function>')[0]; a=(h[n] rescue nil); (none+=1; next) unless a
  args=body.scan(/<arg[^>]*?type64='([^']*)'/).flatten; ret=body[/<retval[^>]*?type64='([^']*)'/,1]
  o.puts [n,a.to_s(16),ret||'v',args.join(' '),Fiddle::Pointer.new(a)[0,160].unpack('H*')[0]].join("\t") } }
puts "#{fs.size} functions, #{none} not there, #{x.size} bytes"
