# The priority class of the main thread: qos_class_main() must not be 0 (BoardServices refuses that); ruby qos.rb
require "fiddle"
D = Fiddle::Handle::DEFAULT; I = Fiddle::TYPE_INT
f = ->(n) { Fiddle::Function.new(D[n], [], I).call }
puts "self 0x#{f["qos_class_self"].to_s(16)}, main 0x#{f["qos_class_main"].to_s(16)}: #{f["qos_class_main"] == 0x15 ? "ok" : "FAIL"}"
