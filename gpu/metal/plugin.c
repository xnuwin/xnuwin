// XnuwinMetal.bundle: the Metal plugin for xnuwin's GPU. Metal finds xnuwin-server's IOAccelerator, loads this bundle
// (its MetalPluginName) from /Library/GPUBundles and makes its device class (MetalPluginClassName) with
// -initWithAcceleratorPort:. Written in C against the Objective-C runtime's functions (objc.c), so it builds with no
// SDK. The class must be a subclass of _MTLDevice (Metal checks).
//
// The GPU work is metal2vulkan's runtime (the bridge, libxnuwin_m2v.dylib in the bundle's Frameworks: host.c) on a
// Vulkan loader that is Windows' own (libvulkan.1.dylib beside it, vkfwd.c: every Vulkan call goes to the Windows
// GPU's driver through xnuwin's host calls). Here: the device, buffers
// (buffer.c), queues, command buffers and compute and blit encoders (queue.c), and libraries and compute pipelines
// with Apple's own shader compiler (library.c). Any other message is logged and answered with 0, which shows what
// Metal asks next.
#include "mtl.h"

id g_device;
u64 g_xdev;
static Class device_class;
static unsigned accel_port;
static unsigned long long registry_id;
static char gpu_name[256];

// Only in a process that asks for it (XNUWIN_METAL=1), until the device can draw: WindowServer and QuartzCore would
// otherwise take a device that can't, instead of their software path. Without it there is no device.
static id init_port(id self, SEL cmd, unsigned port) {
    (void)cmd;
    const char *want = getenv("XNUWIN_METAL");
    if (!want || strcmp(want, "1")) return 0;
    if (!g_xdev) {
        if (bridge_open()) { say("XnuwinMetal: no bridge (Contents/Frameworks/libxnuwin_m2v.dylib)%s%s\n", "", ""); return 0; }
        if (!(g_xdev = XW(xw_device_open, bridge_loader()))) { say("XnuwinMetal: no Vulkan device: %s%s\n", bridge_error(), ""); return 0; }
        XW(xw_device_name, g_xdev, gpu_name, sizeof gpu_name);
    }
    struct { id receiver; Class super_class; } sup = { self, objc_getClass_("_MTLDevice") };
    self = msg_super(&sup, sel_("init"));
    accel_port = port;
    int (*entry_id)(unsigned, unsigned long long *) = dlsym(RTLD_DEFAULT, "IORegistryEntryGetRegistryEntryID");
    if (entry_id) entry_id(port, &registry_id);
    g_device = self;
    say("XnuwinMetal: device on %s%s\n", gpu_name, "");
    return self;
}
static id init_port_opts(id self, SEL cmd, unsigned port, unsigned long long opts) { (void)opts; return init_port(self, cmd, port); }
static id dev_name(id self, SEL cmd) { (void)self; (void)cmd; return str(gpu_name); }
// the MTLFeatureSet: macOS_GPUFamily1_v1 (10000), the Mac GPU family -[_MTLDevice initLimits] builds the limits from
static unsigned long long feature_profile(id self, SEL cmd) { (void)self; (void)cmd; return 10000; }
static unsigned long long dev_registry_id(id self, SEL cmd) { (void)self; (void)cmd; return registry_id; }
static unsigned dev_accel_port(id self, SEL cmd) { (void)self; (void)cmd; return accel_port; }
// Metal hands the device its MTLIOAccelService; nothing here needs it
static void dev_set_service(id self, SEL cmd, id s) { (void)self; (void)cmd; (void)s; }
static unsigned long long dev_max_buffer(id self, SEL cmd) { (void)self; (void)cmd; return XW(xw_device_max_buffer_length, g_xdev); }

__attribute__((constructor)) static void load(void) {
    if (objc_init() || !objc_getClass_("_MTLDevice")) { say("XnuwinMetal: no Objective-C runtime or Metal%s%s\n", "", ""); return; }
    // Metal asserts MTLDevice (MTLAddDevice) and, per xnulinux, MTLDeviceSPI
    static const char *const protocols[] = { "MTLDevice", "MTLDeviceSPI", 0 };
    Class c = device_class = make_class("XnuwinMetalDevice", "_MTLDevice", protocols);
    if (!c) return;
    add_method(c, "initWithAcceleratorPort:", init_port, "@20@0:8I16");
    add_method(c, "initWithAcceleratorPort:options:", init_port_opts, "@28@0:8I16Q20");
    add_method(c, "name", dev_name, "@16@0:8");
    add_method(c, "featureProfile", feature_profile, "Q16@0:8");
    add_method(c, "registryID", dev_registry_id, "Q16@0:8");
    add_method(c, "acceleratorPort", dev_accel_port, "I16@0:8");
    add_method(c, "_setAcceleratorService:", dev_set_service, "v24@0:8@16");
    add_method(c, "maxBufferLength", dev_max_buffer, "Q16@0:8");
    device_buffer_methods(c);
    device_queue_methods(c);
    device_library_methods(c);
    device_texture_methods(c);
    register_class(c);
    if (buffer_classes() || queue_classes() || library_classes() || texture_classes()) say("XnuwinMetal: cannot make its classes%s%s\n", "", "");
}
