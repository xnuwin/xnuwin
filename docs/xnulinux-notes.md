# Notes from xnulinux for xnuwin's UI work

xnulinux, a separate research project (not public), runs Apple's real XNU inside arm64 Linux and boots macOS 27 to the
desktop. Its own kexts supply the devices; Apple's kexts do the rest. What carries over to xnuwin, which emulates
the kernel's user-space interfaces instead (paths are in that repository):

## Display (kexts/XnuDisplay)
- arm64: IOMobileFramebuffer (`AppleParavirtDisplay`, a subclass of `IOMobileFramebufferLegacy`, under
  `AppleParavirtGPU` with `DisplayPortCount`=1). x86_64 macOS 15 uses IOFramebuffer instead, which xnulinux never
  needed, so its selectors are not there.
- Properties WindowServer/SkyLight read: `IOMFBUUID`, `ParavirtDisplayPrefs` (marks a paravirtualized display),
  `DisplayAttributes` (ProductAttributes, Chromaticity, MaxHorizontal/VerticalImageSize, NativeFormat pixels...),
  `ColorElements`/`TimingElements` (one mode), `IOMFBMaxSrcPixels`, `DisplayWidth`/`DisplayHeight`.
- Behaviour: a hot-plug notification must come (else WindowServer makes a virtual display); a power-state
  notification before CoreAnimation swaps; `swap_wait` must succeed; swaps arrive at a 120 Hz vblank timer and the
  IOSurface of layer 0 (plus a cursor layer) is copied to the framebuffer; completion is an async result.

## Input (kexts/XnuInput)
- Two IOHIDDevices (keyboard: boot reports; tablet: absolute 0..32767, 3 buttons, wheel); Apple's IOHIDEventDriver
  turns them into IOHIDEventService events that reach hidd and WindowServer.
- `com.apple.keyboardtype.plist` = {"keyboardtype": {"22529-4617-0": 40}} keeps Keyboard Setup Assistant away.

## Metal (kexts/XnuCpuMetal, gpu/xnu-cpu-metal)
- An `IOAccelerator` service with `MetalPluginName`/`MetalPluginClassName` makes Metal.framework load a plugin
  bundle from /Library/GPUBundles; xnulinux's runs Metal on the CPU (metal2vulkan over lavapipe), no user client.
- The service must not have `Removable` or `SafeEjectRequested`. `CAEnableIOSurfaceCompression`=NO keeps IOSurfaces
  linear. WindowServer composites through Metal; nothing shows it running without a Metal device.

## IOSurface
- Apple's real IOSurface kext is used; xnuwin will have to emulate IOSurfaceRoot's user client itself.

## Services macOS waits on
- `AppleNVMeEAN` (keystore blobs; without it applekeystored and powerd block), `sep-endpoint,scrd` (AMFI),
  `AppleDiagnosticData` of class `AppleDiagnosticDataAccessReadOnly` (MobileGestalt waits 5 s per app without it).
- Machine identity: `/product` with `sub-product-type` and `unique-model` (apsd aborts, loginwindow waits ~100 s).

## Disk
- `Protocol Characteristics`: Physical Interconnect `Virtual`, Location `Internal` (APFS boot disk needs Internal).
- The OS cryptex merged into the System volume so dyld finds e.g. /usr/lib/libLaunchServicesSupport.dylib.

## Userspace set-up for a desktop
- Disabled daemons: watchdogd, iomfb_bics_daemon, audiomxd, coreaudiod, PerfPowerServices, oahd, bluetoothd.
- Auto-login: user record with a password, `autoLoginUser` in com.apple.loginwindow.plist, /etc/kcpassword
  (password XOR 7D 89 52 23 D2 BC DD EA A3 B9 1F, padded to 12), /var/db/.AppleSetupDone.
- Skip Setup Assistant and MiniBuddy: DidSee*/LastSeen* keys, `MiniBuddyLaunch`=false, ~/.skipbuddy.
- `pmset displaysleep 0 sleep 0`, screensaver idleTime 0.
