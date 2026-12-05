# xnuwin's GPU part: Metal on the PC's GPU

Metal for macOS programs running under xnuwin, on the Windows machine's own GPU. It is apart from the rest of xnuwin,
which stays generic: xnuwin offers the hooks (host calls into Windows DLLs, an IOAccelerator service naming a Metal
plugin, SIP's configuration), and this folder is the driver that uses them. It is a separate download, because part of
it is GPL code (see [LICENSE](LICENSE)); the rest of xnuwin is MIT.

![MtlWin: a Metal window drawing on an NVIDIA RTX 4070 under xnuwin](../docs/images/metal.png)

## Install and try

Download `xnuwin-gpu-<version>-windows-x64.zip` from the same release as xnuwin and unzip it into the same folder
(it adds `gpu\` and `tools\install-gpu.ps1`). Then, with no session running:

```powershell
powershell -ExecutionPolicy Bypass -File tools\install-gpu.ps1
powershell -ExecutionPolicy Bypass -File tools\start-session.ps1
```

A program uses the GPU only when it asks, with `XNUWIN_METAL=1` (for now: WindowServer and Core Animation would take
it up too, before it can draw all they need). `XNUWIN_MAC_ENV` is how xnuwin passes a variable to macOS programs; run
them from the root's folder, since Metal needs a program inside the root:

```powershell
cd $env:USERPROFILE\.macos
$env:XNUWIN_MAC_ENV = 'XNUWIN_METAL=1'
<xnuwin folder>\out\xnuwin.exe /Users/Shared/MtlWin.app/Contents/MacOS/mtlwin 3000   # the window above
<xnuwin folder>\out\xnuwin.exe /Users/Shared/gpu-tests/mtladd                        # a compute kernel
```

`tools\install-gpu.ps1 -Undo` takes it out again.

## How it fits together

Everything below runs in the app's own process, as macOS code, except the last step:

    macOS app ── Metal.framework ── XnuwinMetal.bundle (metal/, C)
                                        │  Objective-C classes: device, buffers, queues, encoders, libraries, pipelines
                                        │  Metal source → metallib: Apple's MTLCompiler.framework, in-process
                                        ▼
                                    libxnuwin_m2v.dylib (bridge/, Rust): metal2vulkan's runtime (AIR → SPIR-V, Metal on Vulkan)
                                        ▼
                                    libvulkan.1.dylib (metal/vkfwd.c): every Vulkan call ──(xnuwin host call)──▶ vulkan-1.dll
                                                                                                                  (Windows GPU driver)

- **Finding the device.** Metal looks for IOAccelerator services, reads `MetalPluginName`, and asks libsystem's
  `gpu_bundle_find_trusted` for `<name>.bundle` in `/System/Library/Extensions` or `/Library/GPUBundles`. A bundle is
  trusted on the sealed system volume, or anywhere when SIP allows an unrestricted file system
  (`CSR_ALLOW_UNRESTRICTED_FS`). Under xnuwin, files written over the system volume live in the root folder (the Data
  volume), so the plugin goes in `/Library/GPUBundles`, and the installer sets that SIP exception, as xnulinux does
  with a boot argument. Metal then loads the bundle, takes the class named by `MetalPluginClassName`, checks that it
  is a subclass of `_MTLDevice`, and makes it with `-initWithAcceleratorPort:`. `MTLAddDevice` asserts the
  `MTLDevice` protocol, and `-[_MTLDevice initLimits]` builds the limits from `featureProfile` (an `MTLFeatureSet`;
  this device says `macOS_GPUFamily1_v1`).
- **The plugin** (`metal/`) is C against the Objective-C runtime's functions (`objc.c`: classes made at load time), so
  it builds with no SDK. Messages it has no method for are logged (`XnuwinMetal: stub for -[class selector]`) and
  answered with 0: that is how what Metal expects shows, one message at a time.
- **Shaders.** Metal compiles source in its XPC service (MTLCompilerService), which xnuwin's launchd doesn't reach yet.
  The plugin calls Apple's compiler, `MTLCompiler.framework`, in-process instead, through its C entry points
  (`MTLCodeGenServiceCreate`, `MTLCodeGenServiceBuildRequest`, request 13: source in, metallib out), as xnulinux does.
- **The runtime.** [metal2vulkan](https://github.com/steelbrain/metal2vulkan)'s runtime (GPL-2.0-or-later OR
  LGPL-3.0-or-later) reads the metallib's AIR, makes SPIR-V pipelines, and runs Metal's buffers, queues and encoders on
  Vulkan. It is built for macOS, its supported platform (as xnulinux runs it), in a container with no Apple SDK: rustc's
  macOS target, linked by clang and lld against text stubs, every symbol bound when the dylib loads
  (`docker/mac-cc`). `bridge/` is a small C API over it (GPL-2.0-or-later).
- **Vulkan.** The runtime's Vulkan loader is `vkfwd.c`: each function it hands out is a 22-byte stub that passes the
  System V arguments to the Windows function through xnuwin's host call 3, which runs it in Microsoft's convention on
  the calling thread. The four Vulkan functions with float arguments by value get a stub that moves them to the slots
  Microsoft's convention reads. Vulkan's structures have the same layout on both sides.
- **Opt-in, for now.** The device is made only in a process whose environment has `XNUWIN_METAL=1`. Otherwise every
  Metal user would get it, WindowServer and QuartzCore included, before it can draw. Without the variable, Metal finds
  no device, as before.

## Where it stands

On an Intel Iris Xe + NVIDIA RTX 4070 Laptop GPU machine (the runtime picks the discrete GPU):

- `out/mtldev`: `MTLCreateSystemDefaultDevice()` is the RTX 4070 (`maxBufferLength` 4094 MB).
- `out/mtlblit`: a blit encoder fills a 4 MB shared buffer and copies half of it into another; every byte is right, the
  command buffer completes, and its completed handler runs once.
- `out/mtladd`: a kernel compiled from Metal source (`newLibraryWithSource:`) adds two buffers of 1M floats with
  `dispatchThreads:`; all 1,048,576 results are right.
- `out/mtltri`: a render pipeline (vertex and fragment functions from Metal source) draws a triangle with red, green and
  blue corners over a grey clear into a 256x256 RGBA8 texture; read back, the clear, each corner's color and the
  triangle's area (20,808 pixels of an expected 20,972) are right. It writes `/Users/Shared/tri.ppm`.
- `out/MtlWin.app` (on the screen): an AppKit window whose view is backed by a `CAMetalLayer`, a rotating triangle
  drawn into its drawables and presented (`presentDrawable:`), in a desktop session (`tools\install-gpu.ps1` puts it
  in `/Users/Shared`). The window shows as a Windows window of its own and the triangle turns in it; all frames are
  presented, and the drawable's IOSurface holds the frame (the test reads it back on frame 1). In a seamless session
  on that laptop, 600 frames of 600 were presented, the window up 2.3 s after start, at 49.6 frames a second: the
  frame rate follows the display's refresh (earlier runs, at 60 Hz, made 60 a second after the first 120). The test
  prints when the window showed, when the first frame was committed and both rates (`mtlwin [frames] [timer Hz]`).
  The plugin's part of a frame is about 1 ms on the GPU and 1 ms of IOSurface copies, at most 8 ms
  (`XNUWIN_MAC_ENV='XNUWIN_METAL=1;XNUWIN_METAL_TIMING=1'` prints it every 120 frames).

metal2vulkan says where the device's answers can differ from Metal's (denormals, NaN encoding, a shared buffer in
system memory on a discrete GPU), once each, on stderr.

Textures so far: 2D, created, filled (`replaceRegion:`) and read back (`getBytes:`); render pipelines with one color
attachment and no blending; render passes with one color attachment. IOSurface-backed textures (what `CAMetalLayer`
draws into) are the GPU's own, filled from the IOSurface when made and copied back into it when a command buffer that
drew into them completes, before `presentDrawable:` presents (xnulinux does the same). Not done yet: blending, depth
and stencil, samplers, vertex descriptors, several color attachments, argument buffers, heaps, events and fences,
`newBufferWithBytesNoCopy:`; completed handlers run on a libdispatch thread that waits for the command buffer.
Callbacks from the Windows driver into macOS code (Vulkan allocation callbacks, debug messengers) aren't supported by
the forwarder; the runtime passes none.

## Building

Docker only, nothing installed locally; in `gpu\`. First the bridge, in its own image (`docker/rust.Dockerfile`:
rustc's macOS target, clang and lld, no Apple SDK). metal2vulkan's source (fetched at a pinned revision, never
committed) and the build stay in the Docker volume `/work`; into `out\` come the library, metal2vulkan's licence texts
and an archive of the exact source it was built from:

```powershell
.\scripts\image.ps1
.\scripts\rust.ps1 scripts\build-bridge.sh
```

Then the plugin (which takes the library into its bundle) and the tests, with no SDK and no Apple files
(`libSystem.tbd` stands in for libSystem at link time):

```powershell
docker run --rm -v "${PWD}:/src" -w /src mstorsjo/llvm-mingw:latest sh build.sh
```

`tools\install-gpu.ps1` (in the repository's folder) installs from `gpu\out`, and `gpu/release.sh` packs the GPU
download from it; the pipeline (`.github/workflows/release.yml`) does all of this for each release. Remove the
toolchain with `docker rmi xnuwin-gpu-rust` and `docker volume rm xnuwin-gpu-work xnuwin-gpu-cargo`.

## Needs from xnuwin

- host calls (system call 1000) and indirect system calls (`__syscall`)
- `/Library/Xnuwin/MetalPlugin`: the IOAccelerator service
- `/Library/Xnuwin/csr-active-config`: SIP's configuration
- `/System/Volumes/Preboot` as a volume of its own (CarbonCore aborts at start-up otherwise, in any program on the Data
  volume)
