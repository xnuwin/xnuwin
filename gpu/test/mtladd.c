// macOS x86_64 test: a Metal compute kernel on the GPU. The kernel is compiled from source by Apple's compiler
// (newLibraryWithSource), made into a pipeline (metal2vulkan: AIR to SPIR-V), and adds two buffers of 1M floats
// with dispatchThreads; every element is checked on the CPU.
//   XNUWIN_MAC_ENV=XNUWIN_METAL=1 xnuwin.exe /Users/Shared/mtladd       exits 0 when every element is right
typedef unsigned long size_t;
int printf(const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
typedef void *id;
typedef struct { unsigned long w, h, d; } mtlsize;
static id (*msg)(id, void *, ...);
static void *(*sel)(const char *);
static void *(*cls)(const char *);
static const char *str(id s) { const char *c = s ? (const char *)msg(s, sel("UTF8String")) : 0; return c ? c : "(nil)"; }
static id ns(const char *s) { return msg(cls("NSString"), sel("stringWithUTF8String:"), s); }

static const char *src =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "kernel void add(device const float *a [[buffer(0)]], device const float *b [[buffer(1)]],\n"
    "                device float *out [[buffer(2)]], uint i [[thread_position_in_grid]]) { out[i] = a[i] + b[i]; }\n";

int main(void) {
    void *m = dlopen("/System/Library/Frameworks/Metal.framework/Metal", 1);
    void *o = dlopen("/usr/lib/libobjc.A.dylib", 1);
    dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", 1);
    msg = dlsym(o, "objc_msgSend"); sel = dlsym(o, "sel_registerName"); cls = dlsym(o, "objc_getClass");
    id d = ((id (*)(void))dlsym(m, "MTLCreateSystemDefaultDevice"))();
    if (!d) { printf("no device\n"); return 1; }
    printf("device: %s\n", str(msg(d, sel("name"))));
    id err = 0;
    id lib = msg(d, sel("newLibraryWithSource:options:error:"), ns(src), (id)0, &err);
    if (!lib) { printf("library: %s\n", err ? str(msg(err, sel("description"))) : "?"); return 1; }
    id fn = msg(lib, sel("newFunctionWithName:"), ns("add"));
    id pso = fn ? msg(d, sel("newComputePipelineStateWithFunction:error:"), fn, &err) : 0;
    if (!pso) { printf("pipeline: %s\n", err ? str(msg(err, sel("description"))) : "no function"); return 1; }
    unsigned long width = (unsigned long)msg(pso, sel("threadExecutionWidth")), most = (unsigned long)msg(pso, sel("maxTotalThreadsPerThreadgroup"));
    printf("pipeline: threadExecutionWidth %lu, maxTotalThreadsPerThreadgroup %lu\n", width, most);

    const unsigned long n = 1 << 20;
    id a = msg(d, sel("newBufferWithLength:options:"), n * 4, 0ul), b = msg(d, sel("newBufferWithLength:options:"), n * 4, 0ul);
    id out = msg(d, sel("newBufferWithLength:options:"), n * 4, 0ul);
    float *pa = (float *)msg(a, sel("contents")), *pb = (float *)msg(b, sel("contents")), *po = (float *)msg(out, sel("contents"));
    for (unsigned long i = 0; i < n; i++) { pa[i] = (float)i; pb[i] = 0.5f * (float)i + 1; po[i] = -1; }
    id q = msg(d, sel("newCommandQueue"));
    id cb = msg(q, sel("commandBuffer"));
    id e = msg(cb, sel("computeCommandEncoder"));
    msg(e, sel("setComputePipelineState:"), pso);
    msg(e, sel("setBuffer:offset:atIndex:"), a, 0ul, 0ul);
    msg(e, sel("setBuffer:offset:atIndex:"), b, 0ul, 1ul);
    msg(e, sel("setBuffer:offset:atIndex:"), out, 0ul, 2ul);
    mtlsize grid = { n, 1, 1 }, group = { most < 256 ? most : 256, 1, 1 };
    ((void (*)(id, void *, mtlsize, mtlsize))msg)(e, sel("dispatchThreads:threadsPerThreadgroup:"), grid, group);
    msg(e, sel("endEncoding"));
    msg(cb, sel("commit"));
    msg(cb, sel("waitUntilCompleted"));
    unsigned long bad = 0;
    for (unsigned long i = 0; i < n; i++) bad += po[i] != pa[i] + pb[i];
    printf("status %lu (4: completed); add: %s (%lu of %lu wrong; out[12345] = %g)\n", (unsigned long)msg(cb, sel("status")),
           bad ? "FAILED" : "ok", bad, n, (double)po[12345]);
    return bad != 0;
}
