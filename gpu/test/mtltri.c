// macOS x86_64 test: drawing with Metal on the GPU. A render pipeline (vertex and fragment functions compiled from
// source) draws one triangle with red, green and blue corners over a dark grey clear, into a 256x256 RGBA8 texture;
// the texture is read back and checked (the clear outside the triangle, each corner's color near it), and written
// to /Users/Shared/tri.ppm.
//   XNUWIN_MAC_ENV=XNUWIN_METAL=1 xnuwin.exe /Users/Shared/mtltri       exits 0 when the picture is right
typedef unsigned long size_t;
int printf(const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
int open(const char *, int, ...);
long write(int, const void *, size_t);
int close(int);
int snprintf(char *, size_t, const char *, ...);
typedef void *id;
typedef struct { double r, g, b, a; } clearcolor;
typedef struct { unsigned long x, y, z, w, h, d; } region;
static id (*msg)(id, void *, ...);
static void *(*sel)(const char *);
static void *(*cls)(const char *);
static const char *str(id s) { const char *c = s ? (const char *)msg(s, sel("UTF8String")) : 0; return c ? c : "(nil)"; }
static id ns(const char *s) { return msg(cls("NSString"), sel("stringWithUTF8String:"), s); }

static const char *src =
    "#include <metal_stdlib>\n"
    "using namespace metal;\n"
    "struct V { float4 pos [[position]]; float4 color; };\n"
    "vertex V vmain(uint vid [[vertex_id]]) {\n"
    "    const float2 p[3] = { float2(-0.8, -0.8), float2(0.8, -0.8), float2(0.0, 0.8) };\n"
    "    const float4 c[3] = { float4(1, 0, 0, 1), float4(0, 1, 0, 1), float4(0, 0, 1, 1) };\n"
    "    V v; v.pos = float4(p[vid], 0, 1); v.color = c[vid]; return v;\n"
    "}\n"
    "fragment float4 fmain(V in [[stage_in]]) { return in.color; }\n";

enum { W = 256, H = 256 };
static unsigned char px[W * H * 4];
static const unsigned char *at(int x, int y) { return px + (y * W + x) * 4; }
// the clear, 0.1 in 8 bits: 25.5, which a GPU may round either way
static int is_grey(const unsigned char *p) { return p[0] >= 25 && p[0] <= 26 && p[1] >= 25 && p[1] <= 26 && p[2] >= 25 && p[2] <= 26; }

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

    id pd = msg(msg(cls("MTLRenderPipelineDescriptor"), sel("alloc")), sel("init"));
    msg(pd, sel("setVertexFunction:"), msg(lib, sel("newFunctionWithName:"), ns("vmain")));
    msg(pd, sel("setFragmentFunction:"), msg(lib, sel("newFunctionWithName:"), ns("fmain")));
    msg(msg(msg(pd, sel("colorAttachments")), sel("objectAtIndexedSubscript:"), 0ul), sel("setPixelFormat:"), 70ul);   // RGBA8Unorm
    id pso = msg(d, sel("newRenderPipelineStateWithDescriptor:error:"), pd, &err);
    if (!pso) { printf("render pipeline: %s\n", err ? str(msg(err, sel("description"))) : "?"); return 1; }
    printf("render pipeline: made\n");

    id td = msg(cls("MTLTextureDescriptor"), sel("texture2DDescriptorWithPixelFormat:width:height:mipmapped:"), 70ul, (unsigned long)W, (unsigned long)H, 0);
    msg(td, sel("setUsage:"), 1ul | 4ul);          // ShaderRead | RenderTarget
    msg(td, sel("setStorageMode:"), 1ul);           // Managed: the CPU reads it back
    id tex = msg(d, sel("newTextureWithDescriptor:"), td);
    if (!tex) { printf("no texture\n"); return 1; }

    id rpd = msg(cls("MTLRenderPassDescriptor"), sel("renderPassDescriptor"));
    id att = msg(msg(rpd, sel("colorAttachments")), sel("objectAtIndexedSubscript:"), 0ul);
    msg(att, sel("setTexture:"), tex);
    msg(att, sel("setLoadAction:"), 2ul);           // Clear
    msg(att, sel("setStoreAction:"), 1ul);          // Store
    clearcolor grey = { 0.1, 0.1, 0.1, 1 };
    ((void (*)(id, void *, clearcolor))msg)(att, sel("setClearColor:"), grey);

    id q = msg(d, sel("newCommandQueue"));
    id cb = msg(q, sel("commandBuffer"));
    id e = msg(cb, sel("renderCommandEncoderWithDescriptor:"), rpd);
    if (!e) { printf("no render encoder\n"); return 1; }
    msg(e, sel("setRenderPipelineState:"), pso);
    msg(e, sel("drawPrimitives:vertexStart:vertexCount:"), 3ul, 0ul, 3ul);   // MTLPrimitiveTypeTriangle
    msg(e, sel("endEncoding"));
    msg(cb, sel("commit"));
    msg(cb, sel("waitUntilCompleted"));
    region r = { 0, 0, 0, W, H, 1 };
    ((void (*)(id, void *, void *, unsigned long, region, unsigned long))msg)(tex, sel("getBytes:bytesPerRow:fromRegion:mipmapLevel:"), px, W * 4ul, r, 0ul);

    // the picture: grey outside, each corner's color strongest near it (Metal's y points up, rows go down)
    int bad = 0;
    const unsigned char *c0 = at(2, 2), *out = at(4, H / 2), *red = at(40, 220), *green = at(215, 220), *blue = at(128, 40), *mid = at(128, 150);
    printf("corner (2,2) %u %u %u %u; centre %u %u %u; near the red corner %u %u %u, green %u %u %u, blue %u %u %u\n",
           c0[0], c0[1], c0[2], c0[3], mid[0], mid[1], mid[2], red[0], red[1], red[2], green[0], green[1], green[2], blue[0], blue[1], blue[2]);
    bad += !is_grey(c0) || c0[3] != 255;
    bad += !is_grey(out);
    bad += !(red[0] > red[1] && red[0] > red[2]);
    bad += !(green[1] > green[0] && green[1] > green[2]);
    bad += !(blue[2] > blue[0] && blue[2] > blue[1]);
    unsigned long drawn = 0;
    for (int i = 0; i < W * H; i++) drawn += !is_grey(px + i * 4);
    printf("%lu of %d pixels drawn (the triangle covers about %d)\n", drawn, W * H, (int)(W * H * 0.64 / 2));
    bad += drawn < W * H / 4 || drawn > W * H / 2;

    int f = open("/Users/Shared/tri.ppm", 0x601, 0644);            // O_WRONLY | O_CREAT | O_TRUNC
    if (f >= 0) {
        char hdr[32];
        int n = snprintf(hdr, sizeof hdr, "P6\n%d %d\n255\n", W, H);
        write(f, hdr, (size_t)n);
        for (int i = 0; i < W * H; i++) write(f, px + i * 4, 3);
        close(f);
    }
    printf("triangle: %s\n", bad ? "FAILED" : "ok");
    return bad != 0;
}
