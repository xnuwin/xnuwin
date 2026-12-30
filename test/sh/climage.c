// OpenCL on the processor reads and writes pictures (Core Image without a graphics card does all its work so).   climage     exit status: how many were wrong
typedef void *id; typedef unsigned u32; typedef unsigned long u64; typedef long s64;
extern int printf(const char *, ...); extern void *dlopen(const char *, int), *dlsym(void *, const char *);
#define F(n) ((s64 (*)())dlsym((void *)-2, #n))
#define P(n) ((id (*)())dlsym((void *)-2, #n))
static const char *src =
"const sampler_t near = CLK_NORMALIZED_COORDS_FALSE | CLK_ADDRESS_CLAMP | CLK_FILTER_NEAREST, lin = CLK_NORMALIZED_COORDS_FALSE | CLK_ADDRESS_CLAMP | CLK_FILTER_LINEAR;\n"
"__kernel void buf(__global uchar4 *o, __read_only image2d_t im) { int2 p = (int2)(get_global_id(0), get_global_id(1)); o[p.y * 16 + p.x] = (uchar4)(p.x, p.y, 7, 9); }\n"
"__kernel void rd(__global uchar4 *o, __read_only image2d_t im) { int2 p = (int2)(get_global_id(0), get_global_id(1)); o[p.y * 16 + p.x] = convert_uchar4_sat_rte(read_imagef(im, near, p) * 255.0f); }\n"
"__kernel void rl(__global uchar4 *o, __read_only image2d_t im) { int2 p = (int2)(get_global_id(0), get_global_id(1)); o[p.y * 16 + p.x] = convert_uchar4_sat_rte(read_imagef(im, lin, convert_float2(p) + 0.5f) * 255.0f); }\n"
"__kernel void size(__global uchar4 *o, __read_only image2d_t im) { int2 p = (int2)(get_global_id(0), get_global_id(1)); o[p.y * 16 + p.x] = (uchar4)(get_image_width(im), get_image_height(im), 0, 0); }\n"
"__kernel void wr(__write_only image2d_t im) { int2 p = (int2)(get_global_id(0), get_global_id(1)); write_imagef(im, p, (float4)(p.x, p.y, 128.0f, 255.0f) / 255.0f); }\n";
int main(void) {
    dlopen("/System/Library/Frameworks/OpenCL.framework/OpenCL", 2); int e = 0, bad = 0; id plat = 0, dev = 0; static unsigned char in[16 * 16 * 4], out[16 * 16 * 4]; char t[4000] = "";
    F(clGetPlatformIDs)(1, &plat, (void *)0); e = (int)F(clGetDeviceIDs)(plat, (u64)2, 1, &dev, (void *)0); F(clGetDeviceInfo)(dev, 0x102B, (u64)200, t, (void *)0); printf("device %d: %s\n", e, t);
    id c = P(clCreateContext)((void *)0, 1, &dev, (void *)0, (void *)0, &e), q = P(clCreateCommandQueue)(c, dev, (u64)0, &e), p = P(clCreateProgramWithSource)(c, 1, &src, (void *)0, &e);
    e = (int)F(clBuildProgram)(p, 1, &dev, "", (void *)0, (void *)0); t[0] = 0; F(clGetProgramBuildInfo)(p, dev, 0x1183, (u64)sizeof t, t, (void *)0); printf("build %d %s\n", e, t);
    for (int i = 0; i < 256; i++) { in[4 * i] = (unsigned char)(i % 16 * 10); in[4 * i + 1] = (unsigned char)(i / 16 * 10); in[4 * i + 2] = 50; in[4 * i + 3] = 255; }
    static struct { u32 order, type; const char *name; } f[] = { { 0x10B5, 0x10D2, "RGBA8" }, { 0x10B6, 0x10D2, "BGRA8" } };
    static const char *kn[] = { "buf", "rd", "rl", "size" }; u64 g[2] = { 16, 16 }, z[3] = { 0 }, r[3] = { 16, 16, 1 };
    for (int k = 0; k < 2; k++) for (int host = 0; host < 3; host++) {
        id im = P(clCreateImage2D)(c, (u64)(host == 0 ? 0x24 : host == 1 ? 0xC : 4), &f[k], (u64)16, (u64)16, (u64)(host == 2 ? 0 : 64), host == 2 ? (void *)0 : in, &e);      // copied, used in place, written later
        if (host == 0 && !im) im = P(clCreateImage2D)(c, (u64)0x24, &f[k], (u64)16, (u64)16, (u64)64, in, &e);
        if (host == 2) F(clEnqueueWriteImage)(q, im, 1, z, r, (u64)64, (u64)0, in, 0, (void *)0, (void *)0);
        id o = P(clCreateBuffer)(c, (u64)1, (u64)sizeof out, (void *)0, &e);
        for (int j = 0; j < 4; j++) {
            id kr = P(clCreateKernel)(p, kn[j], &e); F(clSetKernelArg)(kr, 0, (u64)8, &o); int e1 = (int)F(clSetKernelArg)(kr, 1, (u64)8, &im);
            int e2 = (int)F(clEnqueueNDRangeKernel)(q, kr, 2, (void *)0, g, (void *)0, 0, (void *)0, (void *)0); for (int i = 0; i < 1024; i++) out[i] = 0;
            int e3 = (int)F(clEnqueueReadBuffer)(q, o, 1, (u64)0, (u64)sizeof out, out, 0, (void *)0, (void *)0);
            unsigned char *u = out + (5 * 16 + 3) * 4; int w[4] = { 30, 50, 50, 255 }; if (k) { w[0] = 50; w[2] = 30; } if (j == 0) { w[0] = 3; w[1] = 5; w[2] = 7; w[3] = 9; } if (j == 3) { w[0] = w[1] = 16; w[2] = w[3] = 0; }
            int ok = im && u[0] == w[0] && u[1] == w[1] && u[2] == w[2] && u[3] == w[3]; bad += !ok;
            printf("%s %s %-8s %-4s: %d %d %d %d (%d %d %d %d) errors %d %d %d\n", ok ? "ok  " : "FAIL", f[k].name, host == 0 ? "copied" : host == 1 ? "in place" : "written", kn[j], u[0], u[1], u[2], u[3], w[0], w[1], w[2], w[3], e1, e2, e3);
        }
    }
    id im = P(clCreateImage2D)(c, (u64)1, &f[0], (u64)16, (u64)16, (u64)0, (void *)0, &e), kr = P(clCreateKernel)(p, "wr", &e); F(clSetKernelArg)(kr, 0, (u64)8, &im);
    F(clEnqueueNDRangeKernel)(q, kr, 2, (void *)0, g, (void *)0, 0, (void *)0, (void *)0); for (int i = 0; i < 1024; i++) out[i] = 0;
    F(clEnqueueReadImage)(q, im, 1, z, r, (u64)64, (u64)0, out, 0, (void *)0, (void *)0); unsigned char *u = out + (5 * 16 + 3) * 4; int ok = u[0] == 3 && u[1] == 5 && u[2] == 128 && u[3] == 255; bad += !ok;
    printf("%s RGBA8 a kernel writes: %d %d %d %d (3 5 128 255)\n%d wrong\n", ok ? "ok  " : "FAIL", u[0], u[1], u[2], u[3], bad); return bad;
}
