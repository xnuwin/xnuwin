// macOS x86_64 test program: OpenCL on the CPU device. opencl
//   Loads OpenCL.framework with dlopen, builds a small kernel from source (the compile goes through
//   Apple's CVMS: com.apple.cvmsServ, CVMServer and CVMCompiler), runs it on 1024 floats and checks the
//   result. Prints each step and the build log; exits 0 when every element is right.
typedef unsigned long size_t;
typedef int cl_int;
typedef unsigned int cl_uint;
typedef unsigned long long cl_ulong;
typedef void *cl_platform_id, *cl_device_id, *cl_context, *cl_command_queue, *cl_program, *cl_kernel, *cl_mem;

typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
void _exit(int) __attribute__((noreturn));
unsigned long long mach_absolute_time(void);

#define CL_DEVICE_TYPE_CPU 2
#define CL_DEVICE_TYPE_ALL 0xFFFFFFFF
#define CL_DEVICE_NAME 0x102B
#define CL_DEVICE_TYPE 0x1000
#define CL_PROGRAM_BUILD_LOG 0x1183
#define CL_MEM_READ_WRITE 1
#define CL_MEM_COPY_HOST_PTR 32

static void *cl;
static void *sym(const char *name) {
    void *p = dlsym(cl, name);
    if (!p) { say("dlsym %s: %s\n", name, dlerror()); _exit(2); }
    return p;
}
#define F(ret, name, ...) ret (*name)(__VA_ARGS__) = sym(#name)

static const char *src =
    "__kernel void axpy(__global float *y, __global const float *x, float a) {\n"
    "    size_t i = get_global_id(0);\n"
    "    y[i] = a * x[i] + y[i];\n"
    "}\n";

static double ms(unsigned long long t0) { return (double)(mach_absolute_time() - t0) / 1e6; }

int main(void) {
    cl = dlopen("/System/Library/Frameworks/OpenCL.framework/OpenCL", 1);
    if (!cl) { say("dlopen OpenCL: %s\n", dlerror()); _exit(2); }
    F(cl_int, clGetPlatformIDs, cl_uint, cl_platform_id *, cl_uint *);
    F(cl_int, clGetDeviceIDs, cl_platform_id, cl_ulong, cl_uint, cl_device_id *, cl_uint *);
    F(cl_int, clGetDeviceInfo, cl_device_id, cl_uint, size_t, void *, size_t *);
    F(cl_context, clCreateContext, const void *, cl_uint, const cl_device_id *, void *, void *, cl_int *);
    F(cl_command_queue, clCreateCommandQueue, cl_context, cl_device_id, cl_ulong, cl_int *);
    F(cl_program, clCreateProgramWithSource, cl_context, cl_uint, const char **, const size_t *, cl_int *);
    F(cl_int, clBuildProgram, cl_program, cl_uint, const cl_device_id *, const char *, void *, void *);
    F(cl_int, clGetProgramBuildInfo, cl_program, cl_device_id, cl_uint, size_t, void *, size_t *);
    F(cl_kernel, clCreateKernel, cl_program, const char *, cl_int *);
    F(cl_mem, clCreateBuffer, cl_context, cl_ulong, size_t, void *, cl_int *);
    F(cl_int, clSetKernelArg, cl_kernel, cl_uint, size_t, const void *);
    F(cl_int, clEnqueueNDRangeKernel, cl_command_queue, cl_kernel, cl_uint, const size_t *, const size_t *,
      const size_t *, cl_uint, const void *, void *);
    F(cl_int, clEnqueueReadBuffer, cl_command_queue, cl_mem, cl_uint, size_t, size_t, void *, cl_uint, const void *, void *);
    F(cl_int, clFinish, cl_command_queue);

    cl_platform_id plat; cl_uint n = 0;
    cl_int e = clGetPlatformIDs(1, &plat, &n);
    say("platforms: %d (err %d)\n", n, e);
    if (e || !n) _exit(1);
    cl_device_id devs[8];
    e = clGetDeviceIDs(plat, CL_DEVICE_TYPE_ALL, 8, devs, &n);
    say("devices: %d (err %d)\n", n, e);
    cl_device_id dev = 0;
    for (cl_uint i = 0; i < n && !e; i++) {
        char name[128] = ""; cl_ulong type = 0;
        clGetDeviceInfo(devs[i], CL_DEVICE_NAME, sizeof name, name, 0);
        clGetDeviceInfo(devs[i], CL_DEVICE_TYPE, sizeof type, &type, 0);
        say("  %u: %s (type %llu)\n", i, name, type);
        if (type & CL_DEVICE_TYPE_CPU) dev = devs[i];
    }
    if (!dev) { say("no CPU device\n"); _exit(1); }
    cl_context ctx = clCreateContext(0, 1, &dev, 0, 0, &e);
    say("context %p (err %d)\n", ctx, e);
    if (!ctx) _exit(1);
    cl_command_queue q = clCreateCommandQueue(ctx, dev, 0, &e);
    say("queue %p (err %d)\n", q, e);
    cl_program prog = clCreateProgramWithSource(ctx, 1, &src, 0, &e);
    say("program %p (err %d)\n", prog, e);
    if (!prog) _exit(1);
    unsigned long long t0 = mach_absolute_time();
    e = clBuildProgram(prog, 1, &dev, "", 0, 0);
    say("build: err %d in %.0f ms\n", e, ms(t0));
    static char log[8192]; size_t ll = 0;
    clGetProgramBuildInfo(prog, dev, CL_PROGRAM_BUILD_LOG, sizeof log - 1, log, &ll);
    if (ll > 1) say("build log:\n%s\n", log);
    if (e) _exit(1);
    cl_kernel k = clCreateKernel(prog, "axpy", &e);
    say("kernel %p (err %d)\n", k, e);
    if (!k) _exit(1);
    static float x[1024], y[1024];
    for (int i = 0; i < 1024; i++) { x[i] = (float)i; y[i] = 1.0f; }
    cl_int e1, e2;
    cl_mem bx = clCreateBuffer(ctx, CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, sizeof x, x, &e1);
    cl_mem by = clCreateBuffer(ctx, CL_MEM_READ_WRITE | CL_MEM_COPY_HOST_PTR, sizeof y, y, &e2);
    say("buffers %p %p (err %d %d)\n", bx, by, e1, e2);
    if (!bx || !by) _exit(1);
    float a = 2.0f;
    e = clSetKernelArg(k, 0, sizeof by, &by);
    e1 = clSetKernelArg(k, 1, sizeof bx, &bx);
    e2 = clSetKernelArg(k, 2, sizeof a, &a);
    say("args: err %d %d %d\n", e, e1, e2);
    size_t global = 1024;
    e = clEnqueueNDRangeKernel(q, k, 1, 0, &global, 0, 0, 0, 0);
    say("enqueue: err %d\n", e);
    e = clEnqueueReadBuffer(q, by, 1, 0, sizeof y, y, 0, 0, 0);
    clFinish(q);
    say("read: err %d\n", e);
    int bad = 0;
    for (int i = 0; i < 1024; i++) if (y[i] != 2.0f * i + 1.0f) { if (bad++ < 4) say("y[%d] = %f\n", i, (double)y[i]); }
    say(bad ? "FAIL: %d wrong\n" : "ok: 1024 results right\n", bad);
    _exit(bad ? 1 : 0);
}
