// macOS x86_64 test program: the Windows GPU's Vulkan driver, called from macOS code through xnuwin's host calls
// (loader/hostcall.c, system call 1000). It loads Windows' vulkan-1.dll into this process, lists the GPUs, then has
// the first one fill a buffer (vkCmdFillBuffer: no shader) and reads it back through the mapped memory.
//   xnuwin.exe .\out\vkhost [gpu]    prints each GPU and "fill: ok" (on GPU 0, or the one given); exits 0 when the
//                                    GPU's writes are there
// The Vulkan structures are written out here (no SDK): their layout is the same on macOS and Windows, since Vulkan
// uses only fixed-size types.
typedef unsigned long size_t;
typedef unsigned long long u64;
typedef unsigned int u32;
int printf(const char *, ...);
void *dlsym(void *, const char *);

static long long (*sys)(long long, ...);
static long long hc(long long op, long long a, long long b) { return sys(1000, op, a, b); }

// a Windows function, called with up to 16 arguments
static u64 call(u64 fn, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
    u64 args[16] = { a0, a1, a2, a3, a4, a5, a6 };
    return (u64)hc(3, (long long)fn, (long long)args);
}
#define C0(f) call(f, 0, 0, 0, 0, 0, 0, 0)
#define C(f, ...) call_n(f, __VA_ARGS__)
#define call_n(f, ...) call_(f, __VA_ARGS__, 0, 0, 0, 0, 0, 0, 0)
#define call_(f, a, b, c, d, e, g, h, ...) call(f, (u64)(a), (u64)(b), (u64)(c), (u64)(d), (u64)(e), (u64)(g), (u64)(h))

static long long vk;
static u64 sym(const char *name) {
    long long f = hc(2, vk, (long long)name);
    if (f <= 0) printf("no %s\n", name);
    return (u64)f;
}

int main(int argc, char **argv) {
    u32 use = argc > 1 && argv[1][0] >= '0' && argv[1][0] <= '9' ? (u32)(argv[1][0] - '0') : 0;
    sys = dlsym((void *)-2, "__syscall");
    vk = hc(1, (long long)"vulkan-1.dll", 0);
    if (vk <= 0) { printf("vulkan-1.dll: cannot load (%lld)\n", vk); return 1; }
    u64 createInstance = sym("vkCreateInstance"), enumDevices = sym("vkEnumeratePhysicalDevices");
    u64 getProps = sym("vkGetPhysicalDeviceProperties"), getQueues = sym("vkGetPhysicalDeviceQueueFamilyProperties");
    u64 getMemProps = sym("vkGetPhysicalDeviceMemoryProperties"), createDevice = sym("vkCreateDevice");
    u64 getQueue = sym("vkGetDeviceQueue"), createBuffer = sym("vkCreateBuffer");
    u64 bufReqs = sym("vkGetBufferMemoryRequirements"), allocMem = sym("vkAllocateMemory");
    u64 bindMem = sym("vkBindBufferMemory"), createPool = sym("vkCreateCommandPool");
    u64 allocCb = sym("vkAllocateCommandBuffers"), beginCb = sym("vkBeginCommandBuffer");
    u64 fill = sym("vkCmdFillBuffer"), endCb = sym("vkEndCommandBuffer"), submit = sym("vkQueueSubmit");
    u64 waitIdle = sym("vkQueueWaitIdle"), mapMem = sym("vkMapMemory");

    struct { u32 sType; const void *next; const char *app; u32 appv; const char *eng; u32 engv; u32 api; }
        ai = { 0, 0, "xnuwin vkhost", 1, "none", 1, (1u << 22) };                 // Vulkan 1.0
    struct { u32 sType; const void *next; u32 flags; const void *app; u32 nl; const char *const *l; u32 ne; const char *const *e; }
        ici = { 1, 0, 0, &ai, 0, 0, 0, 0 };
    u64 inst = 0;
    int r = (int)C(createInstance, &ici, 0, &inst);
    if (r) { printf("vkCreateInstance: %d\n", r); return 1; }
    u32 n = 0;
    C(enumDevices, inst, &n, 0);
    u64 pd[8] = { 0 };
    if (n > 8) n = 8;
    C(enumDevices, inst, &n, pd);
    printf("%u GPU(s)\n", n);
    for (u32 i = 0; i < n; i++) {
        static unsigned char p[1024];
        C(getProps, pd[i], p);
        u32 *w = (u32 *)p;
        printf("  %u: %s (vendor 0x%04x, device 0x%04x, Vulkan %u.%u.%u)\n", i, (char *)(p + 20), w[2], w[3],
               w[0] >> 22, (w[0] >> 12) & 0x3ff, w[0] & 0xfff);
    }
    if (use >= n) { printf("no GPU %u\n", use); return 1; }
    printf("using GPU %u\n", use);

    // a queue family that can transfer (graphics and compute ones can too)
    struct { u32 flags, count, ts, gw, gh, gd; } qf[16];
    u32 nq = 16;
    C(getQueues, pd[use], &nq, qf);
    u32 fam = 0;
    while (fam < nq && !(qf[fam].flags & 7)) fam++;
    float prio = 1;
    struct { u32 sType; const void *next; u32 flags, fam, count; const float *prio; } qci = { 2, 0, 0, fam, 1, &prio };
    struct { u32 sType; const void *next; u32 flags, nq; const void *q; u32 nl; const void *l; u32 ne; const void *e; const void *feat; }
        dci = { 3, 0, 0, 1, &qci, 0, 0, 0, 0, 0 };
    u64 dev = 0, q = 0;
    if ((r = (int)C(createDevice, pd[use], &dci, 0, &dev))) { printf("vkCreateDevice: %d\n", r); return 1; }
    C(getQueue, dev, fam, 0, &q);

    const u64 size = 1 << 20;
    struct { u32 sType; const void *next; u32 flags; u64 size; u32 usage, sharing, nqf; const u32 *qf; }
        bci = { 12, 0, 0, size, 2, 0, 0, 0 };                                    // TRANSFER_DST
    u64 buf = 0, mem = 0;
    if ((r = (int)C(createBuffer, dev, &bci, 0, &buf))) { printf("vkCreateBuffer: %d\n", r); return 1; }
    struct { u64 size, align; u32 bits; } req;
    C(bufReqs, dev, buf, &req);
    static struct { u32 ntypes; struct { u32 flags, heap; } types[32]; u32 nheaps; struct { u64 size; u32 flags; } heaps[16]; } mp;
    C(getMemProps, pd[use], &mp);
    u32 type = 0;
    while (type < mp.ntypes && !((req.bits >> type & 1) && (mp.types[type].flags & 6) == 6)) type++;   // host visible + coherent
    struct { u32 sType; const void *next; u64 size; u32 type; } mai = { 5, 0, req.size, type };
    if ((r = (int)C(allocMem, dev, &mai, 0, &mem))) { printf("vkAllocateMemory: %d\n", r); return 1; }
    C(bindMem, dev, buf, mem, 0);

    struct { u32 sType; const void *next; u32 flags, fam; } pci = { 39, 0, 0, fam };
    u64 pool = 0, cb = 0;
    C(createPool, dev, &pci, 0, &pool);
    struct { u32 sType; const void *next; u64 pool; u32 level, count; } cai = { 40, 0, pool, 0, 1 };
    C(allocCb, dev, &cai, &cb);
    struct { u32 sType; const void *next; u32 flags; const void *inh; } cbi = { 42, 0, 1, 0 };   // ONE_TIME_SUBMIT
    C(beginCb, cb, &cbi);
    C(fill, cb, buf, 0, ~0ull, 0x600df00d);
    C(endCb, cb);
    struct { u32 sType; const void *next; u32 nw; const void *w; const void *ws; u32 ncb; const u64 *cbs; u32 ns; const void *s; }
        si = { 4, 0, 0, 0, 0, 1, &cb, 0, 0 };
    if ((r = (int)C(submit, q, 1, &si, 0))) { printf("vkQueueSubmit: %d\n", r); return 1; }
    C(waitIdle, q);
    u32 *p = 0;
    if ((r = (int)C(mapMem, dev, mem, 0, size, 0, &p)) || !p) { printf("vkMapMemory: %d\n", r); return 1; }
    u32 bad = 0;
    for (u64 i = 0; i < size / 4; i++) bad += p[i] != 0x600df00d;
    printf("fill: %s (%u of %llu words wrong; memory type %u, mapped at %p)\n", bad ? "FAILED" : "ok", bad, size / 4, type, (void *)p);
    return bad != 0;
}
