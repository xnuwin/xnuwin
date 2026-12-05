// macOS x86_64 test: Metal buffers and blits on the GPU. A 4 MB shared buffer is filled with 0xAB by a blit encoder,
// half of it copied into a second buffer, and both are checked from the CPU after waitUntilCompleted; a completed
// handler counts too.
//   XNUWIN_MAC_ENV=XNUWIN_METAL=1 xnuwin.exe /Users/Shared/mtlblit       exits 0 when every byte is right
typedef unsigned long size_t;
int printf(const char *, ...);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
typedef void *id;
static id (*msg)(id, void *, ...);
static void *(*sel)(const char *);
static const char *str(id s) { const char *c = s ? (const char *)msg(s, sel("UTF8String")) : 0; return c ? c : "(nil)"; }

// a global block (no captures): ^(id<MTLCommandBuffer>) { handled++; }
static volatile int handled;
static void on_done(void *blk, id cb) { (void)blk; (void)cb; handled++; }
extern void *_NSConcreteGlobalBlock[];
static struct { unsigned long reserved, size; } desc = { 0, 32 };
static struct { void *isa; int flags, reserved; void (*invoke)(void *, id); void *desc; } done_block =
    { _NSConcreteGlobalBlock, 1 << 28, 0, on_done, &desc };

int main(void) {
    void *m = dlopen("/System/Library/Frameworks/Metal.framework/Metal", 1);
    void *o = dlopen("/usr/lib/libobjc.A.dylib", 1);
    msg = dlsym(o, "objc_msgSend"); sel = dlsym(o, "sel_registerName");
    id d = ((id (*)(void))dlsym(m, "MTLCreateSystemDefaultDevice"))();
    if (!d) { printf("no device\n"); return 1; }
    printf("device: %s\n", str(msg(d, sel("name"))));
    const unsigned long n = 4 << 20;
    id a = msg(d, sel("newBufferWithLength:options:"), n, 0ul);          // MTLResourceStorageModeShared
    id b = msg(d, sel("newBufferWithLength:options:"), n, 0ul);
    id q = msg(d, sel("newCommandQueue"));
    if (!a || !b || !q) { printf("buffers %p %p, queue %p\n", a, b, q); return 1; }
    unsigned char *pa = (unsigned char *)msg(a, sel("contents")), *pb = (unsigned char *)msg(b, sel("contents"));
    printf("buffers: %lu bytes each at %p and %p\n", (unsigned long)msg(a, sel("length")), pa, pb);
    for (unsigned long i = 0; i < n; i++) pb[i] = 0x11;                  // the CPU's writes, to be half overwritten
    id cb = msg(q, sel("commandBuffer"));
    id e = msg(cb, sel("blitCommandEncoder"));
    msg(e, sel("fillBuffer:range:value:"), a, 0ul, n, (unsigned char)0xAB);
    msg(e, sel("copyFromBuffer:sourceOffset:toBuffer:destinationOffset:size:"), a, 0ul, b, 0ul, n / 2);
    msg(e, sel("endEncoding"));
    msg(cb, sel("addCompletedHandler:"), &done_block);
    msg(cb, sel("commit"));
    msg(cb, sel("waitUntilCompleted"));
    unsigned long bad_a = 0, bad_b = 0;
    for (unsigned long i = 0; i < n; i++) { bad_a += pa[i] != 0xAB; bad_b += pb[i] != (i < n / 2 ? 0xAB : 0x11); }
    unsigned long st = (unsigned long)msg(cb, sel("status"));
    for (int i = 0; i < 1000 && !handled; i++) { void (*us)(unsigned) = dlsym((void *)-2, "usleep"); us(1000); }
    printf("status %lu (4: completed), completed handler called %d time(s)\n", st, handled);
    printf("fill: %s (%lu wrong), copy: %s (%lu wrong)\n", bad_a ? "FAILED" : "ok", bad_a, bad_b ? "FAILED" : "ok", bad_b);
    return bad_a || bad_b || st != 4 || handled != 1;
}
