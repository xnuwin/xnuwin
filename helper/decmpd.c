// xnuwin-decmpd: decodes compressed blocks for xnuwin-server with Apple's own
// libcompression (LZVN, LZFSE, LZBITMAP, zlib). It runs under xnuwin like any
// macOS program; the server starts one and talks to it over stdin/stdout.
//
// This is a stand-in: in XNU the kernel's decmpfs does this. It goes away once
// a Windows kernel driver handles the syscall side and can host the decoder.
//
// Each request: u32 algorithm (libcompression's number), u32 source length,
// u32 destination length, then the source. Each reply: u32 bytes decoded (0 on
// failure), then those bytes. EOF on stdin ends it.
typedef unsigned long size_t;
long read(int, void *, size_t);
long write(int, const void *, size_t);
void *malloc(size_t);
void free(void *);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
void _exit(int);

static int read_all(void *p, size_t n) {
    unsigned char *b = p;
    while (n) { long r = read(0, b, n); if (r <= 0) return -1; b += r; n -= (size_t)r; }
    return 0;
}
static int write_all(const void *p, size_t n) {
    const unsigned char *b = p;
    while (n) { long r = write(1, b, n); if (r <= 0) return -1; b += r; n -= (size_t)r; }
    return 0;
}

int main(void) {
    void *lib = dlopen("/usr/lib/libcompression.dylib", 1);
    size_t (*decode)(unsigned char *, size_t, const unsigned char *, size_t, void *, int) =
        lib ? (size_t (*)(unsigned char *, size_t, const unsigned char *, size_t, void *, int))dlsym(lib, "compression_decode_buffer") : 0;
    size_t (*scratch_size)(int) = lib ? (size_t (*)(int))dlsym(lib, "compression_decode_scratch_buffer_size") : 0;
    if (!decode || !scratch_size) _exit(1);
    unsigned char *src = 0, *dst = 0, *scratch[4] = { 0 };
    size_t src_cap = 0, dst_cap = 0;
    for (;;) {
        unsigned hdr[3];
        if (read_all(hdr, sizeof hdr)) break;
        if (hdr[1] > src_cap) { free(src); src_cap = hdr[1]; src = malloc(src_cap); }
        if (hdr[2] > dst_cap) { free(dst); dst_cap = hdr[2]; dst = malloc(dst_cap); }
        if (!src || !dst || read_all(src, hdr[1])) break;
        int alg = (int)hdr[0];
        int si = alg == 0x205 ? 0 : alg == 0x801 ? 1 : alg == 0x900 ? 2 : 3;
        if (!scratch[si]) scratch[si] = malloc(scratch_size(alg) + 1);
        unsigned got = (unsigned)decode(dst, hdr[2], src, hdr[1], scratch[si], alg);
        if (write_all(&got, 4) || write_all(dst, got)) break;
    }
    return 0;
}
