// entitle <mach-o> <entitlement>...: adds boolean entitlements (each set to true) to a program's code signature,
// in place. Built and run on the build machine (build.sh), not on macOS.
//
// The program must be linked with an ad-hoc signature (ld64.lld -adhoc_codesign), which lld puts at the end of the
// file. The signature's SuperBlob gets two more blobs, as Apple's codesign writes them: the entitlements as an XML
// plist (slot 5, magic 0xfade7171) and as DER (slot 7, magic 0xfade7172; CoreEntitlements' form: application 16
// { version 1, context 16 { sequence { key, value }... } }). The CodeDirectory is left as lld made it: its hashes
// don't cover the new blobs, so this is not a valid Apple signature. A system that reads entitlements from the
// signature without verifying it (xnuwin) sees them.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static uint8_t *buf; static size_t len, cap;
static void put(const void *p, size_t n) {
    if (len + n > cap) { cap = (len + n) * 2; buf = realloc(buf, cap); }
    memcpy(buf + len, p, n); len += n;
}
static void put8(uint8_t v) { put(&v, 1); }
static void be32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

// a DER element: tag, length, contents
static void der(uint8_t **out, size_t *n, uint8_t tag, const uint8_t *c, size_t cn) {
    uint8_t h[4]; size_t hn = 0;
    h[hn++] = tag;
    if (cn < 0x80) h[hn++] = (uint8_t)cn;
    else if (cn < 0x100) { h[hn++] = 0x81; h[hn++] = (uint8_t)cn; }
    else { h[hn++] = 0x82; h[hn++] = (uint8_t)(cn >> 8); h[hn++] = (uint8_t)cn; }
    *out = realloc(*out, *n + hn + cn);
    memcpy(*out + *n, h, hn); memcpy(*out + *n + hn, c, cn); *n += hn + cn;
}
static int cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: entitle <mach-o> <entitlement>...\n"); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 1; }
    fseek(f, 0, SEEK_END); size_t fsz = (size_t)ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *m = malloc(fsz);
    if (fread(m, 1, fsz, f) != fsz) { perror("read"); return 1; }
    fclose(f);
    if (*(uint32_t *)m != 0xfeedfacf) { fprintf(stderr, "%s: not a 64-bit Mach-O\n", argv[1]); return 1; }
    uint32_t ncmds = *(uint32_t *)(m + 16);
    uint8_t *lc = m + 32, *cs = NULL, *le = NULL;
    for (uint32_t i = 0; i < ncmds; i++) {
        uint32_t cmd = *(uint32_t *)lc;
        if (cmd == 0x1d) cs = lc;                                          // LC_CODE_SIGNATURE
        if (cmd == 0x19 && !strcmp((char *)lc + 8, "__LINKEDIT")) le = lc;  // LC_SEGMENT_64
        lc += *(uint32_t *)(lc + 4);
    }
    if (!cs || !le) { fprintf(stderr, "%s: no code signature (link with -adhoc_codesign)\n", argv[1]); return 1; }
    uint32_t off = *(uint32_t *)(cs + 8), size = *(uint32_t *)(cs + 12);
    if ((size_t)off + size != fsz || rd32(m + off) != 0xfade0cc0) { fprintf(stderr, "%s: signature not at the end\n", argv[1]); return 1; }
    uint8_t *sb = m + off;
    uint32_t count = rd32(sb + 8);
    for (uint32_t i = 0; i < count; i++) {
        uint32_t t = rd32(sb + 12 + 8 * i);
        if (t == 5 || t == 7) { fprintf(stderr, "%s: already has entitlements\n", argv[1]); return 1; }
    }

    int nk = argc - 2; char **keys = argv + 2;
    qsort(keys, (size_t)nk, sizeof *keys, cmp);                            // DER dictionaries are sorted by key
    // XML
    uint8_t *xml = NULL; size_t xn = 0; char line[512];
    const char *head = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                       "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n";
    xml = malloc(strlen(head)); memcpy(xml, head, strlen(head)); xn = strlen(head);
    for (int i = 0; i < nk; i++) {
        int n = snprintf(line, sizeof line, "\t<key>%s</key>\n\t<true/>\n", keys[i]);
        xml = realloc(xml, xn + n); memcpy(xml + xn, line, n); xn += n;
    }
    const char *tail = "</dict>\n</plist>\n";
    xml = realloc(xml, xn + strlen(tail)); memcpy(xml + xn, tail, strlen(tail)); xn += strlen(tail);
    // DER
    uint8_t *dict = NULL; size_t dn = 0;
    for (int i = 0; i < nk; i++) {
        uint8_t *kv = NULL; size_t kn = 0;
        static const uint8_t yes[] = { 0xff };
        der(&kv, &kn, 0x0c, (const uint8_t *)keys[i], strlen(keys[i]));   // UTF8String
        der(&kv, &kn, 0x01, yes, 1);                                       // BOOLEAN true
        der(&dict, &dn, 0x30, kv, kn);                                     // SEQUENCE
        free(kv);
    }
    uint8_t *body = NULL, *derb = NULL; size_t bn = 0, dbn = 0;
    static const uint8_t one[] = { 1 };
    der(&body, &bn, 0x02, one, 1);                                         // INTEGER 1: the version
    der(&body, &bn, 0xb0, dict, dn);                                       // [16] the dictionary
    der(&derb, &dbn, 0x70, body, bn);                                      // [APPLICATION 16]

    // the new SuperBlob: the old blobs, then the two entitlement blobs
    uint32_t nc = count + 2, hdr = 12 + 8 * nc, o = hdr;
    put(m, off);                                                           // everything before the signature
    size_t sbstart = len;
    uint8_t h[12]; be32(h, 0xfade0cc0); be32(h + 8, nc); put(h, 12);
    uint32_t types[64], offs[64], lens[64];
    if (nc > 64) return 1;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t bo = rd32(sb + 16 + 8 * i);
        types[i] = rd32(sb + 12 + 8 * i); offs[i] = o; lens[i] = rd32(sb + bo + 4); o += lens[i];
    }
    types[count] = 5; offs[count] = o; lens[count] = (uint32_t)(8 + xn); o += lens[count];
    types[count + 1] = 7; offs[count + 1] = o; lens[count + 1] = (uint32_t)(8 + dbn); o += lens[count + 1];
    for (uint32_t i = 0; i < nc; i++) { uint8_t e[8]; be32(e, types[i]); be32(e + 4, offs[i]); put(e, 8); }
    for (uint32_t i = 0; i < count; i++) put(sb + rd32(sb + 16 + 8 * i), lens[i]);
    uint8_t bh[8];
    be32(bh, 0xfade7171); be32(bh + 4, lens[count]); put(bh, 8); put(xml, xn);
    be32(bh, 0xfade7172); be32(bh + 4, lens[count + 1]); put(bh, 8); put(derb, dbn);
    be32(buf + sbstart + 4, o);                                            // the SuperBlob's length
    while ((len - sbstart) % 16) put8(0);
    uint32_t nsize = (uint32_t)(len - sbstart);

    // the load commands: the signature's size, and __LINKEDIT's
    uint8_t *c = buf + (cs - m), *s = buf + (le - m);
    *(uint32_t *)(c + 12) = nsize;
    uint64_t lfo = *(uint64_t *)(s + 40), lfs = len - lfo;
    *(uint64_t *)(s + 48) = lfs;                                           // filesize
    if (*(uint64_t *)(s + 32) < lfs) *(uint64_t *)(s + 32) = (lfs + 0xfff) & ~0xfffull;   // vmsize
    f = fopen(argv[1], "wb");
    if (!f || fwrite(buf, 1, len, f) != len || fclose(f)) { perror(argv[1]); return 1; }
    printf("entitle: %s: %d entitlement(s)\n", argv[1], nk);
    return 0;
}
