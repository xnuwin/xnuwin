// Services on demand (docs/on-demand-services-plan.md): launchd reads Apple's job files from the system volume,
// and the server serves them without the settings that start a job by itself - RunAtLoad, KeepAlive and the timers -
// unless the job is on the boot list. Mach services, sockets and LaunchEvents stay, so launchd still starts every
// job the first time something asks for it. A session then starts what its apps use, not all of macOS.
//
// The edit keeps the file's size, so its stat stays the volume's: an XML plist gets the removed keys and values
// blanked to spaces; a binary plist gets them dropped from its top dictionary in place (the dictionary only shrinks;
// the bytes it leaves are referenced by nothing). XNUWIN_FULL_BOOT=1 serves the files as they are.
#include "ondemand.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "../common/logline.h"
#define LOG(...) log_line("[xnuwin-server] " __VA_ARGS__)

// What WindowServer, a login and an app's first window need before anything asks for it. Daemons and agents both;
// a user adds names in <root>\.xnuwin\boot-services, one per line.
static const char *const boot_default[] = {
    // as on a Mac at boot: started on demand, the request of the client that started opendirectoryd could stay
    // unanswered, and every user lookup waits on it (tools/dev/launchd-ondemand.sh kept these four)
    "com.apple.logd", "com.apple.syslogd", "com.apple.notifyd", "com.apple.opendirectoryd",
    "com.apple.configd", "com.apple.cfprefsd.xpc.daemon", "com.apple.distnoted.xpc.daemon",
    "com.apple.UserEventAgent-System", "com.apple.securityd", "com.apple.diskarbitrationd",
    "com.apple.WindowServer", "com.apple.coreservicesd", "com.apple.loginwindow",
    // the user's
    "com.apple.cfprefsd.xpc.agent", "com.apple.distnoted.xpc.agent", "com.apple.UserEventAgent-Aqua",
    "com.apple.UserEventAgent-LoginWindow",
};
static char **boot;
static int nboot, full_boot = -1;

void ondemand_init(const char *root) {
    char v[8] = "";
    full_boot = GetEnvironmentVariableA("XNUWIN_FULL_BOOT", v, sizeof v) && v[0] == '1';
    int cap = (int)(sizeof boot_default / sizeof *boot_default) + 64;
    boot = calloc(cap, sizeof *boot);
    for (unsigned i = 0; i < sizeof boot_default / sizeof *boot_default; i++) boot[nboot++] = (char *)boot_default[i];
    char fn[1200], line[256];
    snprintf(fn, sizeof fn, "%s\\.xnuwin\\boot-services", root);
    FILE *f = fopen(fn, "r");
    int added = 0;
    while (f && fgets(line, sizeof line, f) && nboot < cap) {
        char *s = line, *e;
        while (*s == ' ' || *s == '\t') s++;
        for (e = s + strlen(s); e > s && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' ' || e[-1] == '\t'); ) *--e = 0;
        if (*s && *s != '#') { boot[nboot++] = _strdup(s); added++; }
    }
    if (f) fclose(f);
    if (full_boot) LOG("services: full boot (XNUWIN_FULL_BOOT=1): every job starts as its file says\n");
    else LOG("services on demand: %d jobs start by themselves (%d from %s)\n", nboot, added, fn);
}

int ondemand_active(void) { return full_boot == 0; }

static int on_boot_list(const char *label) {
    for (int i = 0; i < nboot; i++) if (!strcmp(boot[i], label)) return 1;
    return 0;
}
static int start_key(const char *k, size_t n) {
    static const char *const keys[] = { "RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval", "LaunchEvents" };
    for (unsigned i = 0; i < 5; i++) if (strlen(keys[i]) == n && !memcmp(keys[i], k, n)) return 1;
    return 0;
}

// ---- XML ----
// the end of the element that starts at p (a tag "<x .../>" or "<x>...</x>", nested elements included), or NULL
static const char *xml_skip(const char *p, const char *end) {
    if (p >= end || *p != '<') return NULL;
    const char *gt = memchr(p, '>', end - p);
    if (!gt) return NULL;
    if (gt[-1] == '/') return gt + 1;                        // <true/>, <dict/>
    char name[32];
    size_t nl = 0;
    for (const char *q = p + 1; q < gt && *q != ' ' && nl < sizeof name - 1; q++) name[nl++] = *q;
    name[nl] = 0;
    int depth = 1;
    const char *q = gt + 1;
    while (depth && q < end) {                               // same-name elements nest (dict in dict)
        const char *lt = memchr(q, '<', end - q);
        if (!lt) return NULL;
        const char *g = memchr(lt, '>', end - lt);
        if (!g) return NULL;
        int close = lt[1] == '/';
        const char *nm = lt + 1 + close;
        if ((size_t)(g - nm) >= nl && !memcmp(nm, name, nl) && (nm[nl] == '>' || nm[nl] == ' ' || nm[nl] == '/')) {
            if (close) depth--;
            else if (g[-1] != '/') depth++;
        }
        q = g + 1;
    }
    return depth ? NULL : q;
}
static const char *skip_space(const char *p, const char *end) {
    for (;;) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
        if (end - p >= 4 && !memcmp(p, "<!--", 4)) { const char *c = strstr(p, "-->"); if (!c || c >= end) return end; p = c + 3; continue; }
        return p;
    }
}
static int edit_xml(uint8_t *buf, size_t n, char *label, size_t ln) {
    char *s = (char *)buf;
    const char *end = s + n;
    const char *d = strstr(s, "<dict>");                     // the top dictionary
    if (!d || d >= end) return 0;
    char *blank[16][2];
    int nb = 0;
    label[0] = 0;
    const char *p = skip_space(d + 6, end);
    while (p < end && !(end - p >= 7 && !memcmp(p, "</dict>", 7))) {
        if (end - p < 5 || memcmp(p, "<key>", 5)) return 0;  // not a plist we understand: left as it is
        const char *k = p + 5, *ke = strstr(k, "</key>");
        if (!ke || ke >= end) return 0;
        const char *v = skip_space(ke + 6, end), *ve = xml_skip(v, end);
        if (!ve) return 0;
        if ((size_t)(ke - k) == 5 && !memcmp(k, "Label", 5) && end - v > 8 && !memcmp(v, "<string>", 8)) {
            const char *ls = v + 8, *le = strstr(ls, "</string>");
            if (le && le < ve && (size_t)(le - ls) < ln) { memcpy(label, ls, le - ls); label[le - ls] = 0; }
        }
        if (start_key(k, ke - k) && nb < 16) { blank[nb][0] = (char *)p; blank[nb][1] = (char *)ve; nb++; }
        p = skip_space(ve, end);
    }
    if (!nb || !label[0] || on_boot_list(label)) return 0;
    for (int i = 0; i < nb; i++) memset(blank[i][0], ' ', blank[i][1] - blank[i][0]);
    return nb;
}

// ---- binary (bplist00) ----
static uint64_t be(const uint8_t *p, int n) { uint64_t v = 0; while (n--) v = v << 8 | *p++; return v; }
static void put_be(uint8_t *p, int n, uint64_t v) { while (n--) { p[n] = (uint8_t)v; v >>= 8; } }
typedef struct { uint8_t *b; size_t n; int osz, rsz; uint64_t nobj, otab; } bplist;
static uint64_t bp_obj(const bplist *p, uint64_t i) { return i < p->nobj ? be(p->b + p->otab + i * p->osz, p->osz) : p->otab; }
// a dictionary at offset o: its count, where its keys and values are, and the size of its count's int (0: in the marker)
static int bp_dict(const bplist *p, uint64_t o, uint64_t *cnt, uint8_t **keys, uint8_t **vals, int *cbytes) {
    uint8_t *b = p->b;
    if (o >= p->otab || (b[o] & 0xF0) != 0xD0) return 0;
    uint64_t c = b[o] & 0x0F, hdr = 1;
    *cbytes = 0;
    if (c == 0x0F) {
        if ((b[o + 1] & 0xF0) != 0x10 || (b[o + 1] & 0x0F) > 3) return 0;
        *cbytes = 1 << (b[o + 1] & 0x0F);
        c = be(b + o + 2, *cbytes);
        hdr = 2 + *cbytes;
    }
    *cnt = c; *keys = b + o + hdr; *vals = *keys + c * p->rsz;
    return *vals + c * p->rsz <= b + p->otab;
}
// an ASCII string object: its bytes and length
static int bp_str(const bplist *p, uint64_t o, const uint8_t **s, uint64_t *len) {
    uint8_t *b = p->b;
    if (o >= p->otab || (b[o] & 0xF0) != 0x50) return 0;
    uint64_t l = b[o] & 0x0F, st = o + 1;
    if (l == 0x0F) { if ((b[o + 1] & 0xF0) != 0x10 || (b[o + 1] & 0x0F) > 3) return 0; int c = 1 << (b[o + 1] & 0x0F); l = be(b + o + 2, c); st = o + 2 + c; }
    if (st + l > p->otab) return 0;
    *s = b + st; *len = l;
    return 1;
}
static uint64_t bp_find(const bplist *p, uint64_t o, const char *key) {   // a dictionary's value for key, or otab
    uint64_t cnt; uint8_t *keys, *vals; int cb;
    if (!bp_dict(p, o, &cnt, &keys, &vals, &cb)) return p->otab;
    size_t kl = strlen(key);
    for (uint64_t i = 0; i < cnt; i++) {
        const uint8_t *s; uint64_t l;
        if (bp_str(p, bp_obj(p, be(keys + i * p->rsz, p->rsz)), &s, &l) && l == kl && !memcmp(s, key, kl))
            return bp_obj(p, be(vals + i * p->rsz, p->rsz));
    }
    return p->otab;
}
// one job's dictionary: drops its start settings unless it is on the boot list; the number dropped
static int bp_job(const bplist *p, uint64_t o, char *label, size_t ln) {
    uint64_t cnt; uint8_t *keys, *vals; int cbytes, rsz = p->rsz;
    if (!bp_dict(p, o, &cnt, &keys, &vals, &cbytes) || cnt > 64) return 0;
    const uint8_t *s; uint64_t l;
    label[0] = 0;
    if (!bp_str(p, bp_find(p, o, "Label"), &s, &l) || l >= ln) return 0;
    memcpy(label, s, l); label[l] = 0;
    if (on_boot_list(label)) return 0;
    uint8_t tmp[2 * 64 * 8];
    uint64_t k = 0;
    for (uint64_t i = 0; i < cnt; i++) {                     // the kept pairs: keys, then values, compacted
        if (bp_str(p, bp_obj(p, be(keys + i * rsz, rsz)), &s, &l) && start_key((const char *)s, l)) continue;
        memcpy(tmp + k * rsz, keys + i * rsz, rsz);
        memcpy(tmp + (64 + k) * rsz, vals + i * rsz, rsz);
        k++;
    }
    if (k == cnt) return 0;
    memcpy(tmp + k * rsz, tmp + 64 * rsz, k * rsz);
    if (cbytes) put_be(keys - cbytes, cbytes, k);           // the count keeps its size: the dictionary only shrinks
    else keys[-1] = (uint8_t)(0xD0 | k);
    memcpy(keys, tmp, 2 * k * rsz);
    return (int)(cnt - k);
}
// a job file (a top dictionary with a Label), or launchd's cache of Apple's jobs (/System/Library/xpc/launchd.plist:
// its LaunchDaemons dictionary holds every daemon and agent, by its file's path)
static int edit_bplist(uint8_t *b, size_t n, char *label, size_t ln) {
    if (n < 40 || memcmp(b, "bplist00", 8)) return 0;
    const uint8_t *t = b + n - 32;
    bplist p = { b, n, t[6], t[7], be(t + 8, 8), be(t + 24, 8) };
    uint64_t top = be(t + 16, 8);
    if (!p.osz || p.osz > 8 || !p.rsz || p.rsz > 8 || top >= p.nobj || p.otab + p.nobj * p.osz > n - 32) return 0;
    uint64_t o = bp_obj(&p, top);
    if (bp_find(&p, o, "Label") < p.otab) return bp_job(&p, o, label, ln);
    uint64_t jobs = bp_find(&p, o, "LaunchDaemons"), cnt;
    uint8_t *keys, *vals; int cb, njobs = 0;
    if (!bp_dict(&p, jobs, &cnt, &keys, &vals, &cb)) return 0;
    char one[256];
    for (uint64_t i = 0; i < cnt; i++)
        if (bp_job(&p, bp_obj(&p, be(vals + i * p.rsz, p.rsz)), one, sizeof one)) njobs++;
    snprintf(label, ln, "launchd's cache of %llu jobs: %d", (unsigned long long)cnt, njobs);
    return njobs;
}

int ondemand_edit(uint8_t *buf, size_t n, char *label, size_t ln) {
    if (full_boot) return 0;
    int r = n >= 8 && !memcmp(buf, "bplist00", 8) ? edit_bplist(buf, n, label, ln) : edit_xml(buf, n, label, ln);
    return r;
}
