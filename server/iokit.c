// IOKit, as the kernel serves it to user space: the I/O Registry and the iokit MIG subsystem
// (2800, osfmk/device/device.defs). Included by server.c: runs under its big lock, and uses its
// ports, rights and kmsg helpers.
//
//   - host_get_io_main (host routine 205) hands out the main port (KO_IOMAIN)
//   - every registry entry is a node of a tree (the IOService plane) with a class, a name, a
//     location and properties. A client holds an entry as a send right to its port (KO_IOOBJECT,
//     one port per entry, so a task sees one name per entry, as IOObjectIsEqualTo expects)
//   - iterators are ports too (KO_IOITER): a list of entries and a position
//   - io_server_version answers 0: IOKitLib then sends matching dictionaries and reads properties
//     as XML property lists (IOCFSerialize / IOCFUnserialize), so binary OSSerialize is not needed
//   - matching: IOProviderClass (with the class chain), IONameMatch, IOPropertyMatch,
//     IOPropertyExistsMatch, IOParentMatch, IOResourceMatch, IORegistryEntryID, IOPathMatch; any
//     other key matches a property of that name
//   - matching notifications return an iterator of what matches now; later arrivals are not
//     announced (the registry does not change after start-up yet)
//   - no user clients yet: io_service_open_extended says kIOReturnUnsupported

#define kIOReturnSuccess      0
#define kIOReturnNoDevice     ((int32_t)0xe00002c0)
#define kIOReturnBadArgument  ((int32_t)0xe00002c2)
#define kIOReturnUnsupported  ((int32_t)0xe00002c7)
#define kIOReturnNotFound     ((int32_t)0xe00002f0)

// ---- property values -------------------------------------------------------------------------
enum { IV_DICT, IV_ARRAY, IV_STR, IV_NUM, IV_BOOL, IV_DATA };
typedef struct ioval {
    int t;
    char *s;                           // IV_STR
    uint8_t *d; uint32_t len;          // IV_DATA
    uint64_t n; int bits;              // IV_NUM (bits: 8..64), IV_BOOL (n)
    int cnt, cap; char **keys; struct ioval **v;   // IV_DICT (keys), IV_ARRAY
} ioval;

static ioval *iv_new(int t) { ioval *v = calloc(1, sizeof *v); v->t = t; return v; }
static ioval *iv_str(const char *s) { ioval *v = iv_new(IV_STR); v->s = _strdup(s); return v; }
static ioval *iv_num(uint64_t n, int bits) { ioval *v = iv_new(IV_NUM); v->n = n; v->bits = bits; return v; }
static ioval *iv_bool(int b) { ioval *v = iv_new(IV_BOOL); v->n = b != 0; return v; }
static ioval *iv_data(const void *p, uint32_t len) {
    ioval *v = iv_new(IV_DATA); v->d = malloc(len ? len : 1); memcpy(v->d, p, len); v->len = len; return v;
}
static void iv_free(ioval *v) {
    if (!v) return;
    for (int i = 0; i < v->cnt; i++) { iv_free(v->v[i]); if (v->keys) free(v->keys[i]); }
    free(v->v); free(v->keys); free(v->s); free(v->d); free(v);
}
static void iv_add(ioval *c, const char *key, ioval *x) {   // dict: replaces; array: appends
    if (c->t == IV_DICT)
        for (int i = 0; i < c->cnt; i++) if (!strcmp(c->keys[i], key)) { iv_free(c->v[i]); c->v[i] = x; return; }
    if (c->cnt == c->cap) {
        c->cap = c->cap ? c->cap * 2 : 8;
        c->v = realloc(c->v, c->cap * sizeof *c->v);
        if (c->t == IV_DICT) c->keys = realloc(c->keys, c->cap * sizeof *c->keys);
    }
    if (c->t == IV_DICT) c->keys[c->cnt] = _strdup(key);
    c->v[c->cnt++] = x;
}
static ioval *iv_get(const ioval *d, const char *key) {
    if (!d || d->t != IV_DICT) return NULL;
    for (int i = 0; i < d->cnt; i++) if (!strcmp(d->keys[i], key)) return d->v[i];
    return NULL;
}
static ioval *iv_copy(const ioval *v) {
    if (!v) return NULL;
    ioval *c = iv_new(v->t);
    c->n = v->n; c->bits = v->bits;
    if (v->s) c->s = _strdup(v->s);
    if (v->d) { c->d = malloc(v->len ? v->len : 1); memcpy(c->d, v->d, v->len); c->len = v->len; }
    for (int i = 0; i < v->cnt; i++) iv_add(c, v->keys ? v->keys[i] : NULL, iv_copy(v->v[i]));
    return c;
}
static int iv_equal(const ioval *a, const ioval *b) {
    if (!a || !b) return a == b;
    if (a->t != b->t) return 0;
    switch (a->t) {
    case IV_STR: return !strcmp(a->s, b->s);
    case IV_NUM: case IV_BOOL: return a->n == b->n;
    case IV_DATA: return a->len == b->len && !memcmp(a->d, b->d, a->len);
    case IV_ARRAY:
        if (a->cnt != b->cnt) return 0;
        for (int i = 0; i < a->cnt; i++) if (!iv_equal(a->v[i], b->v[i])) return 0;
        return 1;
    case IV_DICT:
        if (a->cnt != b->cnt) return 0;
        for (int i = 0; i < a->cnt; i++) if (!iv_equal(a->v[i], iv_get(b, a->keys[i]))) return 0;
        return 1;
    }
    return 0;
}

// ---- XML property lists (IOCFSerialize's dialect: ID/IDREF, <integer size="n">0x...</integer>) ----
typedef struct { const char *p, *end; ioval *ids[256]; } xparse;

static void x_ws(xparse *x) { while (x->p < x->end && (*x->p == ' ' || *x->p == '\t' || *x->p == '\r' || *x->p == '\n')) x->p++; }
static int x_text(xparse *x, char *out, size_t n) {   // up to '<', entities decoded
    size_t k = 0;
    while (x->p < x->end && *x->p != '<') {
        char c = *x->p++;
        if (c == '&') {
            static const struct { const char *e; char c; } ents[] = { {"lt;", '<'}, {"gt;", '>'}, {"amp;", '&'}, {"quot;", '"'}, {"apos;", '\''} };
            for (int i = 0; i < 5; i++) {
                size_t l = strlen(ents[i].e);
                if ((size_t)(x->end - x->p) >= l && !memcmp(x->p, ents[i].e, l)) { c = ents[i].c; x->p += l; break; }
            }
        }
        if (k + 1 < n) out[k++] = c;
    }
    out[k] = 0;
    return (int)k;
}
static int b64v(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}
// one element: <tag attrs>...</tag> or <tag/>; NULL on a syntax error or the end of a container
static ioval *x_elem(xparse *x, char *keyout) {
    x_ws(x);
    if (x->p >= x->end || *x->p != '<') return NULL;
    if (x->p + 1 < x->end && x->p[1] == '/') return NULL;          // a closing tag: the caller's
    x->p++;
    char tag[16]; int tl = 0;
    while (x->p < x->end && *x->p != ' ' && *x->p != '>' && *x->p != '/' && tl < 15) tag[tl++] = *x->p++;
    tag[tl] = 0;
    int id = -1, idref = -1, bits = 64, closed = 0;
    while (x->p < x->end && *x->p != '>') {                        // attributes
        if (*x->p == '/') { closed = 1; x->p++; continue; }
        if (*x->p == ' ') { x->p++; continue; }
        char an[16], av[32]; int al = 0, vl = 0;
        while (x->p < x->end && *x->p != '=' && *x->p != '>' && al < 15) an[al++] = *x->p++;
        an[al] = 0;
        if (x->p < x->end && *x->p == '=') x->p++;
        if (x->p < x->end && *x->p == '"') { x->p++; while (x->p < x->end && *x->p != '"' && vl < 31) av[vl++] = *x->p++; if (x->p < x->end) x->p++; }
        av[vl] = 0;
        if (!strcmp(an, "ID")) id = atoi(av);
        else if (!strcmp(an, "IDREF")) idref = atoi(av);
        else if (!strcmp(an, "size")) bits = atoi(av);
    }
    if (x->p < x->end) x->p++;                                      // '>'
    ioval *v = NULL;
    char close[20];
    snprintf(close, sizeof close, "</%s>", tag);
    if (idref >= 0) v = idref < 256 && x->ids[idref] ? iv_copy(x->ids[idref]) : iv_str("");
    else if (!strcmp(tag, "dict") || !strcmp(tag, "array") || !strcmp(tag, "set")) {
        v = iv_new(tag[0] == 'd' ? IV_DICT : IV_ARRAY);
        if (!closed) for (;;) {
            char key[256] = "";
            ioval *e;
            if (v->t == IV_DICT) {                                  // <key>name</key> value
                x_ws(x);
                if (x->p + 5 <= x->end && !memcmp(x->p, "<key", 4)) {
                    while (x->p < x->end && *x->p != '>') x->p++;
                    x->p++;
                    x_text(x, key, sizeof key);
                    x->p += 6;                                      // </key>
                } else break;
            }
            e = x_elem(x, NULL);
            if (!e) break;
            iv_add(v, key, e);
        }
    } else if (!strcmp(tag, "true") || !strcmp(tag, "false")) v = iv_bool(tag[0] == 't');
    else {
        char text[4096] = "";
        int n = closed ? 0 : x_text(x, text, sizeof text);
        if (!strcmp(tag, "integer")) v = iv_num(strtoull(text[0] == '-' ? text + 1 : text, NULL, 0) * (text[0] == '-' ? (uint64_t)-1 : 1), bits);
        else if (!strcmp(tag, "data")) {
            uint8_t *d = malloc(n + 1); uint32_t dl = 0, acc = 0; int bitsn = 0;
            for (int i = 0; i < n; i++) {
                int b = b64v(text[i]);
                if (b < 0) continue;
                acc = acc << 6 | (uint32_t)b; bitsn += 6;
                if (bitsn >= 8) { bitsn -= 8; d[dl++] = (uint8_t)(acc >> bitsn); }
            }
            v = iv_data(d, dl); free(d);
        } else v = iv_str(text);                                    // string (and anything else as its text)
    }
    if (!closed && idref < 0) {                                     // the closing tag
        x_ws(x);
        size_t cl = strlen(close);
        if ((size_t)(x->end - x->p) >= cl && !memcmp(x->p, close, cl)) x->p += cl;
    }
    if (id >= 0 && id < 256) x->ids[id] = v;
    (void)keyout;
    return v;
}
static ioval *xml_parse(const char *s, size_t n) {
    xparse x = { s, s + n, { 0 } };
    while (x.p < x.end && !*(x.end - 1)) x.end--;                   // the NUL IOCFSerialize counts
    x_ws(&x);
    if (x.p + 5 < x.end && !memcmp(x.p, "<?xml", 5)) { while (x.p < x.end && *x.p != '>') x.p++; x.p++; }
    x_ws(&x);
    if (x.p + 8 < x.end && !memcmp(x.p, "<!DOCTYPE", 9)) { while (x.p < x.end && *x.p != '>') x.p++; x.p++; }
    x_ws(&x);
    if (x.p + 6 < x.end && !memcmp(x.p, "<plist", 6)) { while (x.p < x.end && *x.p != '>') x.p++; x.p++; }
    return x_elem(&x, NULL);
}

typedef struct { char *b; size_t n, cap; } sbuf;
static void sb_put(sbuf *s, const char *p, size_t n) {
    if (s->n + n + 1 > s->cap) { s->cap = (s->n + n + 1) * 2; s->b = realloc(s->b, s->cap); }
    memcpy(s->b + s->n, p, n); s->n += n; s->b[s->n] = 0;
}
static void sb_str(sbuf *s, const char *p) { sb_put(s, p, strlen(p)); }
static void sb_esc(sbuf *s, const char *p) {
    for (; *p; p++) {
        if (*p == '<') sb_str(s, "&lt;"); else if (*p == '>') sb_str(s, "&gt;"); else if (*p == '&') sb_str(s, "&amp;");
        else sb_put(s, p, 1);
    }
}
static void xml_write(sbuf *s, const ioval *v) {
    char tmp[64];
    switch (v->t) {
    case IV_DICT:
        sb_str(s, "<dict>");
        for (int i = 0; i < v->cnt; i++) { sb_str(s, "<key>"); sb_esc(s, v->keys[i]); sb_str(s, "</key>"); xml_write(s, v->v[i]); }
        sb_str(s, "</dict>");
        break;
    case IV_ARRAY:
        sb_str(s, "<array>");
        for (int i = 0; i < v->cnt; i++) xml_write(s, v->v[i]);
        sb_str(s, "</array>");
        break;
    case IV_STR: sb_str(s, "<string>"); sb_esc(s, v->s); sb_str(s, "</string>"); break;
    case IV_NUM: snprintf(tmp, sizeof tmp, "<integer size=\"%d\">0x%llx</integer>", v->bits, (unsigned long long)v->n); sb_str(s, tmp); break;
    case IV_BOOL: sb_str(s, v->n ? "<true/>" : "<false/>"); break;
    case IV_DATA: {
        static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        sb_str(s, "<data>");
        for (uint32_t i = 0; i < v->len; i += 3) {
            uint32_t a = v->d[i] << 16 | (i + 1 < v->len ? v->d[i + 1] << 8 : 0) | (i + 2 < v->len ? v->d[i + 2] : 0);
            char q[4] = { t[a >> 18 & 63], t[a >> 12 & 63], i + 1 < v->len ? t[a >> 6 & 63] : '=', i + 2 < v->len ? t[a & 63] : '=' };
            sb_put(s, q, 4);
        }
        sb_str(s, "</data>");
        break;
    }
    }
}

// ---- classes ---------------------------------------------------------------------------------
static const struct { const char *cls, *super, *bundle; } io_classes[] = {
    { "OSObject", NULL, "com.apple.kernel" },
    { "IORegistryEntry", "OSObject", "com.apple.kernel" },
    { "IOService", "IORegistryEntry", "com.apple.kernel" },
    { "IOResources", "IOService", "com.apple.kernel" },
    { "IOPlatformExpertDevice", "IOService", "com.apple.kernel" },
    { "IOPlatformExpert", "IOService", "com.apple.kernel" },
    { "IOStorage", "IOService", "com.apple.iokit.IOStorageFamily" },
    { "IOMedia", "IOStorage", "com.apple.iokit.IOStorageFamily" },
    { "IOUserClient", "IOService", "com.apple.kernel" },
    { "IOHIDSystem", "IOService", "com.apple.iokit.IOHIDFamily" },
    { "IOPCIDevice", "IOService", "com.apple.iokit.IOPCIFamily" },
    { "IOGraphicsDevice", "IOService", "com.apple.iokit.IOGraphicsFamily" },
    { "IOFramebuffer", "IOGraphicsDevice", "com.apple.iokit.IOGraphicsFamily" },
    { "IONDRVFramebuffer", "IOFramebuffer", "com.apple.iokit.IONDRVSupport" },
    { "IODisplayConnect", "IOService", "com.apple.iokit.IOGraphicsFamily" },
    { "IODisplay", "IOService", "com.apple.iokit.IOGraphicsFamily" },
    { "AppleDisplay", "IODisplay", "com.apple.iokit.IOGraphicsFamily" },
    { "AppleGPUWrangler", "IOService", "com.apple.AppleGraphicsControl" },
    { "IODisplayWrangler", "IOService", "com.apple.iokit.IOGraphicsFamily" },
    { "IOSurfaceRoot", "IOService", "com.apple.iokit.IOSurface" },
    { "AppleMobileFileIntegrity", "IOService", "com.apple.driver.AppleMobileFileIntegrity" },
    { "IOPMrootDomain", "IOService", "com.apple.kernel" },
    { "IOHIDEventService", "IOService", "com.apple.iokit.IOHIDFamily" },
    { "XnuwinHIDDevice", "IOHIDEventService", "com.xnuwin.hid" },
    { "IOAccelerator", "IOService", "com.apple.iokit.IOGraphicsFamily" },
    { "XnuwinAccelerator", "IOAccelerator", "com.xnuwin.gpu" },
    { "IODisplayWrangler", "IOService", "com.apple.iokit.IOGraphicsFamily" },
};
static const char *io_super(const char *cls) {
    for (size_t i = 0; i < sizeof io_classes / sizeof *io_classes; i++) if (!strcmp(io_classes[i].cls, cls)) return io_classes[i].super;
    return strcmp(cls, "OSObject") ? "IOService" : NULL;          // an unknown class: an IOService
}
static const char *io_bundle(const char *cls) {
    for (size_t i = 0; i < sizeof io_classes / sizeof *io_classes; i++) if (!strcmp(io_classes[i].cls, cls)) return io_classes[i].bundle;
    return NULL;
}
static int io_conforms(const char *cls, const char *want) {
    for (; cls; cls = io_super(cls)) if (!strcmp(cls, want)) return 1;
    return 0;
}

// ---- the registry ----------------------------------------------------------------------------
typedef struct ionode {
    char cls[64], name[128], loc[64];
    ioval *props;
    struct ionode *parent, *kids, *next;   // the IOService plane
    uint64_t id;
    port *port;
} ionode;
typedef struct { ionode **list; int n, pos; } ioiter;

static ionode *io_root, *io_resources, *io_platform, *io_media_model, *io_pmroot;
static port *io_main_port;
static uint64_t io_next_id = 0x100000100;

static ionode *io_add(ionode *parent, const char *cls, const char *name, const char *loc) {
    ionode *n = calloc(1, sizeof *n);
    snprintf(n->cls, sizeof n->cls, "%s", cls);
    snprintf(n->name, sizeof n->name, "%s", name ? name : cls);
    if (loc) snprintf(n->loc, sizeof n->loc, "%s", loc);
    n->props = iv_new(IV_DICT);
    n->id = io_next_id++;
    n->parent = parent;
    if (parent) {                                                   // children in the order added
        ionode **pp = &parent->kids;
        while (*pp) pp = &(*pp)->next;
        *pp = n;
    }
    return n;
}
static void io_walk(ionode *n, void (*fn)(ionode *, void *), void *ctx) {
    for (; n; n = n->next) { fn(n, ctx); io_walk(n->kids, fn, ctx); }
}

static void fb_registry(void);         // iofb.c: the framebuffer, its display, GPUWrangler
static void ios_registry(void);        // iosurface.c: IOSurfaceRoot

// What a Mac's registry starts with, as far as anything here asks: the root, the platform device,
// IOResources, and the root file system's disk (CarbonCore looks up the volume's BSD device).
static void io_init(void) {
    if (io_root) return;
    io_main_port = port_new(KO_IOMAIN);
    io_root = io_add(NULL, "IORegistryEntry", "Root", NULL);
    // the model: a real Intel Mac that macOS 15 supports, as hw.model says (loader/bsd.c)
    ionode *pe = io_platform = io_add(io_root, "IOPlatformExpertDevice", "iMac20,1", NULL);
    iv_add(pe->props, "model", iv_data("iMac20,1", 9));
    iv_add(pe->props, "IOPlatformUUID", iv_str("564E5749-4E00-4000-8000-584E5557494E"));
    iv_add(pe->props, "IOPlatformSerialNumber", iv_str("XNUWIN000001"));
    iv_add(pe->props, "manufacturer", iv_data("xnuwin", 7));
    io_resources = io_add(io_root, "IOResources", "IOResources", NULL);   // a child of the root, as on a Mac (IOService:/IOResources/...)
    iv_add(io_resources->props, "IOKit", iv_str("IOService"));
    iv_add(io_resources->props, "IOBSD", iv_str("IOService"));
    ionode *hid = io_add(io_resources, "IOHIDSystem", "IOHIDSystem", NULL);   // the HID event system WindowServer opens
    iv_add(hid->props, "IOClass", iv_str("IOHIDSystem"));
    iv_add(hid->props, "IOProviderClass", iv_str("IOResources"));
    iv_add(hid->props, "CFBundleIdentifier", iv_str("com.apple.iokit.IOHIDFamily"));
    iv_add(hid->props, "IOUserClientClass", iv_str("IOHIDUserClient"));
    iv_add(io_resources->props, "IOHIDSystem", iv_str("IOHIDSystem"));
    // AMFI: CVMServer (OpenCL's compiler service) asks it to trust each kernel dylib it compiled and signed
    ionode *amfi = io_add(io_resources, "AppleMobileFileIntegrity", "AppleMobileFileIntegrity", NULL);
    iv_add(amfi->props, "IOClass", iv_str("AppleMobileFileIntegrity"));
    iv_add(amfi->props, "IOProviderClass", iv_str("IOResources"));
    iv_add(amfi->props, "CFBundleIdentifier", iv_str("com.apple.driver.AppleMobileFileIntegrity"));
    iv_add(amfi->props, "IOUserClientClass", iv_str("AppleMobileFileIntegrityUserClient"));
    iv_add(io_resources->props, "AppleMobileFileIntegrity", iv_str("AppleMobileFileIntegrity"));
    // The keybag (libaks): containermanagerd asks it whether the disk is unlocked and exits when it cannot connect
    ionode *aks = io_add(io_resources, "AppleKeyStore", "AppleKeyStore", NULL);
    iv_add(aks->props, "IOClass", iv_str("AppleKeyStore"));
    iv_add(aks->props, "IOProviderClass", iv_str("IOResources"));
    iv_add(aks->props, "CFBundleIdentifier", iv_str("com.apple.driver.AppleKeyStore"));
    iv_add(aks->props, "IOUserClientClass", iv_str("AppleKeyStoreUserClient"));
    iv_add(io_resources->props, "AppleKeyStore", iv_str("AppleKeyStore"));
    // Power management's root: IORegisterForSystemPower finds it at IOPower:/IOPowerConnection/IOPMrootDomain, opens
    // it and asks for its power-state interest. securityd throws (EINVAL) and exits without it, and then trustd,
    // launchservicesd's trust checks and every app's check-in wait for an answer that never comes.
    io_pmroot = io_add(io_root, "IOPMrootDomain", "IOPMrootDomain", NULL);
    iv_add(io_pmroot->props, "IOClass", iv_str("IOPMrootDomain"));
    iv_add(io_pmroot->props, "CFBundleIdentifier", iv_str("com.apple.kernel"));
    iv_add(io_pmroot->props, "IOUserClientClass", iv_str("RootDomainUserClient"));
    iv_add(io_pmroot->props, "SleepDisabled", iv_bool(1));
    // The display window's keyboard and pointer: one HID event service, as a kernel HID driver would publish. The HID
    // event system (in WindowServer) matches HIDServiceSupport and loads the IOCFPlugInTypes plugin for it: xnuwin's
    // XnuwinHID.plugin, which maps this service's memory (the display header, whose ring the window fills) and turns
    // each entry into an IOHIDEvent.
    // The GPU, when a Metal plugin is installed: /Library/Xnuwin/MetalPlugin in the root holds "<bundle> <class>". Metal finds a device by an IOAccelerator service whose MetalPluginName names
    // a bundle in /System/Library/Extensions and whose MetalPluginClassName is the device class there; the plugin (not
    // part of xnuwin) does the rest in the app's own process. Like xnulinux's, the service has no Removable or
    // SafeEjectRequested: Metal skips one that does.
    char mf[MAX_PATH], mp[256] = "", mc[256] = "";
    snprintf(mf, sizeof mf, "%s\\Library\\Xnuwin\\MetalPlugin", server_root ? server_root : ".");
    FILE *f = server_root ? fopen(mf, "r") : NULL;
    if (f) {
        if (fscanf(f, "%255s %255s", mp, mc) == 2) {
            ionode *acc = io_add(pe, "XnuwinAccelerator", "XnuwinAccelerator", NULL);
            iv_add(acc->props, "IOClass", iv_str("XnuwinAccelerator"));
            iv_add(acc->props, "IOProviderClass", iv_str("IOPlatformExpertDevice"));
            iv_add(acc->props, "CFBundleIdentifier", iv_str("com.xnuwin.gpu"));
            iv_add(acc->props, "IOMatchCategory", iv_str("IOAccelerator"));
            iv_add(acc->props, "MetalPluginName", iv_str(mp));
            iv_add(acc->props, "MetalPluginClassName", iv_str(mc));
            VLOG("iokit: Metal plugin %s, class %s\n", mp, mc);
        }
        fclose(f);
    }
    ionode *xh = io_add(io_resources, "XnuwinHIDDevice", "XnuwinHIDDevice", NULL);
    iv_add(xh->props, "IOClass", iv_str("XnuwinHIDDevice"));
    iv_add(xh->props, "IOProviderClass", iv_str("IOResources"));
    iv_add(xh->props, "CFBundleIdentifier", iv_str("com.xnuwin.hid"));
    iv_add(xh->props, "IOUserClientClass", iv_str("XnuwinHIDUserClient"));
    iv_add(xh->props, "HIDServiceSupport", iv_bool(1));
    ioval *pt = iv_new(IV_DICT);
    iv_add(pt, "0516B563-B15B-11DA-96EB-0014519758EF", iv_str("/Library/Xnuwin/XnuwinHID.plugin"));   // kIOHIDServicePlugInTypeID
    iv_add(xh->props, "IOCFPlugInTypes", pt);
    iv_add(xh->props, "Product", iv_str("xnuwin keyboard and pointer"));
    iv_add(xh->props, "Manufacturer", iv_str("xnuwin"));
    iv_add(xh->props, "Transport", iv_str("Virtual"));
    iv_add(xh->props, "VendorID", iv_num(0x5758, 32));
    iv_add(xh->props, "ProductID", iv_num(0x4944, 32));
    iv_add(xh->props, "LocationID", iv_num(0x58570000, 32));
    iv_add(xh->props, "CountryCode", iv_num(0, 32));
    iv_add(xh->props, "PrimaryUsagePage", iv_num(1, 32));      // Generic Desktop
    iv_add(xh->props, "PrimaryUsage", iv_num(6, 32));          // Keyboard
    ioval *up = iv_new(IV_ARRAY);
    static const int pairs[][2] = { { 1, 6 }, { 1, 2 }, { 1, 1 } };   // keyboard, mouse, pointer
    for (int i = 0; i < 3; i++) {
        ioval *u = iv_new(IV_DICT);
        iv_add(u, "DeviceUsagePage", iv_num(pairs[i][0], 32));
        iv_add(u, "DeviceUsage", iv_num(pairs[i][1], 32));
        iv_add(up, NULL, u);
    }
    iv_add(xh->props, "DeviceUsagePairs", up);
    // HIDParameters: IOKit's IOHIDGetParameter (NXClickTime, NXGetClickSpace, ...) reads these from IOHIDSystem and only
    // without them asks the HID event system. WindowServer asks while it creates its first session, before it has
    // made the event system it serves itself: that fallback waits on itself for good. A Mac's defaults:
    ioval *hp = iv_new(IV_DICT);
    iv_add(hp, "HIDClickTime", iv_num(500000000, 64));            // ns
    ioval *cs = iv_new(IV_ARRAY); iv_add(cs, NULL, iv_num(4, 32)); iv_add(cs, NULL, iv_num(4, 32));
    iv_add(hp, "HIDClickSpace", cs);                             // pixels
    iv_add(hp, "HIDKeyRepeat", iv_num(83333333, 64));             // ns
    iv_add(hp, "HIDInitialKeyRepeat", iv_num(500000000, 64));
    iv_add(hp, "HIDPointerAcceleration", iv_num(45056, 32));      // 0.6875 in 16.16
    iv_add(hp, "HIDMouseAcceleration", iv_num(45056, 32));
    iv_add(hp, "HIDScrollAcceleration", iv_num(20480, 32));
    iv_add(hp, "HIDTrackpadAcceleration", iv_num(45056, 32));
    iv_add(hp, "HIDTrackpadScrollAcceleration", iv_num(20480, 32));
    iv_add(hp, "HIDPointerButtonMode", iv_num(2, 32));
    iv_add(hp, "HIDF12EjectDelay", iv_num(250, 32));
    iv_add(hp, "HIDSlowKeysDelay", iv_num(0, 32));
    iv_add(hp, "HIDStickyKeysDisabled", iv_num(0, 32));
    iv_add(hp, "HIDStickyKeysOn", iv_num(0, 32));
    iv_add(hp, "HIDStickyKeysShiftToggles", iv_num(0, 32));
    iv_add(hp, "HIDMouseKeysOptionToggles", iv_num(0, 32));
    iv_add(hp, "HIDFKeyMode", iv_num(0, 32));
    iv_add(hp, "HIDWaitCursorFrameInterval", iv_num(16666667, 64));
    iv_add(hp, "HIDIdleTime", iv_num(0, 64));
    iv_add(hp, "HIDAutoDimThreshold", iv_num(300000000000ull, 64));
    iv_add(hid->props, "HIDParameters", hp);
    ionode *media = io_media_model = io_add(pe, "IOMedia", "xnuwin root", NULL);   // / without a system volume (device 0x1000001)
    iv_add(media->props, "BSD Name", iv_str("disk1s1"));
    iv_add(media->props, "BSD Major", iv_num(1, 32));
    iv_add(media->props, "BSD Minor", iv_num(1, 32));
    iv_add(media->props, "BSD Unit", iv_num(1, 32));
    iv_add(media->props, "Content", iv_str("41504653-0000-11AA-AA11-00306543ECAC"));   // an APFS volume
    iv_add(media->props, "Content Hint", iv_str("41504653-0000-11AA-AA11-00306543ECAC"));
    iv_add(media->props, "Whole", iv_bool(0));
    iv_add(media->props, "Leaf", iv_bool(1));
    iv_add(media->props, "Writable", iv_bool(1));
    iv_add(media->props, "Ejectable", iv_bool(0));
    iv_add(media->props, "Removable", iv_bool(0));
    iv_add(media->props, "Open", iv_bool(1));
    iv_add(media->props, "Size", iv_num(500ull << 30, 64));
    iv_add(media->props, "Preferred Block Size", iv_num(4096, 64));
    iv_add(media->props, "UUID", iv_str("564E5749-4E00-4000-8000-524F4F543031"));
    ionode *data = io_add(pe, "IOMedia", "xnuwin data", NULL);    // the Data volume (/System/Volumes/Data): the root folder
    ioval *dpc = iv_new(IV_DICT);
    iv_add(dpc, "Physical Interconnect", iv_str("PCI-Express"));
    iv_add(dpc, "Physical Interconnect Location", iv_str("Internal"));
    for (int i = 0; i < media->props->cnt; i++) if (strcmp(media->props->keys[i], "BSD Name") && strcmp(media->props->keys[i], "BSD Minor") &&
                                                    strcmp(media->props->keys[i], "UUID")) iv_add(data->props, media->props->keys[i], iv_copy(media->props->v[i]));
    iv_add(data->props, "BSD Name", iv_str("disk1s2"));
    iv_add(data->props, "BSD Minor", iv_num(2, 32));
    iv_add(data->props, "UUID", iv_str("564E5749-4E00-4000-8000-444154413031"));
    iv_add(data->props, "Protocol Characteristics", dpc);
    ionode *preboot = io_add(pe, "IOMedia", "xnuwin preboot", NULL);   // the Preboot volume (/System/Volumes/Preboot): empty
    for (int i = 0; i < data->props->cnt; i++) if (strcmp(data->props->keys[i], "BSD Name") && strcmp(data->props->keys[i], "BSD Minor") &&
                                                   strcmp(data->props->keys[i], "UUID")) iv_add(preboot->props, data->props->keys[i], iv_copy(data->props->v[i]));
    iv_add(preboot->props, "BSD Name", iv_str("disk1s3"));
    iv_add(preboot->props, "BSD Minor", iv_num(3, 32));
    iv_add(preboot->props, "UUID", iv_str("564E5749-4E00-4000-8000-505245423031"));
    ioval *pc = iv_new(IV_DICT);                                   // what its storage device says of itself
    iv_add(pc, "Physical Interconnect", iv_str("PCI-Express"));
    iv_add(pc, "Physical Interconnect Location", iv_str("Internal"));
    iv_add(media->props, "Protocol Characteristics", pc);
    fb_registry();
    ios_registry();
}

// An IOMedia for each mounted volume, as its device number names it (loader/vfs.c): device 0x2000000 +
// mount id is disk2s<id>, BSD major 2, minor the id. CarbonCore finds a volume's disk by major and minor.
const xw_mounts *vfs_mount_table(void);
static int io_disk_ids[XW_MAX_MOUNTS], io_ndisks;
static void io_sync_disks(void) {
    const xw_mounts *mt = vfs_mount_table();
    for (int i = 0; mt && io_media_model && i < mt->count; i++) {
        int id = mt->m[i].id, known = 0;
        for (int k = 0; k < io_ndisks; k++) known |= io_disk_ids[k] == id;
        if (known || io_ndisks == XW_MAX_MOUNTS) continue;
        io_disk_ids[io_ndisks++] = id;
        char bsd[32], nm[160], uuid[40];
        snprintf(bsd, sizeof bsd, "disk2s%d", id);
        snprintf(nm, sizeof nm, "%s", !strcmp(mt->m[i].point, "/") ? "xnuwin system" : mt->m[i].point);
        snprintf(uuid, sizeof uuid, "564E5749-4E00-4000-8000-4D4E54%06X", id);
        ionode *d = io_add(io_platform, "IOMedia", nm, NULL);
        for (int k = 0; k < io_media_model->props->cnt; k++) iv_add(d->props, io_media_model->props->keys[k], iv_copy(io_media_model->props->v[k]));
        iv_add(d->props, "BSD Name", iv_str(bsd));
        iv_add(d->props, "BSD Major", iv_num(2, 32));
        iv_add(d->props, "BSD Minor", iv_num((uint64_t)id, 32));
        iv_add(d->props, "BSD Unit", iv_num(2, 32));
        iv_add(d->props, "UUID", iv_str(uuid));
        iv_add(d->props, "Writable", iv_bool(0));                  // mounts are read-only images
    }
}

static port *io_port(ionode *n) {
    if (!n->port) { n->port = port_new(KO_IOOBJECT); n->port->io = n; }
    return n->port;
}
static port *io_iter_port(ionode **list, int n) {
    ioiter *it = calloc(1, sizeof *it);
    it->list = list; it->n = n;
    port *p = port_new(KO_IOITER);
    p->io = it;
    return p;
}

// ---- interest: who asked to be told about a registry entry (IOServiceAddInterestNotification) ----
typedef struct io_interest { ionode *n; port *p; uint64_t ref[8]; struct io_interest *next; } io_interest;
static io_interest *io_interests;
static void io_tell(ionode *n, uint32_t message) {   // lock held: IOService::messageClients(message, true)
    for (io_interest *w = io_interests; w; w = w->next) {
        if (w->n != n || w->p->dead) continue;
        kmsg *m = calloc(1, sizeof *m);                 // header, body, the service's port; OSNotificationHeader64; IOServiceInterestContent64
        m->size = 124; m->data = calloc(1, 124);
        mach_msg_header_t *h = (void *)m->data;
        h->msgh_bits = MACH_MSGH_BITS_COMPLEX; h->msgh_size = 124; h->msgh_id = 53;    // kOSNotificationMessageID
        *(uint32_t *)(m->data + 24) = 1;
        m->data[28 + 10] = PORT_SEND; m->data[28 + 11] = MACH_MSG_PORT_DESCRIPTOR;
        uint32_t v[2] = { 12, 160 }; memcpy(m->data + 40, v, 8);                        // the content's size, kIOServiceMessageNotificationType
        memcpy(m->data + 48, w->ref, 64);
        uint32_t c[2] = { message, 1 }; memcpy(m->data + 112, c, 8);
        m->rights = calloc(1, sizeof *m->rights);
        m->rights[0] = (right){ io_port(n), PORT_SEND }; m->nrights = 1;
        m->local_type = PORT_SEND;
        enqueue(w->p, m);
    }
}

// ---- matching --------------------------------------------------------------------------------
static int io_match(ionode *n, const ioval *m);
static int io_strmatch(const ioval *want, const char *have) {      // a string, or an array of strings
    if (!want) return 0;
    if (want->t == IV_STR) return !strcmp(want->s, have);
    if (want->t == IV_ARRAY) for (int i = 0; i < want->cnt; i++) if (want->v[i]->t == IV_STR && !strcmp(want->v[i]->s, have)) return 1;
    return 0;
}
static int io_props_match(ionode *n, const ioval *pm) {
    if (pm->t == IV_ARRAY) { for (int i = 0; i < pm->cnt; i++) if (io_props_match(n, pm->v[i])) return 1; return 0; }
    if (pm->t != IV_DICT) return 0;
    for (int i = 0; i < pm->cnt; i++) if (!iv_equal(pm->v[i], iv_get(n->props, pm->keys[i]))) return 0;
    return 1;
}
static void io_path(ionode *n, char *out, size_t cap);
static int io_match(ionode *n, const ioval *m) {
    if (!m || m->t != IV_DICT) return 0;
    if (n == io_root) return 0;                                     // the root is not a service
    for (int i = 0; i < m->cnt; i++) {
        const char *k = m->keys[i];
        const ioval *v = m->v[i];
        if (!strcmp(k, "IOProviderClass")) { if (v->t != IV_STR || !io_conforms(n->cls, v->s)) return 0; }
        else if (!strcmp(k, "IONameMatch")) {
            ioval *compat = iv_get(n->props, "compatible");
            int ok = io_strmatch(v, n->name);
            if (!ok && compat && compat->t == IV_DATA)                    // NUL-separated names
                for (uint32_t o = 0; o < compat->len && !ok; o += (uint32_t)strnlen((char *)compat->d + o, compat->len - o) + 1)
                    ok = io_strmatch(v, (char *)compat->d + o);
            if (!ok) return 0;
        }
        else if (!strcmp(k, "IOPropertyMatch")) { if (!io_props_match(n, v)) return 0; }
        else if (!strcmp(k, "IOPropertyExistsMatch")) {
            if (v->t == IV_STR) { if (!iv_get(n->props, v->s)) return 0; }
            else if (v->t == IV_ARRAY) { for (int j = 0; j < v->cnt; j++) if (v->v[j]->t == IV_STR && !iv_get(n->props, v->v[j]->s)) return 0; }
        }
        else if (!strcmp(k, "IOParentMatch")) {
            int ok = 0;
            for (ionode *p = n->parent; p && !ok; p = p->parent) ok = io_match(p, v);
            if (!ok) return 0;
        }
        else if (!strcmp(k, "IOResourceMatch")) {                   // a resource published on IOResources
            if (v->t == IV_STR && !iv_get(io_resources->props, v->s)) return 0;
        }
        else if (!strcmp(k, "IORegistryEntryID")) { if (v->t != IV_NUM || v->n != n->id) return 0; }
        else if (!strcmp(k, "IOPathMatch")) { char p[512]; io_path(n, p, sizeof p); if (v->t != IV_STR || strcmp(v->s, p)) return 0; }
        else if (!strcmp(k, "IONameMatched") || !strcmp(k, "IOMatchCategory") || !strcmp(k, "IOProbeScore") ||
                 !strcmp(k, "IOLocationMatch") || !strcmp(k, "IOKitDebug") || !strcmp(k, "IOMatchedPersonality")) {}
        else if (!iv_equal(v, iv_get(n->props, k))) return 0;       // any other key: that property
    }
    return 1;
}
typedef struct { const ioval *m; ionode **list; int n, cap; } io_found;
static void io_collect(ionode *n, void *c) {
    io_found *f = c;
    if (!io_match(n, f->m)) return;
    if (f->n == f->cap) { f->cap = f->cap ? f->cap * 2 : 8; f->list = realloc(f->list, f->cap * sizeof *f->list); }
    f->list[f->n++] = n;
}
static io_found io_lookup(const char *xml, size_t len) {
    io_found f = { 0 };
    ioval *m = xml_parse(xml, len);
    if (!m) { VLOG("iokit: matching dictionary not understood: %.200s\n", xml); return f; }
    f.m = m;
    io_walk(io_root, io_collect, &f);
    if (verbose) LOG("  (iokit matching %.160s: %d found)\n", xml, f.n);
    iv_free(m);
    f.m = NULL;
    return f;
}

static void io_path(ionode *n, char *out, size_t cap) {             // IOService:/a/b@loc/c
    if (!n->parent) { snprintf(out, cap, "IOService:/"); return; }
    char up[512];
    io_path(n->parent, up, sizeof up);
    snprintf(out, cap, "%s%s%s%s%s", up, n->parent->parent ? "/" : "", n->name, n->loc[0] ? "@" : "", n->loc);
}
static ionode *io_from_path(const char *path) {
    const char *p = strchr(path, ':');
    if (p && !strncmp(path, "IOPower", (size_t)(p - path))) {    // the power plane: only its root domain
        const char *last = strrchr(path, '/');
        return last && !strcmp(last + 1, "IOPMrootDomain") ? io_pmroot : NULL;
    }
    if (!p || strncmp(path, "IOService", (size_t)(p - path))) return NULL;   // only the IOService plane
    p++;
    if (*p == '/') p++;
    ionode *n = io_root;
    while (*p && n) {
        char part[256]; int k = 0;
        while (*p && *p != '/' && k < 255) part[k++] = *p++;
        part[k] = 0;
        if (*p == '/') p++;
        if (!k) continue;
        char *at = strchr(part, '@');
        if (at) *at = 0;
        ionode *c = n->kids;
        while (c && (strcmp(c->name, part) || (at && strcmp(c->loc, at + 1)))) c = c->next;
        n = c;
    }
    return n;
}

// ---- MIG requests ------------------------------------------------------------------------------
// A cursor over a request's body (after NDR): c_strings (offset, count, chars padded to 4),
// variable arrays (count, items padded to 4), and scalars.
typedef struct { const uint8_t *b; uint32_t o, n; int bad; } mcur;
static uint32_t mc_u32(mcur *c) { if (c->o + 4 > c->n) { c->bad = 1; return 0; } uint32_t v; memcpy(&v, c->b + c->o, 4); c->o += 4; return v; }
static uint64_t mc_u64(mcur *c) { if (c->o + 8 > c->n) { c->bad = 1; return 0; } uint64_t v; memcpy(&v, c->b + c->o, 8); c->o += 8; return v; }
static void mc_cstr(mcur *c, char *out, uint32_t cap) {
    mc_u32(c);                                                      // offset
    uint32_t cnt = mc_u32(c);
    if (c->bad || c->o + cnt > c->n) { c->bad = 1; out[0] = 0; return; }
    uint32_t k = cnt < cap ? cnt : cap - 1;
    memcpy(out, c->b + c->o, k); out[k] = 0;
    c->o += (cnt + 3) & ~3u;
}
static const uint8_t *mc_array(mcur *c, uint32_t elem, uint32_t *cnt) {
    *cnt = mc_u32(c);
    const uint8_t *p = c->b + c->o;
    if (c->bad || c->o + *cnt * elem > c->n) { c->bad = 1; *cnt = 0; return NULL; }
    c->o += (*cnt * elem + 3) & ~3u;
    return p;
}

// replies: NDR, RetCode, then what the caller appends (sizes fixed up by io_done)
static kmsg *io_reply(int id, int32_t ret) { return reply_simple(id, ret); }
static void io_put(kmsg *r, const void *p, uint32_t n) {
    uint32_t pad = (n + 3) & ~3u;
    r->data = realloc(r->data, r->size + pad);
    memset(r->data + r->size, 0, pad);
    memcpy(r->data + r->size, p, n);
    r->size += pad;
    ((mach_msg_header_t *)r->data)->msgh_size = r->size;
}
static void io_put_u32(kmsg *r, uint32_t v) { io_put(r, &v, 4); }
static void io_put_u64(kmsg *r, uint64_t v) { io_put(r, &v, 8); }
static void io_put_cstr(kmsg *r, const char *s, uint32_t cap) {     // offset, count (with the NUL), chars
    uint32_t n = (uint32_t)strlen(s) + 1;
    if (n > cap) n = cap;
    io_put_u32(r, 0); io_put_u32(r, n);
    char *tmp = calloc(1, n); memcpy(tmp, s, n - 1);
    io_put(r, tmp, n); free(tmp);
}
// a reply that carries out-of-line data (io_buf_ptr_t): descriptor, NDR, then its count
static kmsg *io_reply_ool(int id, const void *data, uint32_t len) {
    uint32_t size = 24 + 4 + 16 + 8 + 4;
    kmsg *r = calloc(1, sizeof *r);
    r->size = size; r->data = calloc(1, size);
    mach_msg_header_t *h = (void *)r->data;
    h->msgh_bits = MACH_MSGH_BITS_COMPLEX; h->msgh_size = size; h->msgh_id = id + 100;
    *(uint32_t *)(r->data + 24) = 1;
    r->data[28 + 9] = 1;                                            // MACH_MSG_VIRTUAL_COPY
    r->data[28 + 11] = MACH_MSG_OOL_DESCRIPTOR;
    *(uint32_t *)(r->data + 28 + 12) = len;
    memcpy(r->data + 44, NDR_record, 8);
    *(uint32_t *)(r->data + 52) = len;
    r->ool = calloc(1, sizeof *r->ool); r->oolsz = calloc(1, sizeof *r->oolsz);
    r->ool[0] = malloc(len ? len : 1); memcpy(r->ool[0], data, len);
    r->oolsz[0] = len; r->nool = 1;
    return r;
}
static kmsg *io_reply_xml(int id, const ioval *v) {
    sbuf s = { 0 };
    xml_write(&s, v);
    sb_put(&s, "", 1);                                              // the NUL is counted, as OSSerialize does
    kmsg *r = io_reply_ool(id, s.b, (uint32_t)s.n);
    free(s.b);
    return r;
}
// a reply of one port (and, for the _ool and open routines, a result code after NDR)
static kmsg *io_reply_port_result(int id, port *p, int32_t result) {
    kmsg *r = reply_port(id, (right){ p, p ? PORT_SEND : 0 });
    r->data = realloc(r->data, 52);
    memcpy(r->data + 40, NDR_record, 8);
    *(int32_t *)(r->data + 48) = result;
    r->size = 52;
    ((mach_msg_header_t *)r->data)->msgh_size = 52;
    return r;
}

static ionode *io_obj(port *p) { return p && p->ko == KO_IOOBJECT ? p->io : NULL; }

// matching from an inline string (io_string_t) or out-of-line data
static ionode **io_match_list(const kmsg *m, int ool, int *n) {
    io_found f = { 0 };
    if (ool) {
        if (m->nool >= 1) f = io_lookup((const char *)m->ool[0], m->oolsz[0]);
    } else {
        mcur c = { m->data, 32, m->size, 0 };
        char xml[4096];
        mc_cstr(&c, xml, sizeof xml);
        if (!c.bad) f = io_lookup(xml, strlen(xml));
    }
    *n = f.n;
    return f.list;
}

// ---- user clients ---------------------------------------------------------------------------------
// io_service_open_extended makes a connection (a KO_IOCONNECT port); io_connect_method calls its
// methods by selector, with scalars and a structure in and out (IOKit's externalMethod).
typedef struct ioconn {
    ionode *svc;
    uint32_t type;
    task *owner;                       // the task that opened it (IOSurface maps memory into it)
    port *notify;                      // io_connect_set_notification_port
    uint64_t notify_ref;
} ioconn;
typedef struct {                       // one io_connect_method call
    uint32_t sel;
    const uint64_t *sin; uint32_t nsin;
    const uint8_t *iin; uint32_t niin;
    uint64_t sout[16]; uint32_t nsout, maxsout;
    uint8_t iout[4096]; uint32_t niout, maxiout;
    port *wake;                        // io_connect_async_method: where a later completion goes
} iocall;

// IOHIDSystem's shared memory (IOHIDShared.h, laid out by clang from Apple's headers for x86_64):
// EvOffsets (8 bytes), then EvGlobals (23264 bytes) with the low-level event queue at 224, 240
// elements of 96 bytes (next, sema, NXEvent).
#define EVG_OFF        8
#define EVG_SIZE       23264
#define LLEQ_OFF       224
#define LLEQ_SIZE      240
#define LLEQ_ELEM      96
static HANDLE hid_sec;
static uint8_t *hid_mem;
static int hid_w = 1280, hid_h = 800;          // the one screen's size (points)
static void hid_put32(uint32_t off, int32_t v) { memcpy(hid_mem + EVG_OFF + off, &v, 4); }
static void hid_put16(uint32_t off, int16_t v) { memcpy(hid_mem + EVG_OFF + off, &v, 2); }
static int hid_memory(void) {
    if (hid_mem) return 1;
    hid_sec = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, EVG_OFF + EVG_SIZE, NULL);
    if (hid_sec) hid_mem = MapViewOfFile(hid_sec, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    return hid_mem != NULL;
}
static void hid_set_cursor(int x, int y) {     // cursorLoc (desktop), and both 24.8 fixed-point copies
    hid_put16(20, (int16_t)x); hid_put16(22, (int16_t)y);
    hid_put32(56, x << 8); hid_put32(60, y << 8);
    hid_put32(64, x << 8); hid_put32(68, y << 8);
}
static void hid_init_shmem(void) {             // IOHIDSystem::initShmem
    if (!hid_memory()) return;
    int32_t flags;
    memcpy(&flags, hid_mem + EVG_OFF + 12, 4);                  // eventFlags survive
    memset(hid_mem, 0, EVG_OFF + EVG_SIZE);
    *(int32_t *)hid_mem = EVG_OFF;                              // evGlobalsOffset
    hid_put32(44, 4);                                           // version: kIOHIDCurrentShmemVersion
    hid_put32(48, EVG_SIZE);                                    // structSize
    hid_mem[EVG_OFF + 205] = 1; hid_mem[EVG_OFF + 206] = 1;     // waitCursorEnabled, globalWaitCursorEnabled
    hid_put32(52, 3);                                           // lastFrame: EV_MAXCURSOR
    hid_put32(208, (12 * 62) / 10);                             // waitThreshold: 1.2 s in 16 ms ticks
    hid_put32(4, 13);                                           // eNum: INITEVENTNUM
    hid_put32(12, flags);
    hid_put16(28, 0); hid_put16(30, (int16_t)hid_w); hid_put16(32, 0); hid_put16(34, (int16_t)hid_h);   // workBounds
    hid_set_cursor(hid_w / 2, hid_h / 2);
    for (int i = 0; i < LLEQ_SIZE; i++) hid_put32(LLEQ_OFF + i * LLEQ_ELEM, i + 1 < LLEQ_SIZE ? i + 1 : 0);   // next
    hid_put32(220, 0); hid_put32(212, 1); hid_put32(216, 1);    // LLELast, LLEHead, LLETail
}

// IOHIDUserClient (connect type 0, kIOHIDServerConnectType): WindowServer's event channel
static int32_t hid_server_method(ioconn *cn, iocall *c) {
    (void)cn;
    switch (c->sel) {
    case 0: hid_init_shmem(); return 0;                         // createShmem
    case 1: case 2: case 11: return 0;                          // setEventsEnable, setCursorEnable, setContinuousCursorEnable
    case 3: return 0;                                           // extPostEvent: posted events are not delivered yet
    case 4:                                                     // extSetMouseLocation: IOFixedPoint32 (24.8)
        if (c->niin >= 8 && hid_mem) { int32_t p[2]; memcpy(p, c->iin, 8); hid_set_cursor(p[0] >> 8, p[1] >> 8); }
        return 0;
    case 5: c->sout[0] = 0; c->nsout = 1; return 0;             // extGetButtonEventNum
    case 6:                                                     // extSetBounds: IOGBounds
        if (c->niin >= 8 && hid_mem) memcpy(hid_mem + EVG_OFF + 28, c->iin, 8);
        return 0;
    case 7: c->sout[0] = 1; c->nsout = 1; return 0;             // extRegisterVirtualDisplay: a token
    case 8: case 9: case 12: return 0;                          // unregister / bounds of virtual displays, on-screen bounds
    case 10: c->sout[0] = 0; c->nsout = 1; return 0;            // extGetUserHidActivityState: active
    }
    VLOG("iokit: IOHIDUserClient selector %u not supported yet\n", c->sel);
    return kIOReturnUnsupported;
}
// IOHIDParamUserClient (connect type 1): parameters; accepted and kept nowhere yet
static int32_t hid_param_method(ioconn *cn, iocall *c) {
    (void)cn;
    VLOG("iokit: IOHIDParamUserClient selector %u (%u scalars, %u bytes): accepted\n", c->sel, c->nsin, c->niin);
    return 0;
}

#include "iofb.c"
#include "iosurface.c"

// AppleMobileFileIntegrityUserClient: selector 3 trusts a code directory hash (the struct input), so the kernel
// lets that code run: CVMServer's way for the kernels OpenCL compiles. xnuwin enforces no code signing; accepted.
static int32_t amfi_method(ioconn *cn, iocall *c) {
    (void)cn;
    if (c->sel == 3) { VLOG("iokit: AMFI trusts a cdhash (%u bytes)\n", c->niin); return 0; }
    VLOG("iokit: AppleMobileFileIntegrityUserClient selector %u not supported yet\n", c->sel);
    return kIOReturnUnsupported;
}

// XnuwinHIDUserClient: XnuwinHID.plugin maps its memory (type 0, the input ring) and sets a notification port,
// which gets a header-only message (id 0) when the display has put new input in the ring. Selector 0 does what
// the display does after writing the ring (sets its event): out/hidsys's injected input arrives that way.
static HANDLE fb_input_event(void);
static int32_t xh_method(ioconn *cn, iocall *c) {
    (void)cn;
    if (c->sel == 0) { SetEvent(fb_input_event()); return 0; }
    VLOG("iokit: XnuwinHIDUserClient selector %u not supported\n", c->sel);
    return kIOReturnUnsupported;
}
#define XH_MAX 8
static ioconn *xh_conns[XH_MAX];
static int xh_nconns;
// a threadpool wait on the display's input event: one message to each plugin that has none pending (it reads the
// whole ring on each, so one is enough)
static void CALLBACK xh_input(void *ctx, BOOLEAN timed_out) {
    (void)ctx; (void)timed_out;
    AcquireSRWLockExclusive(&L);
    for (int i = 0; i < xh_nconns; i++) {
        port *p = xh_conns[i]->notify;
        if (!p || p->dead || p->head) continue;
        kmsg *m = calloc(1, sizeof *m);
        m->size = 24; m->data = calloc(1, 24);
        mach_msg_header_t *h = (void *)m->data;
        h->msgh_size = 24;
        m->local_type = PORT_SEND;
        enqueue(p, m);
    }
    ReleaseSRWLockExclusive(&L);
}
static void xh_notification_port(ioconn *cn) {   // lock held
    static HANDLE wait;
    int i = 0;
    while (i < xh_nconns && xh_conns[i] != cn) i++;
    if (i == xh_nconns) {
        if (xh_nconns == XH_MAX) { LOG("iokit: more than %d XnuwinHID connections; this one gets no input\n", XH_MAX); return; }
        xh_conns[xh_nconns++] = cn;
    }
    if (!wait && !RegisterWaitForSingleObject(&wait, fb_input_event(), xh_input, NULL, INFINITE, WT_EXECUTEDEFAULT))
        LOG("iokit: cannot wait for the display's input (%lu)\n", GetLastError());
    VLOG("iokit: XnuwinHID notification port set\n");
}

// RootDomainUserClient: power management's calls (assertions, sleep settings, ...). This machine never sleeps and
// has nothing to report: each selector succeeds with zeros out, and is logged with -vv.
static int32_t pm_method(ioconn *cn, iocall *c) {
    (void)cn;
    VLOG("iokit: RootDomainUserClient selector %u (%u scalars, %u bytes in): ok, zeros\n", c->sel, c->nsin, c->niin);
    c->nsout = c->maxsout;                 // c->sout is zeroed
    return 0;
}

// AppleKeyStoreUserClient: the keybag, as libaks asks it (containermanagerd: is the disk unlocked?). Every selector
// is answered with zeros, which libaks reads as unlocked, no data protection; containermanagerd asks 0, 7, 10, 14,
// 17, 26, 27 and 78.
static int32_t aks_method(ioconn *cn, iocall *c) {
    (void)cn;
    VLOG("iokit: AppleKeyStore selector %u (%u scalars [%llx %llx], %u bytes in; %u scalars, %u bytes out max)\n", c->sel,
        c->nsin, c->nsin ? (unsigned long long)c->sin[0] : 0, c->nsin > 1 ? (unsigned long long)c->sin[1] : 0, c->niin,
        c->maxsout, c->maxiout);
    c->nsout = c->maxsout;
    return 0;
}

static int32_t (*io_methods(ionode *svc, uint32_t type))(ioconn *, iocall *) {
    if (!strcmp(svc->cls, "IOPMrootDomain")) return pm_method;
    if (!strcmp(svc->cls, "AppleKeyStore")) return aks_method;
    if (!strcmp(svc->cls, "IOHIDSystem") && type == 0) return hid_server_method;
    if (!strcmp(svc->cls, "IOHIDSystem") && type == 1) return hid_param_method;
    if (io_conforms(svc->cls, "IOFramebuffer") && type <= 1) return fb_method;
    if (!strcmp(svc->cls, "AppleGPUWrangler")) return gw_method;
    if (!strcmp(svc->cls, "IOSurfaceRoot") && type == 0) return ios_method;
    if (!strcmp(svc->cls, "AppleMobileFileIntegrity")) return amfi_method;
    if (!strcmp(svc->cls, "XnuwinHIDDevice") && type == 0) return xh_method;
    return NULL;
}
static int32_t io_open(task *t, ionode *svc, uint32_t type, port **out) {
    if (!io_methods(svc, type)) return kIOReturnUnsupported;
    ioconn *cn = calloc(1, sizeof *cn);
    cn->svc = svc; cn->type = type; cn->owner = t;
    if (io_conforms(svc->cls, "IOFramebuffer")) {
        int32_t kr = fb_open(cn);
        if (kr) { free(cn); return kr; }
    }
    port *p = port_new(KO_IOCONNECT);
    p->io = cn;
    *out = p;
    return 0;
}
// OP_IOCONNECT_MAP: the memory a connection shares (clientMemoryForType)
static int io_connect_memory(port *p, uint32_t type, HANDLE *sec, uint64_t *size, uint64_t *off) {
    if (!p || p->ko != KO_IOCONNECT) return kIOReturnBadArgument;
    ioconn *cn = p->io;
    *off = 0;
    if (io_conforms(cn->svc->cls, "IOFramebuffer")) return fb_memory(cn, type, sec, size, off);
    if (!strcmp(cn->svc->cls, "XnuwinHIDDevice") && type == 0) {   // the display header and its input ring
        if (!fb_vram()) return kIOReturnNoMemory;
        *sec = fb_sec; *size = XWD_FB_OFFSET;
        VLOG("iokit: XnuwinHID maps the input ring\n");
        return 0;
    }
    if (!strcmp(cn->svc->cls, "IOHIDSystem") && cn->type == 0 && type == 0 && hid_memory()) {   // kIOHIDGlobalMemory
        *sec = hid_sec; *size = EVG_OFF + EVG_SIZE;
        return 0;
    }
    VLOG("iokit: memory type %u of %s (type %u) not supported yet\n", type, cn->svc->cls, cn->type);
    return kIOReturnUnsupported;
}

// iokit_user_client_trap (OP_IOCONNECT_TRAP): a user client's fast path by index
static int32_t io_connect_trap(task *t, port *p, uint32_t index, const uint64_t *args) {
    ioconn *cn = p->io;
    (void)t;
    if (!strcmp(cn->svc->cls, "IOSurfaceRoot")) return ios_trap(cn, index, args);
    VLOG("iokit: trap %u on a connection to %s not supported yet\n", index, cn->svc->cls);
    return kIOReturnUnsupported;
}

static kmsg *io_connect_server(port *kp, kmsg *m, int id) {
    ioconn *cn = kp->io;
    if (id == 2865) {                                                // io_connect_method
        iocall c = { 0 };
        mcur q = { m->data, 32, m->size, 0 };
        c.sel = mc_u32(&q);
        c.sin = (const uint64_t *)mc_array(&q, 8, &c.nsin);
        c.iin = mc_array(&q, 1, &c.niin);
        mc_u64(&q); mc_u64(&q);                                      // ool_input, ool_input_size: none used yet
        c.maxiout = mc_u32(&q); c.maxsout = mc_u32(&q);
        if (q.bad || c.nsin > 16) return io_reply(id, kIOReturnBadArgument);
        int32_t kr = io_methods(cn->svc, cn->type)(cn, &c);
        if (c.niout > c.maxiout) c.niout = c.maxiout;
        if (c.nsout > c.maxsout) c.nsout = c.maxsout;
        kmsg *r = io_reply(id, kr);
        io_put_u32(r, c.niout); io_put(r, c.iout, c.niout);
        io_put_u32(r, c.nsout); io_put(r, c.sout, c.nsout * 8);
        io_put_u64(r, 0);                                            // ool_output_size
        return r;
    }
    if (id == 2866) {                                                // io_connect_async_method
        // complex: the wake port's descriptor, NDR, then reference[] (count, 8 bytes each), and the rest as
        // io_connect_method's. The call itself is the same; the wake port and reference are for a completion the
        // method may send later (none of the methods here sends one yet).
        iocall c = { 0 };
        mcur q = { m->data, 48, m->size, 0 };
        uint32_t nref = mc_u32(&q);
        if (nref > 8) return io_reply(id, kIOReturnBadArgument);
        q.o += nref * 8;
        c.sel = mc_u32(&q);
        c.sin = (const uint64_t *)mc_array(&q, 8, &c.nsin);
        c.iin = mc_array(&q, 1, &c.niin);
        mc_u64(&q); mc_u64(&q);                                      // ool_input, ool_input_size: none used yet
        c.maxiout = mc_u32(&q); c.maxsout = mc_u32(&q);
        if (q.bad || c.nsin > 16) return io_reply(id, kIOReturnBadArgument);
        c.wake = m->nrights ? m->rights[0].p : NULL;
        int32_t kr = io_methods(cn->svc, cn->type)(cn, &c);
        if (c.niout > c.maxiout) c.niout = c.maxiout;
        if (c.nsout > c.maxsout) c.nsout = c.maxsout;
        kmsg *r = io_reply(id, kr);
        io_put_u32(r, c.niout); io_put(r, c.iout, c.niout);
        io_put_u32(r, c.nsout); io_put(r, c.sout, c.nsout * 8);
        io_put_u64(r, 0);                                            // ool_output_size
        return r;
    }
    if (id == 2867) {                                                // io_connect_set_notification_port_64
        // complex: the port's descriptor, NDR, notification_type, reference
        cn->notify = m->nrights ? m->rights[0].p : NULL;
        if (m->size >= 60) memcpy(&cn->notify_ref, m->data + 52, 8);
        if (io_conforms(cn->svc->cls, "IOFramebuffer")) fb_notification_port(cn);
        if (!strcmp(cn->svc->cls, "XnuwinHIDDevice")) xh_notification_port(cn);
        return io_reply(id, 0);
    }
    if (id == 2817) return reply_port(id, (right){ io_port(cn->svc), PORT_SEND });   // io_connect_get_service
    if (id == 2871) { kmsg *r = io_reply(id, 0); io_put_u64(r, cn->svc->id); return r; }   // get_registry_entry_id: the service's
    if (id == 2816 && io_conforms(cn->svc->cls, "IOFramebuffer")) fb_close(cn);
    if (id == 2816 || id == 2820) return io_reply(id, 0);           // io_service_close, io_connect_add_client
    if (id == 2821) { kmsg *r = io_reply(id, 0); io_put_u32(r, 0); return r; }   // io_connect_set_properties
    VLOG("iokit: routine %d on a connection to %s not supported yet\n", id, cn->svc->cls);
    return io_reply(id, MIG_BAD_ID);
}

static kmsg *iokit_server(task *t, port *kp, kmsg *m) {
    io_sync_disks();
    int id = m->data ? ((const mach_msg_header_t *)m->data)->msgh_id : 0;
    mcur c = { m->data, 32, m->size, 0 };                           // after header and NDR (simple requests)
    ionode *n = io_obj(kp);
    char name[512];
    (void)t;
    switch (id) {
    case 2877:                                                       // io_server_version: old enough for XML
        { kmsg *r = io_reply(id, 0); io_put_u64(r, 0); return r; }
    case 2873: case 2874: case 2804: case 2857: {                    // get_matching_service(s)[_ool]
        int count = 0, ool = id == 2874 || id == 2857, many = id == 2804 || id == 2857;
        ionode **list = io_match_list(m, ool, &count);
        port *p = many ? io_iter_port(list, count) : count ? io_port(list[0]) : NULL;
        if (!many) free(list);
        if (ool) return io_reply_port_result(id, p, p ? kIOReturnSuccess : kIOReturnNotFound);
        if (!many && !p) return io_reply(id, kIOReturnNotFound);
        return reply_port(id, (right){ p, PORT_SEND });
    }
    case 2827:                                                       // io_registry_get_root_entry
        return reply_port(id, (right){ io_port(io_root), PORT_SEND });
    case 2809: {                                                     // io_registry_entry_from_path
        mc_cstr(&c, name, sizeof name);
        ionode *e = io_from_path(name);
        VLOG("iokit: from_path %s: %s\n", name, e ? "found" : "not found");
        return reply_port(id, (right){ e ? io_port(e) : NULL, e ? PORT_SEND : 0 });
    }
    case 2806: case 2833: case 2813: case 2814: {                    // create_iterator, entry_create_iterator, child, parent
        mc_cstr(&c, name, sizeof name);                              // the plane: IOService only
        uint32_t options = (id == 2806 || id == 2833) ? mc_u32(&c) : 0;
        ionode *from = id == 2806 ? io_root : n;
        if (!from) return io_reply(id, kIOReturnBadArgument);
        ionode **list = NULL; int cnt = 0, cap = 0;
        if (id == 2814) { if (from->parent) { list = malloc(sizeof *list); list[cnt++] = from->parent; } }
        else if (id == 2813 || !(options & 1)) {                     // children (kIORegistryIterateRecursively: all below)
            for (ionode *k = from->kids; k; k = k->next) { if (cnt == cap) { cap = cap ? cap * 2 : 8; list = realloc(list, cap * sizeof *list); } list[cnt++] = k; }
        } else {
            io_found f = { 0 };
            ioval *all = iv_new(IV_DICT);
            f.m = all;
            io_walk(from->kids, io_collect, &f);
            iv_free(all);
            list = f.list; cnt = f.n;
        }
        return reply_port(id, (right){ io_iter_port(list, cnt), PORT_SEND });
    }
    case 2868: {                                                     // io_service_add_notification_64
        // complex: the wake port's descriptor, NDR, type (c_string), matching (c_string), reference[]
        mcur cc = { m->data, 24 + 4 + 12 * (m->data && m->size >= 28 ? *(const uint32_t *)(m->data + 24) : 0) + 8, m->size, 0 };
        char type[128], xml[4096];
        mc_cstr(&cc, type, sizeof type);
        mc_cstr(&cc, xml, sizeof xml);
        if (cc.bad) return io_reply(id, kIOReturnBadArgument);
        io_found f = { 0 };
        if (!strcmp(type, "IOServicePublish") || !strcmp(type, "IOServiceFirstPublish") || !strcmp(type, "IOServiceMatched") ||
            !strcmp(type, "IOServiceFirstMatch")) f = io_lookup(xml, strlen(xml));
        VLOG("iokit: notification %s %s: %d now\n", type, xml, f.n);
        return reply_port(id, (right){ io_iter_port(f.list, f.n), PORT_SEND });
    }
    case 2802: {                                                     // io_iterator_next
        if (!kp || kp->ko != KO_IOITER) return io_reply(id, kIOReturnBadArgument);
        ioiter *it = kp->io;
        ionode *e = it->pos < it->n ? it->list[it->pos++] : NULL;
        if (!e) return io_reply(id, kIOReturnNoDevice);              // IOIteratorNext: 0
        return reply_port(id, (right){ io_port(e), PORT_SEND });
    }
    case 2803:                                                       // io_iterator_reset
        if (kp && kp->ko == KO_IOITER) ((ioiter *)kp->io)->pos = 0;
        return io_reply(id, 0);
    case 2834:                                                       // io_iterator_is_valid
        { kmsg *r = io_reply(id, 0); io_put_u32(r, 1); return r; }
    }
    if (kp && kp->ko == KO_IOCONNECT) return io_connect_server(kp, m, id);
    if (!n) {                                                        // the rest need a registry entry
        if (id == 2860 || id == 2861) {                              // get_superclass / get_bundle_identifier (main port)
            mc_cstr(&c, name, sizeof name);
            const char *s = id == 2860 ? io_super(name) : io_bundle(name);
            if (!s) return io_reply(id, kIOReturnNotFound);
            kmsg *r = io_reply(id, 0); io_put_cstr(r, s, 128); return r;
        }
        if (id == 2816) return io_reply(id, 0);                      // io_service_close
        VLOG("iokit: routine %d on a %s port not supported yet\n", id, ko_name[kp ? kp->ko : 0]);
        return io_reply(id, MIG_BAD_ID);
    }
    switch (id) {
    case 2800: { kmsg *r = io_reply(id, 0); io_put_cstr(r, n->cls, 128); return r; }   // io_object_get_class
    case 2801: {                                                     // io_object_conforms_to
        mc_cstr(&c, name, sizeof name);
        VLOG("iokit: %s (%s) conforms to %s? %d\n", n->name, n->cls, name, io_conforms(n->cls, name));
        kmsg *r = io_reply(id, 0); io_put_u32(r, io_conforms(n->cls, name)); return r;
    }
    case 2810: case 2843: {                                          // get_name, get_name_in_plane
        kmsg *r = io_reply(id, 0); io_put_cstr(r, n->name, 128); return r;
    }
    case 2854: {                                                     // get_location_in_plane
        if (!n->loc[0]) return io_reply(id, kIOReturnNotFound);
        kmsg *r = io_reply(id, 0); io_put_cstr(r, n->loc, 128); return r;
    }
    case 2826: {                                                     // get_path
        char p[512]; io_path(n, p, sizeof p);
        kmsg *r = io_reply(id, 0); io_put_cstr(r, p, 512); return r;
    }
    case 2829: { kmsg *r = io_reply(id, 0); io_put_u32(r, 1); return r; }   // in_plane (IOService: everything)
    case 2871: { kmsg *r = io_reply(id, 0); io_put_u64(r, n->id); return r; }   // get_registry_entry_id
    case 2831: { kmsg *r = io_reply(id, 0); io_put_u32(r, 0); return r; }      // get_busy_state: not busy
    case 2832: return io_reply(id, 0);                                         // wait_quiet
    case 2856: {                                                     // get_state: registered, matched, first published
        kmsg *r = io_reply(id, 0); io_put_u64(r, 0x7); io_put_u32(r, 0); io_put_u64(r, 0); return r;
    }
    case 2811:                                                       // get_properties
        return io_reply_xml(id, n->props);
    case 2805: case 2855: {                                          // get_property, get_property_recursively
        if (id == 2855) mc_cstr(&c, name, sizeof name);              // the plane
        mc_cstr(&c, name, sizeof name);
        uint32_t options = id == 2855 ? mc_u32(&c) : 0;
        VLOG("iokit: %s (%s): property %s\n", n->name, n->cls, name);
        for (ionode *e = n; e; e = (options & 2) ? e->parent : NULL) {   // kIORegistryIterateParents
            ioval *v = iv_get(e->props, name);
            if (v) return io_reply_xml(id, v);
            if (!(options & 1)) break;                                   // kIORegistryIterateRecursively
        }
        return io_reply(id, kIOReturnNotFound);
    }
    case 2869: {                                                     // io_service_add_interest_notification_64
        // complex: the wake port's descriptor, NDR, type (c_string), reference[]; sent by io_tell
        mcur ic = { m->data, 24 + 4 + 12 * (m->data && m->size >= 28 ? *(const uint32_t *)(m->data + 24) : 0) + 8, m->size, 0 };
        uint32_t nr = 0;
        mc_cstr(&ic, name, sizeof name);
        const uint8_t *ref = mc_array(&ic, 8, &nr);
        if (!ic.bad && m->nrights && m->rights[0].p && !strcmp(name, "IOGeneralInterest")) {
            io_interest *w = calloc(1, sizeof *w);
            w->n = n; w->p = m->rights[0].p; w->next = io_interests; io_interests = w;
            memcpy(w->ref, ref, (nr < 8 ? nr : 8) * 8);
        }
        return reply_port(id, (right){ io_iter_port(NULL, 0), PORT_SEND });
    }
    case 2862: {                                                     // io_service_open_extended
        // complex: owningTask's and properties' descriptors, then NDR, connect_type, ndr, propertiesCnt
        uint32_t nd = m->size >= 28 ? *(const uint32_t *)(m->data + 24) : 0;
        mcur oc = { m->data, 28 + 12 + 16 * (nd > 1 ? nd - 1 : 0) + 8, m->size, 0 };
        uint32_t type = mc_u32(&oc);
        port *conn = NULL;
        int32_t kr = io_open(t, n, type, &conn);
        VLOG("iokit: open of %s (%s), type %u: %s\n", n->name, n->cls, type, kr ? "not supported yet" : "connected");
        return io_reply_port_result(id, conn, kr);
    }
    }
    if (n == fb_node) LOG("iokit: routine %d on %s (%s) not supported yet\n", id, n->name, n->cls);
    VLOG("iokit: routine %d on %s (%s) not supported yet\n", id, n->name, n->cls);
    return io_reply(id, MIG_BAD_ID);
}
