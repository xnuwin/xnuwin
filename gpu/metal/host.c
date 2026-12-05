// Loading the bridge (host.h): Contents/Frameworks/libxnuwin_m2v.dylib of this bundle, by dlopen; its Vulkan loader
// is Contents/Frameworks/libvulkan.1.dylib (vkfwd.c), which the bridge opens itself.
#include "host.h"
typedef unsigned long size_t;
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
char *dlerror(void);
int snprintf(char *, size_t, const char *, ...);
char *strstr(const char *, const char *);
typedef struct { const char *dli_fname; void *dli_fbase; const char *dli_sname; void *dli_saddr; } Dl_info;
int dladdr(const void *, Dl_info *);
void say(const char *fmt, const char *a, const char *b);

xw_table xw;
static char loader[1024];
const char *bridge_loader(void) { return loader; }

int bridge_open(void) {
    if (xw.xw_device_open) return 0;
    Dl_info di;
    if (!dladdr((const void *)bridge_open, &di) || !di.dli_fname) return -1;
    const char *m = strstr(di.dli_fname, "/Contents/MacOS/");
    if (!m) return -1;
    char path[1024];
    snprintf(path, sizeof path, "%.*s/Contents/Frameworks/libxnuwin_m2v.dylib", (int)(m - di.dli_fname), di.dli_fname);
    snprintf(loader, sizeof loader, "%.*s/Contents/Frameworks/libvulkan.1.dylib", (int)(m - di.dli_fname), di.dli_fname);
    void *lib = dlopen(path, 1);
    if (!lib) { say("XnuwinMetal: %s%s\n", dlerror(), ""); return -1; }
#define X(f) if (!(xw.f = dlsym(lib, #f))) { say("XnuwinMetal: no %s in the bridge%s\n", #f, ""); return -1; }
    XW_FUNCS(X)
#undef X
    return 0;
}

const char *bridge_error(void) { return xw.xw_last_error ? (const char *)XW(xw_last_error, 0) : "no bridge"; }
