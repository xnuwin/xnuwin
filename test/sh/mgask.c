// What MobileGestalt says about this Mac.   mgask [KEY...]
typedef const void *ref;
extern int printf(const char *, ...); extern void *dlopen(const char *, int), *dlsym(void *, const char *);
extern ref CFStringCreateWithCString(ref, const char *, unsigned), CFCopyDescription(ref); extern unsigned char CFStringGetCString(ref, char *, long, unsigned);
int main(int c, char **v) {
    static char *d[] = { "", "ProductType", "HWModelStr", "ProductVersion", "BuildVersion", "DeviceClass", "DeviceName", "UserAssignedDeviceName", "MarketingNameString", "ProductName", "CPUArchitecture", "UniqueDeviceID", "SerialNumber", "RegionCode" };
    if (c < 2) { v = d; c = sizeof d / sizeof *d; }
    void *h = dlopen("/usr/lib/libMobileGestalt.dylib", 2); ref (*q)(ref, ref, int *) = dlsym(h, "MGCopyAnswerWithError"); ref (*s)(ref) = dlsym(h, "MGGetStringAnswer");
    for (int i = 1; i < c; i++) {
        ref k = CFStringCreateWithCString(0, v[i], 0x8000100); int e = 0; ref a = q ? q(k, 0, &e) : 0, b = s ? s(k) : 0; char t[300] = "(nothing)";
        if (a) { ref x = CFCopyDescription(a); CFStringGetCString(x, t, sizeof t, 0x8000100); }
        printf("%-24s error %d, text %s: %s\n", v[i], e, b ? "yes" : "no", t);
    }
    return 0;
}
