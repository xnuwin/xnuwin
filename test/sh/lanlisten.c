// Who may be reached from the network: a program of the user's listens where it asks to; one with the name of Apple's AirPlay and
// Handoff services only inside this PC.   lanlisten      exit status: how many were wrong
// Started with XNUWIN_LAN=1 in Windows' environment (the loader reads it there), both are reachable:   lanlisten lan
typedef unsigned char u8; typedef unsigned u32;
extern int printf(const char *, ...), snprintf(char *, unsigned long, const char *, ...), socket(int, int, int), bind(int, const void *, u32), listen(int, int), getsockname(int, void *, u32 *), system(const char *),
    getpid(void), fflush(void *), strcmp(const char *, const char *);
static int one(int family) {                   // 1: any address, 0: this PC only, -1: no
    u8 a[28] = { family == 30 ? 28 : 16, (u8)family }, z = 0; u32 n = sizeof a; int s = socket(family, 1, 0);
    if (s < 0 || bind(s, a, a[0]) || listen(s, 1) || getsockname(s, a, &n)) return -1;
    if (family == 2) return !a[4];
    for (int i = 8; i < 24; i++) z |= a[i];
    return !z;
}
int main(int c, char **v) {
    if (c > 2) { int want = !strcmp(v[2], "any"); return one(2) != want || one(30) != want; }
    char cmd[900]; int bad = 0, lan = c > 1; const char *t[2][2] = { { "mine", "any" }, { "rapportd", lan ? "any" : "pc" } };
    for (int i = 0; i < 2; i++) {
        snprintf(cmd, sizeof cmd, "d=/tmp/lanlisten.%d; mkdir -p $d && cp '%s' $d/%s && $d/%s as %s; r=$?; rm -rf $d; exit $r", getpid(), v[0], t[i][0], t[i][0], t[i][1]);
        int r = system(cmd); bad += r != 0; printf("%s %s: %s\n", r ? "FAIL" : "ok  ", t[i][0], t[i][1][0] == 'a' ? "any address" : "this PC only"); fflush(0);
    }
    return bad;
}
