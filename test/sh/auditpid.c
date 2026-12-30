// auditon(A_GETPINFO_ADDR): another process's audit session, and whether it has the screen (tccd asks so before it lets an app ask
// for the microphone).      auditpid [PID...]     exit status: how many answers were wrong
typedef unsigned int u32; typedef unsigned long long u64;
struct info { int pid; u32 auid, mask[2], term[6]; int asid; u32 pad; u64 flags; };
struct self { u32 auid, mask[2], term[6]; int asid; u64 flags; };
int printf(const char *, ...); int getpid(void); int getppid(void); int auditon(int, void *, int); int getaudit_addr(void *, int); int atoi(const char *);
int main(int c, char **v) {
    int bad = 0; struct self s = { 0 };
    getaudit_addr(&s, sizeof s);
    printf("     ours: auid %d, session %d, flags %llx\n", (int)s.auid, s.asid, s.flags);
    for (int i = 0; i < (c > 1 ? c - 1 : 2); i++) {
        struct info p = { c > 1 ? atoi(v[i + 1]) : i ? getppid() : getpid() };
        int r = auditon(28, &p, sizeof p), good = !r && (p.flags & 0x10) && (c > 1 || (p.asid == s.asid && p.auid == s.auid));
        printf("%s pid %d: %d, auid %d, session %d, flags %llx\n", good ? "ok  " : "FAIL", p.pid, r, (int)p.auid, p.asid, p.flags); bad += !good;
    }
    struct info n = { 999999 }; int r = auditon(28, &n, sizeof n);
    printf("%s no such process: %d\n", r ? "ok  " : "FAIL", r); bad += !r;
    return bad;
}
