// The real uid after seteuid, setuid and setreuid, as the process and the audit token see it. Run as root:   realuid
typedef unsigned int u32;
int printf(const char *, ...); int seteuid(u32); int setuid(u32); int setreuid(u32, u32); u32 getuid(void); u32 geteuid(void);
extern u32 mach_task_self_; int task_info(u32, u32, int *, u32 *);
static int fails;
static void look(const char *what, u32 ruid, u32 euid) {
    int t[8] = { 0 }; u32 n = 8; int r = task_info(mach_task_self_, 15, t, &n);      // TASK_AUDIT_TOKEN: auid, euid, egid, ruid, ...
    int ok = !r && getuid() == ruid && geteuid() == euid && (u32)t[3] == ruid && (u32)t[1] == euid;
    printf("%s %s: real %u (token %d), effective %u (token %d)\n", ok ? "ok  " : "FAIL", what, getuid(), t[3], geteuid(), t[1]); fails += !ok;
}
int main(void) {
    look("root", 0, 0);
    seteuid(88); look("seteuid(88)", 0, 88);
    seteuid(0); look("seteuid(0)", 0, 0);
    seteuid(501); look("seteuid(501)", 0, 501);
    seteuid(0); setreuid(501, 0); look("setreuid(501, 0)", 501, 0);
    setreuid(0, 0); look("setreuid(0, 0)", 0, 0);
    setuid(501); look("setuid(501)", 501, 501);
    printf("FAIL %d\n", fails); return fails;
}
