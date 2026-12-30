// proc_pidpath_audittoken: the program file of the process an audit token names (tccd asks so who wants the microphone).
//   pidpath      exit status: how many answers were wrong
typedef unsigned int u32;
int printf(const char *, ...); int getpid(void); int getppid(void); int strcmp(const char *, const char *); int *__error(void);
int proc_pidpath(int, void *, u32); int proc_pidpath_audittoken(u32 *, void *, u32);
static int bad;
static void ok(const char *what, int good) { printf("%s %s\n", good ? "ok  " : "FAIL", what); if (!good) bad++; }
int main(void) {
    static char a[4096], b[4096]; int pids[3] = { getpid(), getppid(), 1 };
    for (int i = 0; i < 3; i++) {
        u32 t[8] = { 501, 501, 20, 501, 20, (u32)pids[i], 100000, 1 };
        int n = proc_pidpath(pids[i], a, sizeof a), m = proc_pidpath_audittoken(t, b, sizeof b);
        printf("     %d: %s\n", pids[i], m > 0 ? b : "(none)");
        ok("the same path as proc_pidpath's", n > 0 && n == m && !strcmp(a, b));
        t[7] = 2; ok("another process of that pid: ESRCH", proc_pidpath_audittoken(t, b, sizeof b) <= 0 && *__error() == 3);
    }
    u32 t[8] = { 501, 501, 20, 501, 20, 999999, 100000, 1 };
    ok("no such process", proc_pidpath_audittoken(t, b, sizeof b) <= 0);
    return bad;
}
