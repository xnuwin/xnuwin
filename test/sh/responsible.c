// Who answers for a process: a program launchd started itself; one started by another, that one's.    responsible [PID]
extern int printf(const char *, ...), getpid(void), getppid(void), atoi(const char *); extern void *dlsym(void *, const char *); extern int proc_pidpath(int, void *, unsigned);
extern int task_info(unsigned, int, void *, unsigned *); extern unsigned mach_task_self_; typedef struct { unsigned v[8]; } tok;
int main(int c, char **v) {
    int (*pid)(int) = dlsym((void *)-2, "responsibility_get_pid_responsible_for_pid"), (*pathof)(int, int *, unsigned long *, unsigned long *, char *) = dlsym((void *)-2, "responsibility_get_responsible_for_pid"), (*token)(tok *, unsigned long *, char *, tok) = dlsym((void *)-2, "responsibility_get_responsible_audit_token_for_audit_token"); if (!token) return 9;
    int bad = 0, me = c > 1 ? atoi(v[1]) : getpid(), r = pid(me), who = 0; unsigned long u = 0, n = 1024; char p[1024] = "", q[1024] = "", w[1024] = ""; proc_pidpath(r, w, 1024);
    int e = pathof(me, &who, &u, &n, p); printf("pid %d (parent %d): %d, %s\n", me, getppid(), r, w); bad += r <= 1 || e || who != r; { int i = 0; while (w[i] && w[i] == p[i]) i++; bad += w[i] != p[i]; }
    tok t, o = { { 0 } }; unsigned k = 8; task_info(mach_task_self_, 15, &t, &k); t.v[5] = (unsigned)me; n = 1024; e = token(&o, &n, q, t);
    printf("its token: %d; auid %u, uid %u %u, pid %u, session %u, version %u; %s (%lu)\n", e, o.v[0], o.v[1], o.v[3], o.v[5], o.v[6], o.v[7], q, n); bad += e || o.v[5] != (unsigned)r || o.v[7] != 1;
    e = pid(999999); printf("no such process: %d\n", e); bad += e != -1; printf("%d wrong\n", bad); return bad;
}
