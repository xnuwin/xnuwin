// A program that crashes may be started again as often as one likes: 7 crashes, all by a signal, none refused.   crashfree
extern int printf(const char *, ...), fork(void), waitpid(int, int *, int), strcmp(const char *, const char *), *__error(void); extern int execv(const char *, char *const *); extern void _exit(int);
int main(int c, char **v) {
    if (c > 1 && !strcmp(v[1], "crash")) { *(volatile int *)8 = 1; return 0; }
    int ok = 0;
    for (int i = 0; i < 7; i++) {
        int p = fork(), st = 0; char *a[] = { v[0], "crash", 0 };
        if (!p) { execv(v[0], a); _exit(100 + (*__error() == 86)); }
        waitpid(p, &st, 0); ok += (st & 0x7f) == 11; if ((st & 0x7f) != 11) printf("start %d: status %x\n", i + 1, st);
    }
    printf("%s: %d of 7 crashes ran\n", ok == 7 ? "PASS" : "FAIL", ok); return ok != 7;
}
