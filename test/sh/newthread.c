// thread_info about a thread made this moment (as Apple's H.264 decoder asks it, and gives up without an answer):  newthread
extern int printf(const char *, ...), pthread_create(void **, void *, void *(*)(void *), void *), pthread_join(void *, void *), usleep(unsigned), thread_info(unsigned, int, int *, unsigned *), thread_policy_set(unsigned, int, int *, unsigned);
extern unsigned pthread_mach_thread_np(void *);
static volatile int stop;
static void *waits(void *a) { (void)a; while (!stop) usleep(5000); return 0; }
int main(void) {
    int bad = 0, first = 0, info[16]; void *t[60];
    for (int i = 0; i < 60; i++) {
        pthread_create(&t[i], 0, waits, 0); unsigned n = 10, m = pthread_mach_thread_np(t[i]); int e = thread_info(m, 3, info, &n);
        if (!e && info[5] == 1) { n = 5; e = thread_info(m, 10, info, &n); }
        int z = 0; if (!e) e = thread_policy_set(m, 3, &z, 1);
        if (e) bad++, first = first ? first : e;
    }
    stop = 1; for (int i = 0; i < 60; i++) pthread_join(t[i], 0);
    printf("%s 60 new threads asked about, %d without an answer (error %d)\n", bad ? "FAIL" : "ok  ", bad, first); return bad != 0;
}
