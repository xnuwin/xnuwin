// Threads that end while another thread waits for them, which frees their pthread at once: a thread's last call must not touch it.    joinmany [PAIRS [TIMES]]
extern int printf(const char *, ...), atoi(const char *), pthread_create(void **, void *, void *(*)(void *), void *), pthread_join(void *, void **);
static int times; static long done[64], bad[64];
static void *one(void *a) { return (char *)a + 1; }
static void *pair(void *a) { long k = (long)a; for (int i = 0; i < times; i++) { void *t, *r = 0; if (pthread_create(&t, 0, one, (void *)(long)i)) { bad[k]++; continue; } pthread_join(t, &r); if (r != (char *)(long)i + 1) bad[k]++; done[k]++; } return 0; }
int main(int c, char **v) {
    int n = c > 1 ? atoi(v[1]) : 32; long all = 0, wrong = 0; void *t[64]; if (n > 64) n = 64; times = c > 2 ? atoi(v[2]) : 1000;
    for (long i = 0; i < n; i++) pthread_create(&t[i], 0, pair, (void *)i);
    for (int i = 0; i < n; i++) { pthread_join(t[i], 0); all += done[i]; wrong += bad[i]; }
    printf("%ld threads made and joined, %ld wrong\n", all, wrong); return wrong != 0;
}
