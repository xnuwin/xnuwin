// The main thread ends while others go on (every daemon that calls dispatch_main()): localtime() before, then ordinary
// faults and localtime() on the main thread's way out and on another thread:   mainexit   -> "ok"
extern int printf(const char *, ...), fflush(void *), pthread_create(void **, void *, void *(*)(void *), void *), pthread_join(void *, void *), munmap(void *, unsigned long);
extern int pthread_key_create(unsigned long *, void (*)(void *)), pthread_setspecific(unsigned long, const void *); extern void *pthread_self(void), *mmap(void *, unsigned long, int, int, int, long);
extern void pthread_exit(void *) __attribute__((noreturn)), exit(int) __attribute__((noreturn)); extern long time(long *); extern int *localtime(const long *);
static void *m, *t; static unsigned long key;
static void touch(const char *who) {                       // fresh pages: each first write is a fault the loader answers
    unsigned long n = 4 << 20; volatile char *p = mmap(0, n, 3, 0x1002, -1, 0); for (unsigned long i = 0; i < n; i += 4096) p[i] = 1;
    long now = time(0); int *l = localtime(&now); printf("%s: %d:%02d, %lu pages touched\n", who, l[2], l[1], n / 4096); fflush(0); munmap((void *)p, n);
}
static void last(void *v) { (void)v; touch("main thread, ending"); }   // a key's destructor: runs in the thread's clean-up
static void *other(void *a) { (void)a; pthread_join(m, 0); touch("another thread, after the main one ended"); printf("ok\n"); exit(0); }
int main(void) {
    m = pthread_self(); touch("main thread"); pthread_key_create(&key, last); pthread_setspecific(key, &key);
    pthread_create(&t, 0, other, 0); pthread_exit(0);
}
