// Memory made shareable while other threads take memory: it must never be lost.    shareswap [TIMES]
extern int printf(const char *, ...), atoi(const char *), pthread_create(void **, void *, void *(*)(void *), void *), pthread_join(void *, void **); extern unsigned mach_task_self_;
extern int mach_vm_map(unsigned, unsigned long *, unsigned long, unsigned long, int, unsigned, unsigned long, int, int, int, unsigned), mach_vm_deallocate(unsigned, unsigned long, unsigned long);
extern int mach_make_memory_entry_64(unsigned, unsigned long *, unsigned long, int, unsigned *, unsigned), mach_port_deallocate(unsigned, unsigned), mach_vm_allocate(unsigned, unsigned long *, unsigned long, int);
static volatile int stop; static long took[8];
static void *taker(void *a) { long i = (long)a; while (!stop) { unsigned long p = 0; if (mach_vm_map(mach_task_self_, &p, 0x83000, i & 1 ? 0xfffff : 0xfff, 1, 0, 0, 0, 3, 7, 1)) continue; *(volatile int *)p = 1; took[i]++; mach_vm_deallocate(mach_task_self_, p, 0x83000); } return 0; }
static void *none(void *a) { return a; }
static void *starter(void *a) { while (!stop) { void *t; if (!pthread_create(&t, 0, none, 0)) pthread_join(t, 0); took[7]++; } return a; }
int main(int c, char **v) {
    int n = c > 1 ? atoi(v[1]) : 4000, bad = 0, lost = 0; void *t[7]; for (long i = 0; i < 6; i++) pthread_create(&t[i], 0, taker, (void *)i); pthread_create(&t[6], 0, starter, 0);
    for (int k = 0; k < n; k++) { unsigned long p = 0, s = 0xc000; unsigned e = 0; if (mach_vm_allocate(mach_task_self_, &p, s, 1)) { bad++; continue; } int *w = (int *)p; for (int i = 0; i < 0x3000; i += 512) w[i] = k + i;
        int r = mach_make_memory_entry_64(mach_task_self_, &s, p, 0x400003, &e, 0); if (r) { lost++; continue; }          // not touched again: it would crash
        for (int i = 0; i < 0x3000; i += 512) if (w[i] != k + i) { bad++; break; } mach_port_deallocate(mach_task_self_, e); mach_vm_deallocate(mach_task_self_, p, 0xc000); }
    stop = 1; for (int i = 0; i < 7; i++) pthread_join(t[i], 0); printf("%d times: %d lost, %d wrong (others took %ld, %ld aligned, %ld threads)\n", n, lost, bad, took[0], took[1], took[7]); return lost + bad != 0;
}
