// memory made shareable while other threads allocate, and one counts in it: nothing lost, no crash:  shareswap [ROUNDS]
extern int printf(const char *, ...), atoi(const char *); extern unsigned mach_task_self_;
typedef unsigned long long u64; typedef unsigned u32;
extern int mach_vm_allocate(u32, u64 *, u64, int), mach_vm_deallocate(u32, u64, u64), mach_make_memory_entry_64(u32, u64 *, u64, int, u32 *, u32), mach_port_deallocate(u32, u32);
extern int pthread_create(void **, void *, void *(*)(void *), void *), pthread_join(void *, void **);
static volatile int stop;
static void *busy(void *x) {
    u64 a[8] = { 0 }; (void)x;
    while (!stop) { for (int i = 0; i < 8; i++) mach_vm_allocate(mach_task_self_, &a[i], 0x8000, 1); for (int i = 0; i < 8; i++) mach_vm_deallocate(mach_task_self_, a[i], 0x8000); }
    return 0;
}
static u64 *volatile at; static volatile u64 made, seen;
static void *count(void *x) {                 // its own word of the memory, all the time
    u64 *last = 0, n = 0; (void)x;
    while (!stop) {
        u64 *p = at;
        if (!p) { seen = made; last = 0; continue; }
        if (p != last) { last = p; n = 0; }
        if (p[9] != n) { printf("FAIL a write was lost: %llu, not %llu\n", p[9], n); stop = 2; return 0; }
        p[9] = ++n;
    }
    return 0;
}
int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 3000, bad = 0; void *t[5];
    for (int i = 0; i < 5; i++) pthread_create(&t[i], 0, i < 4 ? busy : count, 0);
    for (int r = 0; r < n; r++) {
        u64 p = 0, sz = 0x8000; u32 e = 0;
        if (mach_vm_allocate(mach_task_self_, &p, sz, 1)) { bad++; continue; }
        *(volatile u64 *)p = r + 1; at = (u64 *)p;
        for (volatile int w = 0; w < 2000; w++) ;
        int k = mach_make_memory_entry_64(mach_task_self_, &sz, p, 3, &e, 0);
        if (k || *(volatile u64 *)p != (u64)r + 1) { if (bad++ < 3) printf("round %d: error %d\n", r, k); }
        for (volatile int w = 0; w < 2000; w++) ;
        made = r + 1; at = 0; while (seen != (u64)r + 1 && !stop) ;     // the counting thread has let go of it
        if (stop) { bad++; break; }
        if (e) mach_port_deallocate(mach_task_self_, e);
        mach_vm_deallocate(mach_task_self_, p, sz);
    }
    stop = 1; for (int i = 0; i < 5; i++) pthread_join(t[i], 0);
    printf("%s %d rounds, %d lost\n", bad ? "FAIL" : "ok  ", n, bad); return bad != 0;
}
