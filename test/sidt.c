// What sidt costs here: libmalloc runs it for the CPU number on every allocation
// (XNU puts the CPU number in the IDT limit). With UMIP the CPU faults on it in
// user mode and Windows emulates it.
int printf(const char *, ...);
unsigned long long mach_absolute_time(void);
void *malloc(unsigned long);
void free(void *);

int main(void) {
    struct __attribute__((packed)) { unsigned short limit; unsigned long long base; } idt;
    unsigned long long t0 = mach_absolute_time();
    for (int i = 0; i < 100000; i++) __asm__ volatile("sidt %0" : "=m"(idt));
    unsigned long long t1 = mach_absolute_time();
    for (int i = 0; i < 100000; i++) { void *p = malloc(32); __asm__ volatile("" :: "r"(p)); free(p); }
    unsigned long long t2 = mach_absolute_time();
    printf("sidt: %llu ns each (limit 0x%x); malloc+free: %llu ns each\n", (t1 - t0) / 100000, idt.limit, (t2 - t1) / 100000);
    return 0;
}
