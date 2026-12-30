// Every kind of dispatch timer fires again and again, at its time:  timers SECONDS
extern int printf(const char *, ...), atoi(const char *);
typedef unsigned long long uint64_t; typedef long long int64_t; typedef unsigned long uintptr_t; typedef void *q_t; typedef uint64_t dt_t;
struct ts { long s, n; };
extern q_t dispatch_queue_create(const char *, void *), dispatch_source_create(const void *, uintptr_t, unsigned long, q_t);
extern const char _dispatch_source_type_timer;
extern void dispatch_source_set_timer(q_t, dt_t, uint64_t, uint64_t), dispatch_source_set_event_handler_f(q_t, void (*)(void *)), dispatch_set_context(q_t, void *), dispatch_resume(q_t);
extern dt_t dispatch_time(dt_t, int64_t), dispatch_walltime(const struct ts *, int64_t);
extern unsigned sleep(unsigned);
#define S 1000000000ull
static struct k { const char *name; unsigned long flags; int wall, coalesce, once; uint64_t leeway; volatile int n; q_t src; } K[] = {
    { "uptime, strict", 1, 0, 0, 0, 0 }, { "uptime, leeway 0.1 s", 0, 0, 0, 0, S / 10 }, { "uptime, set again each time", 0, 0, 0, 1, S / 10 },
    { "wall clock, strict", 1, 1, 0, 0, 0 }, { "wall clock, leeway 0.1 s", 0, 1, 0, 0, S / 10 }, { "wall clock, set again each time", 0, 1, 0, 1, S / 10 },
    { "wall clock, background", 2, 1, 0, 0, S / 10 } };
#define N (int)(sizeof K / sizeof K[0])
static void arm(struct k *k) {
    dt_t t = k->wall ? dispatch_walltime(0, S) : dispatch_time(0, S);
    dispatch_source_set_timer(k->src, t, k->once ? ~0ull : S, k->leeway);
}
static void fired(void *c) { struct k *k = c; k->n++; if (k->once) arm(k); }
int main(int argc, char **argv) {
    int s = argc > 1 ? atoi(argv[1]) : 8, bad = 0;
    q_t q = dispatch_queue_create("timers", 0);
    for (int i = 0; i < N; i++) {
        K[i].src = dispatch_source_create(&_dispatch_source_type_timer, 0, K[i].flags, q);
        dispatch_set_context(K[i].src, &K[i]); dispatch_source_set_event_handler_f(K[i].src, fired);
        arm(&K[i]); dispatch_resume(K[i].src);
    }
    sleep(s);
    for (int i = 0; i < N; i++) { int ok = K[i].n >= s - 2 && K[i].n <= s + 1; bad |= !ok; printf("%s %s: %d times in %d s\n", ok ? "ok  " : "FAIL", K[i].name, K[i].n, s); }
    return bad;
}
