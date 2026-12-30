// Signals through kqueue: a plain one and a dispatch source hear of a signal, an ignored one too:  evsignal
extern int printf(const char *, ...), fflush(void *), kill(int, int), getpid(void), kqueue(void), usleep(unsigned); extern void exit(int);
extern void (*signal(int, void (*)(int)))(int);
typedef unsigned long long u64; typedef long long i64;
struct kev { u64 id; short filter; unsigned short flags; unsigned fflags; i64 data; void *udata; };
struct ts { i64 s, ns; };
extern int kevent(int, const struct kev *, int, struct kev *, int, const struct ts *);
extern char _dispatch_source_type_signal; extern void *dispatch_get_global_queue(long, unsigned long);
extern void *dispatch_source_create(void *, u64, u64, void *); extern u64 dispatch_source_get_data(void *);
extern void dispatch_source_set_event_handler_f(void *, void (*)(void *)), dispatch_set_context(void *, void *), dispatch_resume(void *);
static volatile u64 got; static void *src; static volatile int handled; static int bad;
static void on(void *c) { (void)c; got += dispatch_source_get_data(src); }
static void h(int s) { (void)s; handled++; }
static void check(const char *w, i64 a, i64 b) { bad |= a != b; printf("%s %s: %lld, want %lld\n", a == b ? "ok  " : "FAIL", w, a, b); fflush(0); }
int main(void) {
    int q = kqueue(); struct kev e = { 15, -6, 1, 0, 0, 0 }, o = { 0 }; struct ts t = { 1, 0 }, z = { 0, 0 };
    signal(15, (void (*)(int))1);
    kevent(q, &e, 1, 0, 0, &z);
    src = dispatch_source_create(&_dispatch_source_type_signal, 15, 0, dispatch_get_global_queue(0, 0));
    dispatch_source_set_event_handler_f(src, on); dispatch_resume(src); usleep(200000);
    check("nothing before it is sent", kevent(q, 0, 0, &o, 1, &z), 0);
    kill(getpid(), 15);
    check("plain kqueue, ignored signal", kevent(q, 0, 0, &o, 1, &t), 1); check("  how many", o.data, 1); check("  which", (i64)o.id, 15);
    check("told once", kevent(q, 0, 0, &o, 1, &z), 0);
    usleep(300000); check("dispatch source, ignored signal", (i64)got, 1);
    signal(15, h);
    kill(getpid(), 15); usleep(300000);
    check("with a handler: the source", (i64)got, 2); check("  and the handler", handled, 1);
    exit(bad);
}
