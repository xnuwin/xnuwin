// An Objective-C exception that nobody catches, thrown on a worker thread, a thread of our own, or the main one: must
// end with "terminating due to uncaught exception" and SIGABRT (134), not with a crash while the stack is searched.
//   uncaught queue|thread|main|caught
typedef unsigned long long u64; typedef const void *CF;
int printf(const char *, ...); void *dlopen(const char *, int); void *dlsym(void *, const char *); int strcmp(const char *, const char *);
void *dispatch_get_global_queue(long, unsigned long); void dispatch_async_f(void *, void *, void (*)(void *)); unsigned sleep(unsigned);
int pthread_create(void **, const void *, void *(*)(void *), void *); int fflush(void *);
static void *h;
static void *cls(const char *n) { return ((void *(*)(const char *))dlsym(h, "objc_getClass"))(n); }
static void *sel(const char *n) { return ((void *(*)(const char *))dlsym(h, "sel_registerName"))(n); }
static void throwit(void *u) {
    void *(*send)(void *, void *, ...) = dlsym(h, "objc_msgSend");
    void *(*str)(void *, void *, const char *) = (void *)send, *(*ex)(void *, void *, void *, void *, void *) = (void *)send;
    void *s = str(cls("NSString"), sel("stringWithUTF8String:"), "test");
    ((void (*)(void *))dlsym(h, "objc_exception_throw"))(ex(cls("NSException"), sel("exceptionWithName:reason:userInfo:"), s, s, 0));
}
static void *thr(void *u) { throwit(u); return 0; }
int main(int argc, char **argv) {
    const char *how = argc > 1 ? argv[1] : "queue"; void *t;
    h = dlopen("/System/Library/Frameworks/Foundation.framework/Foundation", 1);
    printf("%s\n", how); fflush(0);
    if (!strcmp(how, "queue")) dispatch_async_f(dispatch_get_global_queue(0, 0), 0, throwit);
    else if (!strcmp(how, "thread")) pthread_create(&t, 0, thr, 0);
    else throwit(0);
    sleep(5); printf("still here\n"); return 1;
}
