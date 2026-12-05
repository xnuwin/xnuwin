// launchd-lite from a client's side: bootstrap_look_up (libxpc's XPC pipe to launchd) of the
// services named on the command line, with the result of each.
//   xnuwin.exe .\out\xpc com.apple.system.notification_center ...
typedef unsigned int mach_port_t;
typedef int kern_return_t;
int printf(const char *, ...);
void *dlsym(void *, const char *);
extern mach_port_t mach_task_self_;
kern_return_t task_get_special_port(mach_port_t task, int which, mach_port_t *port);

int main(int argc, char **argv) {
    mach_port_t bp = 0;
    task_get_special_port(mach_task_self_, 4, &bp);           // TASK_BOOTSTRAP_PORT
    kern_return_t (*look_up)(mach_port_t, const char *, mach_port_t *) =
        (kern_return_t (*)(mach_port_t, const char *, mach_port_t *))dlsym((void *)-2, "bootstrap_look_up");
    const char *(*strerr)(kern_return_t) = (const char *(*)(kern_return_t))dlsym((void *)-2, "bootstrap_strerror");
    if (!look_up) { printf("no bootstrap_look_up\n"); return 1; }
    int bad = 0;
    // the ports launchd registered for the tasks it starts (mach_ports_lookup: libxpc reads them at startup)
    kern_return_t (*ports_lookup)(mach_port_t, mach_port_t **, unsigned *) =
        (kern_return_t (*)(mach_port_t, mach_port_t **, unsigned *))dlsym((void *)-2, "mach_ports_lookup");
    mach_port_t *ports = 0; unsigned nports = 0;
    kern_return_t pk = ports_lookup ? ports_lookup(mach_task_self_, &ports, &nports) : -1;
    printf("mach_ports_lookup: kr %d, %u ports", pk, nports);
    for (unsigned i = 0; !pk && ports && i < nports; i++) printf(" 0x%x", ports[i]);
    printf("\n");
    bad |= pk != 0;
    if (pk) {                          // what came back: the raw reply to a hand-made request
        kern_return_t (*msg)(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t) =
            (kern_return_t (*)(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t))dlsym((void *)-2, "mach_msg");
        mach_port_t (*reply_port)(void) = (mach_port_t (*)(void))dlsym((void *)-2, "mig_get_reply_port");
        unsigned buf[64] = { 0x1513, 24, mach_task_self_, reply_port(), 0, 3404 };
        kern_return_t mk = msg(buf, 3, 24, sizeof buf, buf[3], 0, 0);   // MACH_SEND_MSG | MACH_RCV_MSG
        printf("raw: kr 0x%x:", mk);
        for (int i = 0; i < 18; i++) printf(" %08x", buf[i]);
        printf("\n");
    }
    for (int i = 1; i < argc; i++) {
        mach_port_t p = 0;
        kern_return_t kr = look_up(bp, argv[i], &p);
        printf("%s: kr %d (%s), port 0x%x\n", argv[i], kr, strerr ? strerr(kr) : "?", p);
        bad |= kr != 0;
    }
    return bad;
}
