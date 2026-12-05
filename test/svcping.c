// macOS x86_64 test tool: does a launchd service answer? svcping <service> [msg id] [timeout ms]
//   looks the service up through the bootstrap port (launchd starts an on-demand job's process
//   when a message arrives) and sends it a bare request with a reply port. A MIG server answers
//   even a malformed request (its error reply, id + 100), so any reply means the job runs and reads
//   its port. Prints the outcome on stderr; exits 0 on a reply, 1 on a failed lookup, 2 on a timeout.
typedef unsigned int mach_port_t;
typedef int kern_return_t;

typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define printf(...) fprintf(__stderrp, __VA_ARGS__)
void _exit(int) __attribute__((noreturn));
int atoi(const char *);
extern mach_port_t bootstrap_port;
kern_return_t bootstrap_look_up(mach_port_t, const char *, mach_port_t *);
mach_port_t mig_get_reply_port(void);
kern_return_t mach_msg(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t);
unsigned long long mach_absolute_time(void);

typedef struct { unsigned bits, size; mach_port_t remote, local; unsigned voucher; int id; } header;

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: svcping <service> [msg id] [timeout ms]\n"); _exit(1); }
    int id = argc > 2 ? atoi(argv[2]) : 0x5350;          // any id: an unknown one gets MIG_BAD_ID
    unsigned timeout = argc > 3 ? (unsigned)atoi(argv[3]) : 10000;
    mach_port_t svc = 0;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, argv[1], &svc);
    if (kr) { printf("lookup %s: error %d\n", argv[1], kr); _exit(1); }
    struct { header h; char pad[256]; } m;   // only the header is sent
    m.h.bits = 0x1513;                                   // remote COPY_SEND, local MAKE_SEND_ONCE
    m.h.size = sizeof m.h;
    m.h.voucher = 0;
    m.h.remote = svc;
    m.h.local = mig_get_reply_port();
    m.h.id = id;
    unsigned long long t0 = mach_absolute_time();
    // MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TIMEOUT
    kr = mach_msg(&m, 1 | 2 | 0x100, sizeof m.h, sizeof m, m.h.local, timeout, 0);
    unsigned long long ms = (mach_absolute_time() - t0) / 1000000;
    if (kr == 0x10004003) { printf("%s: no reply in %u ms\n", argv[1], timeout); _exit(2); }
    if (kr) { printf("%s: mach_msg error 0x%x after %llu ms\n", argv[1], kr, ms); _exit(2); }
    printf("%s: reply id %d after %llu ms\n", argv[1], m.h.id, ms);
    _exit(0);
}
