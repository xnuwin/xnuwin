// macOS x86_64 test program: MACH_NOTIFY_NO_SENDERS. nosenders
//   A port's receiver asks to hear when the last send right to it is gone (XPC, libdispatch and WindowServer's
//   transaction fences rely on it). Checks that it comes then, and not while a send right is still in a name table
//   or in a message in flight.
typedef unsigned int u32;
typedef unsigned long size_t;
typedef u32 mach_port_t;
typedef int kern_return_t;
int printf(const char *, ...);
extern mach_port_t mach_task_self_;
kern_return_t mach_port_allocate(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, int);
kern_return_t mach_port_deallocate(mach_port_t, mach_port_t);
kern_return_t mach_port_request_notification(mach_port_t, mach_port_t, int, u32, mach_port_t, int, mach_port_t *);
kern_return_t mach_msg(void *, int, u32, u32, mach_port_t, u32, mach_port_t);
#define RIGHT_RECEIVE 1
#define MAKE_SEND 20
#define COPY_SEND 19
#define MAKE_SEND_ONCE 21
#define MOVE_SEND 17
#define SEND_MSG 1
#define RCV_MSG 2
#define RCV_TIMEOUT 0x100
#define COMPLEX 0x80000000u
#define NO_SENDERS 70
typedef struct { u32 bits, size; mach_port_t remote, local, voucher; int id; } hdr;
typedef struct { hdr h; u32 count; mach_port_t name; u32 pad1; unsigned short pad2; unsigned char disp, type; } carry;
typedef struct { hdr h; unsigned char rest[256]; } rcvbuf;
static int failures;
static void check(const char *what, int ok) { printf("  %s  %s\n", ok ? "ok  " : "FAIL", what); failures += !ok; }
static mach_port_t task;
static mach_port_t port(void) { mach_port_t p = 0; mach_port_allocate(task, RIGHT_RECEIVE, &p); return p; }
// a message on p within ms (its id, or -1)
static int next_id(mach_port_t p, u32 ms, rcvbuf *b) {
    rcvbuf tmp; if (!b) b = &tmp;
    return mach_msg(b, RCV_MSG | RCV_TIMEOUT, 0, sizeof *b, p, ms, 0) == 0 ? b->h.id : -1;
}
static void arm(mach_port_t p, mach_port_t notify) {
    mach_port_t prev = 0;
    mach_port_request_notification(task, p, NO_SENDERS, 0, notify, MAKE_SEND_ONCE, &prev);
    if (prev) mach_port_deallocate(task, prev);
}
int main(void) {
    task = mach_task_self_;
    mach_port_t p = port(), n = port(), q = port();
    check("a port with a send right", mach_port_insert_right(task, p, p, MAKE_SEND) == 0);
    arm(p, n);
    check("  no notification while the send right is there", next_id(n, 200, 0) == -1);
    mach_port_deallocate(task, p);                         // the send right (the receive right stays)
    check("  MACH_NOTIFY_NO_SENDERS once it is gone", next_id(n, 2000, 0) == NO_SENDERS);

    // a send right in flight: carried by a message to q
    mach_port_insert_right(task, p, p, MAKE_SEND);
    mach_port_insert_right(task, q, q, MAKE_SEND);
    arm(p, n);
    carry c = { { COMPLEX | COPY_SEND, sizeof c, q, 0, 0, 1 }, 1, p, 0, 0, COPY_SEND, 0 };
    check("a message carrying a copy of it", mach_msg(&c, SEND_MSG, sizeof c, 0, 0, 0, 0) == 0);
    mach_port_deallocate(task, p);
    check("  no notification while the copy is in flight", next_id(n, 200, 0) == -1);
    rcvbuf b;
    int got = next_id(q, 1000, &b);
    mach_port_t copy = ((carry *)&b)->name;
    check("  received it", got == 1 && copy != 0);
    check("  no notification while the receiver holds it", next_id(n, 200, 0) == -1);
    mach_port_deallocate(task, copy);
    check("  MACH_NOTIFY_NO_SENDERS once the receiver drops it", next_id(n, 2000, 0) == NO_SENDERS);

    // a message sent to the port itself: its destination right is in flight until received
    mach_port_insert_right(task, p, p, MAKE_SEND);
    arm(p, n);
    hdr m = { COPY_SEND, sizeof m, p, 0, 0, 2 };
    mach_msg(&m, SEND_MSG, sizeof m, 0, 0, 0, 0);
    mach_port_deallocate(task, p);
    check("a message to the port: no notification before it is received", next_id(n, 200, 0) == -1);
    check("  received", next_id(p, 1000, 0) == 2);
    check("  MACH_NOTIFY_NO_SENDERS after", next_id(n, 2000, 0) == NO_SENDERS);
    printf(failures ? "%d failed\n" : "all checks passed\n", failures);
    return failures != 0;
}
