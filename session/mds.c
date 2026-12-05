// macOS x86_64 program: a stand-in for Spotlight's server, mds, that answers every request with "no results".
// Apple's Intel mds can't run here: its code is encrypted (__TEXT is SG_PROTECTED_VERSION_1), and only Apple's
// kernel decrypts it. Without an answer, a client of Spotlight waits for ever: Finder's Cmd+N (an alias it
// resolves makes a query) hangs. tools/setup-session.ps1 puts this program over Apple's mds (as a copy in the root).
//
// What a client does (Metadata.framework, _MDAccessCopyClientPort): it sends {message: "GetClientPort"} over XPC to
// com.apple.metadata.mds and takes the send right "clientPort" from the reply; queries are then MIG requests to that
// port. Here every MIG request gets a MIG error reply, so the client's call fails at once instead of waiting.
// A query of macOS 15's (MDQueryExecute: {message: "openQuery", params, streamConnection}) waits for its results on the
// stream connection, an endpoint the client listens on, not in the reply. The stand-in replies, then sends over the
// stream the one result message that ends a query: {message: "queryResults", status: 0, oidVector} with oidVector one
// 64-bit word, 0x0E010000 (an MDStoreOIDArray command: no oids, opcode 0xe01, tag 0), which the client's
// processUpdatesLocked takes as "gathering done": it posts kMDQueryDidFinishNotification, and a synchronous
// MDQueryExecute returns with no results. Without it lsd waits for ever building its database (its scan of the
// installed apps is a Spotlight query), and Finder, waiting on lsd, shows "Loading...".
// Other XPC messages, on any of mds's services, get an empty reply when they want one.
// Its log: /private/var/log/mds-stub.log (the first 500 requests).
typedef unsigned long size_t;
typedef unsigned int mach_port_t;
typedef int kern_return_t;
typedef void *xpc_object_t;
int snprintf(char *, size_t, const char *, ...);
size_t strlen(const char *);
int strcmp(const char *, const char *);
void *dlsym(void *, const char *);
extern mach_port_t mach_task_self_;
kern_return_t task_get_special_port(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_allocate(mach_port_t, unsigned, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, unsigned);
kern_return_t mach_msg(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t);
int pthread_create(void *, const void *, void *(*)(void *), void *);
int getpid(void);
long write(int, const void *, size_t);

#define F(ret, name, ...) static ret (*name)(__VA_ARGS__)
F(int, open_, const char *, int, ...);
F(xpc_object_t, conn_create, const char *, void *, unsigned long long);
F(void, conn_set_handler, xpc_object_t, void *);
F(void, conn_resume, xpc_object_t);
F(xpc_object_t, get_type, xpc_object_t);
F(xpc_object_t, reply_create, xpc_object_t);
F(xpc_object_t, remote_conn, xpc_object_t);
F(const char *, dict_get_string, xpc_object_t, const char *);
F(void, dict_set_send, xpc_object_t, const char *, mach_port_t);
F(void, conn_send, xpc_object_t, xpc_object_t);
F(void, xrelease, xpc_object_t);
F(xpc_object_t, dict_get_value, xpc_object_t, const char *);
F(xpc_object_t, conn_from_endpoint, xpc_object_t);
F(xpc_object_t, dict_create, void *, void *, size_t);
F(void, dict_set_string, xpc_object_t, const char *, const char *);
F(void, dict_set_int64, xpc_object_t, const char *, long long);
F(void, dict_set_data, xpc_object_t, const char *, const void *, size_t);
F(void, dmain, void);
F(void, msg_destroy, void *);
F(kern_return_t, check_in, mach_port_t, const char *, mach_port_t *);
F(kern_return_t, move_member, mach_port_t, mach_port_t, mach_port_t);
static void *t_conn, *t_dict;
static mach_port_t client_port;
static int logfd = -1, logged;

static void say(const char *s) {
    if (logfd < 0 || logged++ > 500) return;
    write(logfd, s, strlen(s));
}

// A block without captures (BLOCK_IS_GLOBAL), made by hand: this builds without -fblocks and an SDK.
struct block_desc { unsigned long reserved, size; };
struct block { void *isa; int flags, reserved; void (*invoke)(struct block *, xpc_object_t); struct block_desc *desc; };
static struct block_desc bdesc = { 0, sizeof(struct block) };

// openQuery: "finished, no results" over the query's stream connection (see the top). The connection stays open:
// the client closes it with the query.
static void ignore(struct block *b, xpc_object_t m) { (void)b; (void)m; }
static struct block ignore_block = { 0, 1 << 28, 0, ignore, &bdesc };
static void query_done(xpc_object_t m) {
    xpc_object_t ep = dict_get_value(m, "streamConnection");
    xpc_object_t c = ep ? conn_from_endpoint(ep) : 0;
    if (!c) { say("    openQuery: no stream connection\n"); return; }
    conn_set_handler(c, &ignore_block);
    conn_resume(c);
    static const unsigned long long finished = 0x0E010000ull;   // opcode 0xe01, tag 0, no oids
    xpc_object_t r = dict_create(0, 0, 0);
    dict_set_string(r, "message", "queryResults");
    dict_set_int64(r, "status", 0);
    dict_set_data(r, "oidVector", &finished, sizeof finished);
    conn_send(c, r);
    xrelease(r);
    say("    openQuery: finished, no results\n");
}

// a message from a client, on any service
static void on_message(struct block *b, xpc_object_t m) {
    (void)b;
    char line[300];
    if (get_type(m) != t_dict) {                         // an error: the client went away
        return;
    }
    const char *what = dict_get_string(m, "message");
    snprintf(line, sizeof line, "xpc: %s\n", what ? what : "(no \"message\")");
    say(line);
    xpc_object_t r = reply_create(m);
    if (r) {                                             // (none: it wants no reply)
        if (what && !strcmp(what, "GetClientPort")) dict_set_send(r, "clientPort", client_port);
        conn_send(remote_conn(m), r);
        xrelease(r);
    }
    if (what && !strcmp(what, "openQuery")) query_done(m);
}
static struct block peer_block = { 0, 1 << 28, 0, on_message, &bdesc };

// a new client on a listener
static void on_peer(struct block *b, xpc_object_t c) {
    (void)b;
    if (get_type(c) != t_conn) return;
    conn_set_handler(c, &peer_block);
    conn_resume(c);
}
static struct block listener_block = { 0, 1 << 28, 0, on_peer, &bdesc };

// MIG requests to the client port (and the legacy service, raw Mach): an error reply to each
typedef struct { unsigned bits, size; mach_port_t remote, local; unsigned voucher; int id; } header;
static void *mig_loop(void *set) {
    static unsigned buf[16384];
    char line[200];
    for (;;) {
        header *h = (header *)buf;
        kern_return_t kr = mach_msg(buf, 2, 0, sizeof buf, (mach_port_t)(size_t)set, 0, 0);   // MACH_RCV_MSG
        if (kr) { snprintf(line, sizeof line, "mig: receive 0x%x\n", kr); say(line); continue; }
        mach_port_t reply = h->remote;
        unsigned rbits = h->bits & 0x1f;
        int id = h->id;
        snprintf(line, sizeof line, "mig: id %d on 0x%x, reply 0x%x\n", id, h->local, reply);
        say(line);
        h->remote = 0;                                   // destroy the request's rights and memory, not its reply port
        h->bits &= ~0x1fu;
        msg_destroy(buf);
        if (!reply) continue;
        struct { header h; unsigned char ndr[8]; int ret; } e = {
            { rbits, sizeof e, reply, 0, 0, id + 100 }, { 0, 0, 0, 0, 1, 0, 0, 0 }, 5 };   // KERN_FAILURE
        mach_msg(&e, 1, sizeof e, 0, 0, 0, 0);           // MACH_SEND_MSG
    }
    return 0;
}

#define S(var, name) var = dlsym((void *)-2, name)
int main(void) {
    S(open_, "open");
    S(conn_create, "xpc_connection_create_mach_service"); S(conn_set_handler, "xpc_connection_set_event_handler");
    S(conn_resume, "xpc_connection_resume"); S(get_type, "xpc_get_type"); S(reply_create, "xpc_dictionary_create_reply");
    S(remote_conn, "xpc_dictionary_get_remote_connection"); S(dict_get_string, "xpc_dictionary_get_string");
    S(dict_set_send, "xpc_dictionary_set_mach_send"); S(conn_send, "xpc_connection_send_message");
    S(xrelease, "xpc_release"); S(dict_get_value, "xpc_dictionary_get_value");
    S(conn_from_endpoint, "xpc_connection_create_from_endpoint"); S(dict_create, "xpc_dictionary_create");
    S(dict_set_string, "xpc_dictionary_set_string"); S(dict_set_int64, "xpc_dictionary_set_int64");
    S(dict_set_data, "xpc_dictionary_set_data"); S(dmain, "dispatch_main");
    S(msg_destroy, "mach_msg_destroy"); S(check_in, "bootstrap_check_in"); S(move_member, "mach_port_move_member");
    t_conn = dlsym((void *)-2, "_xpc_type_connection");
    t_dict = dlsym((void *)-2, "_xpc_type_dictionary");
    void *gblock = dlsym((void *)-2, "_NSConcreteGlobalBlock");
    peer_block.isa = listener_block.isa = ignore_block.isa = gblock;
    logfd = open_("/private/var/log/mds-stub.log", 0x1 | 0x200 | 0x400, 0644);   // O_WRONLY | O_CREAT | O_TRUNC
    char line[200];
    snprintf(line, sizeof line, "mds-stub: pid %d\n", getpid());
    say(line);

    mach_port_t task = mach_task_self_, set = 0, bp = 0, legacy = 0;
    mach_port_allocate(task, 3, &set);                   // MACH_PORT_RIGHT_PORT_SET
    mach_port_allocate(task, 1, &client_port);           // MACH_PORT_RIGHT_RECEIVE
    mach_port_insert_right(task, client_port, client_port, 20);   // MACH_MSG_TYPE_MAKE_SEND
    move_member(task, client_port, set);
    task_get_special_port(task, 4, &bp);                 // TASK_BOOTSTRAP_PORT
    kern_return_t kr = check_in(bp, "com.apple.metadata.mds.legacy", &legacy);
    if (!kr) move_member(task, legacy, set);
    snprintf(line, sizeof line, "legacy check-in: %d\n", kr);
    say(line);
    pthread_create(&(unsigned long){0}, 0, mig_loop, (void *)(size_t)set);

    static const char *names[] = { "com.apple.metadata.mds", "com.apple.metadata.mds.xpcs", "com.apple.metadata.mds.cachedelete" };
    for (int i = 0; i < 3; i++) {
        xpc_object_t l = conn_create(names[i], 0, 1);    // XPC_CONNECTION_MACH_SERVICE_LISTENER
        conn_set_handler(l, &listener_block);
        conn_resume(l);
    }
    say("listening\n");
    dmain();
    return 0;
}
