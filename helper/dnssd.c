// xnuwin-dnssd: mDNSResponder's XPC service (com.apple.dnssd.service), for Network.framework. NSURLSession and
// WebKit resolve host names with dnssd_getaddrinfo, which asks mDNSResponder over XPC, not over its Unix socket.
// mDNSResponder itself isn't run (it would need the Mac's network configuration); this answers its protocol
// (mDNSResponder's dnssd_xpc.c and dnssd_server.c, open source) with libinfo's getaddrinfo, which xnuwin-server
// answers with Windows' resolver (server/dnssd.c).
//
//   request  {command: "getaddrinfo", id: u64, params: {hostname: string, protocols: u64 (1 IPv4, 2 IPv6), ...}}
//   reply    {error: i64}                                 (to the request)
//   then     {id, error: 0, results: [{error, flags: kDNSServiceFlagsAdd, interface_index, rname, rtype, rclass,
//             rprotocol, rdata}, ...]}                    (a message on the connection; a type with no address
//             gets a negative result: error NoSuchRecord, or NoSuchName when the name doesn't exist)
//   request  {command: "stop", id} -> reply {error: 0}
//
// launchd starts it on demand (/Library/LaunchDaemons/com.xnuwin.dnssd.plist, put there by tools/setup-session.ps1). Built
// without an SDK, as the test programs: Apple's functions through dlsym, and the XPC handlers as hand-made blocks.
typedef unsigned long size_t;
typedef unsigned long long uint64_t;
typedef long long int64_t;
typedef unsigned int uint32_t;
typedef unsigned char uint8_t;
typedef void *xobj;
int printf(const char *, ...);
void *dlsym(void *, const char *);
size_t strlen(const char *);
int strcmp(const char *, const char *);
#define RTLD_DEFAULT ((void *)-2)

struct addrinfo { int ai_flags, ai_family, ai_socktype, ai_protocol; uint32_t ai_addrlen; char *ai_canonname;
                  uint8_t *ai_addr; struct addrinfo *ai_next; };
#define AF_INET 2
#define AF_INET6 30
#define EAI_NONAME 8
#define kDNSServiceFlagsAdd 0x2
#define kDNSServiceErr_NoSuchName (-65538)
#define kDNSServiceErr_NoSuchRecord (-65554)
#define kDNSServiceErr_BadParam (-65540)

// Apple's functions
static xobj (*create_mach_service)(const char *, void *, uint64_t);
static void (*set_event_handler)(xobj, void *);
static void (*conn_resume)(xobj);
static void *(*get_type)(xobj);
static const char *(*dict_get_string)(xobj, const char *);
static uint64_t (*dict_get_uint64)(xobj, const char *);
static xobj (*dict_get_value)(xobj, const char *);
static xobj (*dict_create)(void *, void *, size_t);
static xobj (*dict_create_reply)(xobj);
static void (*dict_set_int64)(xobj, const char *, int64_t);
static void (*dict_set_uint64)(xobj, const char *, uint64_t);
static void (*dict_set_string)(xobj, const char *, const char *);
static void (*dict_set_data)(xobj, const char *, const void *, size_t);
static void (*dict_set_value)(xobj, const char *, xobj);
static xobj (*dict_get_remote_connection)(xobj);
static xobj (*array_create)(void *, size_t);
static void (*array_append_value)(xobj, xobj);
static void (*send_message)(xobj, xobj);
static void (*xrelease)(xobj);
static void (*dmain)(void);
static int (*gai)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static void (*freegai)(struct addrinfo *);
static void *type_connection, *type_dictionary;

// a global block (BLOCK_IS_GLOBAL): libxpc copies it as it is, and calls invoke(block, object)
struct blk_desc { unsigned long reserved, size; };
struct blk { void *isa; int flags, reserved; void (*invoke)(struct blk *, xobj); struct blk_desc *desc; };
static struct blk_desc desc = { 0, sizeof(struct blk) };
static void on_peer_event(struct blk *, xobj);
static void on_new_connection(struct blk *, xobj);
static struct blk peer_blk = { 0, 1 << 28, 0, on_peer_event, &desc };
static struct blk listener_blk = { 0, 1 << 28, 0, on_new_connection, &desc };

// The addresses of host in one family as results (an empty one: a negative result)
static int add_family(xobj results, const char *host, int family, int last_err) {
    struct addrinfo hints = { 0, family, 1, 0, 0, 0, 0, 0 }, *res = 0;   // SOCK_STREAM: one per address
    int r = gai(host, 0, &hints, &res);
    char rname[1028];                                      // the name as DNS gives it back: fully qualified
    size_t hl = strlen(host);
    if (hl > 1024) hl = 1024;
    for (size_t i = 0; i < hl; i++) rname[i] = host[i];
    rname[hl] = 0;
    if (hl && host[hl - 1] != '.') { rname[hl] = '.'; rname[hl + 1] = 0; }
    int n = 0;
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        if (a->ai_family != family) continue;
        xobj d = dict_create(0, 0, 0);
        dict_set_int64(d, "error", 0);
        dict_set_uint64(d, "flags", kDNSServiceFlagsAdd);
        dict_set_uint64(d, "interface_index", 0);
        dict_set_string(d, "rname", rname);
        dict_set_uint64(d, "rtype", family == AF_INET ? 1 : 28);
        dict_set_uint64(d, "rprotocol", 1);
        dict_set_uint64(d, "rclass", 1);
        dict_set_data(d, "rdata", family == AF_INET ? a->ai_addr + 4 : a->ai_addr + 8, family == AF_INET ? 4 : 16);
        array_append_value(results, d);
        xrelease(d);
        n++;
    }
    if (res) freegai(res);
    if (!n) {
        xobj d = dict_create(0, 0, 0);
        dict_set_int64(d, "error", r == EAI_NONAME && last_err ? kDNSServiceErr_NoSuchName : kDNSServiceErr_NoSuchRecord);
        dict_set_uint64(d, "flags", kDNSServiceFlagsAdd);
        dict_set_uint64(d, "interface_index", 0);
        dict_set_string(d, "rname", rname);
        dict_set_uint64(d, "rtype", family == AF_INET ? 1 : 28);
        dict_set_uint64(d, "rprotocol", 1);
        dict_set_uint64(d, "rclass", 1);
        array_append_value(results, d);
        xrelease(d);
    }
    return n;
}

static void on_peer_event(struct blk *self, xobj msg) {
    (void)self;
    if (get_type(msg) != type_dictionary) return;          // an error: the client went away
    xobj conn = dict_get_remote_connection(msg);
    const char *cmd = dict_get_string(msg, "command");
    uint64_t id = dict_get_uint64(msg, "id");
    xobj params = dict_get_value(msg, "params");
    const char *host = params && get_type(params) == type_dictionary ? dict_get_string(params, "hostname") : 0;
    int is_gai = cmd && !strcmp(cmd, "getaddrinfo");
    xobj reply = dict_create_reply(msg);
    if (reply) {
        dict_set_int64(reply, "error", is_gai && !host ? kDNSServiceErr_BadParam : 0);
        send_message(conn, reply);
        xrelease(reply);
    }
    if (!is_gai || !host) return;
    uint64_t protocols = dict_get_uint64(params, "protocols");
    int v4 = (protocols & 1) || !(protocols & 2), v6 = (protocols & 2) || !(protocols & 1);
    xobj results = array_create(0, 0);
    if (v4) add_family(results, host, AF_INET, 1);
    if (v6) add_family(results, host, AF_INET6, 1);
    xobj m = dict_create(0, 0, 0);
    dict_set_uint64(m, "id", id);
    dict_set_int64(m, "error", 0);
    dict_set_value(m, "results", results);
    send_message(conn, m);
    xrelease(m);
    xrelease(results);
}

static void on_new_connection(struct blk *self, xobj conn) {
    (void)self;
    if (get_type(conn) != type_connection) return;
    set_event_handler(conn, &peer_blk);
    conn_resume(conn);
}

#define SYM(v, name) do { *(void **)&v = dlsym(RTLD_DEFAULT, name); if (!v) { printf("xnuwin-dnssd: no %s\n", name); return 1; } } while (0)
int main(void) {
    SYM(create_mach_service, "xpc_connection_create_mach_service"); SYM(set_event_handler, "xpc_connection_set_event_handler");
    SYM(conn_resume, "xpc_connection_resume"); SYM(get_type, "xpc_get_type");
    SYM(dict_get_string, "xpc_dictionary_get_string"); SYM(dict_get_uint64, "xpc_dictionary_get_uint64");
    SYM(dict_get_value, "xpc_dictionary_get_value"); SYM(dict_create, "xpc_dictionary_create");
    SYM(dict_create_reply, "xpc_dictionary_create_reply"); SYM(dict_set_int64, "xpc_dictionary_set_int64");
    SYM(dict_set_uint64, "xpc_dictionary_set_uint64"); SYM(dict_set_string, "xpc_dictionary_set_string");
    SYM(dict_set_data, "xpc_dictionary_set_data"); SYM(dict_set_value, "xpc_dictionary_set_value");
    SYM(dict_get_remote_connection, "xpc_dictionary_get_remote_connection");
    SYM(array_create, "xpc_array_create"); SYM(array_append_value, "xpc_array_append_value");
    SYM(send_message, "xpc_connection_send_message"); SYM(xrelease, "xpc_release"); SYM(dmain, "dispatch_main");
    SYM(gai, "getaddrinfo"); SYM(freegai, "freeaddrinfo");
    SYM(type_connection, "_xpc_type_connection"); SYM(type_dictionary, "_xpc_type_dictionary");
    void *global_block = dlsym(RTLD_DEFAULT, "_NSConcreteGlobalBlock");
    if (!global_block) { printf("xnuwin-dnssd: no _NSConcreteGlobalBlock\n"); return 1; }
    peer_blk.isa = listener_blk.isa = global_block;
    xobj l = create_mach_service("com.apple.dnssd.service", 0, 1);   // XPC_CONNECTION_MACH_SERVICE_LISTENER
    if (!l) { printf("xnuwin-dnssd: no listener\n"); return 1; }
    set_event_handler(l, &listener_blk);
    conn_resume(l);
    dmain();
    return 0;
}
