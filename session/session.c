// session <user> [program [args...] [-- program ...]]: logs <user> in, as loginwindow does, and shows nothing; then
// starts the programs as that user, in the login.
//
// Apps such as System Settings won't run until WindowServer's session says someone has logged in
// (kCGSessionLoginDoneKey), and only the session's owner, the loginwindow connection, may set that. Apps run as a user
// also need that user's launchd GUI domain (gui/<uid>, the user's agents: the Dock, LaunchServices' lsd, ...), which
// launchd makes for a login's audit session. Apple's loginwindow would also draw a login screen, a desktop and a
// Dock. This stand-in does only the login:
//   - a new audit session for the user (setaudit_addr, AU_ASSIGN_ASID; auid = the user), first, so that WindowServer
//     ties its console session to it when the connection is claimed,
//   - the user's GUI domain (create_and_switch_to_per_session_launchd: launchd makes gui/<uid> for this session and
//     this process's bootstrap port becomes the domain's), before anything else asks launchd for this session,
//   - the loginwindow connection (SLSSetLoginwindowConnection; WindowServer allows it only to a process with the
//     entitlement com.apple.private.SkyLight.loginwindow, which build.sh puts in this program's signature),
//   - the session's user (SLSSetLoginName) and properties, with the login marked done,
//   - then the programs, as the user (posix_spawn with the user's uid and gid, HOME and USER), which inherit the
//     audit session and the bootstrap port,
//   - and it stays running: the session belongs to this connection.
// Run it as root, once WindowServer is up. It prints each step.
typedef unsigned long size_t;
typedef unsigned int u32;
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
int snprintf(char *, size_t, const char *, ...);
long write(int, const void *, size_t);
#define printf(...) do { char m_[512]; int n_ = snprintf(m_, sizeof m_, __VA_ARGS__); write(2, m_, n_ < (int)sizeof m_ ? (size_t)n_ : sizeof m_ - 1); } while (0)   // unbuffered: this program keeps running
unsigned sleep(unsigned);
void *getpwnam(const char *);
int strcmp(const char *, const char *);
int strncmp(const char *, const char *, size_t);
char *strstr(const char *, const char *);
typedef const void *CFTypeRef;
#define RTLD_DEFAULT ((void *)-2)

static void *sym(const char *s) { return dlsym(RTLD_DEFAULT, s); }

// a program, as this process (root), waited for: its exit status, or -1
static int run(char *const argv[]) {
    int (*spawn)(int *, const char *, const void *, const void *, char *const[], char *const[]) = sym("posix_spawn");
    int (*waitpid_)(int, int *, int) = sym("waitpid");
    char ***envp = sym("environ");
    int pid = 0, st = 0;
    if (!spawn || !waitpid_ || spawn(&pid, argv[0], 0, 0, argv, envp ? *envp : 0)) return -1;
    return waitpid_(pid, &st, 0) == pid ? (st >> 8) & 0xff : -1;
}

static int finder_pid(void) {                             // 0: not running
    int (*all)(int *, int) = sym("proc_listallpids"), (*pname)(int, char *, u32) = sym("proc_name");
    static int pids[4096];
    int n = all && pname ? all(pids, sizeof pids) : 0;
    for (int i = 0; i < n && i < 4096; i++) { char nm[64] = ""; if (pname(pids[i], nm, sizeof nm) > 0 && !strcmp(nm, "Finder")) return pids[i]; }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { printf("usage: session <user> [program [args...] [-- program ...]]\n"); return 2; }
    // started by launchd in loginwindow's place ("loginwindow console"): the user from /Library/Xnuwin/session-user
    static char cuser[256];
    if (!strcmp(argv[1], "console")) {
        int (*open_)(const char *, int) = sym("open");
        long (*read_)(int, void *, size_t) = sym("read");
        int fd = open_ ? open_("/Library/Xnuwin/session-user", 0) : -1;
        long n = fd >= 0 ? read_(fd, cuser, sizeof cuser - 1) : 0;
        while (n > 0 && (cuser[n - 1] == '\n' || cuser[n - 1] == '\r' || cuser[n - 1] == ' ')) n--;
        cuser[n > 0 ? n : 0] = 0;
        printf("session: started as loginwindow (console): user %s\n", cuser);
        // and the programs from /Library/Xnuwin/session-apps: one a line, its arguments separated by tabs
        static char apps[8192], *av[256];
        int ac = 0;
        av[ac++] = argv[0]; av[ac++] = cuser;
        fd = open_ ? open_("/Library/Xnuwin/session-apps", 0) : -1;
        n = fd >= 0 ? read_(fd, apps, sizeof apps - 1) : 0;
        apps[n > 0 ? n : 0] = 0;
        for (char *p = apps; *p && ac < 250; ) {
            char *line = p;
            while (*p && *p != '\n') p++;
            if (*p) *p++ = 0;
            if (line[0] == '\r' || !line[0]) continue;
            for (char *f = line; ; ) {
                char *t = f;
                while (*t && *t != '\t' && *t != '\r') t++;
                int end = !*t || *t == '\r';
                *t = 0;
                if (*f) av[ac++] = f;
                if (end || ac >= 250) break;
                f = t + 1;
            }
            av[ac++] = "--";
        }
        av[ac] = 0;
        argv = av; argc = ac;
    }
    const char *pw = getpwnam(argv[1]);
    if (!pw) { printf("session: no user %s\n", argv[1]); return 1; }
    // struct passwd: pw_name, pw_passwd, pw_uid, pw_gid, pw_change, pw_class, pw_gecos, pw_dir, pw_shell
    // copied: getpwnam's record is static, and SLSSetLoginName (below) calls getpwnam again
    char name[256], gecos[256], home[512], shell[256];
    snprintf(name, sizeof name, "%s", *(char *const *)pw);
    snprintf(gecos, sizeof gecos, "%s", *(char *const *)(pw + 40) ? *(char *const *)(pw + 40) : "");
    snprintf(home, sizeof home, "%s", *(char *const *)(pw + 48) ? *(char *const *)(pw + 48) : "/");
    snprintf(shell, sizeof shell, "%s", *(char *const *)(pw + 56) ? *(char *const *)(pw + 56) : "/bin/zsh");
    int uid = *(const int *)(pw + 16), gid = *(const int *)(pw + 20);

    // 1. the login's audit session: struct auditinfo_addr { auid, mask (8), termid (24), asid, flags (u64) }
    int (*setaudit)(const void *, int) = sym("setaudit_addr");
    int (*getaudit)(void *, int) = sym("getaudit_addr");
    u32 start[12] = { 0 };
    if (getaudit) getaudit(start, sizeof start);
    printf("session: started in audit session %u (audit user %u)\n", start[9], start[0]);
    u32 ai[12] = { 0 };
    ai[0] = (u32)uid;
    // the session it was started in, now with the user as audit user: launchd's login session for it (started as
    // loginwindow), or the console session everything started from Windows is in (WindowServer serves only the
    // console session's processes, so a new one would leave them out)
    ai[9] = start[9] ? start[9] : 100000;
    *(unsigned long long *)&ai[10] = 0x1 | 0x10 | 0x20 | 0x2000 | 0x4000;   // initial, graphic, tty, console, authenticated
    if (!setaudit || setaudit(ai, sizeof ai)) { printf("session: setaudit_addr failed\n"); return 1; }
    u32 now[12] = { 0 };
    if (getaudit) getaudit(now, sizeof now);
    printf("session: audit session %u, audit user %u\n", now[9], now[0]);

    // 2. the user's GUI domain: first the session's login domain (loginwindow's prompt; this process's bootstrap
    // port becomes its port), which launchd then converts into gui/<uid> for the user
    // Only when it starts the programs itself: WindowServer then takes it for a new login, and programs started
    // otherwise (from Windows) drop out of view.
    // Before the WindowServer calls below: their lookups go to launchd as the user (audit user) in the console
    // session, and launchd tied that session to a background domain (user/<uid>) first now and then; the GUI
    // domain then failed with 125, "Domain does not support specified action".
    if (argc > 2) {
        int (*at_prompt)(int, ...) = sym("load_launchd_jobs_at_loginwindow_prompt");
        printf("session: login domain (loginwindow prompt): %d\n", at_prompt ? at_prompt(0, "LoginWindow") : -2);
        // the request create_and_switch_to_per_session_launchd sends (domain routine 0x337 on this process's own
        // domain, type 7), with the user's uid: launchd makes the user login for the request's "uid", and only for
        // root; without one it is uid 0's. Its reply's port is the user's GUI domain: this process's bootstrap port.
        void *(*dcreate)(void *, void *, size_t) = sym("xpc_dictionary_create");
        void (*setu)(void *, const char *, unsigned long long) = sym("xpc_dictionary_set_uint64");
        int (*routine)(int, void *, void **) = sym("_xpc_domain_routine");
        u32 (*getport)(void *, const char *) = sym("xpc_dictionary_copy_mach_send");
        const char *(*serr)(int) = sym("xpc_strerror");
        int (*setspecial)(u32, int, u32) = sym("task_set_special_port");
        u32 *self = sym("mach_task_self_");
        // launchd makes the login for the caller's effective uid, or its real uid when that is 0, and only for root: so
        // as root with the user as real uid (setreuid(user, 0)), and back afterwards
        int (*setreuid_)(int, int) = sym("setreuid");
        if (dcreate && setu && routine) {
            void *q = dcreate(0, 0, 0), *reply = 0;
            setu(q, "type", 7); setu(q, "handle", 0); setu(q, "flags", 0); setu(q, "uid", (unsigned long long)uid);
            // 125 ("Domain does not support specified action"): the login domain is still in bootstrap mode (launchd's
            // log: "couldn't handoff domain IO, asynced away"; it leaves it some seconds later), or there is none:
            // now and then the loginwindow prompt's request makes no login domain at all (launchd logs nothing), and
            // this process's domain stays the system's. Asked again until then, the prompt's request every 5 s too.
            int e = 0, tries = 0;
            for (;;) {
                if (setreuid_) setreuid_(uid, 0);
                e = routine(0x337, q, &reply);
                if (setreuid_) setreuid_(0, 0);
                if (e != 125 || ++tries >= 30) break;
                sleep(1);
                if (tries % 5 == 0 && at_prompt) printf("session: login domain again: %d\n", at_prompt(0, "LoginWindow"));
            }
            printf("session: launchd GUI domain for %s: %d (%s, after %d s)\n", name, e, e && serr ? serr(e) : "ok", tries);
            u32 port = !e && reply && getport ? getport(reply, "port") : 0;
            if (port && setspecial && self) printf("session: bootstrap port now the GUI domain's: %d\n", setspecial(*self, 4, port));
        }
    }


    void *sl = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", 1);
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    void *cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", 1);
    if (!sl || !cf || !cg) { printf("session: frameworks not found\n"); return 1; }
    void (*show)(CFTypeRef) = dlsym(cf, "CFShow");
    CFTypeRef (*current)(void) = dlsym(cg, "CGSessionCopyCurrentDictionary");
    int (*main_conn)(void) = dlsym(sl, "SLSMainConnectionID");
    int (*set_lw)(int) = dlsym(sl, "SLSSetLoginwindowConnection");
    int (*set_props)(CFTypeRef) = dlsym(sl, "SLSSessionSetCurrentSessionProperties");
    int (*set_name)(int, const char *) = dlsym(sl, "SLSSetLoginName");
    CFTypeRef (*mdict)(CFTypeRef, long, const void *, const void *) = dlsym(cf, "CFDictionaryCreateMutable");
    void (*dset)(CFTypeRef, CFTypeRef, CFTypeRef) = dlsym(cf, "CFDictionarySetValue");
    CFTypeRef (*str)(CFTypeRef, const char *, unsigned) = dlsym(cf, "CFStringCreateWithCString");
    CFTypeRef (*num)(CFTypeRef, long, const void *) = dlsym(cf, "CFNumberCreate");
    const void *kcb = dlsym(cf, "kCFTypeDictionaryKeyCallBacks"), *vcb = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
    CFTypeRef *yes = dlsym(cf, "kCFBooleanTrue");
    if (!show || !current || !main_conn || !set_lw || !set_props || !mdict || !dset || !str || !num || !yes) {
        printf("session: a SkyLight or CoreFoundation function is missing\n"); return 1;
    }
    enum { UTF8 = 0x08000100, INT = 9 };                   // kCFStringEncodingUTF8, kCFNumberIntType

    // 3. the loginwindow connection, 4. the user and the login
    printf("session before:\n"); show(current());
    int cid = main_conn(), r = set_lw(cid);
    printf("session: loginwindow connection 0x%x: %d\n", cid, r);
    if (r) { printf("session: WindowServer refused it (does this program have its entitlement?)\n"); return 1; }
    if (set_name) printf("session: login name %s: %d\n", name, set_name(cid, name));
    CFTypeRef d = mdict(0, 0, kcb, vcb);
    dset(d, str(0, "kCGSSessionUserIDKey", UTF8), num(0, INT, &uid));
    dset(d, str(0, "kCGSSessionGroupIDKey", UTF8), num(0, INT, &gid));
    dset(d, str(0, "kCGSSessionUserNameKey", UTF8), str(0, name, UTF8));
    dset(d, str(0, "kCGSessionLongUserNameKey", UTF8), str(0, *gecos ? gecos : name, UTF8));
    dset(d, str(0, "kCGSSessionOnConsoleKey", UTF8), *yes);
    dset(d, str(0, "kCGSessionLoginDoneKey", UTF8), *yes);
    set_props(d);
    printf("session after:\n"); show(current());


    // 5. what loginwindow does next: the login name (Terminal runs `login -pf <getlogin()>`); window restoration
    // off for the user (talagentd waits on the user's containermanagerd, which exits under xnuwin, and apps wait on
    // talagentd: without it they go on, as with no login); SystemUIServer (the menu bar comes with it)
    int (*setlogin_)(const char *) = sym("setlogin");
    if (argc > 2 && setlogin_) printf("session: login name set: %d\n", setlogin_(name));
    if (argc > 2) {
        char target[96], *lc[5];
        snprintf(target, sizeof target, "gui/%d/com.apple.talagent", uid);
        lc[0] = "/bin/launchctl"; lc[1] = "disable"; lc[2] = target; lc[3] = 0;
        printf("session: window restoration off: %d\n", run(lc));
        // iCloud key-value sync too: syncdefaultsd doesn't answer here (no iCloud), and Finder waits on it at start
        snprintf(target, sizeof target, "gui/%d/com.apple.syncdefaultsd", uid);
        printf("session: iCloud key-value sync off: %d\n", run(lc));
        // agents with nothing to do here (Siri, speech, Apple Intelligence, location context, reminders, photos,
        // media sharing...): each process costs about 100 MB of Windows commit, and with all of the user's agents a
        // session ran the machine out of it. Disabled for the user in launchd's database, so only once.
        static const char *const off[] = {
            "AddressBook.AssistantService", "AirPlayUIAgent", "amp.mediasharingd", "amsaccountsd",
            "appleseed.seedusaged", "appleseed.seedusaged.postinstall", "askpermissiond", "AskPermissionUI",
            "assistant_cdmd", "assistant_service", "assistantd", "BiomeAgent", "cloudpaird", "ContextStoreAgent",
            "CoreLocationAgent", "corespeechd", "diagnostics_agent", "duetexpertd", "ExpansionSlotNotification",
            "financed", "FolderActionsDispatcher", "gamed", "icdd", "intelligencecontextd", "intelligenceflowd",
            "intelligenceplatformd", "knowledge-agent", "knowledgeconstructiond", "mediaanalysisd",
            "MemorySlotNotification", "mobiletimerd", "newsd", "parentalcontrols.check", "photoanalysisd",
            "photolibraryd", "proactived", "remindd", "routined", "ScriptMenuApp", "sharingd", "Siri.agent",
            "siriactionsd", "siriinferenced", "siriknowledged", "sirittsd", "SiriTTSTrainingAgent",
            "spotlightknowledged", "spotlightknowledged.importer", "spotlightknowledged.updater", "suggestd",
            "TextInputMenuAgent", "tipsd", "weatherd" };
        static char db[65536];
        char dbpath[96];
        snprintf(dbpath, sizeof dbpath, "/private/var/db/com.apple.xpc.launchd/disabled.%d.plist", uid);
        int (*open_)(const char *, int) = sym("open");
        long (*read_)(int, void *, size_t) = sym("read");
        int (*close_)(int) = sym("close");
        int dfd = open_(dbpath, 0);
        long dn = dfd >= 0 ? read_(dfd, db, sizeof db - 1) : 0;
        if (dfd >= 0) close_(dfd);
        db[dn > 0 ? dn : 0] = 0;
        int noff = 0;
        lc[1] = "disable";
        for (unsigned i = 0; i < sizeof off / sizeof *off; i++) {
            char key[128];
            snprintf(key, sizeof key, "<key>com.apple.%s</key>", off[i]);
            if (strstr(db, key)) continue;
            snprintf(target, sizeof target, "gui/%d/com.apple.%s", uid, off[i]);
            if (!run(lc)) noff++;
        }
        printf("session: unneeded agents off: %d more\n", noff);
        // ~/Library/Containers: the user's containermanagerd makes it, and it exits here at every start; without the
        // folder Finder crashes as it opens a window (DesktopServices' TContainerFetcher, a null node)
        int (*mkdir_)(const char *, int) = sym("mkdir");
        int (*chown_)(const char *, int, int) = sym("chown");
        char lib[600];
        snprintf(lib, sizeof lib, "%s/Library", home);
        mkdir_(lib, 0700);
        snprintf(lib, sizeof lib, "%s/Library/Containers", home);
        int made = mkdir_(lib, 0700);
        if (!made) chown_(lib, uid, gid);
        printf("session: %s: %s\n", lib, made ? "there" : "made");
        snprintf(target, sizeof target, "gui/%d/com.apple.SystemUIServer.agent", uid);
        lc[1] = "kickstart"; lc[2] = target;
        printf("session: SystemUIServer: %d\n", run(lc));
    }

    // 6. the programs, as the user
    int (*spawn)(int *, const char *, const void *, const void *, char *const[], char *const[]) = sym("posix_spawn");
    int (*attr_init)(void *) = sym("posix_spawnattr_init");
    int (*set_uid)(void *, int) = sym("posix_spawnattr_set_uid_np");
    int (*set_gid)(void *, int) = sym("posix_spawnattr_set_gid_np");
    char ***envp = sym("environ");
    static char *env[256];
    static char e_home[600], e_user[300], e_logname[300], e_shell[300];
    snprintf(e_home, sizeof e_home, "HOME=%s", home);
    snprintf(e_user, sizeof e_user, "USER=%s", name);
    snprintf(e_logname, sizeof e_logname, "LOGNAME=%s", name);
    snprintf(e_shell, sizeof e_shell, "SHELL=%s", shell);
    int ne = 0;
    env[ne++] = e_home; env[ne++] = e_user; env[ne++] = e_logname; env[ne++] = e_shell;
    for (char **e = envp ? *envp : 0; e && *e && ne < 250; e++)
        if (strncmp(*e, "HOME=", 5) && strncmp(*e, "USER=", 5) && strncmp(*e, "LOGNAME=", 8) && strncmp(*e, "SHELL=", 6)) env[ne++] = *e;
    env[ne] = 0;
    int front_pid = 0;
    for (int i = 2; i < argc; ) {
        int j = i;
        while (j < argc && strcmp(argv[j], "--")) j++;
        char *args[64]; int na = 0;
        for (int k = i; k < j && na < 63; k++) args[na++] = argv[k];
        args[na] = 0;
        if (!na) { i = j + 1; continue; }                  // "--" alone: the whole login, with no app of its own
        void *attr = 0; int pid = 0, sr = -1;
        if (spawn && attr_init && set_uid && set_gid && !attr_init(&attr)) {
            set_gid(&attr, gid); set_uid(&attr, uid);
            sr = spawn(&pid, args[0], 0, &attr, args, env);
        }
        printf("session: started %s as %s: %d (pid %d)\n", args[0], name, sr, pid);
        if (!sr && strstr(args[0], ".app/")) front_pid = pid;   // the last app: the one put in front
        i = j + 1;
    }
    // 7. an app in front. WindowServer lets an app come to the front only while some app is in front (on a Mac, from
    // the login on, Finder at least); with none, every activation, by click too, is refused, and keys go nowhere.
    // So, as loginwindow brings the login's apps up: the last app started, once it has checked in (it has a process
    // serial number), put in front with the entitlement com.apple.private.skylight.unconditional-activation.
    // With no app given: Finder, which launchd starts; the first login of a new Mac takes minutes
    if (argc > 2 && !front_pid) {
        int t = 0;
        for (; !front_pid && t < 1800; t++) if (!(front_pid = finder_pid())) sleep(1);
        printf("session: Finder is pid %d (after %d s)\n", front_pid, t);
    }
    if (front_pid) {
        void *hi = dlopen("/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/HIServices.framework/Versions/A/HIServices", 1);
        void *sl2 = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", 1);
        int (*psn_for)(int, u32 *) = hi ? dlsym(hi, "GetProcessForPID") : 0;
        int (*set_front)(const u32 *, u32, u32) = sl2 ? dlsym(sl2, "SLPSSetFrontProcessWithOptions") : 0;
        int r2 = -1, tries = 0;
        for (; psn_for && set_front && tries < 60; tries++) {
            u32 psn[2] = { 0, 0 };
            if (!psn_for(front_pid, psn) && (psn[0] || psn[1]) && !(r2 = set_front(psn, 0, 0x200))) break;   // kSLPSUserGenerated
            sleep(1);
        }
        printf("session: pid %d in front: %d (after %d s)\n", front_pid, r2, tries);
    }
    // the session is this connection's: stay. And as loginwindow does, start Finder again when it has ended (its job has
    // no KeepAlive); not more than five times in ten minutes
    int (*alive)(int, int) = sym("kill"), finder = 0, times = 0;
    for (int s = 0;; s += 3) {
        sleep(3);
        if (s >= 600) s = times = 0;
        if (finder && alive && !alive(finder, 0)) continue;
        int had = finder; finder = finder_pid();
        if (!had || finder || times >= 5) continue;
        times++;
        char job[64]; snprintf(job, sizeof job, "gui/%d/com.apple.Finder", uid);
        char *args[] = { "/bin/launchctl", "kickstart", job, 0 };
        printf("session: Finder ended, started again: %d\n", run(args));
        finder = had;                                      // looked for again until it is there
    }
}
