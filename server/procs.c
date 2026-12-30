// What a process looks like from outside: the process list (OP_PROC_LIST, for ps and top), task_info, task_threads and
// thread_info. xnuwin-server knows who a process is; its times, memory and thread states are what Windows measures
// (common/winproc.h). Included by server.c; the big lock is held.
#define MACPID(t) ((t)->mac_pid ? (t)->mac_pid : (t)->pid / 4)

static void proc_name(task *t, task *par) {            // its program's file name; a fork child's is its parent's
    const char *s = strrchr(t->path, '/');
    snprintf(t->comm, sizeof t->comm, "%s", t->path[0] ? (s ? s + 1 : t->path) : par ? par->comm : "");
}

// What it says its parent is: launchd has none (pgrep and pkill walk up the parents to 0, and never ended), and a
// process whose parent ended is launchd's
static DWORD parent_of(task *t) {
    if (MACPID(t) == 1) return 0;
    for (task *p = tasks; p; p = p->next) if (!p->dead && MACPID(p) == t->ppid) return t->ppid;
    return 1;
}

// The live processes, or the one with this macOS pid. tasks has the newest first: after an execve (one pid, two Windows
// processes) that is the new image, and the old one, which only waits for it, is left out.
static uint8_t *proc_list(DWORD pid, uint32_t *len) {
    xw_proc *v = NULL;
    uint32_t n = 0, cap = 0;
    for (task *t = tasks; t; t = t->next) {
        if (t->dead || (pid && MACPID(t) != pid)) continue;
        uint32_t k = 0;
        while (k < n && v[k].pid != MACPID(t)) k++;
        if (k < n) continue;
        if (n == cap) v = realloc(v, sizeof *v * (cap = cap ? 2 * cap : pid ? 1 : 128));
        xw_proc *p = &v[n++];
        memset(p, 0, sizeof *p);
        p->winpid = t->pid; p->pid = MACPID(t); p->ppid = parent_of(t);
        p->pgid = t->pgid ? t->pgid : p->pid; p->sid = t->sid;
        p->uid = t->uid; p->ruid = t->ruid_diff ? t->ruid : t->uid;
        p->tdev = t->tdev; p->start = t->start; p->nthreads = (uint32_t)t->nthreads;
        snprintf(p->comm, sizeof p->comm, "%s", t->comm);
        if (pid) break;
    }
    *len = n * (uint32_t)sizeof *v;
    return (uint8_t *)v;
}

// Threads: from one picture of the system, kept for half a second (ps and top ask about every thread in a row)
// It takes 5-20 ms (thousands of threads), so conn_main takes it before the big lock (picture_first) when a request will want it
static wp_proc *pic; static ULONGLONG pic_at;
static const wp_proc *proc_picture(void) {
    if (!pic) { pic = wp_snapshot(); pic_at = GetTickCount64(); }
    return pic;
}
static void picture_first(const uint8_t *msg, uint32_t len) {
    static SRWLOCK one = SRWLOCK_INIT;
    if (len < 36) return;
    int id = ((const mach_msg_header_t *)msg)->msgh_id;
    if (id != 3612 && !(id == 3405 && *(const uint32_t *)(msg + 32) == 10)) return;   // thread_info; task_info(TASK_SCHED_TIMESHARE_INFO)
    AcquireSRWLockExclusive(&one);
    if (!pic || GetTickCount64() - pic_at > 500) {
        wp_proc *n = wp_snapshot(), *old;
        AcquireSRWLockExclusive(&L); old = pic; pic = n; pic_at = GetTickCount64(); ReleaseSRWLockExclusive(&L);
        free(old);
    }
    ReleaseSRWLockExclusive(&one);
}

static void put_time(int32_t *w, uint64_t t100) {      // time_value_t: seconds, microseconds
    w[0] = (int32_t)(t100 / 10000000); w[1] = (int32_t)(t100 % 10000000 / 10);
}

// task_info's flavors that measure: 0, or a Mach error (KERN_INVALID_ARGUMENT for one not known)
static int task_measure(task *t, int flavor, int32_t *out, uint32_t *cnt) {
    FILETIME c, e, k = { 0 }, u = { 0 };
    if (t->proc) GetProcessTimes(t->proc, &c, &e, &k, &u);
    uint64_t user = (uint64_t)u.dwHighDateTime << 32 | u.dwLowDateTime, sys = (uint64_t)k.dwHighDateTime << 32 | k.dwLowDateTime;
    wp_mem vm;
    switch (flavor) {
    case 3:                            // TASK_THREAD_TIMES_INFO: user and system time of its live threads
        // macOS adds this to the ended threads' time (in the two flavors below). Windows's times are of both, so all
        // of it is here and none there: the sum is right
        put_time(out, user); put_time(out + 2, sys);
        *cnt = 4;
        return 0;
    case 5: {                          // TASK_BASIC_INFO_64: suspend count, virtual, resident (u64), times, policy
        wp_memory(t->proc, &vm);
        memcpy(out + 1, &vm.vsize, 8); memcpy(out + 3, &vm.rss, 8);
        out[9] = 1;                    // POLICY_TIMESHARE
        *cnt = 10;
        return 0;
    }
    case 20: {                         // MACH_TASK_BASIC_INFO: virtual, resident, resident_max (u64), times, policy, suspend count
        wp_memory(t->proc, &vm);
        memcpy(out, &vm.vsize, 8); memcpy(out + 2, &vm.rss, 8); memcpy(out + 4, &vm.peak_rss, 8);
        out[10] = 1;
        *cnt = 12;
        return 0;
    }
    case 2:                            // TASK_EVENTS_INFO: page faults; page-ins, COW faults, messages, calls, switches not counted: 0
        wp_memory(t->proc, &vm);
        out[0] = (int32_t)vm.faults;
        *cnt = 8;
        return 0;
    case 22: case 23: {                // TASK_VM_INFO, _PURGEABLE, up to phys_footprint
        // private pages are macOS's "internal", the rest "external". The footprint (top's MEM, Activity Monitor's
        // Memory) is Windows's private working set, Task Manager's "Memory". What is not measured is 0
        wp_memory(t->proc, &vm);
        uint64_t *q = (uint64_t *)out;
        q[0] = vm.vsize; out[3] = 4096; q[2] = vm.rss; q[3] = vm.peak_rss;
        q[6] = vm.private_rss; q[8] = vm.rss - vm.private_rss; q[18] = vm.private_rss;
        *cnt = 38;
        return 0;
    }
    case 10: {                         // TASK_SCHED_TIMESHARE_INFO: max, base, current priority, depressed, its priority
        const wp_proc *w = wp_find(proc_picture(), t->pid);
        if (!w) return KERN_TERMINATED;
        out[0] = 15; out[1] = out[2] = w->base_prio; out[4] = -1;   // Windows's levels (8: normal)
        *cnt = 5;
        return 0;
    }
    }
    return KERN_INVALID_ARGUMENT;
}

// A reply with an array of ports (task_threads, host_processor_sets, processor_set_tasks); put them in with add_port
static kmsg *reply_ports(int id, uint32_t room) {
    uint32_t size = 24 + 4 + OOL_DESC_SIZE + 8 + 4;
    kmsg *r = calloc(1, sizeof *r);
    r->size = size; r->data = calloc(1, size);
    mach_msg_header_t *h = (void *)r->data;
    h->msgh_bits = MACH_MSGH_BITS_COMPLEX; h->msgh_size = size; h->msgh_id = id + 100;
    *(uint32_t *)(r->data + 24) = 1;
    uint8_t *d = r->data + 28;         // the array's descriptor: address (the receiver's), copy, disposition, type, count
    d[9] = 1; d[10] = PORT_SEND; d[11] = MACH_MSG_OOL_PORTS_DESCRIPTOR;
    memcpy(d + OOL_DESC_SIZE, NDR_record, 8);
    r->rights = calloc(room ? room : 1, sizeof *r->rights);
    r->ool = calloc(1, sizeof *r->ool); r->oolsz = calloc(1, sizeof *r->oolsz);
    r->nool = 1;
    return r;
}
static void add_port(kmsg *r, port *p) {
    uint8_t *d = r->data + 28;
    r->rights[r->nrights++] = (right){ p, PORT_SEND };
    r->oolsz[0] = 4 * r->nrights;
    memcpy(d + 12, &r->nrights, 4);
    memcpy(d + OOL_DESC_SIZE + 8, &r->nrights, 4);
}
// task_threads(task) -> its macOS threads' ports, those that run now
static kmsg *reply_threads(int id, task *t) {
    kmsg *r = reply_ports(id, (uint32_t)t->nthreads);
    for (int i = 0; i < t->nthreads; i++) add_port(r, t->threads[i]);
    return r;
}
// processor_set_tasks(set) -> every live task's port; as in proc_list, one for each macOS pid
static kmsg *reply_tasks(int id) {
    uint32_t n = 0;
    for (task *t = tasks; t; t = t->next) n += !t->dead;
    kmsg *r = reply_ports(id, n);
    for (task *t = tasks; t; t = t->next) {
        int k = 0;
        while (k < r->nrights && MACPID(r->rights[k].p->ko_task) != MACPID(t)) k++;
        if (!t->dead && t->self && k == r->nrights) add_port(r, t->self);
    }
    return r;
}

// ---- the whole PC: host_statistics, the load ----
static double loadavg[3];              // over 1, 5 and 15 minutes
// The load: how many processors were busy. Windows counts no queue of ready threads, so unlike macOS's it stops at
// the number of processors. Called every 5 seconds (watchdog)
static void load_sample(void) {
    static uint64_t was_idle, was_all;
    static const double part[3] = { 0.0799556, 0.0165285, 0.0055401 };   // 1 - e^(-5 / 60), / 300, / 900
    FILETIME i, k, u;
    if (!GetSystemTimes(&i, &k, &u)) return;
    uint64_t idle = (uint64_t)i.dwHighDateTime << 32 | i.dwLowDateTime;      // the kernel's time counts the idle time too
    uint64_t all = ((uint64_t)k.dwHighDateTime << 32 | k.dwLowDateTime) + ((uint64_t)u.dwHighDateTime << 32 | u.dwLowDateTime);
    SYSTEM_INFO si; GetSystemInfo(&si);
    if (was_all && all > was_all) {
        double busy = si.dwNumberOfProcessors * (1.0 - (double)(idle - was_idle) / (double)(all - was_all));
        if (busy < 0) busy = 0;
        for (int n = 0; n < 3; n++) loadavg[n] += (busy - loadavg[n]) * part[n];
    }
    was_idle = idle; was_all = all;
}
// host_statistics, host_statistics64: 0, or a Mach error
static int host_measure(int id, int flavor, int32_t *out, uint32_t *cnt) {
    if (id == 216 && flavor == 1) {    // HOST_LOAD_INFO: the load, and the processors left for one more (of 1000)
        SYSTEM_INFO si; GetSystemInfo(&si);
        for (int n = 0; n < 3; n++) {
            out[n] = (int32_t)(loadavg[n] * 1000);
            out[3 + n] = (int32_t)(1000 * (si.dwNumberOfProcessors + 1 - loadavg[n]));
        }
        *cnt = 6;
        return 0;
    }
    if (id == 216 && flavor == 3) {    // HOST_CPU_LOAD_INFO: user, system, idle, nice, in 1/100 s, all processors' together
        FILETIME i, k, u;
        if (!GetSystemTimes(&i, &k, &u)) return KERN_FAILURE;
        uint64_t idle = (uint64_t)i.dwHighDateTime << 32 | i.dwLowDateTime, sys = ((uint64_t)k.dwHighDateTime << 32 | k.dwLowDateTime) - idle;
        out[0] = (int32_t)(uint32_t)(((uint64_t)u.dwHighDateTime << 32 | u.dwLowDateTime) / 100000);
        out[1] = (int32_t)(uint32_t)(sys / 100000); out[2] = (int32_t)(uint32_t)(idle / 100000);
        *cnt = 4;
        return 0;
    }
    if (id == 219 && flavor == 4) {    // HOST_VM_INFO64 (vm_statistics64), in pages. Windows's "available" is free, its
        // non-paged pool wired, the rest in use active. The event counts are Windows's, 32 bits; what it has none of is 0
        typedef LONG (NTAPI *query_t)(ULONG, PVOID, ULONG, PULONG);
        static query_t query;
        if (!query) query = (query_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQuerySystemInformation");
        PERFORMANCE_INFORMATION pi;
        uint32_t sp[128] = { 0 };      // SYSTEM_PERFORMANCE_INFORMATION
        if (!GetPerformanceInfo(&pi, sizeof pi)) return KERN_FAILURE;
        if (query && query(2, sp, sizeof sp, NULL) < 0) memset(sp, 0, sizeof sp);
        uint64_t *q = (uint64_t *)out;
        out[0] = (int32_t)pi.PhysicalAvailable; out[3] = (int32_t)pi.KernelNonpaged;
        out[1] = (int32_t)(pi.PhysicalTotal - pi.PhysicalAvailable - pi.KernelNonpaged);
        q[2] = sp[19]; q[4] = sp[20]; q[5] = sp[24]; q[6] = sp[15]; q[7] = sp[16];   // zero fills, pages read, written, faults, copies
        *cnt = 38;
        return 0;
    }
    return KERN_INVALID_ARGUMENT;
}

// thread_info: 0, or a Mach error
static int job_stopped(DWORD mac_pid) {                // Ctrl-Z, SIGSTOP: the 4th word of its signal mailbox (loader/signal.c)
    char n[64];
    snprintf(n, sizeof n, "Local\\xnuwin-sig-%ld", (long)mac_pid);
    HANDLE m = OpenFileMappingA(FILE_MAP_READ, FALSE, n);
    const volatile LONG *b = m ? MapViewOfFile(m, FILE_MAP_READ, 0, 0, 16) : NULL;
    int s = b && b[3];
    if (b) UnmapViewOfFile((void *)b);
    if (m) CloseHandle(m);
    return s;
}
static int thread_measure(port *p, int flavor, int32_t *out, uint32_t *cnt) {
    if (flavor != 3 && flavor != 10) return KERN_INVALID_ARGUMENT;
    // A thread made a moment ago may not be in the picture yet, nor have told its number (its port is made first): new, not ended.
    // Apple's H.264 decoder asks about each thread it has just made, and gives up without an answer.
    wp_thread fresh = { .state = 2, .prio = 8, .base_prio = 8 };
    if (p->ko_task ? !p->tid || p->ko_task->dead : p->ko != KO_THREAD) return KERN_TERMINATED;
    const wp_thread *w = p->ko_task ? wp_find_thread(wp_find(proc_picture(), p->ko_task->pid), p->tid) : &fresh;
    if (!w) {
        HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, p->tid);
        FILETIME c, e, k, u; DWORD code = 0;
        int alive = h && GetProcessIdOfThread(h) == p->ko_task->pid && GetExitCodeThread(h, &code) && code == STILL_ACTIVE && GetThreadTimes(h, &c, &e, &k, &u);
        if (h) CloseHandle(h);
        if (!alive) return KERN_TERMINATED;
        fresh.created = (uint64_t)c.dwHighDateTime << 32 | c.dwLowDateTime; fresh.kernel = (uint64_t)k.dwHighDateTime << 32 | k.dwLowDateTime;
        fresh.user = (uint64_t)u.dwHighDateTime << 32 | u.dwLowDateTime;
        w = &fresh;
    }
    if (flavor == 3) {                 // THREAD_BASIC_INFO: user, system time, cpu usage, policy, state, flags, suspends, sleep
        put_time(out, w->user); put_time(out + 2, w->kernel);
        // the usage (of 1000): over the thread's life, as Linux's ps has it (macOS: over its last seconds)
        out[4] = (int32_t)wp_share(w->user + w->kernel, w->created, 1000);
        out[5] = 1;                    // POLICY_TIMESHARE
        int waits = w->state == 5 || w->state == 6;
        out[6] = p->ko_task && job_stopped(MACPID(p->ko_task)) ? 2 : !waits ? 1 : w->reason == 5 || w->reason == 12 ? 2 : 3;   // running (or ready), stopped (Suspended), waiting
        out[8] = out[6] == 2;
        out[9] = out[6] == 3 ? (int32_t)wp_wait_seconds(w) : 0;
        *cnt = 10;
    } else {                           // THREAD_SCHED_TIMESHARE_INFO: max, base, current priority, depressed, its priority
        out[0] = 15; out[1] = w->base_prio; out[2] = w->prio; out[4] = -1;   // Windows's levels (8: normal)
        *cnt = 5;
    }
    return 0;
}
