// Wire protocol between the xnuwin loader (one per macOS process) and
// xnuwin-server (one per Windows session). One named-pipe connection per macOS
// thread; requests are synchronous, so a blocking receive only blocks the
// server thread serving that connection.
#pragma once
#include <stdint.h>

#define XNUWIN_PIPE_FMT "\\\\.\\pipe\\xnuwin-session-%lu"   // %lu = Windows session id

enum {
    OP_HELLO = 1,          // a[0] = thread port name made by OP_THREAD_PORT_NEW, or 0; a[1] macOS pid;
                           //   a[2] = 1 << 32 | uid (the process's identity, for audit tokens); a[3] = the thread's Windows id
                           //   -> o[0] task port, o[1] host port, o[2] thread port
    OP_PORT_ALLOCATE,      // a[0] = right                     -> o[0] name
    OP_PORT_DEALLOCATE,    // a[0] = name
    OP_PORT_MOD_REFS,      // a[0] = name, a[1] = right, a[2] = delta
    OP_PORT_INSERT_RIGHT,  // a[0] = name, a[1] = poly, a[2] = disposition
    OP_REPLY_PORT,         //                                  -> o[0] name
    OP_THREAD_PORT_NEW,    //                                  -> o[0] name (send right)
    OP_MSG,                // a[0] option, a[1] send_size, a[2] rcv_size, a[3] rcv_name, a[4] timeout
                           //   payload: message (send_size bytes) + OOL data, in descriptor order
                           //   reply payload: received message + trailer, then OOL data in order
    OP_SEM_SIGNAL,         // a[0] = semaphore
    OP_SEM_SIGNAL_ALL,     // a[0] = semaphore
    OP_SEM_WAIT,           // a[0] = semaphore
    OP_SEM_TIMEDWAIT,      // a[0] = semaphore, a[1] = sec, a[2] = nsec
    OP_SELF_PORT,          // a[0] = 1 task, 2 host, 3 thread (of this connection), 4 the audit session
                           //   -> o[0] name; adds a send-right reference, like the *_self_trap calls
    OP_PORT_WAIT,          // a[0] = receive right, a[1] = timeout (ms): wait until a message is queued, receive
                           //   nothing (kevent's EVFILT_MACHPORT) -> 0, MACH_RCV_TIMED_OUT, _PORT_DIED or _INVALID_NAME
    OP_PORT_TYPE,          // a[0] = name -> o[0] mach_port_type_t (MACH_PORT_TYPE_SEND, _RECEIVE, ...)
    OP_TASK_INHERIT,       // posix_spawn, before the child runs: a[0] = its Windows pid, a[1] 1: in a session of its own.
                           //   Its task gets the caller's
                           //   bootstrap and registered ports, then the payload's u32 pairs {which, name in the
                           //   caller}: which < 16 a special port, 100 + i registered port i
    OP_PROC_SET,           // once, before the program runs: a[0] macOS parent pid, a[1] process group, a[2] its controlling
                           //   terminal (a dev_t; 0: none); payload the program's macOS path (none: a fork child, as its
                           //   parent's), NUL, then what OP_PROC_ARGS gives
    OP_PROC_INFO,          // a[0] a macOS pid -> o[0] its parent, o[1] uid, o[2] process group, o[3] start (FILETIME);
                           //   payload its program's path; ret ESRCH (3) if no such process
    OP_TASK_FOR_PID,       // a[0] a macOS pid -> o[0] a send right to its task port (task_for_pid, task_name_for_pid);
                           //   ret KERN_FAILURE (5) if no such process
    OP_PID_FOR_TASK,       // a[0] a task port name -> o[0] its macOS pid; ret KERN_INVALID_ARGUMENT if not a task's
    OP_PROC_WATCH,         // kevent's EVFILT_PROC: a[0] a macOS pid, a[1] the image last seen (0: none yet), a[2] timeout
                           //   (ms) -> ret 0 nothing yet; 1 | seq << 8: an image newer than a[1] (an exec; with a[1] 0 the
                           //   current one); 2 | wait status << 8: it exited; 3: no such process
    OP_TIMER,              // mk_timer: a[0] 0 create (-> o[0] the name of its receive right) / 1 destroy / 2 arm
                           //   a[2] ns from now / 3 cancel (-> o[0] ns it had left, 0 if not armed); a[1] the timer
    OP_PORT_MEMBER,        // port sets: a[0] 0 insert / 1 extract / 2 move, a[1] the member, a[2] the set (move: 0, none)
    // memory entries (mach_make_memory_entry_64): shared memory as a port that holds a Windows section
    OP_MEMENTRY_NEW,       // a[0] a section handle in the caller, a[1] size, a[2] offset in the section, a[3] max
                           //   protection -> o[0] name of a send right to the new memory entry
    OP_MEMENTRY_MAP,       // a[0] name of a memory entry -> o[0] its section, as a handle in the caller (the caller
                           //   closes it), o[1] size, o[2] offset in the section, o[3] max protection
    OP_IOCONNECT_MAP,      // IOKit: a[0] name of a user client connection, a[1] memory type -> o[0] the memory's section,
                           //   as a handle in the caller (the caller closes it), o[1] size, o[2] offset in the section
                           //   (64 KB aligned: the framebuffer's VRAM starts after the display header)
    OP_IOCONNECT_TRAP,     // iokit_user_client_trap: a[0] connection name, a[1] trap index, a[2..5] p1..p4; payload p5, p6
                           //   (u64 each) -> ret: the kern_return_t
    OP_PORT_REQUEST_NOTIFY,// mach_port_request_notification: a[0] name, a[1] msgid (MACH_NOTIFY_PORT_DESTROYED 0x45,
                           //   MACH_NOTIFY_DEAD_NAME 0x48), a[2] sync, a[3] notify name, a[4] its disposition
                           //   (MAKE_SEND_ONCE 21, MOVE_SEND_ONCE 18) -> o[0] the previous request's right (0)
    OP_PROC_UID,           // setuid/seteuid: a[0] the new (effective) uid, for audit tokens
    OP_PROC_DIRTY,         // proc_*_dirty (PROC_INFO_CALL_DIRTYCONTROL): a[0] 1 track / 2 set / 3 get / 4 clear, a[1] a macOS
                           //   pid (0: this task), a[2] the flags or dirty bit -> o[0] (get) its flags
    OP_AUDIT,              // audit sessions: a[0] 0 set this task's (a[1] auid, a[2] asid; asid -1: a new session) -> o[0] asid;
                           //   1 the port of session a[1] (0: this task's) -> o[0] a send right; 2 join the session of port a[1]
                           //   -> o[0] asid, o[1] its auid; 7 the process with macOS pid a[1] -> o[0] its asid, o[1] its auid
    OP_PROGRAM_HELD,       // exec/posix_spawn: payload a program's macOS path -> ret 1 when it is held for crashing in a
                           //   loop (server.c, "crash loops"): the exec fails with EBADARCH, and launchd gives the job up
    OP_PORT_SET_CONTEXT,   // a[0] name (a receive right), a[1] context (mach_port_construct's MPO_CONTEXT_AS_GUARD)
    OP_PORT_NOTIFY,        // kevent's EVFILT_MACHPORT without a thread per port: a[0] 0 arm, a[1] a receive right (or
                           //   port set), a[2] a cookie: it fires once, on the next message (at once if one is queued),
                           //   or when the port dies or leaves the task (the cookie with bit 63 set) / 1 cancel that /
                           //   2 wait, a[1] ms (0: for ever), until some fired -> payload the cookies (u64), o[0] count
    OP_LOCK,               // advisory locks (fcntl F_SETLK/F_OFD_*, flock): a[0] a[1] the file (volume serial, file index;
                           //   flock's namespace has bit 63 of a[1] set), a[2] owner (a process's POSIX locks: 1 << 63 | its
                           //   macOS pid; an open file description's: its id), a[3] start, a[4] end (exclusive),
                           //   a[5] type (F_RDLCK 1, F_UNLCK 2, F_WRLCK 3) | what << 8: 0 set, 1 set and wait (a[5] >> 16:
                           //   at most that many ms; 0 for ever), 2 get, 3 drop all of the owner's on the file
                           //   -> ret 0, or a Darwin errno (EAGAIN 35: held by another; ETIMEDOUT 60); get: o[0] the type of
                           //   the first conflicting lock (F_UNLCK: none), o[1] start, o[2] end, o[3] its holder's macOS pid

    // ---- fileports (fileport_makeport / fileport_makefd): an fd as a Mach port, its object kept by xnuwin-server ----
    OP_FILEPORT_NEW,       // a[0] a handle in the caller (0: a socket, payload WSADuplicateSocket's protocol info made for the
                           //   server), a[1] the fd's kind, a[2] its open flags, a[3] socket family | type << 16 -> o[0] a send right
    OP_FILEPORT_GET,       // a[0] a fileport's name -> o[0] a handle in the caller (or payload: a socket's protocol info made for
                           //   the caller), o[1] kind, o[2] flags, o[3] family | type << 16

    // ---- the process list (ps, top, lsof: loader/procs.c) ----
    OP_PROC_LIST,          // a[0] a macOS pid (0: every process) -> payload xw_proc[] (none: no such process)
    OP_PROC_ARGS,          // a[0] a macOS pid -> payload int32 argc, then argv's strings, as its program was started
                           //   (a fork child: its parent's); ret ESRCH (3)
    OP_PROC_GROUP,         // a[0] 1 this task is in process group a[1] now / 2 it made a session (setsid: its own
                           //   group too, no terminal) / 3 its controlling terminal is a[1] (a dev_t; 0: none)
    OP_FIFO_OPEN,          // a[0], a[1] the FIFO's file (volume, index), a[2] 0 read / 1 write / 2 both, a[3] do not wait
                           //   -> ret 0 or a Darwin errno; o[0] the caller's handle, o[1] its number, o[2] opens of the other end
    OP_FIFO_PEER,          // a[0] a FIFO's number, a[1] an end (0 read, 1 write), a[2] opens seen -> ret 1: it is open
                           //   somewhere, or was opened since
    OP_FIFO_WRITE,         // a[0] a FIFO's number; payload: bytes (an O_RDWR fd's) -> o[0] how many went in (all or 0: full)
    OP_LOADAVG,            // -> o[0..2] the load over 1, 5 and 15 minutes, times 2048 (server/procs.c)
    OP_OSVARIANT,          // kern.osvariant_status: a[0] 1: set it to a[1], once (launchd does, at boot) -> o[0] the value
    OP_SEM_WAIT_SIGNAL,    // a[0] = semaphore to wait on, a[1] = one to signal first, a[2] = timed: a[3] = sec, a[4] = nsec
    OP_SHM_KEEP,           // POSIX shared memory lives until shm_unlink: a[0] 1 hold the section of this Windows name (payload) / 0 not
    OP_WORKINTERVAL,       // a work interval's port: a[0] 0 make one with flags a[1] -> o[0] a send right / 1 that of port a[1]
                           //   -> o[0] its flags; ret KERN_INVALID_ARGUMENT
    OP_EVENTLINK,          // event links (mach_eventlink_*): a[0] one end's port, a[1] 1 signal the other end | 2 wait, a[2] the
                           //   count seen before the wait, a[3] the count to signal (0: one more), a[4] ns to wait (0: for ever),
                           //   a[5] 1: don't -> ret 0, KERN_OPERATION_TIMED_OUT, _TERMINATED; o[0] this end's count

    // ---- mounted file systems (server/vfs.c). ret: 0, or a Darwin errno ----
    OP_MOUNT = 64,         // a[0] flags; payload "fstype\0mount point\0Windows image path\0root\0"
    OP_UNMOUNT,            // payload "mount point\0"
    OP_VFS_LOOKUP,         // a[0] mount id, a[1] 1 = follow a symlink in the last component; payload path in the mount
                           //   -> payload xw_vstat; or ret XW_REDIRECT, payload the macOS path to look up instead
    OP_VFS_READDIR,        // a[0] mount id, a[1] inode -> payload: entries, each xw_vstat, u16 name length, name, NUL, padded to 8
    OP_VFS_READLINK,       // a[0] mount id, a[1] inode -> payload: the target
    OP_VFS_OPEN,           // a[0] mount id, a[1] inode -> o[0] a section handle in the caller (read-only), o[1] size,
                           //   o[2] where the file starts in the section (the system volume: one section for all)
    OP_VFS_PATH,           // a[0] mount id, a[1] inode -> payload: its path in the mount, "/a/b" ("" the root): fsgetpath

    // ---- the shared region (server/shreg.c): dyld's shared cache, mapped by every process ----
    OP_SR_MAP,             // shared_region_map_and_slide_2_np: a[0] slide, a[1] files, a[2] mappings;
                           //   payload xw_srfile[files], xw_srmap[mappings], then the contents of each
                           //   mapping of a file with mid -1 (data_len)
                           //   -> payload xw_srview[], o[0] slide (as OP_SR_GET)
    OP_SR_GET,             // -> payload xw_srview[] (none: no shared region yet), o[0] slide

};

// A process in OP_PROC_LIST. Times and memory are Windows's to say, by winpid (common/winproc.h).
typedef struct {
    uint32_t winpid, pid, ppid, pgid, sid, uid, ruid;
    uint32_t tdev;                     // its controlling terminal's dev_t; 0: none
    uint64_t start;                    // FILETIME
    uint32_t nthreads, pad;            // its macOS threads that run
    char comm[40];                     // its program's file name ("": not known yet)
} xw_proc;

// a file of the cache; mid -1: no file, the mapping's bytes come with the request (dyld's dynamic region)
typedef struct { int32_t mid; uint32_t nmaps; uint64_t ino; } xw_srfile;
typedef struct {                       // a mapping, as dyld asks for it (address not slid)
    uint64_t addr, size, fileoff;
    uint64_t slide_off;                // its slide info: at this offset of the same file (slide_len bytes)
    uint32_t maxprot, initprot, slide_len, data_len;
} xw_srmap;
typedef struct {                       // a mapping, as made: map section+offset at addr (slid)
    uint64_t addr, size, offset, section;   // section: a handle in the caller (read and execute)
    uint64_t fileoff;                  // where it is in its cache file
    uint32_t file, maxprot, initprot, pad;
} xw_srview;
#define XW_REDIRECT (-1)   // a symlink: look up the payload path from the start (it may leave the mount)

// The mount table, in a named section every loader maps read-only: routing a
// path needs no request. The server owns it and rewrites it on (un)mount.
#define XNUWIN_MOUNTS_FMT "Local\\xnuwin-mounts-%lu"   // %lu = Windows session id
#define XW_MAX_MOUNTS 32
typedef struct {
    volatile int32_t gen;              // odd while the server writes
    int32_t count;
    struct { int32_t id, flags; char fstype[16]; char point[1000]; } m[XW_MAX_MOUNTS];   // point: normalized macOS path
    // The mount on / (the system volume) excludes the data volume's paths, as macOS's firmlinks
    // do: under these (and xnuwin's own /.name folders) a path is the root folder's, on NTFS.
    int32_t nfirm;
    char firm[32][160];                // without the leading /
} xw_mounts;

// What stat needs of a file in a mounted file system
typedef struct {
    uint64_t ino, size, atime_ns, mtime_ns, ctime_ns, btime_ns;
    uint32_t mode, uid, gid, nlink, flags, dev;
} xw_vstat;

typedef struct { uint32_t op, len; uint64_t a[6]; } xw_req;          // + len bytes of payload
typedef struct { int64_t ret; uint32_t len, pad; uint64_t o[4]; } xw_resp; // + len bytes of payload

// ---- Mach message layout (shared by both sides) -------------------------------
typedef struct {
    uint32_t msgh_bits, msgh_size, msgh_remote_port, msgh_local_port, msgh_voucher_port;
    int32_t msgh_id;
} mach_msg_header_t;

#define MACH_MSGH_BITS_COMPLEX 0x80000000u
#define MACH_MSG_PORT_DESCRIPTOR 0
#define MACH_MSG_OOL_DESCRIPTOR 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR 2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR 3
// 64-bit descriptor sizes; the type is always the byte at offset 11
#define PORT_DESC_SIZE 12      // name(4) pad1(4) pad2(2) disposition(1) type(1)
#define OOL_DESC_SIZE 16       // address(8) deallocate(1) copy(1) pad1(1) type(1) size(4)
#define DESC_TYPE(d) (((const uint8_t *)(d))[11])
// Out-of-line data travels after the message, in descriptor order: OOL memory as its bytes, an OOL
// port array (OOL_PORTS: address, deallocate, copy, disposition, type, count) as its u32 names
#define DESC_IS_OOL(t) ((t) == MACH_MSG_OOL_DESCRIPTOR || (t) == MACH_MSG_OOL_VOLATILE_DESCRIPTOR || (t) == MACH_MSG_OOL_PORTS_DESCRIPTOR)
#define DESC_OOL_BYTES(d) (DESC_TYPE(d) == MACH_MSG_OOL_PORTS_DESCRIPTOR ? 4 * *(const uint32_t *)((const uint8_t *)(d) + 12) \
                                                                    : *(const uint32_t *)((const uint8_t *)(d) + 12))
