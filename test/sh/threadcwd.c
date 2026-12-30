// A thread's own current directory, and programs started in a folder (NSTask's way, and posix_spawn's):  threadcwd
extern int printf(const char *, ...), fflush(void *), strcmp(const char *, const char *), open(const char *, int, ...), close(int), read(int, void *, unsigned long);
extern int pipe(int *), mkdir(const char *, int), chdir(const char *), access(const char *, int), fork(void), waitpid(int, int *, int), usleep(unsigned), rename(const char *, const char *), unlink(const char *);
extern int pthread_chdir_np(const char *), pthread_fchdir_np(int), pthread_create(void *, void *, void *(*)(void *), void *), pthread_join(void *, void *);
extern char *getcwd(char *, unsigned long), *strcpy(char *, const char *); extern void exit(int), _exit(int); extern int *__error(void); extern long write(int, const void *, unsigned long);
extern int posix_spawn(int *, const char *, void *, void *, char **, char **), posix_spawn_file_actions_init(void *), posix_spawn_file_actions_adddup2(void *, int, int), posix_spawn_file_actions_addchdir_np(void *, const char *);
static int bad; static char b[1100], c[1100];
static void is(const char *w, const char *got, const char *want) { int f = strcmp(got, want); bad |= f != 0; printf("%s %s: %s%s%s\n", f ? "FAIL" : "ok  ", w, got, f ? ", want " : "", f ? want : ""); fflush(0); }
static void num(const char *w, int got, int want) { bad |= got != want; printf("%s %s: %d, want %d\n", got == want ? "ok  " : "FAIL", w, got, want); fflush(0); }
static const char *pwd(void) { return getcwd(b, sizeof b) ? b : "(none)"; }
static const char *run(const char *in) {              // /bin/pwd -P, started here or in a folder
    int p[2], pid = 0, st, n, k = 0; void *fa = 0; char *av[] = { "/bin/pwd", "-P", 0 }, *ev[] = { 0 };
    pipe(p); posix_spawn_file_actions_init(&fa); posix_spawn_file_actions_adddup2(&fa, p[1], 1);
    if (in) posix_spawn_file_actions_addchdir_np(&fa, in);
    int e = posix_spawn(&pid, "/bin/pwd", &fa, 0, av, ev); close(p[1]);
    while (!e && (n = read(p[0], c + k, 1000 - k)) > 0) k += n;
    close(p[0]); if (!e) waitpid(pid, &st, 0);
    c[k ? k - 1 : 0] = 0; if (e) strcpy(c, e == 2 ? "ENOENT" : "error"); return c;
}
static void *other(void *a) { (void)a; is("another thread: the process's", pwd(), "/private/tmp"); return 0; }
int main(void) {
    void *t; int st;
    mkdir("/tmp/tc", 0755); mkdir("/tmp/tc/sub", 0755); close(open("/tmp/tc/f", 0x201, 0644)); chdir("/tmp");
    num("set to a folder", pthread_chdir_np("/tmp/tc"), 0);
    is("getcwd", pwd(), "/private/tmp/tc"); num("a file by its name", access("f", 0), 0);
    num("rename in it", rename("f", "g"), 0); num("  is there", access("/tmp/tc/g", 0), 0); unlink("g");
    pthread_create(&t, 0, other, 0); pthread_join(t, 0);
    is("a program started from it", run(0), "/private/tmp/tc");
    num("on, by a relative name", pthread_chdir_np("sub"), 0); is("getcwd", pwd(), "/private/tmp/tc/sub");
    num("a missing one", pthread_chdir_np("/tmp/nothere"), -1); num("  errno", *__error(), 2);
    int pid = fork(); if (!pid) { int f = strcmp(pwd(), "/private/tmp/tc/sub"); _exit(f != 0); } waitpid(pid, &st, 0); num("a fork starts in it", st, 0);
    num("in the system volume", pthread_chdir_np("/System/Library/CoreServices"), 0); is("getcwd", pwd(), "/System/Library/CoreServices"); num("a file by its name", access("SystemVersion.plist", 0), 0);
    is("a program started from it", run(0), "/System/Library/CoreServices");
    num("back to the process's", pthread_fchdir_np(-1), 0); is("getcwd", pwd(), "/private/tmp");
    int fd = open("/tmp/tc", 0); num("by a file number", pthread_fchdir_np(fd), 0); is("getcwd", pwd(), "/private/tmp/tc"); pthread_fchdir_np(-1);
    is("posix_spawn in a folder", run("/tmp/tc/sub"), "/private/tmp/tc/sub"); is("  in the system volume", run("/System/Library"), "/System/Library"); is("  that is missing", run("/tmp/nothere"), "ENOENT");
    is("still here", pwd(), "/private/tmp"); exit(bad);
}
