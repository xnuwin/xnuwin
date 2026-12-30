// A null path is EFAULT in every call that takes one, not a crash (Chess opens one at its first move):  nullpath
extern int printf(const char *, ...), open(const char *, int, ...), access(const char *, int), stat(const char *, void *) __asm("_stat$INODE64"), lstat(const char *, void *) __asm("_lstat$INODE64"), chdir(const char *);
extern int mkdir(const char *, int), unlink(const char *), rename(const char *, const char *), link(const char *, const char *), symlink(const char *, const char *), rmdir(const char *);
extern int openat(int, const char *, int, ...), execve(const char *, void *, void *), truncate(const char *, long), chmod(const char *, int), statfs(const char *, void *) __asm("_statfs$INODE64");
extern long readlink(const char *, char *, unsigned long), getxattr(const char *, const char *, void *, unsigned long, unsigned, int), pathconf(const char *, int); extern int *__error(void);
static int bad; static char b[4096];
static void is(const char *w, long r) { int e = *__error(), ok = r == -1 && e == 14; bad |= !ok; printf("%s %s: %ld, errno %d\n", ok ? "ok  " : "FAIL", w, r, e); *__error() = 0; }
int main(void) {
    is("open", open(0, 0)); is("open for reading and writing", open(0, 0x602, 0644)); is("openat", openat(-2, 0, 0)); is("access", access(0, 0)); is("stat", stat(0, b)); is("lstat", lstat(0, b));
    is("chdir", chdir(0)); is("mkdir", mkdir(0, 0755)); is("rmdir", rmdir(0)); is("unlink", unlink(0)); is("rename from", rename(0, "/tmp/x")); is("rename to", rename("/tmp", 0));
    is("link", link("/tmp", 0)); is("symlink", symlink("/tmp", 0)); is("execve", execve(0, 0, 0)); is("truncate", truncate(0, 0)); is("chmod", chmod(0, 0755)); is("statfs", statfs(0, b));
    is("readlink", readlink(0, b, 99)); is("getxattr", getxattr(0, "a", b, 9, 0, 0)); is("pathconf", pathconf(0, 4));
    printf(bad ? "FAILED\n" : "all ok\n"); return bad;
}
