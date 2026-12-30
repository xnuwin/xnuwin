// macOS x86_64 program: Spotlight's server, mds, in our own words: Finder's search, "Recents" and the other questions
// asked with NSMetadataQuery/MDQuery/mdfind get real answers.
// Apple's Intel mds can't run here: its code is encrypted (__TEXT is SG_PROTECTED_VERSION_1), and only Apple's
// kernel decrypts it. tools/setup-session.ps1 puts this program over Apple's mds (as a copy in the root).
//
// What it searches: names, kinds, dates, sizes, tags and the text of plain-text files up to 256 KB, in /Users (without
// Library folders and hidden files), /Applications, /System/Applications, the apps in CoreServices, and /Volumes. It keeps a
// list of those files in memory (session "index" below) and re-reads a folder when its date changed. Whether a file
// fits a question is decided by Apple's own evaluator in Metadata.framework (_MDSimpleQueryObjectMatches), which asks
// value() here for a file's properties.
//
// The protocol (macOS 15's Metadata.framework, client side):
// - {message: "GetClientPort"} -> {clientPort: send right}: the port for old MIG requests, each answered with an error.
// - {message: "openQuery", params, streamConnection}: params is an MDPlistBytes with one dictionary (the question, its
//   places, the attributes whose values are wanted with each hit). An empty reply; the hits go over streamConnection:
//   {message: "queryResults", status: 0, oidVector, valueArray}. oidVector is a list of commands of 64-bit words: a
//   head (bits 0-15 the number of words that follow, 16-31 the opcode, 32-63 the store's tag), then file numbers.
//   Opcodes: 0xadd new hits, 0xc8d changed ones, 0xde1 gone ones, 0xe01 (tag 0, no words) "all found so far".
//   valueArray is an MDPlistBytes: for command i (of 0xadd and 0xc8d) plist i, an array with one array of values a hit.
// - {message: "requestStoreProperties", oids} / "requestAllStoresProperties" -> {status, storeTokens, plistBytes}:
//   which volume (st_dev) a tag means; a hit's path is then /.vol/<device>/<file number>.
// - {message: "FetchAttributes", fetchParams: plists attributes and options, oids} -> {status, plistBytes}: for command
//   i plist i, an array with one array of values a file (kCFNull: it has none).
// - {message: "FetchItems", fetchParams: plists paths and options} -> {status, oids}
// - {message: "Schema"} -> {schema}: an MDPlistContainer with one dictionary: SCHEMA (Metadata.framework's schema.plist:
//   each attribute's type, the attributes of each kind of file), LOCALIZED_STRINGS (their names), BUNDLE_PATHS, GENERATION
// Other messages get an empty reply when they want one.
// Its log: /private/var/log/mds-stub.log (the first 500 lines). It has no questions and no file names in it, unless
// the file /private/var/log/mds-debug exists.
typedef unsigned long size_t;
typedef unsigned int mach_port_t;
typedef int kern_return_t;
typedef void *xpc_object_t;
typedef const void *CF;
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;
int snprintf(char *, size_t, const char *, ...);
size_t strlen(const char *);
int strcmp(const char *, const char *);
int strncmp(const char *, const char *, size_t);
char *strstr(const char *, const char *);
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
void *malloc(size_t);
void free(void *);
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
extern mach_port_t mach_task_self_;
kern_return_t task_get_special_port(mach_port_t, int, mach_port_t *);
kern_return_t mach_port_allocate(mach_port_t, unsigned, mach_port_t *);
kern_return_t mach_port_insert_right(mach_port_t, mach_port_t, mach_port_t, unsigned);
kern_return_t mach_msg(void *, int, unsigned, unsigned, mach_port_t, unsigned, mach_port_t);
int pthread_create(void *, const void *, void *(*)(void *), void *);
int pthread_mutex_lock(void *);
int pthread_mutex_unlock(void *);
int getpid(void);
int close(int);
int usleep(unsigned);
long read(int, void *, size_t);
long write(int, const void *, size_t);
unsigned long long mach_absolute_time(void);

#define F(ret, name, ...) static ret (*name)(__VA_ARGS__)
F(int, open_, const char *, int, ...);
F(xpc_object_t, conn_create, const char *, void *, u64);
F(void, conn_set_handler, xpc_object_t, void *);
F(void, conn_resume, xpc_object_t);
F(void, conn_cancel, xpc_object_t);
F(u32, conn_euid, xpc_object_t);
F(char *, copy_description, xpc_object_t);
F(void *, getpwuid_, u32);
F(CF, CFCopyDescription_, CF);
F(xpc_object_t, get_type, xpc_object_t);
F(xpc_object_t, reply_create, xpc_object_t);
F(xpc_object_t, remote_conn, xpc_object_t);
F(const char *, dict_get_string, xpc_object_t, const char *);
F(const void *, dict_get_data, xpc_object_t, const char *, size_t *);
F(void, dict_set_send, xpc_object_t, const char *, mach_port_t);
F(void, conn_send, xpc_object_t, xpc_object_t);
F(void, xrelease, xpc_object_t);
F(long, fsgetpath_, char *, size_t, void *, u64);
F(xpc_object_t, dict_get_value, xpc_object_t, const char *);
F(xpc_object_t, conn_from_endpoint, xpc_object_t);
F(xpc_object_t, dict_create, void *, void *, size_t);
F(void, dict_set_string, xpc_object_t, const char *, const char *);
F(void, dict_set_int64, xpc_object_t, const char *, i64);
F(void, dict_set_data, xpc_object_t, const char *, const void *, size_t);
F(void, dmain, void);
F(void, msg_destroy, void *);
F(kern_return_t, check_in, mach_port_t, const char *, mach_port_t *);
F(kern_return_t, move_member, mach_port_t, mach_port_t, mach_port_t);
// files
struct stat64 { int dev; u16 mode, nlink; u64 ino; u32 uid, gid; int rdev, pad; i64 atim[2], mtim[2], ctim[2], birth[2];
                i64 size, blocks; int blksize; u32 flags, gen; int spare; i64 qspare[2]; };
struct dirent64 { u64 ino, seekoff; u16 reclen, namlen; u8 type; char name[1024]; };
F(void *, opendir_, const char *);
F(struct dirent64 *, readdir_, void *);
F(int, closedir_, void *);
F(int, lstat_, const char *, struct stat64 *);
F(int, stat_, const char *, struct stat64 *);
F(long, getxattr_, const char *, const char *, void *, size_t, u32, int);
F(void *, realloc_, void *, size_t);
F(int, access_, const char *, int);
// CoreFoundation
F(void, CFRelease_, CF);
F(CF, CFRetain_, CF);
F(size_t, CFGetTypeID_, CF);
F(CF, CFStringCreateWithCString_, CF, const char *, u32);
F(CF, CFStringCreateWithBytes_, CF, const void *, long, u32, u8);
F(u8, CFStringGetCString_, CF, char *, long, u32);
F(long, CFStringGetLength_, CF);
F(size_t, CFStringGetTypeID_, void);
F(CF, CFArrayCreateMutable_, CF, long, const void *);
F(void, CFArrayAppendValue_, CF, CF);
F(long, CFArrayGetCount_, CF);
F(CF, CFArrayGetValueAtIndex_, CF, long);
F(size_t, CFArrayGetTypeID_, void);
F(size_t, CFDictionaryGetTypeID_, void);
F(CF, CFDictionaryCreateMutable_, CF, long, const void *, const void *);
F(void, CFDictionarySetValue_, CF, CF, CF);
F(CF, CFDictionaryGetValue_, CF, CF);
F(CF, CFNumberCreate_, CF, long, const void *);
F(size_t, CFNumberGetTypeID_, void);
F(u8, CFNumberGetValue_, CF, long, void *);
F(CF, CFDateCreate_, CF, double);
F(CF, CFDataCreate_, CF, const void *, long);
F(CF, CFPropertyListCreateWithData_, CF, CF, size_t, long *, CF *);
F(CF, CFURLCreateFromFileSystemRepresentation_, CF, const void *, long, u8);
F(CF, CFBundleCopyInfoDictionaryInDirectory_, CF);
static const void *k_arraycb, *k_dkeycb, *k_dvalcb;
static CF k_true, k_null;
// Metadata.framework and MetadataUtilities.framework
F(void *, evaluator_create, CF, void *, int, CF);
F(int, evaluator_matches, void *, void *);
F(void, evaluator_free, void *);
F(CF, pb_create_trusted, CF, const void *, int, int);
F(CF, pb_create, CF, int);
F(int, pb_append, CF, CF);
F(const void *, pb_bytes, CF);
F(int, pb_count, CF);
F(CF, pb_plist, CF, long);
F(const u64 *, oa_words, CF);
F(int, oa_count, CF);
F(size_t, oa_type, void);
static CF k_query, k_scopes, k_attrs, k_items, k_live, k_maxcount;        // the dictionary's keys
static CF k_home, k_computer, k_network, k_myfiles, k_mylocal, k_allidx, k_computeridx, k_networkidx;   // places
static CF k_storedev, k_volfs, languages;

static void *t_conn, *t_dict;
static mach_port_t client_port;
static int logfd = -1, logged, debug;

static void say(const char *s) {
    if (logfd < 0 || (logged++ > 500 && !debug)) return;
    write(logfd, s, strlen(s));
}
static double now_ms(void) { return (double)mach_absolute_time() / 1e6; }   // (nanoseconds, on Intel)
static char *dup_(const char *s) { size_t n = strlen(s) + 1; char *p = malloc(n); memcpy(p, s, n); return p; }
static int ends(const char *s, const char *e) { size_t a = strlen(s), b = strlen(e); return a >= b && !strcmp(s + a - b, e); }
static int low(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static CF str(const char *s) { return CFStringCreateWithCString_(0, s, 0x08000100); }
static CF num(i64 v) { return CFNumberCreate_(0, 4, &v); }
static CF array(void) { return CFArrayCreateMutable_(0, 0, k_arraycb); }
static void put(CF a, CF v) { CFArrayAppendValue_(a, v ? v : k_null); if (v) CFRelease_(v); }   // v's reference goes to a
static int is_string(CF v) { return v && CFGetTypeID_(v) == CFStringGetTypeID_(); }

// ---- a file's type: extension, type, what it conforms to, kind. No question to LaunchServices: lsd itself waits for
// an answer from here when it builds its list of apps.
#define PKG "com.apple.package public.directory public.item"
#define DOCT "public.data public.item public.content"
#define IMG "public.image public.data public.item public.content"
#define TXT "public.plain-text public.text public.data public.item public.content"
#define SRC "public.source-code " TXT
#define MOV "public.movie public.audiovisual-content public.data public.item public.content"
#define AUD "public.audio public.audiovisual-content public.data public.item public.content"
#define ARC "public.archive public.data public.item"
#define FNT "public.font public.data public.item public.content"
static const struct type { const char *ext, *uti, *tree, *kind; char pkg, text; } types[] = {
    { "app", "com.apple.application-bundle", "com.apple.application public.executable com.apple.localizable-name-bundle com.apple.bundle " PKG, "Application", 1, 0 },
    { "bundle", "com.apple.generic-bundle", "com.apple.bundle " PKG, "Bundle", 1, 0 },
    { "framework", "com.apple.framework", "com.apple.bundle public.directory public.item", "Framework", 1, 0 },
    { "plugin", "com.apple.plugin", "com.apple.bundle " PKG, "Plug-in", 1, 0 },
    { "kext", "com.apple.kernel-extension", "com.apple.bundle " PKG, "Kernel Extension", 1, 0 },
    { "prefpane", "com.apple.systempreference.prefpane", "com.apple.bundle " PKG, "Preference Pane", 1, 0 },
    { "saver", "com.apple.systempreference.screen-saver", "com.apple.bundle " PKG, "Screen Saver", 1, 0 },
    { "rtfd", "com.apple.rtfd", "public.composite-content public.content com.apple.package public.directory public.item", "Rich Text Document with Attachments", 1, 0 },
    { "pages", "com.apple.iwork.pages.pages", "public.composite-content public.content public.data public.item", "Pages Document", 1, 0 },
    { "numbers", "com.apple.iwork.numbers.numbers", "public.spreadsheet public.content public.data public.item", "Numbers Spreadsheet", 1, 0 },
    { "key", "com.apple.iwork.keynote.key", "public.presentation public.content public.data public.item", "Keynote Presentation", 1, 0 },
    { "photoslibrary", "com.apple.photos.library", PKG, "Photos Library", 1, 0 },
    { "xcodeproj", "com.apple.xcode.project", PKG, "Xcode Project", 1, 0 },
    { "workflow", "com.apple.automator-workflow", PKG, "Workflow", 1, 0 },
    { "txt", "public.plain-text", "public.text " DOCT, "Plain Text Document", 0, 1 },
    { "text", "public.plain-text", "public.text " DOCT, "Plain Text Document", 0, 1 },
    { "log", "com.apple.log", TXT, "Log File", 0, 1 },
    { "md", "net.daringfireball.markdown", TXT, "Markdown Document", 0, 1 },
    { "csv", "public.comma-separated-values-text", "public.delimited-values-text " TXT, "CSV Document", 0, 1 },
    { "rtf", "public.rtf", "public.text " DOCT, "Rich Text Document", 0, 1 },
    { "html", "public.html", "public.text " DOCT, "HTML text", 0, 1 },
    { "htm", "public.html", "public.text " DOCT, "HTML text", 0, 1 },
    { "webloc", "com.apple.web-internet-location", "com.apple.internet-location public.data public.item", "Web Internet Location", 0, 0 },
    { "xml", "public.xml", "public.text " DOCT, "XML Document", 0, 1 },
    { "json", "public.json", "public.text " DOCT, "JSON Document", 0, 1 },
    { "plist", "com.apple.property-list", DOCT, "Property List", 0, 0 },
    { "c", "public.c-source", SRC, "C Source File", 0, 1 },
    { "h", "public.c-header", SRC, "C Header Source File", 0, 1 },
    { "m", "public.objective-c-source", SRC, "Objective-C Source File", 0, 1 },
    { "cpp", "public.c-plus-plus-source", SRC, "C++ Source File", 0, 1 },
    { "swift", "public.swift-source", SRC, "Swift Source File", 0, 1 },
    { "rs", "org.rust-lang.rust", SRC, "Rust Source File", 0, 1 },
    { "js", "com.netscape.javascript-source", SRC, "JavaScript File", 0, 1 },
    { "css", "public.css", TXT, "CSS File", 0, 1 },
    { "py", "public.python-script", "public.script " SRC, "Python Script", 0, 1 },
    { "rb", "public.ruby-script", "public.script " SRC, "Ruby Script", 0, 1 },
    { "sh", "public.shell-script", "public.script " SRC, "Shell Script", 0, 1 },
    { "command", "com.apple.terminal.shell-script", "public.shell-script public.script " SRC, "Terminal Shell Script", 0, 1 },
    { "pdf", "com.adobe.pdf", "public.composite-content " DOCT, "PDF Document", 0, 0 },
    { "doc", "com.microsoft.word.doc", DOCT, "Microsoft Word 97 - 2004 Document", 0, 0 },
    { "docx", "org.openxmlformats.wordprocessingml.document", "public.composite-content " DOCT, "Microsoft Word Document", 0, 0 },
    { "xls", "com.microsoft.excel.xls", "public.spreadsheet " DOCT, "Microsoft Excel 97 - 2004 Workbook", 0, 0 },
    { "xlsx", "org.openxmlformats.spreadsheetml.sheet", "public.spreadsheet " DOCT, "Microsoft Excel Workbook", 0, 0 },
    { "ppt", "com.microsoft.powerpoint.ppt", "public.presentation " DOCT, "Microsoft PowerPoint 97 - 2004 Presentation", 0, 0 },
    { "pptx", "org.openxmlformats.presentationml.presentation", "public.presentation " DOCT, "Microsoft PowerPoint Presentation", 0, 0 },
    { "png", "public.png", IMG, "PNG image", 0, 0 },
    { "jpg", "public.jpeg", IMG, "JPEG image", 0, 0 },
    { "jpeg", "public.jpeg", IMG, "JPEG image", 0, 0 },
    { "gif", "com.compuserve.gif", IMG, "GIF image", 0, 0 },
    { "tif", "public.tiff", IMG, "TIFF image", 0, 0 },
    { "tiff", "public.tiff", IMG, "TIFF image", 0, 0 },
    { "heic", "public.heic", "public.heif-standard " IMG, "HEIF Image", 0, 0 },
    { "webp", "org.webmproject.webp", IMG, "WebP Image", 0, 0 },
    { "bmp", "com.microsoft.bmp", IMG, "Windows BMP image", 0, 0 },
    { "svg", "public.svg-image", "public.xml public.text " IMG, "SVG document", 0, 1 },
    { "psd", "com.adobe.photoshop-image", IMG, "Adobe Photoshop file", 0, 0 },
    { "icns", "com.apple.icns", IMG, "Apple icon image", 0, 0 },
    { "mp4", "public.mpeg-4", MOV, "MPEG-4 movie", 0, 0 },
    { "m4v", "com.apple.m4v-video", "public.mpeg-4 " MOV, "Apple MPEG-4 movie", 0, 0 },
    { "mov", "com.apple.quicktime-movie", MOV, "QuickTime movie", 0, 0 },
    { "avi", "public.avi", MOV, "AVI Movie", 0, 0 },
    { "mkv", "org.matroska.mkv", MOV, "Matroska Video", 0, 0 },
    { "webm", "org.webmproject.webm", MOV, "WebM Video", 0, 0 },
    { "mp3", "public.mp3", AUD, "MP3 audio", 0, 0 },
    { "m4a", "com.apple.m4a-audio", "public.mpeg-4-audio " AUD, "Apple MPEG-4 audio", 0, 0 },
    { "wav", "com.microsoft.waveform-audio", AUD, "Waveform audio", 0, 0 },
    { "aif", "public.aiff-audio", AUD, "AIFF audio", 0, 0 },
    { "aiff", "public.aiff-audio", AUD, "AIFF audio", 0, 0 },
    { "flac", "org.xiph.flac", AUD, "FLAC audio", 0, 0 },
    { "zip", "public.zip-archive", "com.pkware.zip-archive " ARC, "ZIP archive", 0, 0 },
    { "gz", "org.gnu.gnu-zip-archive", ARC, "gzip compressed archive", 0, 0 },
    { "tgz", "org.gnu.gnu-zip-tar-archive", ARC, "gzip compressed archive", 0, 0 },
    { "tar", "public.tar-archive", ARC, "tar archive", 0, 0 },
    { "7z", "org.7-zip.7-zip-archive", ARC, "7-Zip archive", 0, 0 },
    { "dmg", "com.apple.disk-image-udif", "com.apple.disk-image public.disk-image " ARC, "Disk Image", 0, 0 },
    { "iso", "public.iso-image", "public.disk-image " ARC, "ISO Disk Image", 0, 0 },
    { "pkg", "com.apple.installer-package-archive", "public.data public.item", "Installer package", 1, 0 },
    { "ttf", "public.truetype-ttf-font", "public.truetype-font " FNT, "TrueType font", 0, 0 },
    { "otf", "public.opentype-font", FNT, "OpenType font", 0, 0 },
    { "ttc", "public.truetype-collection-font", "public.font-collection " FNT, "TrueType font collection", 0, 0 },
    { "eml", "com.apple.mail.email", "public.email-message public.message public.data public.item", "Email Message", 0, 0 },
    { "vcf", "public.vcard", "public.contact public.text " DOCT, "vCard", 0, 1 },
    { "ics", "com.apple.ical.ics", "public.calendar-event public.text " DOCT, "ICS file", 0, 1 },
    { "epub", "org.idpf.epub-container", "public.ebook public.composite-content " DOCT, "EPUB", 0, 0 },
    { "savedsearch", "com.apple.finder.smart-folder", "com.apple.saved-search public.data public.item", "Smart Folder", 0, 0 },
};
static const struct type t_folder = { "", "public.folder", "public.directory public.item", "Folder", 0, 0 };
static const struct type t_exec = { "", "public.unix-executable", "public.executable public.data public.item", "Unix Executable File", 0, 0 };
static const struct type t_data = { "", "public.data", "public.item", "Document", 0, 0 };
static const struct type t_link = { "", "public.symlink", "public.item", "Alias", 0, 0 };
static const struct type *type_of(const char *name, u32 mode) {
    const char *dot = 0;
    for (const char *p = name; *p; p++) if (*p == '.' && p > name) dot = p + 1;
    int dir = (mode & 0170000) == 0040000;
    if ((mode & 0170000) == 0120000) return &t_link;
    if (dot && *dot)
        for (size_t i = 0; i < sizeof types / sizeof *types; i++) {
            const char *a = dot, *b = types[i].ext;
            while (*a && low(*a) == *b) a++, b++;
            if (!*a && !*b && (types[i].pkg || !dir)) return &types[i];
        }
    if (dir) return &t_folder;
    return (mode & 0111) && !dot ? &t_exec : &t_data;
}

// ---- the index: every file it knows, in a tree of folders
struct item {
    struct item *parent, *child, *next, *hname, *hid;     // the tree; the two hash chains
    char *path; const char *name;
    const struct type *type;
    struct stat64 st;
    u8 dir, apps, seen;                                    // a folder to read; only its apps count; found by this reading
    i64 readtime[2];                                       // the folder's date when it was read
    u32 changed;                                           // the index's version of its last change
};
#define NHASH 65536
static struct item *by_name[NHASH], *by_id[NHASH], top;
static u64 index_lock[8] = { 0x32AAABA7 };                 // PTHREAD_MUTEX_INITIALIZER
static u32 version = 1;
static int nitems;
static double read_at = -1e9, stat_at = -1e9, stat_took;
static struct { u32 dev; } stores[32];
static int nstores;
#define TAG0 0x1000u
static u32 tag_of(u32 dev) {                               // the tag of a volume; the index's lock held
    for (int i = 0; i < nstores; i++) if (stores[i].dev == dev) return TAG0 + i;
    if (nstores == 32) return 0;
    stores[nstores].dev = dev;
    return TAG0 + nstores++;
}
static u32 hash_name(const struct item *dir, const char *s) {
    u64 h = (u64)(size_t)dir >> 4;
    while (*s) h = (h ^ (u8)*s++) * 0x100000001b3ull;
    return (u32)(h ^ h >> 29) % NHASH;
}
static u32 hash_id(u32 dev, u64 ino) { u64 h = (ino ^ (u64)dev << 40) * 0x9E3779B97F4A7C15ull; return (u32)(h >> 40) % NHASH; }
static void id_add(struct item *it) { struct item **b = &by_id[hash_id(it->st.dev, it->st.ino)]; it->hid = *b; *b = it; }
static void id_del(struct item *it) {
    for (struct item **p = &by_id[hash_id(it->st.dev, it->st.ino)]; *p; p = &(*p)->hid) if (*p == it) { *p = it->hid; return; }
}
static struct item *find_id(u32 dev, u64 ino) {
    for (struct item *i = by_id[hash_id(dev, ino)]; i; i = i->hid) if (i->st.ino == ino && (u32)i->st.dev == dev) return i;
    return 0;
}
static void drop(struct item *it) {                        // it and what is in it, already out of its parent's list
    while (it->child) { struct item *c = it->child; it->child = c->next; drop(c); }
    id_del(it);
    for (struct item **p = &by_name[hash_name(it->parent, it->name)]; *p; p = &(*p)->hname) if (*p == it) { *p = it->hname; break; }
    free(it->path); free(it);
    nitems--; version++;
}
static int same(const struct stat64 *a, const struct stat64 *b) {
    return a->ino == b->ino && a->dev == b->dev && a->size == b->size && a->mtim[0] == b->mtim[0] && a->mtim[1] == b->mtim[1] &&
           a->ctim[0] == b->ctim[0] && a->ctim[1] == b->ctim[1] && a->flags == b->flags && a->mode == b->mode;
}
static struct item *entry(struct item *dir, const char *path, const char *name) {   // finds or makes; 0: not there
    struct stat64 st;
    if (lstat_(path, &st)) return 0;
    if ((st.mode & 0170000) == 0120000 && ends(name, ".app")) stat_(path, &st);      // (an app that is a link: Safari)
    struct item *it;
    for (it = by_name[hash_name(dir, name)]; it; it = it->hname) if (it->parent == dir && !strcmp(it->name, name)) break;
    if (it) {
        if (!same(&it->st, &st)) { id_del(it); it->st = st; id_add(it); it->changed = ++version; it->type = type_of(name, st.mode); }
        return it;
    }
    it = malloc(sizeof *it);
    memset(it, 0, sizeof *it);
    it->path = dup_(path);
    it->name = it->path + strlen(path) - strlen(name);
    it->st = st; it->parent = dir; it->type = type_of(name, st.mode);
    it->dir = (st.mode & 0170000) == 0040000 && !it->type->pkg;
    it->readtime[0] = -1;
    it->next = dir->child; dir->child = it;
    struct item **b = &by_name[hash_name(dir, it->name)]; it->hname = *b; *b = it;
    id_add(it); tag_of(st.dev);
    it->changed = ++version; nitems++;
    return it;
}
static int is_home(const struct item *it) { return it->parent && it->parent->parent == &top && !strcmp(it->parent->path, "/Users"); }
#define MAXITEMS 300000
static void read_dir(struct item *d, int depth, int all) {
    if (depth > 40 || nitems > MAXITEMS) return;
    int known = d->readtime[0] == d->st.mtim[0] && d->readtime[1] == d->st.mtim[1];
    if (!known || all) {
        void *h = opendir_(d->path);
        if (h) {
            for (struct item *c = d->child; c; c = c->next) c->seen = 0;
            struct dirent64 *e;
            char p[1024];
            while ((e = readdir_(h))) {
                if (e->name[0] == '.' || !strcmp(e->name, "Icon\r")) continue;
                if (is_home(d) && !strcmp(e->name, "Library")) continue;
                if (d->apps && !ends(e->name, ".app")) continue;
                if (snprintf(p, sizeof p, "%s/%s", d->path, e->name) >= (int)sizeof p) continue;
                struct item *c = entry(d, p, e->name);
                if (c && (c->st.flags & 0x8000)) continue;                              // UF_HIDDEN
                if (c) c->seen = 1;
            }
            closedir_(h);
            for (struct item **q = &d->child; *q;) {
                struct item *c = *q;
                if (c->seen) { q = &c->next; continue; }
                *q = c->next; drop(c);
            }
            d->readtime[0] = d->st.mtim[0]; d->readtime[1] = d->st.mtim[1];
        }
    }
    for (struct item *c = d->child; c; c = c->next) {
        if (!c->dir) continue;
        if (known && !all) {                                                            // (just looked at otherwise)
            struct stat64 st;
            if (!lstat_(c->path, &st) && !same(&c->st, &st)) { id_del(c); c->st = st; id_add(c); c->changed = ++version; }
        }
        read_dir(c, depth + 1, all);
    }
}
// Brings the index up to date, its lock held. all: every file's size and dates too, not only the folders' contents.
static double refresh(int all) {
    static const struct { const char *path; int apps; } roots[] = { { "/Users", 0 }, { "/Applications", 0 },
        { "/System/Applications", 0 }, { "/System/Library/CoreServices", 1 }, { "/System/Library/CoreServices/Applications", 0 },
        { "/Volumes", 0 } };
    double t = now_ms();
    for (size_t i = 0; i < sizeof roots / sizeof *roots; i++) {
        struct item *r = entry(&top, roots[i].path, roots[i].path);
        if (!r) continue;
        r->apps = (u8)roots[i].apps;
        read_dir(r, 0, all);
    }
    double e = now_ms();
    read_at = e;
    if (all) { stat_at = e; stat_took = e - t; }
    return e - t;
}

// ---- a file's properties
static CF date(const i64 *t) { return CFDateCreate_(0, (double)t[0] - 978307200.0 + (double)t[1] / 1e9); }
static CF plist_of(const void *b, long n) {
    CF d = CFDataCreate_(0, b, n), p = CFPropertyListCreateWithData_(0, d, 0, 0, 0);
    CFRelease_(d);
    return p;
}
static CF xattr_plist(const struct item *it, const char *name) {      // com.apple.metadata:NAME, a property list
    char n[200];
    u8 b[4096];
    snprintf(n, sizeof n, "com.apple.metadata:%s", name);
    long l = getxattr_(it->path, n, b, sizeof b, 0, 0);
    return l > 0 ? plist_of(b, l) : 0;
}
static CF last_used(const struct item *it) {                          // when it was last opened (LaunchServices notes it)
    i64 t[2];
    return getxattr_(it->path, "com.apple.lastuseddate#PS", t, 16, 0, 0) == 16 && t[0] > 0 ? date(t) : 0;
}
static CF tree_of(const struct type *t) {
    CF a = array();
    put(a, str(t->uti));
    for (const char *p = t->tree; *p;) {
        const char *q = p;
        while (*q && *q != ' ') q++;
        put(a, CFStringCreateWithBytes_(0, p, q - p, 0x08000100, 0));
        p = *q ? q + 1 : q;
    }
    return a;
}
static CF text_of(const struct item *it) {
    if (!it->type->text || it->st.size <= 0 || it->st.size > 256 * 1024) return 0;
    int fd = open_(it->path, 0);
    if (fd < 0) return 0;
    char *b = malloc((size_t)it->st.size);
    long n = 0, r;
    while (n < it->st.size && (r = read(fd, b + n, (size_t)(it->st.size - n))) > 0) n += r;
    close(fd);
    CF s = n > 0 ? CFStringCreateWithBytes_(0, b, n, 0x08000100, 1) : 0;
    if (!s && n > 0) s = CFStringCreateWithBytes_(0, b, n, 0x0500, 1);                   // not UTF-8: Windows Latin 1
    free(b);
    return s;
}
static CF bundle_value(const struct item *it, const char *key) {
    if (it->type != &types[0]) return 0;
    CF u = CFURLCreateFromFileSystemRepresentation_(0, it->path, (long)strlen(it->path), 1);
    CF d = u ? CFBundleCopyInfoDictionaryInDirectory_(u) : 0, k = str(key), v = d ? CFDictionaryGetValue_(d, k) : 0;
    if (v) CFRetain_(v);
    if (d) CFRelease_(d);
    if (u) CFRelease_(u);
    CFRelease_(k);
    return v;
}
#define TEXTNAME "kMDItemXnuwinText"                                                     // see rewrite()
static CF value(const struct item *it, const char *k) {               // a new reference, or 0: it has none
#define IS(s) (!strcmp(k, s))
    if (IS("kMDItemFSName") || IS("_kMDItemFileName") || IS("_kMDItemDisplayNameWithExtensions")) return str(it->name);
    if (IS("kMDItemDisplayName")) {
        size_t n = strlen(it->name);
        return it->type == &types[0] ? CFStringCreateWithBytes_(0, it->name, (long)n - 4, 0x08000100, 0) : str(it->name);
    }
    if (IS("kMDItemPath")) return str(it->path);
    if (IS(TEXTNAME)) return text_of(it);
    if (IS("kMDItemContentType")) return str(it->type->uti);
    if (IS("kMDItemContentTypeTree")) return tree_of(it->type);
    if (IS("kMDItemKind")) return str(it->type->kind);
    if (IS("kMDItemFSSize") || IS("kMDItemLogicalSize")) return (it->st.mode & 0170000) == 0040000 ? 0 : num(it->st.size);
    if (IS("kMDItemPhysicalSize")) return (it->st.mode & 0170000) == 0040000 ? 0 : num(it->st.blocks * 512);
    if (IS("kMDItemFSContentChangeDate") || IS("kMDItemContentModificationDate") || IS("kMDItemContentModificationDate_Ranking")) return date(it->st.mtim);
    if (IS("kMDItemFSCreationDate") || IS("kMDItemContentCreationDate") || IS("kMDItemContentCreationDate_Ranking") || IS("kMDItemDateAdded") || IS("kMDItemDateAdded_Ranking")) return date(it->st.birth);
    if (IS("kMDItemAttributeChangeDate")) return date(it->st.ctim);
    if (IS("kMDItemLastUsedDate") || IS("kMDItemLastUsedDate_Ranking")) return last_used(it);
    if (IS("kMDItemUsedDates")) { CF d = last_used(it), a; if (!d) return 0; a = array(); put(a, d); return a; }
    if (IS("kMDItemUseCount")) { CF d = last_used(it); if (!d) return 0; CFRelease_(d); return num(1); }
    if (IS("kMDItemFSOwnerUserID")) return num(it->st.uid);
    if (IS("kMDItemFSOwnerGroupID")) return num(it->st.gid);
    if (IS("kMDItemFSInvisible") || IS("kMDItemFSIsExtensionHidden") || IS("kMDItemFSIsStationery") || IS("kMDItemFSHasCustomIcon")) return num(0);
    if (IS("kMDItemFSNodeCount")) { i64 n = 0; if (!it->dir) return 0; for (struct item *c = it->child; c; c = c->next) n++; return num(n); }
    if (IS("kMDItemUserTags")) {                                                         // kept as "Name\n<colour>"
        CF p = xattr_plist(it, "_kMDItemUserTags"), a;
        if (!p) return 0;
        a = array();
        if (CFGetTypeID_(p) == CFArrayGetTypeID_())
            for (long i = 0; i < CFArrayGetCount_(p); i++) {
                char s[512], *c = s;
                CF v = CFArrayGetValueAtIndex_(p, i);
                if (!is_string(v) || !CFStringGetCString_(v, s, sizeof s, 0x08000100)) continue;
                while (*c && *c != '\n') c++;
                *c = 0;
                put(a, str(s));
            }
        CFRelease_(p);
        if (CFArrayGetCount_(a)) return a;
        CFRelease_(a);
        return 0;
    }
    if (IS("kMDItemFSLabel") || IS("_kMDItemFinderLabel")) {
        u8 f[32];
        return num(getxattr_(it->path, "com.apple.FinderInfo", f, 32, 0, 0) == 32 ? f[9] >> 1 & 7 : 0);
    }
    if (IS("kMDItemCFBundleIdentifier")) return bundle_value(it, "CFBundleIdentifier");
    if (IS("kMDItemVersion")) return bundle_value(it, "CFBundleShortVersionString");
    if (!strncmp(k, "kMDItem", 7)) return xattr_plist(it, k);                            // where from, comments, ...
    return 0;
#undef IS
}
#define HASNAME "kMDItemXnuwinHas_"                                                       // see rewrite()
// what Apple's evaluator calls for a property of the object it checks
static CF getter(void *evaluator, void *object, CF name) {
    (void)evaluator;
    char k[200];
    if (!CFStringGetCString_(name, k, sizeof k, 0x08000100)) return 0;
    if (strncmp(k, HASNAME, sizeof HASNAME - 1)) return value(object, k);
    CF v = value(object, k + sizeof HASNAME - 1);
    if (v) CFRelease_(v);
    return num(v != 0);
}
// "*" as a property means "any of its texts", and kMDItemTextContent is refused by the evaluator (Apple's server has
// its text index for that): both are given the names of properties we have. NAME == "*" means "it has one", which the
// evaluator only finds for texts, not for dates ("Recents" asks that): it becomes HASNAME NAME == 1. The rest of the
// question stays as it is.
static int ident(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'; }
static size_t any_value(const char *p, size_t *name) {     // is NAME == "*" (or !=) here? its length and the name's, or 0
    const char *r = p;
    while (ident(*r)) r++;
    *name = (size_t)(r - p);
    if (!*name) return 0;
    while (*r == ' ') r++;
    if ((*r != '=' && *r != '!') || r[1] != '=') return 0;
    for (r += 2; *r == ' '; ) r++;
    if (strncmp(r, "\"*\"", 3)) return 0;
    for (r += 3; ident(*r); ) r++;                         // (its c, d, w)
    return (size_t)(r - p);
}
static char *rewrite(const char *q) {
    static const char tc[] = "kMDItemTextContent";
    size_t n = strlen(q);
    char *o = malloc(n * 20 + 1), *w = o;
    int quoted = 0;
    for (const char *p = q; *p;) {
        if (quoted) { if (*p == '\\' && p[1]) *w++ = *p++; else if (*p == '"') quoted = 0; *w++ = *p++; continue; }
        if (*p == '"') { quoted = 1; *w++ = *p++; continue; }
        if (*p == '*') {
            const char *r = p + 1;
            while (*r == ' ') r++;
            if (*r == '=' || *r == '!' || *r == '<' || *r == '>') { memcpy(w, "kMDItemDisplayName", 18); w += 18; p++; continue; }
        }
        size_t name, all = p == q || !ident(p[-1]) ? any_value(p, &name) : 0;
        if (all) {
            memcpy(w, HASNAME, sizeof HASNAME - 1); w += sizeof HASNAME - 1;
            memcpy(w, p, name); w += name;
            while (*p != '=' && *p != '!') { p++; all--; }
            *w++ = *p; *w++ = '='; *w++ = '1';
            p += all;
            continue;
        }
        if (!strncmp(p, tc, sizeof tc - 1)) { memcpy(w, TEXTNAME, sizeof TEXTNAME - 1); w += sizeof TEXTNAME - 1; p += sizeof tc - 1; continue; }
        *w++ = *p++;
    }
    *w = 0;
    return o;
}

// ---- questions
// A block with a pointer after it, made by hand (this builds without -fblocks and an SDK) and marked global
// (BLOCK_IS_GLOBAL), so that nobody copies or frees it.
struct block_desc { unsigned long reserved, size; };
struct block { void *isa; int flags, reserved; void (*invoke)(struct block *, xpc_object_t); struct block_desc *desc; void *arg; };
static struct block_desc bdesc = { 0, sizeof(struct block) };
static void *gblock;

struct hit { u32 dev; u64 ino; u32 changed; u8 seen; };
struct query {
    struct query *next;
    xpc_object_t conn;
    struct block handler;
    void *ev;
    CF params, attrs;                                      // (attrs is in params)
    char **an; int nattrs;                                 // the attributes' names
    char **scope; int nscope, everywhere, homes, live;
    u32 uid; long max;
    char home[256];                                        // the asking user's home folder
    u64 *only; int nonly;                                  // questions about given files: tag, number pairs
    struct hit *hits; int nhits, cap;
    struct field { char *name; void *ev; } *field; int nfields;    // for kMDQueryResultMatchedFields: the question's parts
    int dead;
};
static struct query *live;                                 // the open ones, under the index's lock

// (a home is told by the account, not by its owner: under xnuwin every file belongs to who asks, and that is root here)
static int allowed(const struct item *it, const struct query *q) {      // no names out of another user's folder
    if (!q->uid) return 1;
    for (const struct item *p = it; p; p = p->parent) if (is_home(p)) return !strcmp(p->path, q->home) || !strcmp(p->name, "Shared");
    return 1;
}
static int in_home(const struct item *it, const struct query *q) {
    for (const struct item *p = it->parent; p; p = p->parent) if (is_home(p)) return !strcmp(p->path, q->home);
    return 0;
}
static int in_scope(const struct query *q, const struct item *it) {
    if (q->everywhere) return 1;
    if (q->homes && in_home(it, q)) return 1;
    for (int i = 0; i < q->nscope; i++) {
        size_t n = strlen(q->scope[i]);
        if (!strncmp(it->path, q->scope[i], n) && (it->path[n] == '/' || q->scope[i][n - 1] == '/')) return 1;
    }
    return 0;
}
static CF values(const struct item *it, char **an, int n) {
    CF a = array();
    for (int i = 0; i < n; i++) put(a, an[i] ? value(it, an[i]) : 0);
    return a;
}
// kMDQueryResultMatchedFields: the names of the properties that fit, one check for each NAME == "..." of the question.
// Finder's search field makes its suggestions of them (File name contains..., Kinds), and crashes without.
static int is_matched(const char *k) { return !strcmp(k, "kMDQueryResultMatchedFields") || !strcmp(k, "kMDQueryResultMatchingAttributes"); }
static void find_fields(struct query *q, const char *r) {              // r: the question, rewritten
    int quoted = 0;
    for (const char *p = r; *p; p++) {
        if (quoted) { if (*p == '\\' && p[1]) p++; else if (*p == '"') quoted = 0; continue; }
        if (*p == '"') { quoted = 1; continue; }
        if (!ident(*p) || (p > r && ident(p[-1]))) continue;
        const char *e = p, *v;
        while (ident(*e)) e++;
        for (v = e; *v == ' '; ) v++;
        if (v[0] != '=' || v[1] != '=') { p = e - 1; continue; }
        for (v += 2; *v == ' '; ) v++;
        if (*v != '"') { p = e - 1; continue; }
        for (v++; *v && *v != '"'; v++) if (*v == '\\' && v[1]) v++;
        if (!*v) return;
        for (v++; ident(*v); ) v++;                                    // (its c, d, w)
        char name[200];
        snprintf(name, sizeof name, "%.*s", (int)(e - p), p);
        int wanted = 0, have = 0;                                      // only what the asker gets the value of
        for (int i = 0; i < q->nattrs; i++) wanted |= !strcmp(q->an[i], name);
        for (int i = 0; i < q->nfields; i++) have |= !strcmp(q->field[i].name, name);
        CF c = wanted && !have ? CFStringCreateWithBytes_(0, p, v - p, 0x08000100, 0) : 0;
        void *ev = c ? evaluator_create(c, getter, 0, languages) : 0;
        if (c) CFRelease_(c);
        if (ev) {
            q->field = realloc_(q->field, (size_t)(q->nfields + 1) * sizeof *q->field);
            q->field[q->nfields++] = (struct field){ dup_(name), ev };
        }
        p = v - 1;
    }
}
static CF result(const struct query *q, struct item *it) {             // a hit's values
    CF a = array();
    for (int i = 0; i < q->nattrs; i++) {
        if (!is_matched(q->an[i])) { put(a, value(it, q->an[i])); continue; }
        CF f = array();
        for (int j = 0; j < q->nfields; j++) if (evaluator_matches(q->field[j].ev, it)) put(f, str(q->field[j].name));
        put(a, f);
    }
    return a;
}

// a message in the making: the commands and their plists
struct out { u64 *w; int n, cap; CF pb, cur; int head; };
static void word(struct out *o, u64 v) {
    if (o->n == o->cap) { o->cap = o->cap ? o->cap * 2 : 256; o->w = realloc_(o->w, (size_t)o->cap * 8); }
    o->w[o->n++] = v;
}
static void command_end(struct out *o) {
    if (o->head < 0) return;
    o->w[o->head] |= (u64)(o->n - o->head - 1);
    pb_append(o->pb, o->cur);
    CFRelease_(o->cur);
    o->cur = 0; o->head = -1;
}
static void add(struct out *o, u32 op, u32 tag, u64 oid, CF vals) {     // vals: its reference goes along; may be 0
    if (o->head >= 0 && (o->w[o->head] >> 16 != ((u64)tag << 16 | op) || o->n - o->head > 500)) command_end(o);
    if (o->head < 0) { o->head = o->n; o->cur = array(); word(o, (u64)tag << 32 | (u64)op << 16); }
    word(o, oid);
    put(o->cur, vals ? vals : array());
}
static struct out begin(void) { struct out o = { 0, 0, 0, pb_create(0, 0), 0, -1 }; return o; }
static void finish(struct out *o, xpc_object_t m, const char *words, const char *plists) {
    command_end(o);
    if (words) dict_set_data(m, words, o->w, (size_t)o->n * 8);
    if (pb_count(o->pb) > 0) dict_set_data(m, plists, pb_bytes(o->pb), (size_t)pb_count(o->pb));
    CFRelease_(o->pb);
    free(o->w);
}

static int hit_index(const struct query *q, u32 dev, u64 ino) {        // q->hits is sorted by dev, ino
    int a = 0, b = q->nhits;
    while (a < b) {
        int m = (a + b) / 2;
        const struct hit *h = &q->hits[m];
        if (h->dev < dev || (h->dev == dev && h->ino < ino)) a = m + 1; else b = m;
    }
    return a;
}
struct run { struct query *q; struct out o; int first, sent, looked; };
static void consider(struct run *r, struct item *it) {
    struct query *q = r->q;
    if (r->first && q->max > 0 && r->sent >= q->max) return;
    u32 dev = (u32)it->st.dev;
    int i = hit_index(q, dev, it->st.ino), have = i < q->nhits && q->hits[i].dev == dev && q->hits[i].ino == it->st.ino;
    if (have && q->hits[i].changed == it->changed) { q->hits[i].seen = 1; return; }     // no change, or two paths of one file
    r->looked++;
    if (!allowed(it, q) || !in_scope(q, it) || !evaluator_matches(q->ev, it)) return;
    if (!have) {
        if (q->nhits == q->cap) { q->cap = q->cap ? q->cap * 2 : 64; q->hits = realloc_(q->hits, (size_t)q->cap * sizeof *q->hits); }
        for (int j = q->nhits; j > i; j--) q->hits[j] = q->hits[j - 1];
        q->nhits++;
        q->hits[i].dev = dev; q->hits[i].ino = it->st.ino;
    }
    q->hits[i].changed = it->changed; q->hits[i].seen = 1;
    add(&r->o, have ? 0xc8d : 0xadd, tag_of(dev), it->st.ino, result(q, it));
    r->sent++;
}
static void each(struct item *d, struct run *r) {
    for (struct item *c = d->child; c; c = c->next) {
        if (d != &top) consider(r, c);
        each(c, r);
    }
}
// Answers a question, or (not first) sends what changed since. The index's lock is held.
static void answer(struct query *q, int first) {
    double t = now_ms();
    struct run r = { q, begin(), first, 0, 0 };
    for (int i = 0; i < q->nhits; i++) q->hits[i].seen = 0;
    if (!q->ev) ;
    else if (q->nonly) {
        for (int i = 0; i < q->nonly; i += 2) {
            u32 s = (u32)q->only[i] - TAG0;
            struct item *it = s < (u32)nstores ? find_id(stores[s].dev, q->only[i + 1]) : 0;
            if (it) consider(&r, it);
        }
    } else each(&top, &r);
    int gone = 0;
    if (!first) {
        int n = 0;
        for (int i = 0; i < q->nhits; i++) {
            if (q->hits[i].seen) { q->hits[n++] = q->hits[i]; continue; }
            add(&r.o, 0xde1, tag_of(q->hits[i].dev), q->hits[i].ino, 0);
            gone++;
        }
        q->nhits = n;
    }
    char line[200];
    if (first || r.sent || gone) {
        command_end(&r.o);
        if (first) word(&r.o, 0x0E010000ull);              // "all found so far"; stays the last command: no plist for it
        xpc_object_t m = dict_create(0, 0, 0);
        dict_set_string(m, "message", "queryResults");
        dict_set_int64(m, "status", 0);
        finish(&r.o, m, "oidVector", "valueArray");
        conn_send(q->conn, m);
        xrelease(m);
        snprintf(line, sizeof line, "    query: %d hits, %d gone, %d of %d files looked at, %d values each, %d ms%s\n", r.sent, gone,
                 r.looked, nitems, q->nattrs, (int)(now_ms() - t), first ? "" : " (update)");
        say(line);
    } else { CFRelease_(r.o.pb); free(r.o.w); }
}
static void query_free(struct query *q) {
    if (q->ev) evaluator_free(q->ev);
    if (q->params) CFRelease_(q->params);
    for (int i = 0; i < q->nattrs; i++) free(q->an[i]);
    for (int i = 0; i < q->nscope; i++) free(q->scope[i]);
    for (int i = 0; i < q->nfields; i++) { evaluator_free(q->field[i].ev); free(q->field[i].name); }
    free(q->field); q->field = 0; q->nfields = 0;
    free(q->an); free(q->scope); free(q->only); free(q->hits);
    q->ev = 0; q->params = 0; q->an = q->scope = 0; q->only = 0; q->hits = 0; q->nattrs = q->nscope = q->nonly = q->nhits = q->cap = 0;
}
// the stream's end: the client closed its question. (The struct itself stays: its block may still be running.)
static void on_stream(struct block *b, xpc_object_t m) {
    if (get_type(m) == t_dict) return;
    struct query *q = b->arg;
    pthread_mutex_lock(index_lock);
    if (!q->dead) {
        q->dead = 1;
        for (struct query **p = &live; *p; p = &(*p)->next) if (*p == q) { *p = q->next; break; }
        query_free(q);
        conn_cancel(q->conn);
        xrelease(q->conn);
    }
    pthread_mutex_unlock(index_lock);
}
static int truth(CF d, CF k) {
    CF v = k ? CFDictionaryGetValue_(d, k) : 0;
    int n = 0;
    if (!v) return 0;
    if (CFGetTypeID_(v) == CFNumberGetTypeID_()) { CFNumberGetValue_(v, 9, &n); return n != 0; }
    return v == k_true;
}
static CF plists_in(xpc_object_t m, const char *key) {      // an MDPlistBytes over the message's data
    size_t n = 0;
    const void *b = dict_get_data(m, key, &n);
    return b && n ? pb_create_trusted(0, b, (int)n, 0) : 0;
}
static void add_scopes(struct query *q, CF a) {
    long n = CFArrayGetCount_(a);
    for (long i = 0; i < n; i++) {
        CF v = CFArrayGetValueAtIndex_(a, i);
        char s[1024], c[200];
        if (v && CFGetTypeID_(v) == CFArrayGetTypeID_()) { add_scopes(q, v); continue; }     // (Finder's Recents: a list in the list)
        if (!is_string(v) || !CFStringGetCString_(v, s, sizeof s, 0x08000100)) { if (debug) { CF t = CFCopyDescription_(v); if (t && CFStringGetCString_(t, s, sizeof s, 0x08000100)) { say("    a place that is no text: "); say(s); say("\n"); } } continue; }
        if (debug) { say("    place: "); say(s); say("\n"); }
#define SCOPE(k) (k && CFStringGetCString_(k, c, sizeof c, 0x08000100) && !strcmp(s, c))
        if (SCOPE(k_home) || SCOPE(k_myfiles) || SCOPE(k_mylocal)) q->homes = 1;
        else if (SCOPE(k_computer) || SCOPE(k_allidx) || SCOPE(k_computeridx) || !strcmp(s, "/")) q->everywhere = 1;
        else if (SCOPE(k_network) || SCOPE(k_networkidx)) ;
        else if (s[0] == '/') {
            const char *p = !strncmp(s, "/System/Volumes/Data/", 21) ? s + 20 : s;
            q->scope = realloc_(q->scope, (size_t)(q->nscope + 1) * sizeof *q->scope);
            q->scope[q->nscope++] = dup_(p);
        }
#undef SCOPE
    }
}
static void set_scopes(struct query *q, CF a) {
    long n = a && CFGetTypeID_(a) == CFArrayGetTypeID_() ? CFArrayGetCount_(a) : 0;
    if (n) add_scopes(q, a);
    if (!n) q->everywhere = 1;
}
static void open_query(xpc_object_t m) {
    xpc_object_t ep = dict_get_value(m, "streamConnection");
    xpc_object_t c = ep ? conn_from_endpoint(ep) : 0;
    if (!c) { say("    openQuery: no stream connection\n"); return; }
    struct query *q = malloc(sizeof *q);
    memset(q, 0, sizeof *q);
    q->conn = c;
    q->uid = conn_euid(remote_conn(m));
    struct { char *name, *pw; u32 uid, gid; i64 change; char *class, *gecos, *dir, *shell; i64 expire; } *u = getpwuid_ ? getpwuid_(q->uid) : 0;
    if (u && u->dir) snprintf(q->home, sizeof q->home, "%s", u->dir);
    if (debug) { char l[330]; snprintf(l, sizeof l, "    user %d, %s\n", (int)q->uid, q->home); say(l); }
    CF pb = pb_plist ? plists_in(m, "params") : 0, d = pb ? pb_plist(pb, 0) : 0;
    if (pb) CFRelease_(pb);
    if (d && CFGetTypeID_(d) != CFDictionaryGetTypeID_()) { CFRelease_(d); d = 0; }
    if (d) {
        q->params = d;
        CF s = CFDictionaryGetValue_(d, k_query);
        long n = is_string(s) ? CFStringGetLength_(s) * 4 + 1 : 0;
        char *text = n ? malloc((size_t)n) : 0, *asked = 0;
        if (text && CFStringGetCString_(s, text, n, 0x08000100)) {
            char *r = rewrite(text);
            if (debug) { say("    question: "); say(text); say("\n"); }
            CF rs = str(r);
            if (rs) { q->ev = evaluator_create(rs, getter, 0, languages); CFRelease_(rs); }
            asked = r;
        }
        free(text);
        CF a = CFDictionaryGetValue_(d, k_attrs);
        q->nattrs = a && CFGetTypeID_(a) == CFArrayGetTypeID_() ? (int)CFArrayGetCount_(a) : 0;
        q->an = malloc((size_t)(q->nattrs + 1) * sizeof *q->an);
        for (int i = 0; i < q->nattrs; i++) {
            char k[200] = "";
            CF v = CFArrayGetValueAtIndex_(a, i);
            if (is_string(v)) CFStringGetCString_(v, k, sizeof k, 0x08000100);
            q->an[i] = dup_(k);
            if (debug) { say("    wants: "); say(k); say("\n"); }
        }
        for (int i = 0; asked && i < q->nattrs; i++) if (is_matched(q->an[i])) { find_fields(q, asked); break; }
        free(asked);
        set_scopes(q, CFDictionaryGetValue_(d, k_scopes));
        if (debug) for (int i = 0; i < q->nscope; i++) { say("    in: "); say(q->scope[i]); say("\n"); }
        q->live = truth(d, k_live);
        CF mc = k_maxcount ? CFDictionaryGetValue_(d, k_maxcount) : 0;
        if (mc && CFGetTypeID_(mc) == CFNumberGetTypeID_()) { i64 v = 0; CFNumberGetValue_(mc, 4, &v); q->max = (long)v; }
        CF only = k_items ? CFDictionaryGetValue_(d, k_items) : 0;
        if (only && CFGetTypeID_(only) == oa_type()) {
            int nw = oa_count(only);
            const u64 *w = oa_words(only);
            q->only = malloc((size_t)(nw + 1) * 16);
            for (int i = 0; i < nw; i += (int)(w[i] & 0xffff) + 1)
                for (int j = 1; j <= (int)(w[i] & 0xffff) && i + j < nw; j++) { q->only[q->nonly++] = w[i] >> 32; q->only[q->nonly++] = w[i + j]; }
        }
        if (!q->ev) say("    openQuery: the question was not understood\n");
    } else say("    openQuery: no parameters\n");
    q->handler = (struct block){ gblock, 1 << 28, 0, on_stream, &bdesc, q };
    conn_set_handler(c, &q->handler);
    pthread_mutex_lock(index_lock);
    if (now_ms() - read_at > 2000) refresh(now_ms() - stat_at > 10000);
    if (q->live) { q->next = live; live = q; }
    conn_resume(c);                                        // (its end waits for the lock)
    if (pb_create) answer(q, 1);
    else {                                                 // Metadata.framework is not as we know it: "nothing found"
        static const u64 finished = 0x0E010000ull;
        xpc_object_t r = dict_create(0, 0, 0);
        dict_set_string(r, "message", "queryResults"); dict_set_int64(r, "status", 0);
        dict_set_data(r, "oidVector", &finished, sizeof finished);
        conn_send(c, r);
        xrelease(r);
    }
    pthread_mutex_unlock(index_lock);
}
// Keeps the open questions' windows current: folders looked at every 3 seconds, sizes and dates every 30, and never
// more than a twentieth of one processor. With no open question, nothing.
static void *watcher(void *a) {
    (void)a;
    pthread_mutex_lock(index_lock);
    double took = refresh(1);
    char line[100];
    snprintf(line, sizeof line, "index: %d files in %d ms\n", nitems, (int)took);
    say(line);
    pthread_mutex_unlock(index_lock);
    for (;;) {
        double wait = took * 20 > 3000 ? took * 20 : 3000;
        usleep((unsigned)(wait * 1000));
        pthread_mutex_lock(index_lock);
        took = 0;
        if (live) {
            u32 v = version;
            took = refresh(now_ms() - stat_at > stat_took * 50);      // every file: at most 2% of the time
            if (version != v) for (struct query *q = live; q; q = q->next) answer(q, 0);
        }
        pthread_mutex_unlock(index_lock);
    }
    return 0;
}

// ---- the other requests
static void file_item(struct item *t, u32 dev, u64 ino) {   // an item for a file that is not in the index
    static const struct type *none = &t_data;
    char p[1100];
    memset(t, 0, sizeof *t);
    snprintf(p, sizeof p, "/.vol/%u/%llu", dev, ino);
    t->path = dup_(p); t->type = none;
    int fsid[2] = { (int)dev, 0x1a };
    if (fsgetpath_ && fsgetpath_(p, 1024, fsid, ino) > 0) { free(t->path); t->path = dup_(p); }
    t->name = t->path;
    for (const char *c = t->path; *c; c++) if (*c == '/') t->name = c + 1;
    if (!lstat_(t->path, &t->st)) t->type = type_of(t->name, t->st.mode);
}
static void fetch_attributes(xpc_object_t m, xpc_object_t r) {
    size_t n = 0;
    const u64 *w = dict_get_data(m, "oids", &n);
    CF pb = plists_in(m, "fetchParams"), a = pb ? pb_plist(pb, 0) : 0;
    long na = a && CFGetTypeID_(a) == CFArrayGetTypeID_() ? CFArrayGetCount_(a) : 0;
    char **an = malloc((size_t)(na + 1) * sizeof *an);
    for (long i = 0; i < na; i++) {
        char k[200] = "";
        CF v = CFArrayGetValueAtIndex_(a, i);
        if (is_string(v)) CFStringGetCString_(v, k, sizeof k, 0x08000100);
        an[i] = dup_(k);
        if (debug) { say("    wants: "); say(k); say("\n"); }
    }
    CF out = pb_create(0, 0);
    pthread_mutex_lock(index_lock);
    for (size_t i = 0; w && i < n / 8; i += (size_t)(w[i] & 0xffff) + 1) {
        CF all = array();
        put(all, 0);                                       // (the reader counts from 1, as in the oid vector)
        u32 s = (u32)(w[i] >> 32) - TAG0;
        for (size_t j = 1; j <= (w[i] & 0xffff) && i + j < n / 8; j++) {
            if (s >= (u32)nstores) { put(all, 0); continue; }
            struct item tmp, *it = find_id(stores[s].dev, w[i + j]);
            if (it) {                                      // the file as it is now
                struct stat64 st;
                if (!lstat_(it->path, &st) && st.ino == it->st.ino && !same(&st, &it->st)) { it->st = st; it->changed = ++version; }
            } else file_item(&tmp, stores[s].dev, w[i + j]);
            put(all, values(it ? it : &tmp, an, (int)na));
            if (!it) free(tmp.path);
        }
        pb_append(out, all);
        CFRelease_(all);
    }
    pthread_mutex_unlock(index_lock);
    dict_set_int64(r, "status", 0);
    dict_set_data(r, "plistBytes", pb_bytes(out), (size_t)pb_count(out));
    CFRelease_(out);
    for (long i = 0; i < na; i++) free(an[i]);
    free(an);
    if (a) CFRelease_(a);
    if (pb) CFRelease_(pb);
}
static void fetch_names(xpc_object_t m, xpc_object_t r) {  // which properties a file has (mdls without -name)
    static const char *const known[] = { "kMDItemFSName", "kMDItemDisplayName", "kMDItemContentType", "kMDItemContentTypeTree", "kMDItemKind",
        "kMDItemFSSize", "kMDItemLogicalSize", "kMDItemPhysicalSize", "kMDItemFSContentChangeDate", "kMDItemContentModificationDate",
        "kMDItemFSCreationDate", "kMDItemContentCreationDate", "kMDItemDateAdded", "kMDItemLastUsedDate", "kMDItemUsedDates", "kMDItemUseCount",
        "kMDItemFSInvisible", "kMDItemFSIsExtensionHidden", "kMDItemFSNodeCount", "kMDItemUserTags", "kMDItemFSLabel",
        "kMDItemCFBundleIdentifier", "kMDItemVersion", "kMDItemWhereFroms", "kMDItemDownloadedDate", "kMDItemFinderComment" };
    size_t n = 0;
    const u64 *w = dict_get_data(m, "oids", &n);
    CF out = pb_create(0, 0), a = array();
    u32 s = w && n >= 16 ? (u32)(w[0] >> 32) - TAG0 : ~0u;
    pthread_mutex_lock(index_lock);
    if (s < (u32)nstores) {
        struct item tmp, *it = find_id(stores[s].dev, w[1]), *f = it ? it : &tmp;
        if (!it) file_item(&tmp, stores[s].dev, w[1]);
        for (size_t i = 0; i < sizeof known / sizeof *known; i++) { CF v = value(f, known[i]); if (v) { CFRelease_(v); put(a, str(known[i])); } }
        if (!it) free(tmp.path);
    }
    pthread_mutex_unlock(index_lock);
    pb_append(out, a);
    CFRelease_(a);
    dict_set_int64(r, "status", 0);
    dict_set_data(r, "plistBytes", pb_bytes(out), (size_t)pb_count(out));
    CFRelease_(out);
}
static void fetch_items(xpc_object_t m, xpc_object_t r) {
    CF pb = plists_in(m, "fetchParams"), a = pb ? pb_plist(pb, 0) : 0;
    long na = a && CFGetTypeID_(a) == CFArrayGetTypeID_() ? CFArrayGetCount_(a) : 0;
    u64 *w = malloc((size_t)(na * 2 + 1) * 8);
    pthread_mutex_lock(index_lock);
    for (long i = 0; i < na; i++) {                        // one command a path; tag and number 0: no such file
        char p[1024];
        struct stat64 st;
        CF v = CFArrayGetValueAtIndex_(a, i);
        int ok = is_string(v) && CFStringGetCString_(v, p, sizeof p, 0x08000100) && !lstat_(p, &st);
        w[i * 2] = (ok ? (u64)tag_of((u32)st.dev) << 32 : 0) | 0xfecull << 16 | 1;
        w[i * 2 + 1] = ok ? st.ino : 0;
    }
    pthread_mutex_unlock(index_lock);
    dict_set_int64(r, "status", 0);
    dict_set_data(r, "oids", w, (size_t)na * 16);
    free(w);
    if (a) CFRelease_(a);
    if (pb) CFRelease_(pb);
}
static void store_properties(xpc_object_t m, xpc_object_t r) {
    size_t n = 0;
    const u64 *w = dict_get_data(m, "oids", &n);
    u64 out[32];
    int k = 0;
    CF pb = pb_create(0, 0);
    pthread_mutex_lock(index_lock);
    for (int i = 0; i < nstores; i++) {
        int asked = !w || !n;
        for (size_t j = 0; !asked && j < n / 8; j += (size_t)(w[j] & 0xffff) + 1) asked = w[j] >> 32 == TAG0 + (u32)i;
        if (!asked) continue;
        CF d = CFDictionaryCreateMutable_(0, 0, k_dkeycb, k_dvalcb), v = num(stores[i].dev);
        CFDictionarySetValue_(d, k_storedev, v);
        CFDictionarySetValue_(d, k_volfs, k_true);
        CFRelease_(v);
        pb_append(pb, d);
        CFRelease_(d);
        out[k++] = (u64)(TAG0 + i) << 32 | 0xfecull << 16;
    }
    pthread_mutex_unlock(index_lock);
    dict_set_int64(r, "status", 0);
    dict_set_data(r, "storeTokens", out, (size_t)k * 8);
    if (k) dict_set_data(r, "plistBytes", pb_bytes(pb), (size_t)pb_count(pb));
    CFRelease_(pb);
}

// What attributes there are and what type each has. Without it Finder did not know that a file's dates are dates (Get
// Info: "Created: --"), and the search window's "Kind is ..." menus had no attributes. Read once, kept.
static CF (*container_make)(CF, CF, int);
static const void *(*container_bytes)(CF);
static long (*container_length)(CF);
static CF plist_file(const char *path) {
    int fd = open_(path, 0);
    CF p = 0;
    size_t n = 0, cap = 1 << 18;
    char *b = fd < 0 ? 0 : malloc(cap);
    for (long l; b && (l = read(fd, b + n, cap - n)) > 0;) if ((n += (size_t)l) == cap) b = realloc_(b, cap *= 2);
    if (n) p = plist_of(b, (long)n);
    if (fd >= 0) close(fd);
    free(b);
    return p;
}
static void schema(xpc_object_t r) {
    static CF whole;
    static const char *const dir = "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Versions/A/Resources";
    pthread_mutex_lock(index_lock);
    if (!whole && container_make && container_bytes && container_length) {
        char p[300];
        snprintf(p, sizeof p, "%s/schema.plist", dir);
        CF a = plist_file(p);
        snprintf(p, sizeof p, "%s/en.lproj/schema.strings", dir);
        CF names = plist_file(p), d = CFDictionaryCreateMutable_(0, 0, k_dkeycb, k_dvalcb);
        if (a) CFDictionarySetValue_(d, str("SCHEMA"), a);
        if (names) CFDictionarySetValue_(d, str("LOCALIZED_STRINGS"), names);
        CFDictionarySetValue_(d, str("BUNDLE_PATHS"), array());
        CFDictionarySetValue_(d, str("GENERATION"), num(1));
        if (a) whole = container_make(0, d, 0);
        snprintf(p, sizeof p, "schema: attributes %s, names %s, %ld bytes\n", a ? "read" : "missing", names ? "read" : "missing", whole ? container_length(whole) : 0);
        say(p);
    }
    pthread_mutex_unlock(index_lock);
    if (whole) dict_set_data(r, "schema", container_bytes(whole), (size_t)container_length(whole));
}

// a message from a client, on any service
static void on_message(struct block *b, xpc_object_t m) {
    (void)b;
    char line[300];
    if (get_type(m) != t_dict) return;                     // an error: the client went away
    const char *what = dict_get_string(m, "message");
    snprintf(line, sizeof line, "xpc: %s\n", what ? what : "(no \"message\")");
    if (!what || strcmp(what, "Schema")) say(line);
    if (debug && !what) { char *t = copy_description ? copy_description(m) : 0; if (t) { say("    "); say(t); say("\n"); free(t); } }
    if (!what) what = "";
    xpc_object_t r = reply_create(m);
    if (r) {                                               // (none: it wants no reply)
        if (!strcmp(what, "GetClientPort")) dict_set_send(r, "clientPort", client_port);
        else if (!pb_create) ;
        else if (!strcmp(what, "FetchAttributes")) fetch_attributes(m, r);
        else if (!strcmp(what, "FetchItems")) fetch_items(m, r);
        else if (!strcmp(what, "Schema")) schema(r);
        else if (!strcmp(what, "FetchAttributeNames")) fetch_names(m, r);
        else if (!strcmp(what, "requestStoreProperties") || !strcmp(what, "requestAllStoresProperties")) store_properties(m, r);
        conn_send(remote_conn(m), r);
        xrelease(r);
    }
    if (!strcmp(what, "openQuery")) open_query(m);
}
static struct block peer_block = { 0, 1 << 28, 0, on_message, &bdesc, 0 };

// a new client on a listener
static void on_peer(struct block *b, xpc_object_t c) {
    (void)b;
    if (get_type(c) != t_conn) return;
    conn_set_handler(c, &peer_block);
    conn_resume(c);
}
static struct block listener_block = { 0, 1 << 28, 0, on_peer, &bdesc, 0 };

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
        h->remote = 0;                                     // destroy the request's rights and memory, not its reply port
        h->bits &= ~0x1fu;
        msg_destroy(buf);
        if (!reply) continue;
        struct { header h; unsigned char ndr[8]; int ret; } e = {
            { rbits, sizeof e, reply, 0, 0, id + 100 }, { 0, 0, 0, 0, 1, 0, 0, 0 }, 5 };   // KERN_FAILURE
        mach_msg(&e, 1, sizeof e, 0, 0, 0, 0);             // MACH_SEND_MSG
    }
    return 0;
}

static int missing;
static void *sym(void *lib, const char *name) {
    void *p = dlsym(lib, name);
    if (!p) { char l[200]; snprintf(l, sizeof l, "not found: %s\n", name); say(l); missing++; }
    return p;
}
#define S(var, name) var = dlsym((void *)-2, name)
// CoreFoundation and Metadata.framework. Something missing (another macOS): every question gets "nothing found".
static void load(void) {
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    void *md = dlopen("/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Metadata", 1);
    void *mu = dlopen("/System/Library/PrivateFrameworks/MetadataUtilities.framework/MetadataUtilities", 1);
#define C(n) n##_ = sym(cf, #n)
    C(CFRelease); C(CFRetain); C(CFCopyDescription); C(CFGetTypeID); C(CFStringCreateWithCString); C(CFStringCreateWithBytes); C(CFStringGetCString);
    C(CFStringGetLength); C(CFStringGetTypeID); C(CFArrayCreateMutable); C(CFArrayAppendValue); C(CFArrayGetCount);
    C(CFArrayGetValueAtIndex); C(CFArrayGetTypeID); C(CFDictionaryGetTypeID); C(CFDictionaryCreateMutable); C(CFDictionarySetValue);
    C(CFDictionaryGetValue); C(CFNumberCreate); C(CFNumberGetTypeID); C(CFNumberGetValue); C(CFDateCreate); C(CFDataCreate);
    C(CFPropertyListCreateWithData); C(CFURLCreateFromFileSystemRepresentation); C(CFBundleCopyInfoDictionaryInDirectory);
#undef C
    k_arraycb = sym(cf, "kCFTypeArrayCallBacks"); k_dkeycb = sym(cf, "kCFTypeDictionaryKeyCallBacks");
    k_dvalcb = sym(cf, "kCFTypeDictionaryValueCallBacks");
    CF *t = sym(cf, "kCFBooleanTrue"), *nl = sym(cf, "kCFNull");
    evaluator_create = sym(md, "_MDCreateSimpleQueryEvaluatorWithOptionsAndLanguages");
    evaluator_matches = sym(md, "_MDSimpleQueryObjectMatches");
    evaluator_free = sym(md, "_MDSimpleQueryDeallocate");
#define K(var, name) do { CF *p = sym(md, name); var = p ? *p : 0; } while (0)
#define K0(var, name) do { CF *p = dlsym(md, name); var = p ? *p : 0; } while (0)    // may be missing
    K(k_query, "kMDQueryString"); K(k_scopes, "kMDScopeArray"); K(k_attrs, "kMDAttributeArray");
    K0(k_items, "kMDQueryItemArray"); K0(k_live, "kMDQueryIsLive"); K0(k_maxcount, "kMDQueryMaxCount");
    K0(k_home, "kMDQueryScopeHome"); K0(k_computer, "kMDQueryScopeComputer"); K0(k_network, "kMDQueryScopeNetwork");
    K0(k_myfiles, "kMDQueryScopeMyFiles"); K0(k_mylocal, "kMDQueryScopeMyLocalFiles"); K0(k_allidx, "kMDQueryScopeAllIndexed");
    K0(k_computeridx, "kMDQueryScopeComputerIndexed"); K0(k_networkidx, "kMDQueryScopeNetworkIndexed");
    K(k_storedev, "kMDSStoreDevice"); K(k_volfs, "kMDSStoreSupportsVolFS");
    pb_create_trusted = sym(mu, "_MDPlistBytesCreateTrusted"); pb_append = sym(mu, "_MDPlistBytesAppendPlist");
    pb_bytes = sym(mu, "_MDPlistBytesGetByteVector"); pb_count = sym(mu, "_MDPlistBytesGetByteVectorCount");
    pb_plist = sym(mu, "_MDPlistBytesCopyPlistAtIndex"); oa_words = sym(mu, "_MDStoreOIDArrayGetVector");
    oa_count = sym(mu, "_MDStoreOIDArrayGetVectorCount"); oa_type = sym(mu, "_MDStoreOIDArrayGetTypeID");
    void *pc = sym(mu, "_MDPlistBytesCreateMutable");
    container_make = dlsym(mu, "_MDPlistContainerCreateWithObject"); container_bytes = dlsym(mu, "_MDPlistContainerGetBytes");
    container_length = dlsym(mu, "_MDPlistContainerGetLength");
    if (missing) { pb_plist = 0; return; }
    k_true = *t; k_null = *nl;
    languages = array();
    put(languages, str("en")); put(languages, str("ar"));
    pb_create = pc;
}

int main(void) {
    S(open_, "open");
    S(conn_create, "xpc_connection_create_mach_service"); S(conn_set_handler, "xpc_connection_set_event_handler");
    S(conn_resume, "xpc_connection_resume"); S(get_type, "xpc_get_type"); S(reply_create, "xpc_dictionary_create_reply");
    S(copy_description, "xpc_copy_description"); S(conn_cancel, "xpc_connection_cancel"); S(conn_euid, "xpc_connection_get_euid"); S(fsgetpath_, "fsgetpath");
    S(remote_conn, "xpc_dictionary_get_remote_connection"); S(dict_get_string, "xpc_dictionary_get_string");
    S(dict_get_data, "xpc_dictionary_get_data");
    S(dict_set_send, "xpc_dictionary_set_mach_send"); S(conn_send, "xpc_connection_send_message");
    S(xrelease, "xpc_release"); S(dict_get_value, "xpc_dictionary_get_value");
    S(conn_from_endpoint, "xpc_connection_create_from_endpoint"); S(dict_create, "xpc_dictionary_create");
    S(dict_set_string, "xpc_dictionary_set_string"); S(dict_set_int64, "xpc_dictionary_set_int64");
    S(dict_set_data, "xpc_dictionary_set_data"); S(dmain, "dispatch_main");
    S(msg_destroy, "mach_msg_destroy"); S(check_in, "bootstrap_check_in"); S(move_member, "mach_port_move_member");
    S(opendir_, "opendir$INODE64"); S(readdir_, "readdir$INODE64"); S(closedir_, "closedir"); S(lstat_, "lstat$INODE64");
    S(stat_, "stat$INODE64"); S(getxattr_, "getxattr"); S(realloc_, "realloc"); S(getpwuid_, "getpwuid"); S(access_, "access");
    t_conn = dlsym((void *)-2, "_xpc_type_connection");
    t_dict = dlsym((void *)-2, "_xpc_type_dictionary");
    gblock = dlsym((void *)-2, "_NSConcreteGlobalBlock");
    peer_block.isa = listener_block.isa = gblock;
    debug = !access_("/private/var/log/mds-debug", 0);
    logfd = open_("/private/var/log/mds-stub.log", 0x1 | 0x200 | 0x400, 0600);   // O_WRONLY | O_CREAT | O_TRUNC
    char line[200];
    snprintf(line, sizeof line, "mds-stub: pid %d\n", getpid());
    say(line);
    load();
    pthread_create(&(unsigned long){0}, 0, watcher, 0);

    mach_port_t task = mach_task_self_, set = 0, bp = 0, legacy = 0;
    mach_port_allocate(task, 3, &set);                     // MACH_PORT_RIGHT_PORT_SET
    mach_port_allocate(task, 1, &client_port);             // MACH_PORT_RIGHT_RECEIVE
    mach_port_insert_right(task, client_port, client_port, 20);   // MACH_MSG_TYPE_MAKE_SEND
    move_member(task, client_port, set);
    task_get_special_port(task, 4, &bp);                   // TASK_BOOTSTRAP_PORT
    kern_return_t kr = check_in(bp, "com.apple.metadata.mds.legacy", &legacy);
    if (!kr) move_member(task, legacy, set);
    snprintf(line, sizeof line, "legacy check-in: %d\n", kr);
    say(line);
    pthread_create(&(unsigned long){0}, 0, mig_loop, (void *)(size_t)set);

    static const char *names[] = { "com.apple.metadata.mds", "com.apple.metadata.mds.xpcs", "com.apple.metadata.mds.cachedelete" };
    for (int i = 0; i < 3; i++) {
        xpc_object_t l = conn_create(names[i], 0, 1);      // XPC_CONNECTION_MACH_SERVICE_LISTENER
        conn_set_handler(l, &listener_block);
        conn_resume(l);
    }
    say("listening\n");
    dmain();
    return 0;
}
