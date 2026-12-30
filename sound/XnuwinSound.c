// XnuwinSound.driver: the Mac's sound output, as an AudioServerPlugIn (Core Audio loads it from /Library/Audio/Plug-Ins/HAL
// into its driver service). One stereo device, "Windows", 48 kHz float, with a volume and a mute control: what Core Audio
// mixes goes into a ring in a file (common/sound.h) that xnuwin-display plays. The clock is the host's. A second device,
// "Windows Microphone", is the PC's default microphone, by a second ring that xnuwin-display fills while it is in use.
//
// No SDK: Core Audio's types are declared here (AudioServerPlugIn.h, AudioHardwareBase.h), CoreFoundation comes by dlsym.
#include "../common/sound.h"
typedef unsigned long size_t;
typedef int OSStatus, HRESULT;
typedef uint32_t UInt32, AudioObjectID, FourCC;
typedef uint64_t UInt64;
typedef double Float64;
typedef float Float32;
typedef unsigned char Boolean;
typedef const void *CFStringRef;
typedef struct { uint8_t b[16]; } CFUUIDBytes;
typedef struct FILE FILE;
extern FILE *__stderrp;
int fprintf(FILE *, const char *, ...);
#define say(...) fprintf(__stderrp, "XnuwinSound: " __VA_ARGS__)
void *dlopen(const char *, int);
void *dlsym(void *, const char *);
int open(const char *, int, ...);
int ftruncate(int, long);
int fchmod(int, unsigned short);
void *mmap(void *, size_t, int, int, int, long);
void *memset(void *, int, size_t);
uint64_t mach_absolute_time(void);
int mach_timebase_info(uint32_t *);
void *memset(void *p, int c, size_t n) { uint8_t *b = p; while (n--) *b++ = (uint8_t)c; return p; }

#define CC(s) ((UInt32)(s)[0] << 24 | (UInt32)(s)[1] << 16 | (UInt32)(s)[2] << 8 | (UInt32)(s)[3])
enum { ID_PLUGIN = 1, ID_DEVICE, ID_STREAM, ID_VOLUME, ID_MUTE, ID_MIC, ID_MICSTREAM };
#define kUnknownObject 0x216f626a      // '!obj'
#define kUnknownProperty 0x77686f3f    // 'who?'
#define kBadSize 0x2173697a            // '!siz'
#define kIllegal 0x6e6f7065            // 'nope'
#define PERIOD 16384                   // frames between two zero time stamps

typedef struct { UInt32 sel, scope, element; } Addr;
typedef struct { Float64 rate; UInt32 format, flags, bytesPerPacket, framesPerPacket, bytesPerFrame, channels, bits, reserved; } ASBD;
typedef struct { ASBD f; Float64 min, max; } RangedASBD;
typedef struct { Float64 sample; uint64_t host; Float64 scalar; uint64_t word; uint8_t smpte[24]; UInt32 flags, reserved; } TimeStamp;
typedef struct { UInt64 counter; UInt32 nominal, pad; TimeStamp now, input, output; Float64 mainTicks, devTicks; } CycleInfo;
_Static_assert(sizeof(TimeStamp) == 64 && __builtin_offsetof(CycleInfo, output) == 144, "AudioServerPlugInIOCycleInfo");

typedef struct Host {
    OSStatus (*PropertiesChanged)(const struct Host *, AudioObjectID, UInt32, const Addr *);
    OSStatus (*CopyFromStorage)(const struct Host *, CFStringRef, const void **);
    OSStatus (*WriteToStorage)(const struct Host *, CFStringRef, const void *);
    OSStatus (*DeleteFromStorage)(const struct Host *, CFStringRef);
    OSStatus (*RequestDeviceConfigurationChange)(const struct Host *, AudioObjectID, UInt64, void *);
} Host;

static CFStringRef (*str)(const void *, const char *, UInt32);
static const Host *host;
static xws_head *ring;                  // the mapped file
static float *frames;
static xws_head *mic;                   // the microphone's
static float *mic_frames;
static volatile UInt32 starts[2];       // of the output, of the microphone
static volatile uint64_t t0[2];         // the host time of sample 0
static uint64_t mic_from;               // the ring's end when recording began: what is before is old
static uint64_t mic_given; static float mic_top;        // handed to Core Audio since recording began, and the loudest of it
static volatile int64_t mic_off; static volatile int mic_on;   // sample time to place in the ring, once known
static Boolean (*equal)(const void *, const void *);
#define DEV(d) ((d) == ID_MIC)
static Float64 ticks = 1e9 / XWS_RATE;  // host ticks a frame
static Float32 volume = 1; static UInt32 mute;
static volatile UInt32 refs = 1;

static void set_gain(void) { if (ring) ring->gain = mute ? 0 : volume * volume; }

// ---- IUnknown, set-up -----------------------------------------------------------------------------------------
static HRESULT QueryInterface(void *me, CFUUIDBytes id, void **out) {
    static const uint8_t unk[16] = { 0,0,0,0,0,0,0,0,0xC0,0,0,0,0,0,0,0x46 };
    static const uint8_t drv[16] = { 0xEE,0xA5,0x77,0x3D,0xCC,0x43,0x49,0xF1,0x8E,0x00,0x8F,0x96,0xE7,0xD2,0x3B,0x17 };
    int a = 1, b = 1;
    for (int i = 0; i < 16; i++) { a &= id.b[i] == unk[i]; b &= id.b[i] == drv[i]; }
    if (!a && !b) { *out = 0; return (HRESULT)0x80000004; }
    refs++; *out = me; return 0;
}
static UInt32 AddRef(void *me) { return ++refs; }
static UInt32 Release(void *me) { return refs ? --refs : 0; }
static xws_head *map(const char *path, float **data) {
    int fd = open(path, 0x202, 0666);                             // O_RDWR | O_CREAT
    if (fd < 0) return 0;
    fchmod(fd, 0666);
    ftruncate(fd, XWS_SIZE);
    void *p = mmap(0, XWS_SIZE, 3, 1, fd, 0);                     // MAP_SHARED
    if (p == (void *)-1) return 0;
    xws_head *h = p;
    *data = (float *)((uint8_t *)p + XWS_DATA);
    h->running = 0; h->magic = XWS_MAGIC;
    return h;
}
static OSStatus Initialize(void *me, const Host *h) {
    host = h;
    uint32_t tb[2] = { 1, 1 };
    mach_timebase_info(tb);
    ticks = 1e9 * tb[1] / tb[0] / XWS_RATE;
    ring = map("/private/var/tmp/" XWS_NAME, &frames);
    mic = map("/private/var/tmp/" XWS_MIC, &mic_frames);
    set_gain();
    say("started, the ring is %s, the microphone's %s\n", ring ? "mapped" : "NOT there: no sound", mic ? "too" : "NOT there");
    return 0;
}
static OSStatus CreateDevice(void *me, const void *d, const void *c, AudioObjectID *o) { return 0x756e6f70; }   // 'unop'
static OSStatus DestroyDevice(void *me, AudioObjectID d) { return 0x756e6f70; }
static OSStatus DeviceClient(void *me, AudioObjectID d, const void *c) { return d == ID_DEVICE || d == ID_MIC ? 0 : kUnknownObject; }
static OSStatus ConfigChange(void *me, AudioObjectID d, UInt64 a, void *i) { return 0; }

// ---- properties -------------------------------------------------------------------------------------------------
static const ASBD fmt = { XWS_RATE, 0x6c70636d /* lpcm */, 9 /* float, packed */, 8, 1, 8, 2, 32, 0 };
static Float32 db(Float32 v) { return v <= 0 ? -96 : -96 + 96 * v; }
// The value of a property: its size, or -1 (not one of this object's); written to out when there is room for it
static long value(AudioObjectID id, const Addr *a, UInt32 room, void *out) {
    uint8_t none[256]; if (!out) { out = none; room = sizeof none; }
#define PUT(T, ...) do { T v_[] = { __VA_ARGS__ }; if (room >= sizeof v_) { T *o_ = out; for (unsigned i_ = 0; i_ < sizeof v_ / sizeof *v_; i_++) o_[i_] = v_[i_]; } return sizeof v_; } while (0)
#define U32(...) PUT(UInt32, __VA_ARGS__)
#define STR(s) PUT(CFStringRef, out == none ? 0 : str(0, s, 0x08000100))
#define IDS(...) do { UInt32 v_[] = { __VA_ARGS__ }; UInt32 n_ = sizeof v_ / 4; if (out != none && n_ > room / 4) n_ = room / 4; for (UInt32 i_ = 0; i_ < n_; i_++) ((UInt32 *)out)[i_] = v_[i_]; return n_ * 4; } while (0)
    int in = a->scope == CC("inpt");
    UInt32 s = a->sel;
    if (s == CC("stdv")) U32(id == ID_PLUGIN ? 0 : id == ID_DEVICE || id == ID_MIC ? ID_PLUGIN : id == ID_MICSTREAM ? ID_MIC : ID_DEVICE);
    if (id == ID_PLUGIN) switch (s) {
        case CC("bcls"): U32(CC("aobj"));
        case CC("clas"): U32(CC("aplg"));
        case CC("lmak"): STR("xnuwin");
        case CC("ownd"): case CC("dev#"): IDS(ID_DEVICE, ID_MIC);
        case CC("uidd"): U32(ID_DEVICE);                          // (which: GetPropertyData)
        case CC("box#"): case CC("clk#"): return 0;
        case CC("rsrc"): STR("");
    }
    if (id == ID_DEVICE) switch (s) {
        case CC("bcls"): U32(CC("aobj"));
        case CC("clas"): U32(CC("adev"));
        case CC("lnam"): STR("Windows");
        case CC("lmak"): STR("xnuwin");
        case CC("ownd"): if (in) return 0; IDS(ID_STREAM, ID_VOLUME, ID_MUTE);
        case CC("uid "): STR("XnuwinSound");
        case CC("muid"): STR("XnuwinSoundModel");
        case CC("tran"): U32(CC("bltn"));
        case CC("akin"): IDS(ID_DEVICE);
        case CC("clkd"): U32(0);
        case CC("livn"): U32(1);
        case CC("goin"): U32(starts[0] != 0);
        case CC("dflt"): case CC("sflt"): U32(!in);
        case CC("ltnc"): U32(0);
        case CC("saft"): U32(in ? 0 : 1920);                 // 40 ms: written that far ahead
        case CC("stm#"): if (in) return 0; IDS(ID_STREAM);
        case CC("ctrl"): IDS(ID_VOLUME, ID_MUTE);
        case CC("nsrt"): PUT(Float64, XWS_RATE);
        case CC("nsr#"): PUT(Float64, XWS_RATE, XWS_RATE);
        case CC("hidn"): U32(0);
        case CC("dch2"): U32(1, 2);
        case CC("srnd"): U32((101u << 16) | 2, 0, 0);             // kAudioChannelLayoutTag_Stereo
        case CC("ring"): U32(PERIOD);
        case CC("algo"): U32(CC("raww"));
        case CC("cstb"): U32(1);
    }
    if (id == ID_MIC) switch (s) {
        case CC("bcls"): U32(CC("aobj"));
        case CC("clas"): U32(CC("adev"));
        case CC("lnam"): STR("Windows Microphone");
        case CC("lmak"): STR("xnuwin");
        case CC("ownd"): case CC("stm#"): if (a->scope == CC("outp")) return 0; IDS(ID_MICSTREAM);
        case CC("uid "): STR("XnuwinMicrophone");
        case CC("muid"): STR("XnuwinMicrophoneModel");
        case CC("tran"): U32(CC("bltn"));
        case CC("akin"): IDS(ID_MIC);
        case CC("clkd"): U32(0);
        case CC("livn"): U32(1);
        case CC("goin"): U32(starts[1] != 0);
        case CC("dflt"): U32(a->scope != CC("outp"));
        case CC("sflt"): U32(0);
        case CC("ltnc"): U32(0);
        case CC("saft"): U32(480);
        case CC("ctrl"): return 0;
        case CC("nsrt"): PUT(Float64, XWS_RATE);
        case CC("nsr#"): PUT(Float64, XWS_RATE, XWS_RATE);
        case CC("hidn"): U32(0);
        case CC("dch2"): U32(1, 2);
        case CC("srnd"): U32((101u << 16) | 2, 0, 0);
        case CC("ring"): U32(PERIOD);
        case CC("algo"): U32(CC("raww"));
        case CC("cstb"): U32(1);
    }
    if (id == ID_STREAM || id == ID_MICSTREAM) switch (s) {
        case CC("bcls"): U32(CC("aobj"));
        case CC("clas"): U32(CC("astr"));
        case CC("ownd"): return 0;
        case CC("sact"): U32(1);
        case CC("sdir"): U32(id == ID_MICSTREAM);                 // 0: output
        case CC("term"): U32(id == ID_MICSTREAM ? CC("micr") : CC("spkr"));
        case CC("schn"): U32(1);
        case CC("ltnc"): U32(0);
        case CC("sfmt"): case CC("pft "): PUT(ASBD, fmt);
        case CC("sfma"): case CC("pfta"): PUT(RangedASBD, { fmt, XWS_RATE, XWS_RATE });
    }
    if (id == ID_VOLUME || id == ID_MUTE) switch (s) {
        case CC("bcls"): U32(id == ID_MUTE ? CC("togl") : CC("levl"));
        case CC("clas"): U32(id == ID_MUTE ? CC("mute") : CC("vlme"));
        case CC("ownd"): return 0;
        case CC("cscp"): U32(CC("outp"));
        case CC("celm"): U32(0);
    }
    if (id == ID_MUTE && s == CC("bcvl")) U32(mute);
    if (id == ID_VOLUME) switch (s) {
        case CC("lcsv"): PUT(Float32, volume);
        case CC("lcdv"): PUT(Float32, db(volume));
        case CC("lcdr"): PUT(Float64, -96, 0);
        case CC("lcsd"): PUT(Float32, room >= 4 && out != none ? db(*(Float32 *)out) : 0);
        case CC("lcds"): PUT(Float32, room >= 4 && out != none ? (*(Float32 *)out + 96) / 96 : 0);
    }
    return -1;
}
static OSStatus known(AudioObjectID id) { return id >= ID_PLUGIN && id <= ID_MICSTREAM ? 0 : kUnknownObject; }
static Boolean HasProperty(void *me, AudioObjectID id, int pid, const Addr *a) { return !known(id) && value(id, a, 0, 0) >= 0; }
static OSStatus IsPropertySettable(void *me, AudioObjectID id, int pid, const Addr *a, Boolean *o) {
    if (known(id)) return kUnknownObject;
    if (value(id, a, 0, 0) < 0) return kUnknownProperty;
    *o = (id == ID_VOLUME && (a->sel == CC("lcsv") || a->sel == CC("lcdv"))) || (id == ID_MUTE && a->sel == CC("bcvl")) ||
         ((id == ID_DEVICE || id == ID_MIC) && a->sel == CC("nsrt")) || ((id == ID_STREAM || id == ID_MICSTREAM) && (a->sel == CC("sfmt") || a->sel == CC("pft ") || a->sel == CC("sact")));
    return 0;
}
static OSStatus GetPropertyDataSize(void *me, AudioObjectID id, int pid, const Addr *a, UInt32 qn, const void *q, UInt32 *o) {
    if (known(id)) return kUnknownObject;
    long n = value(id, a, 0, 0);
    if (n < 0) return kUnknownProperty;
    *o = (UInt32)n;
    return 0;
}
static OSStatus GetPropertyData(void *me, AudioObjectID id, int pid, const Addr *a, UInt32 qn, const void *q, UInt32 room, UInt32 *o, void *out) {
    if (known(id)) return kUnknownObject;
    long n = value(id, a, room, out);
    if (n < 0) return kUnknownProperty;
    if (n > (long)room) return kBadSize;
    *o = (UInt32)n;
    if (id == ID_PLUGIN && a->sel == CC("uidd") && qn == sizeof(CFStringRef) && q && equal && room >= 4) {   // the device with this name
        CFStringRef u = *(const CFStringRef *)q;
        static CFStringRef uid[2];
        if (!uid[0]) { uid[0] = str(0, "XnuwinSound", 0x08000100); uid[1] = str(0, "XnuwinMicrophone", 0x08000100); }
        *(UInt32 *)out = u && equal(u, uid[0]) ? ID_DEVICE : u && equal(u, uid[1]) ? ID_MIC : 0;
    }
    return 0;
}
static OSStatus SetPropertyData(void *me, AudioObjectID id, int pid, const Addr *a, UInt32 qn, const void *q, UInt32 n, const void *in) {
    if (known(id)) return kUnknownObject;
    if (id == ID_VOLUME && n >= 4 && (a->sel == CC("lcsv") || a->sel == CC("lcdv"))) {
        Float32 v = *(const Float32 *)in;
        if (a->sel == CC("lcdv")) v = (v + 96) / 96;
        volume = v < 0 ? 0 : v > 1 ? 1 : v;
        set_gain();
        Addr c[2] = { { CC("lcsv"), CC("glob"), 0 }, { CC("lcdv"), CC("glob"), 0 } };
        if (host) host->PropertiesChanged(host, id, 2, c);
        return 0;
    }
    if (id == ID_MUTE && n >= 4 && a->sel == CC("bcvl")) {
        mute = *(const UInt32 *)in != 0;
        set_gain();
        Addr c = { CC("bcvl"), CC("glob"), 0 };
        if (host) host->PropertiesChanged(host, id, 1, &c);
        return 0;
    }
    if ((id == ID_DEVICE || id == ID_MIC) && a->sel == CC("nsrt")) return n >= 8 && *(const Float64 *)in == XWS_RATE ? 0 : kIllegal;
    if ((id == ID_STREAM || id == ID_MICSTREAM) && (a->sel == CC("sfmt") || a->sel == CC("pft ") || a->sel == CC("sact"))) return 0;    // the one there is
    return value(id, a, 0, 0) < 0 ? kUnknownProperty : 0x756e6f70;
}

// ---- playing ----------------------------------------------------------------------------------------------------
static OSStatus StartIO(void *me, AudioObjectID d, UInt32 c) {
    if (d != ID_DEVICE && d != ID_MIC) return kUnknownObject;
    if (__atomic_fetch_add(&starts[DEV(d)], 1, __ATOMIC_SEQ_CST) == 0) {
        t0[DEV(d)] = mach_absolute_time();
        if (d == ID_MIC) { mic_on = 0; mic_given = 0; mic_top = 0; if (mic) { mic_from = mic->end; mic->session++; mic->running = 1; } }
        else if (ring) { memset(frames, 0, XWS_FRAMES * 8); ring->end = 0; ring->session++; ring->running = 1; }
    }
    return 0;
}
static OSStatus StopIO(void *me, AudioObjectID d, UInt32 c) {
    if (d != ID_DEVICE && d != ID_MIC) return kUnknownObject;
    xws_head *h = d == ID_MIC ? mic : ring;
    if (starts[DEV(d)] && __atomic_sub_fetch(&starts[DEV(d)], 1, __ATOMIC_SEQ_CST) == 0 && h) {
        h->running = 0;
        if (d == ID_MIC) say("microphone: %d ms given to Core Audio, the loudest %d of 1000\n", (int)(mic_given * 1000 / XWS_RATE), (int)(mic_top * 1000));
    }
    return 0;
}
static OSStatus GetZeroTimeStamp(void *me, AudioObjectID d, UInt32 c, Float64 *sample, UInt64 *when, UInt64 *seed) {
    if (d != ID_DEVICE && d != ID_MIC) return kUnknownObject;
    uint64_t b = t0[DEV(d)], n = (uint64_t)((Float64)(mach_absolute_time() - b) / (ticks * PERIOD));
    *sample = (Float64)(n * PERIOD);
    *when = b + (uint64_t)((Float64)(n * PERIOD) * ticks);
    *seed = 1;
    return 0;
}
static OSStatus WillDoIOOperation(void *me, AudioObjectID d, UInt32 c, UInt32 op, Boolean *will, Boolean *inplace) {
    *will = op == (d == ID_MIC ? CC("read") : CC("rite")); *inplace = 1;
    return 0;
}
static OSStatus BeginEnd(void *me, AudioObjectID d, UInt32 c, UInt32 op, UInt32 n, const CycleInfo *i) { return 0; }
static OSStatus DoIOOperation(void *me, AudioObjectID d, AudioObjectID s, UInt32 c, UInt32 op, UInt32 n, const CycleInfo *i, void *buf, void *b2) {
    if (d == ID_MIC) {
        if (op != CC("read")) return 0;
        int64_t in = (int64_t)i->input.sample, end = mic ? (int64_t)__atomic_load_n(&mic->end, __ATOMIC_ACQUIRE) : 0, w = in + mic_off;
        uint64_t *o = buf;
        if (!mic_on || w + n > end || end - w > XWS_RATE / 4) {       // the start, or the two clocks went apart: 30 ms behind the PC
            w = end - n - XWS_RATE * 3 / 100;
            mic_on = mic && w >= (int64_t)mic_from; mic_off = w - in;
        }
        const uint64_t *f = (const uint64_t *)mic_frames;
        for (UInt32 k = 0; k < n; k++) o[k] = mic_on ? f[(uint64_t)(w + k) % XWS_FRAMES] : 0;
        for (UInt32 k = 0; k < 2 * n; k++) if (((float *)buf)[k] > mic_top) mic_top = ((float *)buf)[k];
        mic_given += n;
        return 0;
    }
    if (op != CC("rite") || !ring || n > XWS_FRAMES) return 0;
    uint64_t at = (uint64_t)i->output.sample;
    const uint64_t *from = buf; uint64_t *to = (uint64_t *)frames;                  // a stereo float frame: 8 bytes
    for (UInt32 k = 0; k < n; k++) to[(at + k) % XWS_FRAMES] = from[k];
    __atomic_store_n(&ring->end, at + n, __ATOMIC_RELEASE);
    return 0;
}

static struct Interface {
    void *reserved, *f[22];
} iface = { 0, { QueryInterface, AddRef, Release, Initialize, CreateDevice, DestroyDevice, DeviceClient, DeviceClient, ConfigChange,
                 ConfigChange, HasProperty, IsPropertySettable, GetPropertyDataSize, GetPropertyData, SetPropertyData, StartIO, StopIO,
                 GetZeroTimeStamp, WillDoIOOperation, BeginEnd, DoIOOperation, BeginEnd } };
static struct Interface *iface_p = &iface;

__attribute__((visibility("default"))) void *XnuwinSound_Create(const void *alloc, const void *type) {
    void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", 1);
    str = (CFStringRef (*)(const void *, const char *, UInt32))dlsym(cf, "CFStringCreateWithCString");
    equal = (Boolean (*)(const void *, const void *))dlsym(cf, "CFEqual");
    return str ? &iface_p : 0;
}
