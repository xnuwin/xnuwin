// The Mac's sound, played: a thread of xnuwin-display reads the ring XnuwinSound.driver writes (common/sound.h) and gives
// it to WASAPI, on the default output device, again after that changes. Quiet while Core Audio's IO is off.
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>
#include "../common/sound.h"

static const xws_head *sound_ring(void) {      // the file, once the driver made it
    char p[MAX_PATH], r[MAX_PATH];
    if (!GetEnvironmentVariableA("XNUWIN_ROOT", r, sizeof r)) {
        if (!GetEnvironmentVariableA("USERPROFILE", p, sizeof p)) return NULL;
        snprintf(r, sizeof r, "%s\\.macos", p);
    }
    snprintf(p, sizeof p, "%s\\private\\var\\tmp\\" XWS_NAME, r);
    HANDLE f = CreateFileA(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    const xws_head *h = NULL;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart >= XWS_SIZE) {
        HANDLE m = CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
        if (m) { h = MapViewOfFile(m, FILE_MAP_READ, 0, 0, XWS_SIZE); CloseHandle(m); }
    }
    CloseHandle(f);
    return h;
}

#define AHEAD (XWS_RATE / 50)                   // 20 ms between what is written and what is played
static void play(const xws_head *h, IAudioClient *c, IAudioRenderClient *out, HANDLE ev, UINT32 size) {
    const float *ring = (const float *)((const char *)h + XWS_DATA);
    uint32_t session = 0; uint64_t at = 0; int on = 0;
    ULONGLONG said = GetTickCount64(); uint64_t gaps = 0, played = 0;
    for (;;) {
        if (WaitForSingleObject(ev, 2000) != WAIT_OBJECT_0) return;                  // the device went
        UINT32 pad = 0; BYTE *b;
        if (FAILED(IAudioClient_GetCurrentPadding(c, &pad))) return;
        UINT32 n = size - pad;
        if (!n) continue;
        if (FAILED(IAudioRenderClient_GetBuffer(out, n, &b))) return;
        float *o = (float *)b, g = h->gain;
        uint64_t end = h->end;
        if (!h->running || h->session != session) { on = 0; session = h->session; }
        if (!on && h->running && end) { on = 1; at = end > AHEAD ? end - AHEAD : 0; }
        if (on && (at > end + XWS_FRAMES / 2 || end - at > XWS_FRAMES / 2)) at = end > AHEAD ? end - AHEAD : 0;   // far off: again
        UINT32 have = on && end > at ? (end - at < n ? (UINT32)(end - at) : n) : 0;
        for (UINT32 i = 0; i < have; i++) {
            const float *s = ring + 2 * ((at + i) % XWS_FRAMES);
            o[2 * i] = s[0] * g; o[2 * i + 1] = s[1] * g;
        }
        memset(o + 2 * have, 0, (n - have) * 8);
        at += have; played += have;
        if (on && have < n && have) gaps++;
        IAudioRenderClient_ReleaseBuffer(out, n, 0);
        if (GetTickCount64() - said > 10000) {
            if (played) fprintf(stderr, "[xnuwin-display] sound: %.1f s played, %llu gaps\n", played / (double)XWS_RATE, (unsigned long long)gaps);
            said = GetTickCount64(); played = gaps = 0;
        }
    }
}
static DWORD WINAPI sound_thread(LPVOID p) {
    (void)p;
    const xws_head *h;
    while (!(h = sound_ring())) Sleep(2000);
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 0;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    WAVEFORMATEX f = { 3 /* float */, 2, XWS_RATE, XWS_RATE * 8, 8, 32, 0 };
    for (int first = 1;; first = 0) {
        IMMDeviceEnumerator *e = NULL; IMMDevice *d = NULL; IAudioClient *c = NULL; IAudioRenderClient *r = NULL;
        UINT32 size = 0;
        HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&e);
        if (SUCCEEDED(hr)) hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(e, eRender, eConsole, &d);
        if (SUCCEEDED(hr)) hr = IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&c);
        if (SUCCEEDED(hr)) hr = IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK |
                                                        0x80000000 /* AUTOCONVERTPCM */ | 0x08000000 /* its good converter */, 400000, 0, &f, NULL);
        if (SUCCEEDED(hr)) hr = IAudioClient_SetEventHandle(c, ev);
        if (SUCCEEDED(hr)) hr = IAudioClient_GetBufferSize(c, &size);
        if (SUCCEEDED(hr)) hr = IAudioClient_GetService(c, &IID_IAudioRenderClient, (void **)&r);
        if (SUCCEEDED(hr)) hr = IAudioClient_Start(c);
        if (first) fprintf(stderr, "[xnuwin-display] sound: %s (0x%08lx, %u frames)\n", SUCCEEDED(hr) ? "ready" : "no Windows output", (unsigned long)hr, size);
        if (SUCCEEDED(hr)) { play(h, c, r, ev, size); IAudioClient_Stop(c); }
        if (r) IAudioRenderClient_Release(r);
        if (c) IAudioClient_Release(c);
        if (d) IMMDevice_Release(d);
        if (e) IMMDeviceEnumerator_Release(e);
        Sleep(2000);
    }
}
void sound_start(void) { CloseHandle(CreateThread(NULL, 0, sound_thread, NULL, 0, NULL)); }
