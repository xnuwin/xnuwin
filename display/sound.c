// The Mac's sound, played: a thread of xnuwin-display reads the ring XnuwinSound.driver writes (common/sound.h) and gives
// it to WASAPI, on the default output device, again after that changes. Quiet while Core Audio's IO is off.
// A second thread does the way back: while a Mac program records, and only then, it opens the default microphone and
// writes what it hears into the microphone's ring. XNUWIN_MIC=off: never. XNUWIN_MIC=loopback: what the PC plays, for tests.
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <stdio.h>
#include "../common/sound.h"

static void *sound_ring(const char *name, int writes) {      // the file, once the driver made it
    char p[MAX_PATH], r[MAX_PATH];
    if (!GetEnvironmentVariableA("XNUWIN_ROOT", r, sizeof r)) {
        if (!GetEnvironmentVariableA("USERPROFILE", p, sizeof p)) return NULL;
        snprintf(r, sizeof r, "%s\\.macos", p);
    }
    snprintf(p, sizeof p, "%s\\private\\var\\tmp\\%s", r, name);
    HANDLE f = CreateFileA(p, GENERIC_READ | (writes ? GENERIC_WRITE : 0), FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER sz;
    void *h = NULL;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart >= XWS_SIZE) {
        HANDLE m = CreateFileMappingA(f, NULL, writes ? PAGE_READWRITE : PAGE_READONLY, 0, 0, NULL);
        if (m) { h = MapViewOfFile(m, writes ? FILE_MAP_READ | FILE_MAP_WRITE : FILE_MAP_READ, 0, 0, XWS_SIZE); CloseHandle(m); }
    }
    CloseHandle(f);
    return h;
}

// Whether Windows' default device is another one by now (a headset plugged in, the taskbar's menu): the stream would stay where
// it was. Asked once a second.
static int moved_on(IMMDeviceEnumerator *e, EDataFlow way, LPCWSTR was, ULONGLONG *asked) {
    if (GetTickCount64() - *asked < 1000) return 0;
    *asked = GetTickCount64();
    IMMDevice *d = NULL; LPWSTR id = NULL; int other = 0;
    if (SUCCEEDED(IMMDeviceEnumerator_GetDefaultAudioEndpoint(e, way, eConsole, &d))) {
        if (SUCCEEDED(IMMDevice_GetId(d, &id))) { other = was && wcscmp(id, was); CoTaskMemFree(id); }
        IMMDevice_Release(d);
    }
    return other;
}
#define AHEAD (XWS_RATE / 50)                   // 20 ms between what is written and what is played
static void play(const xws_head *h, IAudioClient *c, IAudioRenderClient *out, HANDLE ev, UINT32 size, IMMDeviceEnumerator *e, LPCWSTR id) {
    const float *ring = (const float *)((const char *)h + XWS_DATA);
    uint32_t session = 0; uint64_t at = 0; int on = 0;
    ULONGLONG said = GetTickCount64(), asked = said; uint64_t gaps = 0, played = 0;
    for (;;) {
        if (WaitForSingleObject(ev, 2000) != WAIT_OBJECT_0) return;                  // the device went
        if (moved_on(e, eRender, id, &asked)) return;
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
    while (!(h = sound_ring(XWS_NAME, 0))) Sleep(2000);
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 0;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    WAVEFORMATEX f = { 3 /* float */, 2, XWS_RATE, XWS_RATE * 8, 8, 32, 0 };
    for (int first = 1;; first = 0) {
        IMMDeviceEnumerator *e = NULL; IMMDevice *d = NULL; IAudioClient *c = NULL; IAudioRenderClient *r = NULL;
        UINT32 size = 0; LPWSTR id = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&e);
        if (SUCCEEDED(hr)) hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(e, eRender, eConsole, &d);
        if (SUCCEEDED(hr)) hr = IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&c);
        if (SUCCEEDED(hr)) IMMDevice_GetId(d, &id);
        if (SUCCEEDED(hr)) hr = IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_EVENTCALLBACK |
                                                        0x80000000 /* AUTOCONVERTPCM */ | 0x08000000 /* its good converter */, 400000, 0, &f, NULL);
        if (SUCCEEDED(hr)) hr = IAudioClient_SetEventHandle(c, ev);
        if (SUCCEEDED(hr)) hr = IAudioClient_GetBufferSize(c, &size);
        if (SUCCEEDED(hr)) hr = IAudioClient_GetService(c, &IID_IAudioRenderClient, (void **)&r);
        if (SUCCEEDED(hr)) hr = IAudioClient_Start(c);
        if (first) fprintf(stderr, "[xnuwin-display] sound: %s (0x%08lx, %u frames)\n", SUCCEEDED(hr) ? "ready" : "no Windows output", (unsigned long)hr, size);
        if (SUCCEEDED(hr)) { play(h, c, r, ev, size, e, id); IAudioClient_Stop(c); }
        if (r) IAudioRenderClient_Release(r);
        if (c) IAudioClient_Release(c);
        if (d) IMMDevice_Release(d);
        CoTaskMemFree(id);
        if (e) IMMDeviceEnumerator_Release(e);
        Sleep(200);
        if (FAILED(hr)) Sleep(1800);
    }
}
static void record(xws_head *h, IAudioCaptureClient *in, IMMDeviceEnumerator *e, EDataFlow way, LPCWSTR id) {
    float *ring = (float *)((char *)h + XWS_DATA);
    uint64_t end = h->end, first = end;
    ULONGLONG t = GetTickCount64(), asked = t;
    while (h->running && !moved_on(e, way, id, &asked)) {
        UINT32 n = 0; BYTE *b; DWORD fl = 0;
        HRESULT hr = IAudioCaptureClient_GetNextPacketSize(in, &n);
        if (FAILED(hr)) break;                                                       // the device went
        if (!n) { Sleep(3); continue; }
        if (FAILED(IAudioCaptureClient_GetBuffer(in, &b, &n, &fl, NULL, NULL))) break;
        const float *s = (const float *)b;
        for (UINT32 i = 0; i < n; i++)
            for (int k = 0; k < 2; k++) ring[2 * ((end + i) % XWS_FRAMES) + k] = fl & AUDCLNT_BUFFERFLAGS_SILENT ? 0 : s[2 * i + k];
        end += n;
        InterlockedExchange64((volatile LONG64 *)&h->end, (LONG64)end);
        IAudioCaptureClient_ReleaseBuffer(in, n);
    }
    fprintf(stderr, "[xnuwin-display] microphone: %.1f s recorded in %.1f s\n", (double)(end - first) / XWS_RATE, (double)(GetTickCount64() - t) / 1000);
}
static DWORD WINAPI mic_thread(LPVOID p) {
    (void)p;
    char how[16] = "";
    GetEnvironmentVariableA("XNUWIN_MIC", how, sizeof how);
    if (!strcmp(how, "off")) return 0;
    int loop = !strcmp(how, "loopback");
    xws_head *h;
    while (!(h = sound_ring(XWS_MIC, 1))) Sleep(2000);
    if (FAILED(CoInitializeEx(NULL, COINIT_MULTITHREADED))) return 0;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    WAVEFORMATEX f = { 3 /* float */, 2, XWS_RATE, XWS_RATE * 8, 8, 32, 0 };
    for (;;) {
        while (!h->running) Sleep(20);
        IMMDeviceEnumerator *e = NULL; IMMDevice *d = NULL; IAudioClient *c = NULL; IAudioCaptureClient *r = NULL; LPWSTR id = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&e);
        if (SUCCEEDED(hr)) hr = IMMDeviceEnumerator_GetDefaultAudioEndpoint(e, loop ? eRender : eCapture, eConsole, &d);
        if (SUCCEEDED(hr)) hr = IMMDevice_Activate(d, &IID_IAudioClient, CLSCTX_ALL, NULL, (void **)&c);
        if (SUCCEEDED(hr)) IMMDevice_GetId(d, &id);
        if (SUCCEEDED(hr)) hr = IAudioClient_Initialize(c, AUDCLNT_SHAREMODE_SHARED, (loop ? AUDCLNT_STREAMFLAGS_LOOPBACK : 0) |
                                                        0x80000000 /* AUTOCONVERTPCM */ | 0x08000000 /* its good converter */, 1000000, 0, &f, NULL);
        if (SUCCEEDED(hr)) hr = IAudioClient_GetService(c, &IID_IAudioCaptureClient, (void **)&r);
        if (SUCCEEDED(hr)) hr = IAudioClient_Start(c);
        if (SUCCEEDED(hr)) { record(h, r, e, loop ? eRender : eCapture, id); IAudioClient_Stop(c); }
        else fprintf(stderr, "[xnuwin-display] microphone: Windows gives none (0x%08lx)\n", (unsigned long)hr);
        if (r) IAudioCaptureClient_Release(r);
        if (c) IAudioClient_Release(c);
        if (d) IMMDevice_Release(d);
        CoTaskMemFree(id);
        if (e) IMMDeviceEnumerator_Release(e);
        if (FAILED(hr)) Sleep(2000);
    }
}
void sound_start(void) {
    CloseHandle(CreateThread(NULL, 0, sound_thread, NULL, 0, NULL));
    CloseHandle(CreateThread(NULL, 0, mic_thread, NULL, 0, NULL));
}
