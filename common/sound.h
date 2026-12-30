// The sound the Mac plays, on its way to Windows: a file both sides map, /private/var/tmp/xnuwin-sound (under the root).
// XnuwinSound.driver (sound/XnuwinSound.c, inside Core Audio's driver service) writes the mixed output into the ring at its
// sample time; xnuwin-display (display/sound.c) plays it with WASAPI. Nobody waits for the other.
// And what the Mac records, the other way, in a second such file, xnuwin-mic: xnuwin-display writes the PC's microphone
// into it, only while the driver says running (a Mac program records); end only grows.
#ifndef XNUWIN_SOUND_H
#define XNUWIN_SOUND_H
#include <stdint.h>
#define XWS_MAGIC 0x31535758u          // "XWS1"
#define XWS_RATE 48000
#define XWS_FRAMES 65536u              // the ring: 1.4 s of stereo float
#define XWS_DATA 4096
#define XWS_SIZE (XWS_DATA + XWS_FRAMES * 8)
#define XWS_NAME "xnuwin-sound"
#define XWS_MIC "xnuwin-mic"
typedef struct {
    volatile uint32_t magic, running;  // running: Core Audio's IO is on
    volatile uint64_t end;             // the sample time the ring is written up to
    volatile uint32_t session;         // counts the starts: sample times begin again
    volatile float gain;               // the volume control's, 0 when muted
} xws_head;
#endif
