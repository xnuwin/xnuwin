// The display program's sound alone, with its messages: micthread SECONDS (recording), micthread SECONDS all (playing too)
#include "../../display/sound.c"
#include <stdlib.h>
int main(int c, char **v) { setvbuf(stderr, NULL, _IONBF, 0); if (c < 3) CreateThread(NULL, 0, mic_thread, NULL, 0, NULL); if (c > 2) sound_start(); Sleep(1000 * (c > 1 ? atoi(v[1]) : 10)); return 0; }
