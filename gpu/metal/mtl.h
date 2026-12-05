// What the plugin's Metal objects share (plugin.c, buffer.c, queue.c, library.c). Each object holds a handle of the
// bridge's (host.h): the GPU work is metal2vulkan's runtime, in Windows code.
#pragma once
#include "objc.h"
#include "host.h"

extern id g_device;                    // the one MTLDevice (plugin.c)
extern u64 g_xdev;                     // its bridge device

typedef struct { u64 h; void *map; u64 len, opts; id label; } xbuf;
int buffer_classes(void);
void device_buffer_methods(Class dev);
xbuf *buffer_of(id b);                 // NULL for an object that isn't one of our buffers

int queue_classes(void);               // queues, command buffers, compute and blit encoders
void device_queue_methods(Class dev);

int library_classes(void);             // libraries, functions, compute pipelines; the shader compiler
void device_library_methods(Class dev);
u64 pipeline_handle(id p);             // the bridge's pipeline of one of ours, or 0
u64 function_handle(id f);             // the bridge's function of one of ours, or 0

int texture_classes(void);             // textures and render pipelines (texture.c)
void device_texture_methods(Class dev);
u64 texture_handle(id t);              // the bridge's texture of one of ours, or 0
u64 render_pipeline_handle(id p);
int texture_has_surface(id t);         // an IOSurface-backed texture
void texture_sync_out(id t);           // its GPU pixels into its IOSurface

id obj_device(id self, SEL cmd);
id error_with(const char *domain, long code, const char *message);   // an autoreleased NSError
#define NSRANGE_ARGS unsigned long long loc, unsigned long long len   /* an NSRange argument: two registers */
typedef struct { unsigned long long w, h, d; } mtlsize;            /* MTLSize, passed in memory */
typedef struct { unsigned long long x, y, z, w, h, d; } mtlregion; /* MTLRegion, passed in memory */
id msg_stret(void *out, id o, const char *sel);                    /* a message returning a struct in memory */
