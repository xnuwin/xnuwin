// The bridge, libxnuwin_m2v.dylib (bridge/: metal2vulkan's runtime, macOS code) in the bundle's Frameworks, and the
// Vulkan loader it runs on, libvulkan.1.dylib (vkfwd.c) beside it. host.c loads them.
#pragma once
typedef unsigned long long u64;

int bridge_open(void);                    // 0 when the bridge and every function below are there
const char *bridge_loader(void);          // the Vulkan loader's path, for xw_device_open

// XW(name, arguments...): a bridge function's result (System V, integer and pointer arguments)
typedef u64 (*xw_fn)(u64, u64, u64, u64, u64, u64, u64, u64);
#define XW(f, ...) XW_(xw.f, __VA_ARGS__, 0, 0, 0, 0, 0, 0, 0, 0)
#define XW_(f, a, b, c, d, e, g, h, i, ...) \
    ((xw_fn)(f))((u64)(a), (u64)(b), (u64)(c), (u64)(d), (u64)(e), (u64)(g), (u64)(h), (u64)(i))

#define XW_FUNCS(X) \
    X(xw_last_error) X(xw_device_open) X(xw_device_name) X(xw_device_max_buffer_length) \
    X(xw_buffer_new) X(xw_buffer_release) X(xw_buffer_contents) X(xw_buffer_length) X(xw_buffer_gpu_address) \
    X(xw_library_new) X(xw_library_release) X(xw_library_function_count) X(xw_library_function_name) \
    X(xw_library_new_function) X(xw_function_release) X(xw_compute_pipeline_new) X(xw_compute_pipeline_release) \
    X(xw_compute_pipeline_max_threads) X(xw_compute_pipeline_thread_width) \
    X(xw_queue_new) X(xw_queue_release) X(xw_command_buffer_new) X(xw_command_buffer_release) \
    X(xw_command_buffer_commit) X(xw_command_buffer_wait) X(xw_command_buffer_status) \
    X(xw_compute_encoder_new) X(xw_compute_set_pipeline) X(xw_compute_set_buffer) X(xw_compute_set_bytes) \
    X(xw_compute_dispatch) X(xw_compute_end) X(xw_blit_encoder_new) X(xw_blit_fill) X(xw_blit_copy) X(xw_blit_end) \
    X(xw_texture_new) X(xw_texture_release) X(xw_texture_replace) X(xw_texture_get_bytes) \
    X(xw_render_pipeline_new) X(xw_render_pipeline_release) X(xw_render_encoder_new) X(xw_render_set_pipeline) \
    X(xw_render_set_buffer) X(xw_render_set_bytes) X(xw_render_set_fragment_texture) X(xw_render_draw) X(xw_render_end)

typedef struct {
#define X(f) void *f;
    XW_FUNCS(X)
#undef X
} xw_table;
extern xw_table xw;
const char *bridge_error(void);           // the last failure's message on this thread
