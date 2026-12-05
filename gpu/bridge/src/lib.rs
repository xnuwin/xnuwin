// SPDX-License-Identifier: GPL-2.0-or-later
//! libxnuwin_m2v.dylib: a C API over metal2vulkan's runtime (Metal on Vulkan), for the macOS plugin (metal/), which
//! loads it from its bundle. macOS code: the runtime's Vulkan loader is the plugin's libvulkan.1.dylib (vkfwd.c),
//! which forwards every Vulkan call to the Windows GPU's driver through xnuwin's host calls.
//! Every object is a Box handed out as a pointer and given back to its `_release`; every call catches panics, and a
//! failure leaves its message for `xw_last_error` (per thread).
//! After xnulinux's bridge (gpu/xnu-cpu-metal/src/xnu-m2v-bridge, GPL-2.0-or-later), cut to what compute needs.

use metal2vulkan_runtime::{
    BlitCommandEncoder, Buffer, CommandBuffer, CommandBufferStatus, CommandQueue, ComputeCommandEncoder,
    ComputePipelineState, Device, DeviceOptions, Function, Library, PipelineOptions, ResourceOptions, Size,
};
use std::cell::RefCell;
use std::ffi::{c_char, c_void, CStr};
use std::time::Duration;

mod render;

thread_local! { static LAST_ERR: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }

fn set_error(s: String) {
    LAST_ERR.with(|c| {
        let mut b = c.borrow_mut();
        b.clear();
        b.extend(s.bytes().filter(|&x| x != 0));
        b.push(0);
    });
}

fn guard<T>(fallback: T, f: impl FnOnce() -> Result<T, String>) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => { set_error(e); fallback }
        Err(p) => {
            let m = p.downcast_ref::<String>().map(String::as_str).or_else(|| p.downcast_ref::<&str>().copied());
            set_error(format!("panic: {}", m.unwrap_or("?")));
            fallback
        }
    }
}
fn boxed<T>(v: T) -> *mut T { Box::into_raw(Box::new(v)) }
fn get<'a, T>(p: *const T) -> Result<&'a T, String> { unsafe { p.as_ref() }.ok_or_else(|| "null handle".into()) }
fn get_mut<'a, T>(p: *mut T) -> Result<&'a mut T, String> { unsafe { p.as_mut() }.ok_or_else(|| "null handle".into()) }
fn take<T>(p: *mut T) -> Result<Box<T>, String> {
    if p.is_null() { Err("null handle".into()) } else { Ok(unsafe { Box::from_raw(p) }) }
}
fn release<T>(p: *mut T) { if !p.is_null() { drop(unsafe { Box::from_raw(p) }); } }
fn copy_str(s: &str, out: *mut c_char, size: usize) -> usize {
    if !out.is_null() && size > 0 {
        let n = s.len().min(size - 1);
        unsafe { std::ptr::copy_nonoverlapping(s.as_ptr(), out.cast::<u8>(), n); *out.add(n) = 0; }
    }
    s.len()
}
fn cstr(p: *const c_char) -> Result<String, String> {
    if p.is_null() { return Err("null string".into()); }
    Ok(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

#[no_mangle]
pub extern "C" fn xw_last_error() -> *const c_char {
    LAST_ERR.with(|c| { let b = c.borrow(); if b.is_empty() { c"".as_ptr() } else { b.as_ptr().cast() } })
}

// ---- the device ----
/// The device, on the Vulkan loader at `loader` (the plugin's libvulkan.1.dylib, which forwards to Windows' own)
#[no_mangle]
pub extern "C" fn xw_device_open(loader: *const c_char) -> *mut Device {
    guard(std::ptr::null_mut(), || {
        let mut opts = DeviceOptions::default();
        opts.loader = Some(std::path::PathBuf::from(cstr(loader)?));
        let d = Device::system_default_with(&opts).map_err(|e| format!("device open: {e:?}"))?;
        Ok(boxed(d))
    })
}
#[no_mangle] pub extern "C" fn xw_device_release(d: *mut Device) { release(d) }
#[no_mangle]
pub extern "C" fn xw_device_name(d: *const Device, out: *mut c_char, size: usize) -> usize {
    guard(0, || Ok(copy_str(&get(d)?.name(), out, size)))
}
#[no_mangle]
pub extern "C" fn xw_device_max_buffer_length(d: *const Device) -> u64 { guard(0, || Ok(get(d)?.properties().max_buffer_length)) }

// ---- buffers ----
#[no_mangle]
pub extern "C" fn xw_buffer_new(d: *mut Device, length: u64, options: u64, bytes: *const c_void) -> *mut Buffer {
    guard(std::ptr::null_mut(), || {
        let d = get(d)?;
        let o = ResourceOptions::from_raw(options).map_err(|e| format!("resource options {options:#x}: {e:?}"))?;
        let b = if bytes.is_null() {
            d.new_buffer(length, o)
        } else {
            d.new_buffer_with_bytes(unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), length as usize) }, o)
        }
        .map_err(|e| format!("new_buffer: {e:?}"))?;
        Ok(boxed(b))
    })
}
#[no_mangle] pub extern "C" fn xw_buffer_release(b: *mut Buffer) { release(b) }
#[no_mangle]
pub extern "C" fn xw_buffer_contents(b: *const Buffer) -> *mut c_void {
    guard(std::ptr::null_mut(), || Ok(get(b)?.contents().map(|p| p.as_ptr().cast()).unwrap_or(std::ptr::null_mut())))
}
#[no_mangle] pub extern "C" fn xw_buffer_length(b: *const Buffer) -> u64 { guard(0, || Ok(get(b)?.length())) }
#[no_mangle] pub extern "C" fn xw_buffer_gpu_address(b: *const Buffer) -> u64 { guard(0, || Ok(get(b)?.gpu_address().0)) }

// ---- libraries, functions, compute pipelines ----
#[no_mangle]
pub extern "C" fn xw_library_new(d: *mut Device, bytes: *const c_void, len: usize) -> *mut Library {
    guard(std::ptr::null_mut(), || {
        if bytes.is_null() || len == 0 { return Err("empty library data".into()); }
        let l = get(d)?.new_library_with_data(unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), len) })
            .map_err(|e| format!("library: {e:?}"))?;
        Ok(boxed(l))
    })
}
#[no_mangle] pub extern "C" fn xw_library_release(l: *mut Library) { release(l) }
#[no_mangle] pub extern "C" fn xw_library_function_count(l: *const Library) -> usize { guard(0, || Ok(get(l)?.function_names().len())) }
#[no_mangle]
pub extern "C" fn xw_library_function_name(l: *const Library, i: usize, out: *mut c_char, size: usize) -> usize {
    guard(0, || {
        let names = get(l)?.function_names();
        Ok(copy_str(names.get(i).ok_or_else(|| format!("function {i} out of range"))?, out, size))
    })
}
#[no_mangle]
pub extern "C" fn xw_library_new_function(l: *mut Library, name: *const c_char) -> *mut Function {
    guard(std::ptr::null_mut(), || {
        let n = cstr(name)?;
        Ok(boxed(get(l)?.new_function_with_name(&n).map_err(|e| format!("function {n}: {e:?}"))?))
    })
}
#[no_mangle] pub extern "C" fn xw_function_release(f: *mut Function) { release(f) }
#[no_mangle]
pub extern "C" fn xw_compute_pipeline_new(d: *mut Device, f: *mut Function) -> *mut ComputePipelineState {
    guard(std::ptr::null_mut(), || {
        let p = get(d)?.new_compute_pipeline_state_with_function(get(f)?, &PipelineOptions::default())
            .map_err(|e| format!("compute pipeline: {e:?}"))?;
        Ok(boxed(p))
    })
}
#[no_mangle] pub extern "C" fn xw_compute_pipeline_release(p: *mut ComputePipelineState) { release(p) }
#[no_mangle]
pub extern "C" fn xw_compute_pipeline_max_threads(p: *const ComputePipelineState) -> u64 {
    guard(0, || Ok(get(p)?.max_total_threads_per_threadgroup() as u64))
}
#[no_mangle]
pub extern "C" fn xw_compute_pipeline_thread_width(p: *const ComputePipelineState) -> u64 {
    guard(0, || Ok(get(p)?.thread_execution_width() as u64))
}

// ---- queues and command buffers ----
#[no_mangle]
pub extern "C" fn xw_queue_new(d: *mut Device) -> *mut CommandQueue {
    guard(std::ptr::null_mut(), || Ok(boxed(get(d)?.new_command_queue().map_err(|e| format!("queue: {e:?}"))?)))
}
#[no_mangle] pub extern "C" fn xw_queue_release(q: *mut CommandQueue) { release(q) }
#[no_mangle]
pub extern "C" fn xw_command_buffer_new(q: *mut CommandQueue) -> *mut CommandBuffer {
    guard(std::ptr::null_mut(), || Ok(boxed(get(q)?.command_buffer().map_err(|e| format!("command buffer: {e:?}"))?)))
}
#[no_mangle] pub extern "C" fn xw_command_buffer_release(c: *mut CommandBuffer) { release(c) }
#[no_mangle]
pub extern "C" fn xw_command_buffer_commit(c: *mut CommandBuffer) -> bool {
    guard(false, || { get(c)?.commit().map_err(|e| format!("commit: {e:?}"))?; Ok(true) })
}
/// Waits (0: for ever); true when it completed
#[no_mangle]
pub extern "C" fn xw_command_buffer_wait(c: *mut CommandBuffer, timeout_ms: u64) -> bool {
    guard(false, || {
        let c = get(c)?;
        if timeout_ms == 0 { let _ = c.wait_until_completed(); }
        else { c.wait_until_completed_for(Duration::from_millis(timeout_ms)).map_err(|e| format!("wait: {e:?}"))?; }
        Ok(c.status() == CommandBufferStatus::Completed)
    })
}
/// MTLCommandBufferStatus
#[no_mangle]
pub extern "C" fn xw_command_buffer_status(c: *const CommandBuffer) -> u32 {
    guard(5, || Ok(match get(c)?.status() {
        CommandBufferStatus::NotEnqueued => 0,
        CommandBufferStatus::Enqueued => 1,
        CommandBufferStatus::Committed => 2,
        CommandBufferStatus::Scheduled => 3,
        CommandBufferStatus::Completed => 4,
        _ => 5,
    }))
}

// ---- compute encoders ----
#[no_mangle]
pub extern "C" fn xw_compute_encoder_new(c: *mut CommandBuffer) -> *mut ComputeCommandEncoder {
    guard(std::ptr::null_mut(), || Ok(boxed(get(c)?.compute_command_encoder().map_err(|e| format!("compute encoder: {e:?}"))?)))
}
#[no_mangle]
pub extern "C" fn xw_compute_set_pipeline(e: *mut ComputeCommandEncoder, p: *mut ComputePipelineState) -> bool {
    guard(false, || { get_mut(e)?.set_compute_pipeline_state(get(p)?).map_err(|e| format!("set pipeline: {e:?}"))?; Ok(true) })
}
#[no_mangle]
pub extern "C" fn xw_compute_set_buffer(e: *mut ComputeCommandEncoder, b: *mut Buffer, offset: u64, index: u32) -> bool {
    guard(false, || {
        let b = if b.is_null() { None } else { Some(get(b)?) };
        get_mut(e)?.set_buffer(b, offset, index).map_err(|e| format!("set buffer: {e:?}"))?;
        Ok(true)
    })
}
#[no_mangle]
pub extern "C" fn xw_compute_set_bytes(e: *mut ComputeCommandEncoder, bytes: *const c_void, len: usize, index: u32) -> bool {
    guard(false, || {
        let s: &[u8] = if bytes.is_null() || len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(bytes.cast(), len) } };
        get_mut(e)?.set_bytes(s, index).map_err(|e| format!("set bytes: {e:?}"))?;
        Ok(true)
    })
}
/// threads: true for dispatchThreads (a grid of threads), false for dispatchThreadgroups (a grid of groups)
#[no_mangle]
pub extern "C" fn xw_compute_dispatch(e: *mut ComputeCommandEncoder, threads: bool, g: *const u64, t: *const u64) -> bool {
    guard(false, || {
        if g.is_null() || t.is_null() { return Err("null size".into()); }
        let (g, t) = unsafe { (std::slice::from_raw_parts(g, 3), std::slice::from_raw_parts(t, 3)) };
        let (g, t) = (Size::new(g[0], g[1], g[2]), Size::new(t[0], t[1], t[2]));
        let e = get_mut(e)?;
        if threads { e.dispatch_threads(g, t) } else { e.dispatch_threadgroups(g, t) }.map_err(|e| format!("dispatch: {e:?}"))?;
        Ok(true)
    })
}
/// Ends the encoder and frees it
#[no_mangle]
pub extern "C" fn xw_compute_end(e: *mut ComputeCommandEncoder) -> bool {
    guard(false, || { take(e)?.end_encoding().map_err(|e| format!("end: {e:?}"))?; Ok(true) })
}

// ---- blit encoders ----
#[no_mangle]
pub extern "C" fn xw_blit_encoder_new(c: *mut CommandBuffer) -> *mut BlitCommandEncoder {
    guard(std::ptr::null_mut(), || Ok(boxed(get(c)?.blit_command_encoder().map_err(|e| format!("blit encoder: {e:?}"))?)))
}
#[no_mangle]
pub extern "C" fn xw_blit_fill(e: *mut BlitCommandEncoder, b: *mut Buffer, loc: u64, len: u64, value: u8) -> bool {
    guard(false, || { get_mut(e)?.fill_buffer(get(b)?, loc..loc.saturating_add(len), value).map_err(|e| format!("fill: {e:?}"))?; Ok(true) })
}
#[no_mangle]
pub extern "C" fn xw_blit_copy(e: *mut BlitCommandEncoder, s: *mut Buffer, so: u64, d: *mut Buffer, dof: u64, size: u64) -> bool {
    guard(false, || {
        get_mut(e)?.copy_from_buffer_to_buffer(get(s)?, so, get(d)?, dof, size).map_err(|e| format!("copy: {e:?}"))?;
        Ok(true)
    })
}
/// Ends the encoder and frees it
#[no_mangle]
pub extern "C" fn xw_blit_end(e: *mut BlitCommandEncoder) -> bool {
    guard(false, || { take(e)?.end_encoding().map_err(|e| format!("end: {e:?}"))?; Ok(true) })
}
