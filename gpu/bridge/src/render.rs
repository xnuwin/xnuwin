// SPDX-License-Identifier: GPL-2.0-or-later
//! Textures, render pipelines and render encoders (lib.rs has the rest of the C API and its conventions).

use super::{boxed, get, get_mut, guard, release, take};
use metal2vulkan::metal::{PixelFormat, PrimitiveType, TextureType, TextureUsage};
use metal2vulkan::pipeline::{ColorAttachmentDescriptor, RenderPipelineDescriptor, StageSource};
use metal2vulkan_runtime::{
    ClearColor, CommandBuffer, Device, Function, LoadAction, PipelineOptions, Region, RenderCommandEncoder,
    RenderPassDescriptor, RenderPipelineState, ResourceOptions, StoreAction, Texture, TextureDescriptor, Buffer,
};
use std::ffi::c_void;

fn raw_enum<T: TryFrom<u32>>(v: u64, what: &str) -> Result<T, String> {
    u32::try_from(v).ok().and_then(|x| T::try_from(x).ok()).ok_or_else(|| format!("invalid {what}: {v}"))
}

// ---- textures ----
/// A texture: MTLTextureType, MTLPixelFormat, size, mip levels, MTLTextureUsage, MTLResourceOptions (storage mode)
#[no_mangle]
pub extern "C" fn xw_texture_new(d: *mut Device, ty: u64, format: u64, w: u64, h: u64, mips: u64, usage: u64, options: u64) -> *mut Texture {
    guard(std::ptr::null_mut(), || {
        let pf: PixelFormat = raw_enum(format, "pixel format")?;
        let mut td = TextureDescriptor::texture_2d(pf, w.max(1), h.max(1), mips > 1);
        td.texture_type = raw_enum::<TextureType>(ty, "texture type")?;
        td.mipmap_level_count = mips.max(1);
        td.usage = raw_enum::<TextureUsage>(usage, "texture usage")?;
        td.resource_options = ResourceOptions::from_raw(options).map_err(|e| format!("resource options {options:#x}: {e:?}"))?;
        Ok(boxed(get(d)?.new_texture(&td).map_err(|e| format!("texture: {e:?}"))?))
    })
}
#[no_mangle]
pub extern "C" fn xw_texture_release(t: *mut Texture) { release(t) }
/// replaceRegion (2D): bytes_per_row bytes per row of the region
#[no_mangle]
pub extern "C" fn xw_texture_replace(t: *const Texture, x: u64, y: u64, w: u64, h: u64, level: u64, bytes: *const c_void, bytes_per_row: u64) -> bool {
    guard(false, || {
        if bytes.is_null() { return Err("null bytes".into()); }
        let src = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), (bytes_per_row * h.max(1)) as usize) };
        get(t)?.replace_region(Region::new_3d(x, y, 0, w, h, 1), level, 0, src, bytes_per_row, 0)
            .map_err(|e| format!("replace region: {e:?}"))?;
        Ok(true)
    })
}
/// getBytes (2D)
#[no_mangle]
pub extern "C" fn xw_texture_get_bytes(t: *const Texture, out: *mut c_void, bytes_per_row: u64, x: u64, y: u64, w: u64, h: u64, level: u64) -> bool {
    guard(false, || {
        if out.is_null() { return Err("null out".into()); }
        let dst = unsafe { std::slice::from_raw_parts_mut(out.cast::<u8>(), (bytes_per_row * h.max(1)) as usize) };
        get(t)?.get_bytes(dst, bytes_per_row, 0, Region::new_3d(x, y, 0, w, h, 1), level, 0)
            .map_err(|e| format!("get bytes: {e:?}"))?;
        Ok(true)
    })
}

// ---- render pipelines ----
/// A vertex and (optional) fragment function, one color attachment of `format` (0: none) without blending, and a
/// depth format (0: none)
#[no_mangle]
pub extern "C" fn xw_render_pipeline_new(d: *mut Device, vf: *mut Function, ff: *mut Function, format: u64, depth_format: u64) -> *mut RenderPipelineState {
    guard(std::ptr::null_mut(), || {
        let mut rpd = RenderPipelineDescriptor::new(StageSource::Function(get(vf)?.function_descriptor()));
        if !ff.is_null() { rpd.fragment = Some(StageSource::Function(get(ff)?.function_descriptor())); }
        if format != 0 { rpd.color_attachments[0] = Some(ColorAttachmentDescriptor::new(raw_enum::<PixelFormat>(format, "pixel format")?)); }
        if depth_format != 0 { rpd.depth_format = Some(raw_enum(depth_format, "depth format")?); }
        let p = get(d)?.new_render_pipeline_state(&rpd, &PipelineOptions::default()).map_err(|e| format!("render pipeline: {e:?}"))?;
        Ok(boxed(p))
    })
}
#[no_mangle]
pub extern "C" fn xw_render_pipeline_release(p: *mut RenderPipelineState) { release(p) }

// ---- render encoders ----
/// One color attachment: MTLLoadAction (0 don't care, 1 load, 2 clear), MTLStoreAction (0 don't care, 1 store), and
/// the clear color (4 doubles, or null)
#[no_mangle]
pub extern "C" fn xw_render_encoder_new(c: *mut CommandBuffer, t: *mut Texture, level: u64, load: u64, store: u64, clear: *const f64) -> *mut RenderCommandEncoder {
    guard(std::ptr::null_mut(), || {
        let mut rpd = RenderPassDescriptor::new();
        let att = &mut rpd.color_attachments[0];
        att.texture = Some(get(t)?.clone());
        att.level = level;
        att.load_action = match load { 0 => LoadAction::DontCare, 1 => LoadAction::Load, 2 => LoadAction::Clear, _ => return Err(format!("load action {load}")) };
        att.store_action = match store { 0 => StoreAction::DontCare, 1 => StoreAction::Store, _ => return Err(format!("store action {store}")) };
        if !clear.is_null() {
            let k = unsafe { std::slice::from_raw_parts(clear, 4) };
            att.clear_color = ClearColor::new(k[0], k[1], k[2], k[3]);
        }
        Ok(boxed(get(c)?.render_command_encoder(&rpd).map_err(|e| format!("render encoder: {e:?}"))?))
    })
}
#[no_mangle]
pub extern "C" fn xw_render_set_pipeline(e: *mut RenderCommandEncoder, p: *mut RenderPipelineState) -> bool {
    guard(false, || { get_mut(e)?.set_render_pipeline_state(get(p)?).map_err(|e| format!("set pipeline: {e:?}"))?; Ok(true) })
}
/// stage 0: vertex, 1: fragment
#[no_mangle]
pub extern "C" fn xw_render_set_buffer(e: *mut RenderCommandEncoder, stage: u32, b: *mut Buffer, offset: u64, index: u32) -> bool {
    guard(false, || {
        let b = if b.is_null() { None } else { Some(get(b)?) };
        let e = get_mut(e)?;
        if stage == 0 { e.set_vertex_buffer(b, offset, index) } else { e.set_fragment_buffer(b, offset, index) }
            .map_err(|e| format!("set buffer: {e:?}"))?;
        Ok(true)
    })
}
#[no_mangle]
pub extern "C" fn xw_render_set_bytes(e: *mut RenderCommandEncoder, stage: u32, bytes: *const c_void, len: usize, index: u32) -> bool {
    guard(false, || {
        let s: &[u8] = if bytes.is_null() || len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(bytes.cast(), len) } };
        let e = get_mut(e)?;
        if stage == 0 { e.set_vertex_bytes(s, index) } else { e.set_fragment_bytes(s, index) }.map_err(|e| format!("set bytes: {e:?}"))?;
        Ok(true)
    })
}
#[no_mangle]
pub extern "C" fn xw_render_set_fragment_texture(e: *mut RenderCommandEncoder, t: *mut Texture, index: u32) -> bool {
    guard(false, || {
        let t = if t.is_null() { None } else { Some(get(t)?) };
        get_mut(e)?.set_fragment_texture(t, index).map_err(|e| format!("set texture: {e:?}"))?;
        Ok(true)
    })
}
/// drawPrimitives: MTLPrimitiveType
#[no_mangle]
pub extern "C" fn xw_render_draw(e: *mut RenderCommandEncoder, prim: u64, start: u64, count: u64, instances: u64) -> bool {
    guard(false, || {
        let p: PrimitiveType = raw_enum(prim, "primitive type")?;
        get_mut(e)?.draw_primitives(p, start as u32, count as u32, instances.max(1) as u32, 0).map_err(|e| format!("draw: {e:?}"))?;
        Ok(true)
    })
}
/// Ends the encoder and frees it
#[no_mangle]
pub extern "C" fn xw_render_end(e: *mut RenderCommandEncoder) -> bool {
    guard(false, || { take(e)?.end_encoding().map_err(|e| format!("end: {e:?}"))?; Ok(true) })
}
