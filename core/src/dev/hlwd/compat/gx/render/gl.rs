//! Minimal offscreen OpenGL 1.x.  Everything is loaded at runtime, so that there's no build or
//! startup dependency on GL for machines that don't have it.

#![allow(non_snake_case)]

use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::ffi::{CStr, c_char, c_void};
use std::sync::Arc;

use fxhash::FxHasher64;

#[cfg(not(unix))]
use anyhow::bail;
use anyhow::{Context, ensure};
use log::{error, info, warn};

use super::{DrawJob, TextureBinding};
use super::tev::TevKey;
use crate::dev::hlwd::compat::gx::efb::{EFB_HEIGHT, EFB_WIDTH, EfbPlanes};
use crate::dev::hlwd::compat::gx::tex::{TexKey, Texture};

const WIDTH: i32 = EFB_WIDTH as i32;
const HEIGHT: i32 = EFB_HEIGHT as i32;

const GL_POINTS: u32 = 0x0000;
const GL_LINES: u32 = 0x0001;
const GL_LINE_STRIP: u32 = 0x0003;
const GL_TRIANGLES: u32 = 0x0004;
const GL_TRIANGLE_STRIP: u32 = 0x0005;
const GL_TRIANGLE_FAN: u32 = 0x0006;
const GL_QUADS: u32 = 0x0007;
const GL_NEVER: u32 = 0x0200;
const GL_ALWAYS: u32 = 0x0207;
const GL_ZERO: u32 = 0;
const GL_ONE: u32 = 1;
const GL_SRC_COLOR: u32 = 0x0300;
const GL_ONE_MINUS_SRC_COLOR: u32 = 0x0301;
const GL_SRC_ALPHA: u32 = 0x0302;
const GL_ONE_MINUS_SRC_ALPHA: u32 = 0x0303;
const GL_DST_ALPHA: u32 = 0x0304;
const GL_ONE_MINUS_DST_ALPHA: u32 = 0x0305;
const GL_DST_COLOR: u32 = 0x0306;
const GL_ONE_MINUS_DST_COLOR: u32 = 0x0307;
const GL_FRONT: u32 = 0x0404;
const GL_BACK: u32 = 0x0405;
const GL_CCW: u32 = 0x0901;
const GL_CULL_FACE: u32 = 0x0B44;
const GL_DEPTH_TEST: u32 = 0x0B71;
const GL_BLEND: u32 = 0x0BE2;
const GL_DITHER: u32 = 0x0BD0;
const GL_TEXTURE_2D: u32 = 0x0DE1;
const GL_TEXTURE0: u32 = 0x84C0;
const GL_COLOR_LOGIC_OP: u32 = 0x0BF2;
const GL_SCISSOR_TEST: u32 = 0x0C11;
const GL_UNSIGNED_BYTE: u32 = 0x1401;
const GL_UNSIGNED_INT: u32 = 0x1405;
const GL_FLOAT: u32 = 0x1406;
const GL_CLEAR: u32 = 0x1500;
const GL_MODELVIEW: u32 = 0x1700;
const GL_PROJECTION: u32 = 0x1701;
const GL_DEPTH_COMPONENT: u32 = 0x1902;
const GL_RGBA: u32 = 0x1908;
const GL_NEAREST: u32 = 0x2600;
const GL_LINEAR: u32 = 0x2601;
const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
const GL_TEXTURE_WRAP_S: u32 = 0x2802;
const GL_TEXTURE_WRAP_T: u32 = 0x2803;
const GL_REPEAT: u32 = 0x2901;
const GL_RENDERER: u32 = 0x1F01;
const GL_VERSION: u32 = 0x1F02;
const GL_FUNC_ADD: u32 = 0x8006;
const GL_FUNC_REVERSE_SUBTRACT: u32 = 0x800B;
const GL_BGRA: u32 = 0x80E1;
const GL_UNSIGNED_INT_8_8_8_8_REV: u32 = 0x8367;
const GL_VERTEX_ARRAY: u32 = 0x8074;
const GL_COLOR_ARRAY: u32 = 0x8076;
const GL_TEXTURE_COORD_ARRAY: u32 = 0x8078;
const GL_CLAMP_TO_EDGE: u32 = 0x812F;
const GL_MIRRORED_REPEAT: u32 = 0x8370;
const GL_PROGRAM_ERROR_POSITION: u32 = 0x864B;
const GL_PROGRAM_ERROR_STRING: u32 = 0x8874;
const GL_PROGRAM_NATIVE_ALU_INSTRUCTIONS: u32 = 0x8808;
const GL_PROGRAM_NATIVE_TEX_INSTRUCTIONS: u32 = 0x8809;
const GL_PROGRAM_NATIVE_TEX_INDIRECTIONS: u32 = 0x880A;
const GL_MAX_PROGRAM_NATIVE_ALU_INSTRUCTIONS: u32 = 0x880E;
const GL_MAX_PROGRAM_NATIVE_TEX_INSTRUCTIONS: u32 = 0x880F;
const GL_MAX_PROGRAM_NATIVE_TEX_INDIRECTIONS: u32 = 0x8810;
const GL_PROGRAM_NATIVE_TEMPORARIES: u32 = 0x88A6;
const GL_MAX_PROGRAM_NATIVE_TEMPORARIES: u32 = 0x88A7;
const GL_PROGRAM_NATIVE_PARAMETERS: u32 = 0x88AA;
const GL_MAX_PROGRAM_NATIVE_PARAMETERS: u32 = 0x88AB;
const GL_MAX_PROGRAM_ENV_PARAMETERS: u32 = 0x88B5;
const GL_PROGRAM_UNDER_NATIVE_LIMITS: u32 = 0x88B6;
const GL_PROGRAM_FORMAT_ASCII: u32 = 0x8875;
const GL_FRAGMENT_PROGRAM: u32 = 0x8804;

/// Drop all texture objects once there's this many
const MAX_TEXTURES: usize = 1024;

#[cfg(unix)]
struct Library {
    handle: *mut c_void,
    /// For extension functions that aren't exported as symbols
    get_proc: Option<unsafe extern "C" fn(*const c_char) -> *mut c_void>,
}
#[cfg(unix)]
impl Library {
    fn open(name: &CStr) -> anyhow::Result<Self> {
        unsafe extern "C" { fn dlopen(filename: *const c_char, flags: i32) -> *mut c_void; }
        const RTLD_NOW: i32 = 2;
        let handle = unsafe { dlopen(name.as_ptr(), RTLD_NOW) };
        ensure!(!handle.is_null(), "Failed to load {name:?}");
        Ok(Self { handle, get_proc: None })
    }

    /// # Safety
    /// `T` must be the function pointer type matching the symbol
    unsafe fn sym<T: Copy>(&self, name: &str) -> anyhow::Result<T> {
        unsafe extern "C" { fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void; }
        let cname = std::ffi::CString::new(name)?;
        let mut ptr = unsafe { dlsym(self.handle, cname.as_ptr()) };
        if ptr.is_null() && let Some(get_proc) = self.get_proc {
            ptr = unsafe { get_proc(cname.as_ptr()) };
        }
        ensure!(!ptr.is_null(), "Missing symbol {name}");
        Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) })
    }
}

macro_rules! gl_functions {
    ($($name:ident($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        struct Functions { $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)* }
        #[cfg(unix)]
        impl Functions {
            fn load(lib: &Library) -> anyhow::Result<Self> {
                Ok(Self { $($name: unsafe { lib.sym(stringify!($name))? },)* })
            }
        }
    };
}
gl_functions! {
    glActiveTexture(u32);
    glClientActiveTexture(u32);
    glBindProgramARB(u32, u32);
    glBindTexture(u32, u32);
    glDeleteTextures(i32, *const u32);
    glGenProgramsARB(i32, *mut u32);
    glGenTextures(i32, *mut u32);
    glGetIntegerv(u32, *mut i32);
    glGetProgramivARB(u32, u32, *mut i32);
    glProgramEnvParameter4fvARB(u32, u32, *const f32);
    glProgramStringARB(u32, u32, i32, *const c_void);
    glTexCoordPointer(i32, u32, i32, *const c_void);
    glTexImage2D(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
    glTexParameteri(u32, u32, i32);
    glBlendFunc(u32, u32);
    glColorMask(u8, u8, u8, u8);
    glColorPointer(i32, u32, i32, *const c_void);
    glCullFace(u32);
    glDepthFunc(u32);
    glDepthMask(u8);
    glDepthRange(f64, f64);
    glDisable(u32);
    glDrawArrays(u32, i32, i32);
    glDrawPixels(i32, i32, u32, u32, *const c_void);
    glEnable(u32);
    glEnableClientState(u32);
    glFrontFace(u32);
    glGetError() -> u32;
    glGetString(u32) -> *const c_char;
    glLoadIdentity();
    glLoadMatrixf(*const f32);
    glLogicOp(u32);
    glMatrixMode(u32);
    glRasterPos2f(f32, f32);
    glReadPixels(i32, i32, i32, i32, u32, u32, *mut c_void);
    glScissor(i32, i32, i32, i32);
    glVertexPointer(i32, u32, i32, *const c_void);
    glViewport(i32, i32, i32, i32);
}

pub struct Gl {
    f: Functions,
    /// GL 1.4, or EXT_blend_subtract
    blend_equation: Option<unsafe extern "C" fn(u32)>,
    /// How many program environment parameters the driver has, which may be fewer than TEV wants
    max_env: usize,
    /// Scratch space for depth conversion
    depth: Vec<u32>,

    #[allow(clippy::type_complexity)] // FIXME ?
    /// Texture objects, along with what was last uploaded to them.  Each texture unit gets its
    /// own, as the sampling parameters are part of the object.
    textures: HashMap<(u32, TexKey), (u32, Arc<Texture>), BuildHasherDefault<FxHasher64>>,
    /// Fragment programs emulating TEV
    programs: HashMap<TevKey, u32, BuildHasherDefault<FxHasher64>>,
}

// Gl context is not thread-safe
impl !Send for Gl {}
impl !Sync for Gl {}

impl Gl {
    /// Create a context that isn't attached to any window, and make it current on this thread
    pub fn new() -> anyhow::Result<Self> {
        let lib = create_context().context("Failed to create an offscreen GL context")?;
        #[cfg(unix)]
        let (f, blend_equation): (Functions, Option<unsafe extern "C" fn(u32)>) = {
            let f = Functions::load(&lib)?;
            let blend_equation = unsafe { lib.sym("glBlendEquation") }
                .or_else(|_| unsafe { lib.sym("glBlendEquationEXT") }).ok();
            if blend_equation.is_none() {
                warn!(target: "GX", "No blend equation support; reverse-subtract blending will be incorrect");
            }
            (f, blend_equation)
        };
        #[cfg(not(unix))]
        let (f, blend_equation): (Functions, Option<unsafe extern "C" fn(u32)>) = match lib {};

        let max_env;
        unsafe {
            let string = |name|{
                let strptr = (f.glGetString)(name);
                if strptr.is_null() {
                    std::borrow::Cow::Borrowed("glGetString returned nullptr")
                }
                else {
                    CStr::from_ptr(strptr).to_string_lossy()
                }
            };
            info!(target: "GX", "OpenGL renderer: {} ({})", string(GL_RENDERER), string(GL_VERSION));

            let limit = |name| {
                let mut value = 0;
                (f.glGetProgramivARB)(GL_FRAGMENT_PROGRAM, name, &mut value);
                value
            };
            max_env = limit(GL_MAX_PROGRAM_ENV_PARAMETERS) as usize;
            info!(target: "GX", "Fragment program limits: {} env params, {} native params, {} ALU, {} TEX, {} indirections, {} temps",
                  max_env, limit(GL_MAX_PROGRAM_NATIVE_PARAMETERS),
                  limit(GL_MAX_PROGRAM_NATIVE_ALU_INSTRUCTIONS), limit(GL_MAX_PROGRAM_NATIVE_TEX_INSTRUCTIONS),
                  limit(GL_MAX_PROGRAM_NATIVE_TEX_INDIRECTIONS), limit(GL_MAX_PROGRAM_NATIVE_TEMPORARIES));

            (f.glDisable)(GL_DITHER);
            (f.glEnableClientState)(GL_VERTEX_ARRAY);
            (f.glEnableClientState)(GL_COLOR_ARRAY);
            for unit in 0..8 {
                (f.glClientActiveTexture)(GL_TEXTURE0 + unit);
                (f.glEnableClientState)(GL_TEXTURE_COORD_ARRAY);
            }
            // GX front faces are clockwise on screen, but our target is upside down as GL sees it
            (f.glFrontFace)(GL_CCW);
        }
        let depth = vec![0; EFB_WIDTH * EFB_HEIGHT];
        Ok(Self { f, blend_equation, max_env, depth, textures: HashMap::with_hasher(BuildHasherDefault::<FxHasher64>::default()), programs: HashMap::with_hasher(BuildHasherDefault::<FxHasher64>::default()) })
    }

    fn set_enabled(&self, cap: u32, enabled: bool) {
        unsafe {
            if enabled { (self.f.glEnable)(cap) } else { (self.f.glDisable)(cap) }
        }
    }

    /// Replace the whole render target with the contents of the EFB
    pub fn upload(&mut self, planes: &EfbPlanes) {
        for (out, z) in self.depth.iter_mut().zip(planes.depth()) {
            *out = (z << 8) | (z >> 16);
        }
        for cap in [GL_SCISSOR_TEST, GL_CULL_FACE, GL_BLEND, GL_COLOR_LOGIC_OP, GL_FRAGMENT_PROGRAM] {
            self.set_enabled(cap, false);
        }
        let f = &self.f;
        unsafe {
            (f.glViewport)(0, 0, WIDTH, HEIGHT);
            (f.glMatrixMode)(GL_MODELVIEW);
            (f.glLoadIdentity)();
            (f.glMatrixMode)(GL_PROJECTION);
            (f.glLoadIdentity)();
            (f.glRasterPos2f)(-1.0, -1.0);

            (f.glDisable)(GL_DEPTH_TEST);
            (f.glColorMask)(1, 1, 1, 1);
            (f.glDrawPixels)(WIDTH, HEIGHT, GL_BGRA, GL_UNSIGNED_INT_8_8_8_8_REV, planes.color().as_ptr().cast());

            // Depth only gets written with the depth test on
            (f.glEnable)(GL_DEPTH_TEST);
            (f.glDepthFunc)(GL_ALWAYS);
            (f.glDepthMask)(1);
            (f.glColorMask)(0, 0, 0, 0);
            (f.glDrawPixels)(WIDTH, HEIGHT, GL_DEPTH_COMPONENT, GL_UNSIGNED_INT, self.depth.as_ptr().cast());
        }
    }

    /// Bind the texture to a unit, uploading it first if it's new or has changed
    fn bind_texture(&mut self, unit: u32, binding: &TextureBinding) {
        let f = &self.f;
        let TextureBinding { key, texture, wrap, linear } = binding;
        let key = &(unit, *key);
        unsafe {
            (f.glActiveTexture)(GL_TEXTURE0 + unit);
            let cached = self.textures.get(key);
            let fresh = cached.is_some_and(|(_, uploaded)| Arc::ptr_eq(uploaded, texture));
            let name = match cached {
                Some(&(name, _)) => name,
                None => {
                    let mut name = 0;
                    (f.glGenTextures)(1, &mut name);
                    name
                },
            };
            (f.glBindTexture)(GL_TEXTURE_2D, name);
            if !fresh {
                (f.glTexImage2D)(GL_TEXTURE_2D, 0, GL_RGBA as i32, texture.width as i32, texture.height as i32,
                                 0, GL_RGBA, GL_UNSIGNED_BYTE, texture.rgba.as_ptr().cast());
                self.textures.insert(*key, (name, texture.clone()));
            }

            const WRAP: [u32; 4] = [GL_CLAMP_TO_EDGE, GL_REPEAT, GL_MIRRORED_REPEAT, GL_REPEAT];
            let filter = if *linear { GL_LINEAR } else { GL_NEAREST } as i32;
            for (param, value) in [(GL_TEXTURE_MAG_FILTER, filter), (GL_TEXTURE_MIN_FILTER, filter),
                                   (GL_TEXTURE_WRAP_S, WRAP[wrap[0] as usize] as i32),
                                   (GL_TEXTURE_WRAP_T, WRAP[wrap[1] as usize] as i32)] {
                (f.glTexParameteri)(GL_TEXTURE_2D, param, value);
            }
        }
    }

    /// Bind the fragment program for a TEV setup, compiling it the first time
    fn bind_program(&mut self, key: &TevKey) {
        let f = &self.f;
        unsafe {
            if let Some(&program) = self.programs.get(key) {
                (f.glBindProgramARB)(GL_FRAGMENT_PROGRAM, program);
                return;
            }
            let mut program = 0;
            (f.glGenProgramsARB)(1, &mut program);
            (f.glBindProgramARB)(GL_FRAGMENT_PROGRAM, program);
            let source = key.program();
            (f.glProgramStringARB)(GL_FRAGMENT_PROGRAM, GL_PROGRAM_FORMAT_ASCII, source.len() as i32, source.as_ptr().cast());
            let mut position = -1;
            (f.glGetIntegerv)(GL_PROGRAM_ERROR_POSITION, &mut position);
            let (stages, indirect) = (key.stages(), key.ind_stages());
            if position != -1 {
                let message = (f.glGetString)(GL_PROGRAM_ERROR_STRING);
                let message = if !message.is_null() {
                    CStr::from_ptr(message).to_string_lossy()
                } else {
                    std::borrow::Cow::Borrowed("glGetString retuned nullptr")
                };
                error!(target: "GX", "TEV program ({stages} stages, {indirect} indirect) failed to compile at {position}: {message}\n{source}");
            } else {
                let stat = |name| {
                    let mut value = 0;
                    (f.glGetProgramivARB)(GL_FRAGMENT_PROGRAM, name, &mut value);
                    value
                };
                info!(target: "GX", "TEV program {program}: {stages} stages, {indirect} indirect, {} params, {} ALU, {} TEX, {} indirections, {} temps",
                      stat(GL_PROGRAM_NATIVE_PARAMETERS), stat(GL_PROGRAM_NATIVE_ALU_INSTRUCTIONS),
                      stat(GL_PROGRAM_NATIVE_TEX_INSTRUCTIONS), stat(GL_PROGRAM_NATIVE_TEX_INDIRECTIONS),
                      stat(GL_PROGRAM_NATIVE_TEMPORARIES));
                if stat(GL_PROGRAM_UNDER_NATIVE_LIMITS) == 0 {
                    warn!(target: "GX", "TEV program {program} is over the hardware's native limits");
                }
            }
            self.programs.insert(key.clone(), program);
        }
    }

    pub fn draw(&mut self, job: &DrawJob) {
        let state = &job.state;
        let cull = (state.gen_mode >> 14) & 3;
        if cull == 3 || job.vertices.is_empty() {
            return;
        }

        const PRIMITIVES: [u32; 8] = [GL_QUADS, GL_QUADS, GL_TRIANGLES, GL_TRIANGLE_STRIP,
                                      GL_TRIANGLE_FAN, GL_LINES, GL_LINE_STRIP, GL_POINTS];
        const SRC_FACTORS: [u32; 8] = [GL_ZERO, GL_ONE, GL_DST_COLOR, GL_ONE_MINUS_DST_COLOR,
                                       GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA, GL_DST_ALPHA, GL_ONE_MINUS_DST_ALPHA];
        const DST_FACTORS: [u32; 8] = [GL_ZERO, GL_ONE, GL_SRC_COLOR, GL_ONE_MINUS_SRC_COLOR,
                                       GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA, GL_DST_ALPHA, GL_ONE_MINUS_DST_ALPHA];

        let z = state.z_mode;
        let blend = state.blend_mode;
        let subtract = blend & (1 << 11) != 0;
        let blending = subtract || blend & 1 != 0;

        // GX numbers these from the other point of view: 1 culls back faces, 2 front faces
        self.set_enabled(GL_CULL_FACE, cull != 0);
        self.set_enabled(GL_SCISSOR_TEST, true);
        self.set_enabled(GL_DEPTH_TEST, z & 1 != 0);
        self.set_enabled(GL_BLEND, blending);
        self.set_enabled(GL_COLOR_LOGIC_OP, !blending && blend & 2 != 0);

        self.set_enabled(GL_FRAGMENT_PROGRAM, true);
        self.bind_program(&state.tev.key);
        // Done up front, so that nothing this draw binds gets deleted from under it
        if self.textures.len() >= MAX_TEXTURES {
            for (name, _) in self.textures.values() {
                unsafe { (self.f.glDeleteTextures)(1, name) };
            }
            self.textures.clear();
        }
        for (unit, binding) in job.textures.iter().enumerate() {
            if let Some(binding) = binding {
                self.bind_texture(unit as u32, binding);
            }
        }

        let f = &self.f;
        unsafe {
            for (i, v) in state.tev.env.iter().take(self.max_env).enumerate() {
                (f.glProgramEnvParameter4fvARB)(GL_FRAGMENT_PROGRAM, i as u32, v.as_ptr());
            }

            (f.glCullFace)(if cull == 2 { GL_FRONT } else { GL_BACK });
            // The compare functions and logic ops are in the same order as GL's
            (f.glDepthFunc)(GL_NEVER + ((z >> 1) & 7));
            (f.glDepthMask)(((z >> 4) & 1) as u8);
            (f.glLogicOp)(GL_CLEAR + ((blend >> 12) & 0xf));
            let color = ((blend >> 3) & 1) as u8;
            let alpha = ((blend >> 4) & 1) as u8;
            (f.glColorMask)(color, color, color, alpha);

            if let Some(blend_equation) = self.blend_equation {
                blend_equation(if subtract { GL_FUNC_REVERSE_SUBTRACT } else { GL_FUNC_ADD });
            }
            if subtract {
                (f.glBlendFunc)(GL_ONE, GL_ONE);
            } else {
                (f.glBlendFunc)(SRC_FACTORS[((blend >> 8) & 7) as usize], DST_FACTORS[((blend >> 5) & 7) as usize]);
            }

            let [x, y, w, h] = state.viewport;
            (f.glViewport)(x, y, w, h);
            let [x, y, w, h] = state.scissor;
            (f.glScissor)(x, y, w, h);
            (f.glDepthRange)(state.depth_range[0], state.depth_range[1]);
            // Position matrices were already applied, the modelview is still identity from upload
            (f.glMatrixMode)(GL_PROJECTION);
            (f.glLoadMatrixf)(state.projection.as_ptr());

            let stride = std::mem::size_of_val(&job.vertices[0]) as i32;
            (f.glVertexPointer)(3, GL_FLOAT, stride, job.vertices[0].pos.as_ptr().cast());
            (f.glColorPointer)(4, GL_UNSIGNED_BYTE, stride, job.vertices[0].color.as_ptr().cast());
            for (unit, tex) in job.vertices[0].tex.iter().enumerate() {
                (f.glClientActiveTexture)(GL_TEXTURE0 + unit as u32);
                (f.glTexCoordPointer)(4, GL_FLOAT, stride, tex.as_ptr().cast());
            }
            (f.glDrawArrays)(PRIMITIVES[job.prim as usize & 7], 0, job.vertices.len() as i32);
        }
    }

    /// Copy the render target back out into the EFB
    pub fn readback(&mut self, planes: &mut EfbPlanes) {
        let (color, depth) = planes.planes_mut();
        let f = &self.f;
        unsafe {
            (f.glReadPixels)(0, 0, WIDTH, HEIGHT, GL_BGRA, GL_UNSIGNED_INT_8_8_8_8_REV, color.as_mut_ptr().cast());
            (f.glReadPixels)(0, 0, WIDTH, HEIGHT, GL_DEPTH_COMPONENT, GL_UNSIGNED_INT, depth.as_mut_ptr().cast());
            let err = (f.glGetError)();
            if err != 0 {
                error!(target: "GX", "OpenGL error {err:#x}");
            }
        }
        depth.iter_mut().for_each(|z| *z >>= 8);
    }
}

/// CGL has no default framebuffer without a window, so render into an FBO
#[cfg(target_os = "macos")]
fn create_context() -> anyhow::Result<Library> {
    const PFA_COLOR_SIZE: i32 = 8;
    const PFA_ALLOW_OFFLINE_RENDERERS: i32 = 96;
    const GL_FRAMEBUFFER: u32 = 0x8D40;
    const GL_RENDERBUFFER: u32 = 0x8D41;
    const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
    const GL_DEPTH_ATTACHMENT: u32 = 0x8D00;
    const GL_DEPTH_COMPONENT24: u32 = 0x81A6;
    const GL_RGBA8: u32 = 0x8058;
    const GL_FRAMEBUFFER_COMPLETE: u32 = 0x8CD5;

    let lib = Library::open(c"/System/Library/Frameworks/OpenGL.framework/OpenGL")?;
    unsafe {
        let choose: unsafe extern "C" fn(*const i32, *mut *mut c_void, *mut i32) -> i32 = lib.sym("CGLChoosePixelFormat")?;
        let create: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i32 = lib.sym("CGLCreateContext")?;
        let make_current: unsafe extern "C" fn(*mut c_void) -> i32 = lib.sym("CGLSetCurrentContext")?;

        let attribs = [PFA_COLOR_SIZE, 24, PFA_ALLOW_OFFLINE_RENDERERS, 0];
        let (mut format, mut count, mut context) = (std::ptr::null_mut(), 0, std::ptr::null_mut());
        ensure!(choose(attribs.as_ptr(), &mut format, &mut count) == 0 && !format.is_null(), "No usable pixel format");
        ensure!(create(format, std::ptr::null_mut(), &mut context) == 0, "CGLCreateContext failed");
        ensure!(make_current(context) == 0, "CGLSetCurrentContext failed");

        let gen_fbos: unsafe extern "C" fn(i32, *mut u32) = lib.sym("glGenFramebuffersEXT")?;
        let bind_fbo: unsafe extern "C" fn(u32, u32) = lib.sym("glBindFramebufferEXT")?;
        let gen_rbos: unsafe extern "C" fn(i32, *mut u32) = lib.sym("glGenRenderbuffersEXT")?;
        let bind_rbo: unsafe extern "C" fn(u32, u32) = lib.sym("glBindRenderbufferEXT")?;
        let storage: unsafe extern "C" fn(u32, u32, i32, i32) = lib.sym("glRenderbufferStorageEXT")?;
        let attach: unsafe extern "C" fn(u32, u32, u32, u32) = lib.sym("glFramebufferRenderbufferEXT")?;
        let check: unsafe extern "C" fn(u32) -> u32 = lib.sym("glCheckFramebufferStatusEXT")?;

        let (mut fbo, mut rbos) = (0, [0; 2]);
        gen_fbos(1, &mut fbo);
        bind_fbo(GL_FRAMEBUFFER, fbo);
        gen_rbos(2, rbos.as_mut_ptr());
        for (rbo, format, attachment) in [(rbos[0], GL_RGBA8, GL_COLOR_ATTACHMENT0), (rbos[1], GL_DEPTH_COMPONENT24, GL_DEPTH_ATTACHMENT)] {
            bind_rbo(GL_RENDERBUFFER, rbo);
            storage(GL_RENDERBUFFER, format, WIDTH, HEIGHT);
            attach(GL_FRAMEBUFFER, attachment, GL_RENDERBUFFER, rbo);
        }
        ensure!(check(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE, "Incomplete framebuffer");
    }
    Ok(lib)
}

/// EGL pbuffers give us a default framebuffer, so no extensions are needed
#[cfg(all(unix, not(target_os = "macos")))]
fn create_context() -> anyhow::Result<Library> {
    const EGL_NONE: i32 = 0x3038;
    const EGL_ALPHA_SIZE: i32 = 0x3021;
    const EGL_BLUE_SIZE: i32 = 0x3022;
    const EGL_GREEN_SIZE: i32 = 0x3023;
    const EGL_RED_SIZE: i32 = 0x3024;
    const EGL_DEPTH_SIZE: i32 = 0x3025;
    const EGL_SURFACE_TYPE: i32 = 0x3033;
    const EGL_RENDERABLE_TYPE: i32 = 0x3040;
    const EGL_HEIGHT: i32 = 0x3056;
    const EGL_WIDTH: i32 = 0x3057;
    const EGL_PBUFFER_BIT: i32 = 0x0001;
    const EGL_OPENGL_BIT: i32 = 0x0008;
    const EGL_OPENGL_API: u32 = 0x30A2;

    let egl = Library::open(c"libEGL.so.1")?;
    let mut lib = Library::open(c"libGL.so.1")?;
    lib.get_proc = Some(unsafe { egl.sym("eglGetProcAddress")? });
    unsafe {
        let get_display: unsafe extern "C" fn(*mut c_void) -> *mut c_void = egl.sym("eglGetDisplay")?;
        let initialize: unsafe extern "C" fn(*mut c_void, *mut i32, *mut i32) -> u32 = egl.sym("eglInitialize")?;
        let bind_api: unsafe extern "C" fn(u32) -> u32 = egl.sym("eglBindAPI")?;
        let choose: unsafe extern "C" fn(*mut c_void, *const i32, *mut *mut c_void, i32, *mut i32) -> u32 = egl.sym("eglChooseConfig")?;
        let create_surface: unsafe extern "C" fn(*mut c_void, *mut c_void, *const i32) -> *mut c_void = egl.sym("eglCreatePbufferSurface")?;
        let create: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *const i32) -> *mut c_void = egl.sym("eglCreateContext")?;
        let make_current: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> u32 = egl.sym("eglMakeCurrent")?;

        let display = get_display(std::ptr::null_mut());
        ensure!(!display.is_null() && initialize(display, std::ptr::null_mut(), std::ptr::null_mut()) != 0, "No EGL display");
        ensure!(bind_api(EGL_OPENGL_API) != 0, "EGL has no desktop OpenGL");

        let attribs = [
            EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_BIT,
            EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8,
            EGL_DEPTH_SIZE, 24, EGL_NONE,
        ];
        let (mut config, mut count) = (std::ptr::null_mut(), 0);
        ensure!(choose(display, attribs.as_ptr(), &mut config, 1, &mut count) != 0 && count > 0, "No usable EGL config");

        let size = [EGL_WIDTH, WIDTH, EGL_HEIGHT, HEIGHT, EGL_NONE];
        let surface = create_surface(display, config, size.as_ptr());
        let context = create(display, config, std::ptr::null_mut(), std::ptr::null());
        ensure!(!surface.is_null() && !context.is_null(), "Failed to create EGL surface/context");
        ensure!(make_current(display, surface, surface, context) != 0, "eglMakeCurrent failed");
    }
    Ok(lib)
}

#[cfg(not(unix))]
enum Library {}
#[cfg(not(unix))]
fn create_context() -> anyhow::Result<Library> {
    bail!("No offscreen context support for this platform yet")
}
