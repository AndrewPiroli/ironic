//! Host rendering of GX primitives into the emulated EFB
//!
//! Nothing here ever touches the host display.  Primitives are drawn into an offscreen OpenGL
//! target which shadows the EFB, and get read back into the EFB at the guest's synchronization
//! points (draw done, EFB copy), so from there it reaches the screen the same way as on hardware:
//! EFB copy -> XFB -> VI.
//!
//! GX is very close to fixed-function GL, so this targets GL 1.x.
//! TODO: mipmaps, fog

mod gl;
mod tev;

use std::sync::Arc;

use super::bp::BlittingProcessor;
use super::efb::{Efb, EfbPlanes};
use super::tex::{TexKey, Texture};
use super::xf::TransformUnit;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Vertex {
    /// Eye space, i.e. already transformed by the position matrix
    pub pos: [f32; 3],
    /// RGBA
    pub color: [u8; 4],
    /// Homogeneous texture coordinates, normalized to the size of the texture.  One of the sets
    /// that isn't in use may carry the second color channel instead.
    pub tex: [[f32; 4]; 8],
}

/// A texture, and how to sample it
#[derive(Debug, Clone)]
pub struct TextureBinding {
    pub key: TexKey,
    pub texture: Arc<Texture>,
    /// GX wrap modes for S and T
    pub wrap: [u32; 2],
    pub linear: bool,
}

/// The pipeline state a primitive is drawn with, captured out of the XF and BP registers
#[derive(Debug, Clone, PartialEq)]
pub struct DrawState {
    /// GX eye space to GL clip space, column-major
    projection: [f32; 16],
    /// x, y, width, height, in EFB pixels
    viewport: [i32; 4],
    depth_range: [f64; 2],
    /// x, y, width, height, in EFB pixels
    scissor: [i32; 4],
    gen_mode: u32,
    z_mode: u32,
    blend_mode: u32,
    tev: tev::Tev,
}
impl DrawState {
    pub fn new(bp: &BlittingProcessor, xf: &TransformUnit, textures: &tev::MapSizes, color1: Option<u8>) -> Self {
        let xf_f32 = |addr: u16| f32::from_bits(xf.read_reg(addr));

        // Both scissor registers and the viewport origin are biased by 342, as is the box offset,
        // which is stored halved and moves everything relative to the EFB
        let (off_x, off_y) = match bp.read_reg(0x59) {
            0 => (0, 0),
            v => (((v & 0x3ff) << 1) as i32 - 342, (((v >> 10) & 0x3ff) << 1) as i32 - 342),
        };

        let corner = |reg: u8| {
            let v = bp.read_reg(reg);
            (((v >> 12) & 0x7ff) as i32 - 342 - off_x, (v & 0x7ff) as i32 - 342 - off_y)
        };
        let (left, top) = corner(0x20);
        let (right, bottom) = corner(0x21);
        let scissor = [left, top, (right - left + 1).max(0), (bottom - top + 1).max(0)];

        let (half_w, half_h) = (xf_f32(0x101a), xf_f32(0x101b));
        let (z_range, far_z) = (xf_f32(0x101c) as f64, xf_f32(0x101f) as f64);
        let center_x = xf_f32(0x101d) - 342.0 - off_x as f32;
        let center_y = xf_f32(0x101e) - 342.0 - off_y as f32;
        let viewport = [
            (center_x - half_w.abs()).round() as i32,
            (center_y - half_h.abs()).round() as i32,
            (half_w.abs() * 2.0).round() as i32,
            (half_h.abs() * 2.0).round() as i32,
        ];
        const Z_MAX: f64 = 0x00ff_ffff as f64;
        let depth_range = [(far_z - z_range) / Z_MAX, far_z / Z_MAX];

        let p: [f32; 6] = core::array::from_fn(|i| xf_f32(0x1020 + i as u16));
        // Row-major
        let mut rows = if xf.read_reg(0x1026) == 0 {
            [[p[0], 0.0, p[1], 0.0], [0.0, p[2], p[3], 0.0], [0.0, 0.0, p[4], p[5]], [0.0, 0.0, -1.0, 0.0]]
        } else {
            [[p[0], 0.0, 0.0, p[1]], [0.0, p[2], 0.0, p[3]], [0.0, 0.0, p[4], p[5]], [0.0, 0.0, 0.0, 1.0]]
        };
        // Row 0 of the render target is the top of the EFB, so GX's negative viewport height
        // turns into a flip here
        for (row, half) in rows.iter_mut().zip([half_w, half_h]) {
            row.iter_mut().for_each(|v| *v *= half.signum());
        }
        // GX clips Z to [-w, 0], GL to [-w, w]
        rows[2] = core::array::from_fn(|i| 2.0 * rows[2][i] + rows[3][i]);

        Self {
            projection: core::array::from_fn(|i| rows[i % 4][i / 4]),
            viewport,
            depth_range,
            scissor,
            gen_mode: bp.read_reg(0x00),
            z_mode: bp.read_reg(0x40),
            blend_mode: bp.read_reg(0x41),
            tev: tev::Tev::new(bp, textures, color1),
        }
    }
}

impl PartialEq for TextureBinding {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && Arc::ptr_eq(&self.texture, &other.texture)
            && self.wrap == other.wrap && self.linear == other.linear
    }
}

const PRIM_TRIANGLES: u8 = 2;
/// Draw a batch once it's this big, even if more could be added
const MAX_BATCH_VERTICES: usize = 0x10000;

/// A primitive, with everything it needs captured so that it can be drawn without the Bus
#[derive(Debug, Clone)]
pub struct DrawJob {
    /// The GX primitive type, 0..=7
    pub prim: u8,
    pub vertices: Vec<Vertex>,
    pub state: DrawState,
    /// Indexed by texture map
    pub textures: [Option<TextureBinding>; 8],
}
impl DrawJob {
    /// Turn quads, strips and fans into plain triangles, so that they can be drawn together
    fn into_triangles(mut self) -> Self {
        let v = &self.vertices;
        let n = v.len();
        self.vertices = match self.prim {
            0 | 1 => v.as_chunks::<4>().0.iter().flat_map(|q| [q[0], q[1], q[2], q[0], q[2], q[3]]).collect(),
            // Every other triangle of a strip is wound the other way
            3 => (2..n).flat_map(|i| [v[i - 2 + (i & 1)], v[i - 1 - (i & 1)], v[i]]).collect(),
            4 => (2..n).flat_map(|i| [v[0], v[i - 1], v[i]]).collect(),
            _ => return self,
        };
        self.prim = PRIM_TRIANGLES;
        self
    }
}

/// Owns the GL context, so it has to stay on the thread that created it
pub struct Renderer {
    gl: gl::Gl,
    /// Triangles not handed to GL yet, since what comes next often shares their state.  Guests
    /// draw thousands of tiny primitives, which is far too slow to do one call each.
    batch: Option<DrawJob>,
    /// The GL target holds drawing that hasn't been read back into the EFB yet
    unresolved: bool,
}
impl Renderer {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self { gl: gl::Gl::new()?, batch: None, unresolved: false })
    }

    pub fn draw(&mut self, job: DrawJob, efb: &Efb) {
        {
            // Pick up any CPU pokes and copy clears since we last drew
            let mut planes = efb.lock();
            if planes.is_dirty() {
                // Whatever is still only in GL has to survive the upload
                self.read_back(&mut planes);
                planes.take_dirty();
                self.gl.upload(&planes);
            }
        }
        let job = job.into_triangles();
        match &mut self.batch {
            Some(batch) if job.prim == PRIM_TRIANGLES && batch.prim == PRIM_TRIANGLES
                    && batch.vertices.len() < MAX_BATCH_VERTICES
                    && batch.state == job.state && batch.textures == job.textures => {
                batch.vertices.extend_from_slice(&job.vertices);
            },
            _ => {
                self.flush();
                self.batch = Some(job);
            },
        }
        self.unresolved = true;
    }

    fn flush(&mut self) {
        if let Some(job) = self.batch.take() {
            self.gl.draw(&job);
        }
    }

    /// Make the EFB reflect everything drawn so far
    pub fn resolve(&mut self, efb: &Efb) {
        self.read_back(&mut efb.lock());
    }

    fn read_back(&mut self, planes: &mut EfbPlanes) {
        if self.unresolved {
            self.flush();
            self.gl.readback(planes);
            planes.reapply_pokes();
            self.unresolved = false;
        }
    }
}
