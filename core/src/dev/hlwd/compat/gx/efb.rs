use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::sync::Arc;

use fxhash::FxHasher64;
use parking_lot::{Mutex, MutexGuard};

use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;

pub const EFB_WIDTH: usize = 640;
pub const EFB_HEIGHT: usize = 528;

/// Embedded Framebuffer (EFB) backing store.
///
/// The real EFB is 2MiB of embedded 1T-SRAM with a packed, format-dependent layout.  Broadway never
/// sees this layout directly, the CPU-visible mapping of it has special encoding:
/// - bits 2..=11:  X (0..639)
/// - bits 12..=21: Y (0..527)
/// - bits 22..=23: plane (0 = color, 1 = depth)
///
/// Color accesses are 32-bit ARGB, depth accesses are 24-bit.
///
/// XXX: the color plane is currently always treated as RGBA8; this is not accurate
///
/// The planes live behind their own lock, so that the GX worker thread can chew on the EFB for as
/// long as it needs to without holding the whole Bus; CPU peeks/pokes just wait their turn.
#[derive(Debug)]
pub struct Efb {
    planes: Arc<Mutex<EfbPlanes>>,
}
impl Default for Efb {
    fn default() -> Self {
        Self { planes: Arc::new(Mutex::new(EfbPlanes::default())) }
    }
}
/// A cloned Efb is a deep copy, not another handle to the same planes (see `handle`)
impl Clone for Efb {
    fn clone(&self) -> Self {
        Self { planes: Arc::new(Mutex::new(self.planes.lock().clone())) }
    }
}

#[derive(Debug, Clone)]
pub struct EfbPlanes {
    /// ARGB8888
    color: Box<[u32]>,
    /// 24-bit depth, stored zero-extended
    depth: Box<[u32]>,
    /// Modified by something other than the renderer since it last looked
    dirty: bool,
    /// CPU writes since then by window offset, to redo on top of anything read back
    pokes: HashMap<usize, u32, BuildHasherDefault<FxHasher64>>,
}
impl Default for EfbPlanes {
    fn default() -> Self {
        Self {
            color: vec![0; EFB_WIDTH * EFB_HEIGHT].into_boxed_slice(),
            depth: vec![0; EFB_WIDTH * EFB_HEIGHT].into_boxed_slice(),
            dirty: true,
            pokes: HashMap::with_hasher(BuildHasherDefault::<FxHasher64>::default()),
        }
    }
}

enum Plane { Color, Depth }

impl Efb {
    /// Another handle to the same planes, for use off the Bus
    pub fn handle(&self) -> Efb {
        Efb { planes: self.planes.clone() }
    }

    /// Read a CPU-window word.  Takes only the EFB's own lock, so callers don't need the Bus.
    pub fn read_word(&self, off: usize) -> u32 {
        self.planes.lock().peek(off)
    }

    /// Write a CPU-window word.  Takes only the EFB's own lock, so callers don't need the Bus.
    pub fn write_word(&self, off: usize, val: u32) {
        self.planes.lock().poke(off, val);
    }

    /// Put the planes back to their power-on contents, keeping every outstanding handle valid
    pub fn reset(&self) {
        *self.planes.lock() = EfbPlanes::default();
    }

    /// Lock the planes for a batch of accesses
    pub fn lock(&self) -> MutexGuard<'_, EfbPlanes> {
        self.planes.lock()
    }
}

impl EfbPlanes {
    /// Decode a CPU window offset into (plane, pixel index)
    fn decode(off: usize) -> Option<(Plane, usize)> {
        let x = (off >> 2) & 0x3ff;
        let y = (off >> 12) & 0x3ff;
        if x >= EFB_WIDTH || y >= EFB_HEIGHT {
            return None;
        }
        let plane = match (off >> 22) & 3 {
            0 => Plane::Color,
            1 => Plane::Depth,
            _ => return None,
        };
        Some((plane, y * EFB_WIDTH + x))
    }

    pub fn pixel(&self, x: usize, y: usize) -> u32 {
        self.color[y * EFB_WIDTH + x]
    }

    pub fn set_pixel(&mut self, x: usize, y: usize, argb: u32) {
        self.color[y * EFB_WIDTH + x] = argb;
        self.dirty = true;
    }

    pub fn color(&self) -> &[u32] {
        &self.color
    }

    pub fn depth(&self) -> &[u32] {
        &self.depth
    }

    /// Both planes, for the renderer to read back into.  Doesn't mark them dirty.
    pub fn planes_mut(&mut self) -> (&mut [u32], &mut [u32]) {
        (&mut self.color, &mut self.depth)
    }

    /// Whether the planes changed since the last `take_dirty`
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn take_dirty(&mut self) -> bool {
        self.pokes.clear();
        std::mem::take(&mut self.dirty)
    }

    /// Restore CPU writes which a readback just overwrote
    pub fn reapply_pokes(&mut self) {
        for (off, val) in std::mem::take(&mut self.pokes) {
            self.poke(off, val);
        }
    }

    /// Clear a rectangle (clamped to the EFB) to the given color and depth
    pub fn clear_rect(&mut self, x: usize, y: usize, w: usize, h: usize, argb: u32, z: u32) {
        for row in y..(y + h).min(EFB_HEIGHT) {
            for col in x..(x + w).min(EFB_WIDTH) {
                self.color[row * EFB_WIDTH + col] = argb;
                self.depth[row * EFB_WIDTH + col] = z & 0x00ff_ffff;
            }
        }
        self.pokes.clear();
        self.dirty = true;
    }

    fn peek(&self, off: usize) -> u32 {
        match Self::decode(off) {
            Some((Plane::Color, i)) => self.color[i],
            Some((Plane::Depth, i)) => self.depth[i],
            None => 0,
        }
    }
    fn poke(&mut self, off: usize, val: u32) {
        self.dirty = true;
        self.pokes.insert(off, val);
        match Self::decode(off) {
            Some((Plane::Color, i)) => self.color[i] = val,
            Some((Plane::Depth, i)) => self.depth[i] = val & 0x00ff_ffff,
            None => {},
        }
    }
}

/// Real hardware doesn't work properly when doing sub-32-bit accesses, so to my knowledge nothing
/// does this.
impl MmioDevice for Efb {
    type Width = u32;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        Ok(BusPacket::Word(self.read_word(off)))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        self.write_word(off, val);
        Ok(None)
    }
}
