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
#[derive(Debug, Clone)]
pub struct Efb {
    /// ARGB8888
    color: Vec<u32>,
    /// 24-bit depth, stored zero-extended
    depth: Vec<u32>,
}
impl Default for Efb {
    fn default() -> Self {
        Self {
            color: vec![0; EFB_WIDTH * EFB_HEIGHT],
            depth: vec![0; EFB_WIDTH * EFB_HEIGHT],
        }
    }
}

enum Plane { Color, Depth }

impl Efb {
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
    }

    /// Clear a rectangle (clamped to the EFB) to the given color and depth
    pub fn clear_rect(&mut self, x: usize, y: usize, w: usize, h: usize, argb: u32, z: u32) {
        for row in y..(y + h).min(EFB_HEIGHT) {
            for col in x..(x + w).min(EFB_WIDTH) {
                self.color[row * EFB_WIDTH + col] = argb;
                self.depth[row * EFB_WIDTH + col] = z & 0x00ff_ffff;
            }
        }
    }

    fn peek(&self, off: usize) -> u32 {
        match Self::decode(off) {
            Some((Plane::Color, i)) => self.color[i],
            Some((Plane::Depth, i)) => self.depth[i],
            None => 0,
        }
    }
    fn poke(&mut self, off: usize, val: u32) {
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
        Ok(BusPacket::Word(self.peek(off)))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        self.poke(off, val);
        Ok(None)
    }
}
