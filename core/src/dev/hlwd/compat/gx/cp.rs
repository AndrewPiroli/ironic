use anyhow::bail;
use log::{debug, error, warn};

use crate::bus::Bus;
use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;

use super::bp::BpEvent;
use super::efb;
use super::render::{DrawJob, DrawState, TextureBinding, Vertex};
use super::tex::{TexKey, encode_efb_copy};
use super::xf::normalize;

/// The address bits the CP decodes, all 29 until HW_COMPAT says otherwise
#[derive(Debug, Clone, Copy)]
pub struct CpAddrMask(pub u32);
impl Default for CpAddrMask {
    fn default() -> Self {
        Self(0x1fff_ffff)
    }
}

/// GX Command Processor (CP)
///
/// CP decodes commands out of the FIFO and is responsible for driving
/// the rest of the GX pipeline
#[derive(Default, Debug, Clone)]
pub struct CommandProcessor {
    // MMIO regs
    pub cr: u16,
    pub clear: u16,
    pub perf_select: u16,
    pub token: u16,
    pub bbox_l: u16,
    pub bbox_r: u16,
    pub bbox_t: u16,
    pub bbox_b: u16,
    pub fifo_base: u32,
    pub fifo_end: u32,
    pub fifo_hi_watermark: u32,
    pub fifo_lo_watermark: u32,
    pub fifo_rw_distance: u32,
    pub fifo_wr_ptr: u32,
    pub fifo_rd_ptr: u32,
    pub fifo_bp: u32,

    bp_hit: bool,

    /// Address bits the CP decodes, guests hand it cached virtual addresses too
    pub addr_mask: CpAddrMask,

    /// Read position and bytes left in the display list being executed, if any
    dl_ptr: u32,
    dl_remaining: u32,

    // Internal regs
    pub vcd_lo: u32,
    pub vcd_hi: u32,
    pub vat_group0: [u32; 8],
    pub vat_group1: [u32; 8],
    pub vat_group2: [u32; 8],
    /// Physical base address and stride of each indexed vertex array
    pub array_base: [u32; 16],
    pub array_stride: [u32; 16],
}
impl CommandProcessor {
    /// HW_COMPAT bit 13 is the CP's expanded addressing: mask out the upper 3 address bits
    /// rather than the upper 6, like Flipper
    pub fn set_expanded_addressing(&mut self, expanded: bool) {
        self.addr_mask = CpAddrMask(if expanded { 0x1fff_ffff } else { 0x03ff_ffff });
    }

    /// Compute the SR value based on current state
    pub fn status(&self) -> u16 {
        let mut sr = 0u16;
        // ReadIdle / CommandIdle: no unconsumed bytes between rd/wr ptrs
        // TODO: once real command decoding exists, CommandIdle should
        // instead reflect whether the CP is mid-command
        if self.fifo_rw_distance == 0 {
            sr |= 0x0004; // ReadIdle
            sr |= 0x0008; // CommandIdle
        }

        // Breakpoint: `bp_hit` is already correctly maintained (including being cleared
        // while BPEnable is off) by `update_breakpoint_latch`.
        if self.bp_hit {
            sr |= 0x0010;
        }

        if self.fifo_hi_watermark != 0 && self.fifo_rw_distance >= self.fifo_hi_watermark {
            sr |= 0x0001; // OverflowHiWatermark
        }

        if self.fifo_rw_distance <= self.fifo_lo_watermark {
            sr |= 0x0002; // UnderflowLoWatermark
        }

        sr
    }

    /// Whether the CP interrupt line should be asserted
    pub fn irq_pending(&self) -> bool {
        let sr = self.status();
        (sr & 0x0001 != 0 && self.cr & 0x0004 != 0)  // OverflowHiWatermark
            || (sr & 0x0002 != 0 && self.cr & 0x0008 != 0)  // UnderflowLoWatermark
            || (sr & 0x0010 != 0 && self.cr & 0x0020 != 0)  // Breakpoint
    }

    fn update_breakpoint_latch(&mut self) {
        self.bp_hit = self.cr & 0x0002 != 0 && self.fifo_rd_ptr == self.fifo_bp;
    }

    pub fn read_reg(&self, _addr: u8) -> u32 {
        0
    }
    pub fn write_reg(&mut self, addr: u8, val: u32) {
        match addr {
            0x50 => self.vcd_lo = val,
            0x60 => self.vcd_hi = val,
            0x70..=0x77 => self.vat_group0[(addr - 0x70) as usize] = val,
            0x80..=0x87 => self.vat_group1[(addr - 0x80) as usize] = val,
            0x90..=0x97 => self.vat_group2[(addr - 0x90) as usize] = val,
            0xa0..=0xaf => self.array_base[(addr - 0xa0) as usize] = val & self.addr_mask.0,
            0xb0..=0xbf => self.array_stride[(addr - 0xb0) as usize] = val & 0xff,
            _ => {},
        }
    }

    /// Compute the size and layout of a single vertex according to the
    /// current VCD and VAT
    fn vertex_layout(&self, vat: u8) -> VertexLayout {
        let g0 = self.vat_group0[vat as usize];
        let g1 = self.vat_group1[vat as usize];
        let g2 = self.vat_group2[vat as usize];

        // PosMatIdx + Tex0-7MatIdx: one byte each, when enabled.
        let matidx_size = (self.vcd_lo & 0x1ff).count_ones();

        let pos_presence = VtxCompPresence::from(self.vcd_lo >> 9);
        let pos_elements = if g0 & 1 == 0 { 2 } else { 3 };
        let pos_format = VtxCompFormat::from(g0 >> 1);
        let pos_size = direct_indexed_size(pos_presence, pos_format.size() * pos_elements);

        let normal_presence = VtxCompPresence::from(self.vcd_lo >> 11);
        let normal_ntb = (g0 >> 9) & 1 != 0;
        let normal_format = VtxCompFormat::from(g0 >> 10);
        let normal_index3 = (g0 >> 31) & 1 != 0;
        let normal_size = match normal_presence {
            VtxCompPresence::NotPresent => 0,
            VtxCompPresence::Direct => normal_format.size() * if normal_ntb { 9 } else { 3 },
            VtxCompPresence::Index8 => if normal_ntb && normal_index3 { 3 } else { 1 },
            VtxCompPresence::Index16 => if normal_ntb && normal_index3 { 6 } else { 2 },
        };

        let color0_presence = VtxCompPresence::from(self.vcd_lo >> 13);
        let color0_format = VtxColorFormat::from(g0 >> 14);
        let color0_size = color_size(color0_presence, color0_format);

        let color1_presence = VtxCompPresence::from(self.vcd_lo >> 15);
        let color1_format = VtxColorFormat::from(g0 >> 18);
        let color1_size = color_size(color1_presence, color1_format);

        // Tex0-7: presence bits come from VCD_HI (2 bits each); element
        // count/format come from the VAT groups (frac bits are irrelevant
        // to wire size, so they're skipped).
        let tex_presence: [VtxCompPresence; 8] = core::array::from_fn(|i| {
            VtxCompPresence::from(self.vcd_hi >> (i * 2))
        });
        let tex_elements_format = [
            ((g0 >> 21) & 1, g0 >> 22), // Tex0
            ((g1 >> 0) & 1, g1 >> 1),   // Tex1
            ((g1 >> 9) & 1, g1 >> 10),  // Tex2
            ((g1 >> 18) & 1, g1 >> 19), // Tex3
            ((g1 >> 27) & 1, g1 >> 28), // Tex4
            ((g2 >> 5) & 1, g2 >> 6),   // Tex5
            ((g2 >> 14) & 1, g2 >> 15), // Tex6
            ((g2 >> 23) & 1, g2 >> 24), // Tex7
        ];
        let tex_frac = [
            g0 >> 25, // Tex0
            g1 >> 4,  // Tex1
            g1 >> 13, // Tex2
            g1 >> 22, // Tex3
            g2,       // Tex4
            g2 >> 9,  // Tex5
            g2 >> 18, // Tex6
            g2 >> 27, // Tex7
        ];
        let mut tex_offset = matidx_size + pos_size + normal_size + color0_size + color1_size;
        let tex: [TexCoordLayout; 8] = core::array::from_fn(|i| {
            let (elem_bit, format_bits) = tex_elements_format[i];
            let elements = if elem_bit & 1 == 0 { 1 } else { 2 };
            let format = VtxCompFormat::from(format_bits);
            let offset = tex_offset;
            tex_offset += direct_indexed_size(tex_presence[i], format.size() * elements);
            TexCoordLayout { presence: tex_presence[i], format, elements, frac: tex_frac[i] & 0x1f, offset }
        });

        VertexLayout {
            pos_presence,
            pos_format,
            pos_elements,
            pos_offset: matidx_size,
            normal: (normal_presence, normal_format, matidx_size + pos_size),
            colors: [
                (color0_presence, color0_format, matidx_size + pos_size + normal_size),
                (color1_presence, color1_format, matidx_size + pos_size + normal_size + color0_size),
            ],
            tex,
            size: tex_offset,
        }
    }
}

/// Where to find the attributes we care about within a vertex
struct VertexLayout {
    pos_presence: VtxCompPresence,
    pos_format: VtxCompFormat,
    pos_elements: u32,
    pos_offset: u32,
    /// Presence, format and offset of the normal (binormal and tangent aren't used)
    normal: (VtxCompPresence, VtxCompFormat, u32),
    /// Presence, format and offset of each color channel
    colors: [(VtxCompPresence, VtxColorFormat, u32); 2],
    tex: [TexCoordLayout; 8],
    size: u32,
}

#[derive(Clone, Copy)]
struct TexCoordLayout {
    presence: VtxCompPresence,
    format: VtxCompFormat,
    elements: u32,
    frac: u32,
    offset: u32,
}

/// Per-attribute presence
#[derive(Debug, Clone, Copy, PartialEq)]
enum VtxCompPresence {
    NotPresent,
    Direct,
    Index8,
    Index16,
}
impl From<u32> for VtxCompPresence {
    fn from(val: u32) -> Self {
        match val & 0x3 {
            0 => VtxCompPresence::NotPresent,
            1 => VtxCompPresence::Direct,
            2 => VtxCompPresence::Index8,
            _ => VtxCompPresence::Index16,
        }
    }
}

/// Per-component wire format
#[derive(Debug, Clone, Copy)]
enum VtxCompFormat {
    UByte,
    Byte,
    UShort,
    Short,
    Float,
}
impl From<u32> for VtxCompFormat {
    fn from(val: u32) -> Self {
        match val & 0x7 {
            0 => VtxCompFormat::UByte,
            1 => VtxCompFormat::Byte,
            2 => VtxCompFormat::UShort,
            3 => VtxCompFormat::Short,
            _ => VtxCompFormat::Float,
        }
    }
}
impl VtxCompFormat {
    fn size(self) -> u32 {
        match self {
            VtxCompFormat::UByte | VtxCompFormat::Byte => 1,
            VtxCompFormat::UShort | VtxCompFormat::Short => 2,
            VtxCompFormat::Float => 4,
        }
    }
}

/// Vertex color wire format, decoded from a 3-bit VAT field.
#[derive(Debug, Clone, Copy)]
pub(super) enum VtxColorFormat {
    Rgb565,
    Rgb888,
    Rgb888x,
    Rgba4444,
    Rgba6666,
    Rgba8888,
}
impl From<u32> for VtxColorFormat {
    fn from(val: u32) -> Self {
        match val & 0x7 {
            0 => VtxColorFormat::Rgb565,
            1 => VtxColorFormat::Rgb888,
            2 => VtxColorFormat::Rgb888x,
            3 => VtxColorFormat::Rgba4444,
            4 => VtxColorFormat::Rgba6666,
            _ => VtxColorFormat::Rgba8888,
        }
    }
}
impl VtxColorFormat {
    fn size(self) -> u32 {
        match self {
            VtxColorFormat::Rgb565 | VtxColorFormat::Rgba4444 => 2,
            VtxColorFormat::Rgb888 | VtxColorFormat::Rgba6666 => 3,
            VtxColorFormat::Rgb888x | VtxColorFormat::Rgba8888 => 4,
        }
    }
}

/// Common Direct/Index8/Index16/NotPresent -> byte size mapping used by
/// position and texcoord attributes
fn direct_indexed_size(presence: VtxCompPresence, direct_size: u32) -> u32 {
    match presence {
        VtxCompPresence::NotPresent => 0,
        VtxCompPresence::Direct => direct_size,
        VtxCompPresence::Index8 => 1,
        VtxCompPresence::Index16 => 2,
    }
}

fn color_size(presence: VtxCompPresence, format: VtxColorFormat) -> u32 {
    direct_indexed_size(presence, format.size())
}

impl VtxCompFormat {
    /// Decode one component, scaling fixed point values down by `scale`
    fn decode(self, raw: &[u8], scale: f32) -> f32 {
        match self {
            VtxCompFormat::UByte => raw[0] as f32 * scale,
            VtxCompFormat::Byte => raw[0] as i8 as f32 * scale,
            VtxCompFormat::UShort => u16::from_be_bytes([raw[0], raw[1]]) as f32 * scale,
            VtxCompFormat::Short => i16::from_be_bytes([raw[0], raw[1]]) as f32 * scale,
            VtxCompFormat::Float => f32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
        }
    }
}

impl VtxColorFormat {
    /// Decode to RGBA8
    pub(super) fn decode(self, raw: &[u8]) -> [u8; 4] {
        let packed = raw[..self.size() as usize].iter().fold(0u32, |v, &b| (v << 8) | b as u32);
        let field = |shift: u32, bits: u32| {
            let v = (packed >> shift) & ((1 << bits) - 1);
            ((v << (8 - bits)) | (v >> (2 * bits).saturating_sub(8))) as u8
        };
        match self {
            VtxColorFormat::Rgb565 => [field(11, 5), field(5, 6), field(0, 5), 0xff],
            VtxColorFormat::Rgb888 => [raw[0], raw[1], raw[2], 0xff],
            VtxColorFormat::Rgb888x => [raw[0], raw[1], raw[2], 0xff],
            VtxColorFormat::Rgba4444 => [field(12, 4), field(8, 4), field(4, 4), field(0, 4)],
            VtxColorFormat::Rgba6666 => [field(18, 6), field(12, 6), field(6, 6), field(0, 6)],
            VtxColorFormat::Rgba8888 => [raw[0], raw[1], raw[2], raw[3]],
        }
    }
}

/// Outcome of `Bus::gx_step`
#[derive(Debug)]
pub enum GxStep {
    /// No complete command is available
    Idle,
    /// A command was executed and consumed
    Done,
    /// A PE copy was decoded but not run, and is not yet consumed.  The caller is expected to
    /// `render` it without holding the Bus, then `gx_pe_copy_write` it and `gx_consume` the
    /// command.  Until then the FIFO still looks unconsumed, so the CP reads as busy.
    PeCopy { job: PeCopyJob, consumed: u32 },
    /// Like `PeCopy`: a primitive for the renderer to draw, after which it needs consuming
    Draw { job: Box<DrawJob>, consumed: u32 },
    /// Draw done: the EFB needs to be brought up to date before signalling PE Finish
    PeFinish { consumed: u32 },
}

/// Known opcodes that the CP can consume
#[derive(Debug, PartialEq)]
enum GxCpOpcode {
    Nop = 0x00,
    LoadCpReg = 0x08,
    LoadXfReg = 0x10,
    LoadIndxA = 0x20,
    LoadIndxB = 0x28,
    LoadIndxC = 0x30,
    LoadIndxD = 0x38,
    CmdCallDl = 0x40,
    CmdUnknownMetrics = 0x44,
    CmdInvlVc = 0x48,
    LoadBpReg = 0x61,
}
impl TryFrom<u8> for GxCpOpcode {
    type Error = u8;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            x if x == GxCpOpcode::Nop as u8 => Ok(GxCpOpcode::Nop),
            x if x == GxCpOpcode::LoadCpReg as u8 => Ok(GxCpOpcode::LoadCpReg),
            x if x == GxCpOpcode::LoadXfReg as u8 => Ok(GxCpOpcode::LoadXfReg),
            x if x == GxCpOpcode::LoadIndxA as u8 => Ok(GxCpOpcode::LoadIndxA),
            x if x == GxCpOpcode::LoadIndxB as u8 => Ok(GxCpOpcode::LoadIndxB),
            x if x == GxCpOpcode::LoadIndxC as u8 => Ok(GxCpOpcode::LoadIndxC),
            x if x == GxCpOpcode::LoadIndxD as u8 => Ok(GxCpOpcode::LoadIndxD),
            x if x == GxCpOpcode::CmdCallDl as u8 => Ok(GxCpOpcode::CmdCallDl),
            x if x == GxCpOpcode::CmdUnknownMetrics as u8 => Ok(GxCpOpcode::CmdUnknownMetrics),
            x if x == GxCpOpcode::CmdInvlVc as u8 => Ok(GxCpOpcode::CmdInvlVc),
            x if x == GxCpOpcode::LoadBpReg as u8 => Ok(GxCpOpcode::LoadBpReg),
            unmapped_value => Err(unmapped_value),
        }
    }
}

/// Known primitive types
#[derive(Debug, PartialEq)]
enum GxPrimType {
    Quads = 0,
    Quads2 = 1,
    Triangles = 2,
    TriangleStrip = 3,
    TriangleFan = 4,
    Lines = 5,
    LineStrip = 6,
    Points = 7,
}
impl TryFrom<u8> for GxPrimType {
    type Error = u8;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            x if x == GxPrimType::Quads as u8 => Ok(GxPrimType::Quads),
            x if x == GxPrimType::Quads2 as u8 => Ok(GxPrimType::Quads2),
            x if x == GxPrimType::Triangles as u8 => Ok(GxPrimType::Triangles),
            x if x == GxPrimType::TriangleStrip as u8 => Ok(GxPrimType::TriangleStrip),
            x if x == GxPrimType::TriangleFan as u8 => Ok(GxPrimType::TriangleFan),
            x if x == GxPrimType::Lines as u8 => Ok(GxPrimType::Lines),
            x if x == GxPrimType::LineStrip as u8 => Ok(GxPrimType::LineStrip),
            x if x == GxPrimType::Points as u8 => Ok(GxPrimType::Points),
            unmapped_value => Err(unmapped_value),
        }
    }
}

/// Size of the Call DL command: opcode, address, size
const CALL_DL_LEN: u32 = 9;

impl Bus {
    /// Drain the GX FIFO, decoding and executing commands out of memory at
    /// at the CP's read pointer.
    ///
    /// Commands come from a display list instead while one is being executed.  The FIFO stays
    /// parked on the Call DL command until the list is done.
    ///
    /// We need to read memory here so this is on Bus instead of
    /// CommandProcessor.
    fn gx_fifo_addr(&self, offset: u32) -> u32 {
        let cp = &self.hlwd.gx.cp;
        if cp.dl_remaining != 0 {
            return cp.dl_ptr.wrapping_add(offset);
        }
        // The CP's own bounds: the PI's may be elsewhere, e.g. while a display list is built
        if cp.fifo_end <= cp.fifo_base {
            // XXX Unconfigured, fall back to linear addressing
            return cp.fifo_rd_ptr + offset;
        }

        // end = base + size - 4, see wrapping in PI FIFO
        let size = cp.fifo_end - cp.fifo_base + 4;
        let rel = cp.fifo_rd_ptr.wrapping_sub(cp.fifo_base).wrapping_add(offset) % size;
        cp.fifo_base.wrapping_add(rel)
    }

    /// Read a big-endian value of `n` bytes from the FIFO at `offset`,
    /// byte-by-byte so that it correctly wraps at the FIFO end.
    fn gx_fifo_read(&self, offset: u32, n: u32) -> anyhow::Result<u32> {
        let mut val = 0u32;
        for i in 0..n {
            val = (val << 8) | self.read8(Requester::Soc, self.gx_fifo_addr(offset + i))? as u32;
        }
        Ok(val)
    }

    /// Fill `buf` from the FIFO at `offset`, wrapping at the FIFO end
    fn gx_fifo_read_buf(&self, offset: u32, buf: &mut [u8]) -> anyhow::Result<()> {
        let addr = self.gx_fifo_addr(offset);
        let cp = &self.hlwd.gx.cp;
        let first = if cp.dl_remaining != 0 || cp.fifo_end <= cp.fifo_base {
            buf.len()
        } else {
            buf.len().min((cp.fifo_end + 4 - addr) as usize)
        };
        let (head, tail) = buf.split_at_mut(first);
        self.dma_read(Requester::Soc, addr, head)?;
        if !tail.is_empty() {
            self.dma_read(Requester::Soc, self.hlwd.gx.cp.fifo_base, tail)?;
        }
        Ok(())
    }

    /// Fetch an attribute's raw data, which is either inline in the vertex or an index into one of
    /// the CP's vertex arrays
    fn gx_vertex_attr(&self, presence: VtxCompPresence, array: usize, inline: &[u8], out: &mut [u8]) -> anyhow::Result<()> {
        let index = match presence {
            VtxCompPresence::NotPresent => return Ok(()),
            VtxCompPresence::Direct => {
                out.copy_from_slice(&inline[..out.len()]);
                return Ok(());
            },
            VtxCompPresence::Index8 => inline[0] as u32,
            VtxCompPresence::Index16 => u16::from_be_bytes([inline[0], inline[1]]) as u32,
        };
        let cp = &self.hlwd.gx.cp;
        let addr = cp.array_base[array].wrapping_add(index * cp.array_stride[array]);
        self.dma_read(Requester::Soc, addr & self.hlwd.gx.cp.addr_mask.0, out)
    }

    /// The texture currently set up in a texture map, if it's one we can decode
    fn gx_texture_binding(&mut self, map: u8) -> anyhow::Result<Option<TextureBinding>> {
        let bp = &self.hlwd.gx.bp;
        // Registers for texture maps 4-7 are a second bank, 0x20 up
        let reg = |base: u8| bp.read_reg(base + (map & 3) + if map < 4 { 0 } else { 0x20 });
        let (mode, image) = (reg(0x80), reg(0x88));
        let format = (image >> 20) & 0xf;
        let key = TexKey {
            addr: reg(0x94) << 5,
            format,
            width: (image & 0x3ff) + 1,
            height: ((image >> 10) & 0x3ff) + 1,
            tlut: if (0x8..=0xa).contains(&format) { reg(0x98) } else { 0 },
        };
        let wrap = [mode & 3, (mode >> 2) & 3];
        let linear = mode & (1 << 4) != 0;
        Ok(self.gx_texture(key)?.map(|texture| TextureBinding { key, texture, wrap, linear }))
    }

    /// Generate texture coordinate `coord` for a vertex
    fn gx_texgen(&self, coord: usize, layout: &VertexLayout, vtx: &[u8], pos: [f32; 3], normal: [f32; 3], byte_dequant: bool) -> anyhow::Result<[f32; 4]> {
        let gx = &self.hlwd.gx;
        let xf_f32 = |addr: u32| f32::from_bits(gx.xf.read_reg(addr as u16));
        let info = gx.xf.read_reg(0x1040 + coord as u16);

        // Source rows: 0 is the position, 1 the normal, 5..=12 the vertex's texture coordinates
        // TODO: binormal, color and emboss sources
        let row = (info >> 7) & 0x1f;
        let mut input = match row {
            0 => [pos[0], pos[1], pos[2], 1.0],
            1 => [normal[0], normal[1], normal[2], 1.0],
            5..=12 => {
                let index = row as usize - 5;
                let attr = layout.tex[index];
                let is_byte = matches!(attr.format, VtxCompFormat::UByte | VtxCompFormat::Byte);
                let scale = 1.0 / (1u64 << if is_byte && !byte_dequant { 0 } else { attr.frac }) as f32;
                let comp_size = attr.format.size() as usize;
                let mut raw = [0u8; 8];
                let size = comp_size * attr.elements as usize;
                self.gx_vertex_attr(attr.presence, 4 + index, &vtx[attr.offset as usize..], &mut raw[..size])?;
                let s = attr.format.decode(&raw, scale);
                let t = if attr.elements == 2 { attr.format.decode(&raw[comp_size..], scale) } else { 0.0 };
                [s, t, 1.0, 1.0]
            },
            _ => [0.0, 0.0, 1.0, 1.0],
        };
        // AB11 rather than ABC1
        if info & (1 << 2) == 0 {
            input[2] = 1.0;
        }

        // Matrix index: per-vertex if enabled, else from MatrixIndexA/B
        let enabled = gx.cp.vcd_lo & (2 << coord) != 0;
        let mtx = if enabled {
            vtx[(gx.cp.vcd_lo & ((2 << coord) - 1)).count_ones() as usize] as u32
        } else if coord < 4 {
            gx.xf.read_reg(0x1018) >> (6 + coord * 6)
        } else {
            gx.xf.read_reg(0x1019) >> ((coord - 4) * 6)
        } & 0x3f;
        let transform = |base: u32, v: [f32; 4]| -> f32 {
            (0..4).map(|col| xf_f32(base + col) * v[col as usize]).sum()
        };
        let mut out = [transform(mtx * 4, input), transform(mtx * 4 + 4, input), 1.0];
        if info & (1 << 1) != 0 {
            out[2] = transform(mtx * 4 + 8, input);
        }

        // Post-transform ("dual") matrices
        if gx.xf.read_reg(0x1012) & 1 != 0 {
            let post = gx.xf.read_reg(0x1050 + coord as u16);
            if post & (1 << 8) != 0 {
                let len = out.iter().map(|v| v * v).sum::<f32>().sqrt();
                if len != 0.0 {
                    out = out.map(|v| v / len);
                }
            }
            let base = 0x500 + (post & 0x3f) * 4;
            let v = [out[0], out[1], out[2], 1.0];
            out = core::array::from_fn(|i| transform(base + i as u32 * 4, v));
        }
        Ok([out[0], out[1], 0.0, out[2]])
    }

    /// Fetch and decode the normal, or zero if the vertex has none
    fn gx_vertex_normal(&self, layout: &VertexLayout, vtx: &[u8]) -> anyhow::Result<[f32; 3]> {
        let (presence, format, offset) = layout.normal;
        // Normals are fixed point with an implied scale
        let scale = match format {
            VtxCompFormat::UByte | VtxCompFormat::Byte => 1.0 / 64.0,
            VtxCompFormat::UShort | VtxCompFormat::Short => 1.0 / 16384.0,
            _ => 1.0,
        };
        let comp_size = format.size() as usize;
        let mut raw = [0u8; 12];
        self.gx_vertex_attr(presence, 1, &vtx[offset as usize..], &mut raw[..comp_size * 3])?;
        if presence == VtxCompPresence::NotPresent {
            return Ok([0.0; 3]);
        }
        Ok(core::array::from_fn(|i| format.decode(&raw[i * comp_size..], scale)))
    }

    /// Color channel: each of color and alpha take the vertex or the material register, and may
    /// be lit.  `eye` and `normal` are in eye space.
    fn gx_vertex_color(&self, channel: usize, layout: &VertexLayout, vtx: &[u8], eye: [f32; 3], normal: [f32; 3]) -> anyhow::Result<[u8; 4]> {
        let xf = &self.hlwd.gx.xf;
        let (presence, format, offset) = layout.colors[channel];
        let ctrls = [xf.read_reg(0x100e + channel as u16), xf.read_reg(0x1010 + channel as u16)];

        // Bit 0 sources the material from the vertex, bit 6 the ambient color
        let mut vtx_color = None;
        if presence != VtxCompPresence::NotPresent && (ctrls[0] | ctrls[1]) & 0x41 != 0 {
            let mut raw = [0u8; 4];
            let size = format.size() as usize;
            self.gx_vertex_attr(presence, 2 + channel, &vtx[offset as usize..], &mut raw[..size])?;
            vtx_color = Some(format.decode(&raw));
        }

        let material = xf.read_reg(0x100c + channel as u16).to_be_bytes();
        let ambient = xf.read_reg(0x100a + channel as u16).to_be_bytes();
        let mut color = [0u8; 4];
        for (ctrl, components) in ctrls.into_iter().zip([0..3, 3..4]) {
            let source = |bit: u32, register: [u8; 4]| vtx_color.filter(|_| ctrl & bit != 0).unwrap_or(register);
            let mat = source(1, material);
            if ctrl & (1 << 1) == 0 {
                color[components.clone()].copy_from_slice(&mat[components]);
                continue;
            }
            let light = xf.light(ctrl, source(1 << 6, ambient), eye, normal);
            for i in components {
                let l = light[i] as u32;
                color[i] = ((mat[i] as u32 * (l + (l >> 7))) >> 8) as u8;
            }
        }
        Ok(color)
    }

    /// Decode a primitive's vertices (which start at `offset` into the FIFO) and capture the state
    /// to draw them with.
    fn gx_draw_job(&mut self, offset: u32, prim: u8, vat: u8, count: u32) -> anyhow::Result<DrawJob> {
        // Gather what the TEV stages are going to need
        let mut textures: [Option<TextureBinding>; 8] = Default::default();
        let (mut coord_mask, mut uses_color1) = (0u8, false);
        for stage in 0..self.hlwd.gx.bp.tev_stages() {
            let order = self.hlwd.gx.bp.tev_order(stage);
            uses_color1 |= order.channel == 1;
            let Some((map, coord)) = order.texture else {
                continue;
            };
            if textures[map as usize].is_none() {
                textures[map as usize] = self.gx_texture_binding(map)?;
            }
            coord_mask |= 1 << coord;
        }
        for stage in 0..self.hlwd.gx.bp.ind_stages() {
            let (map, coord) = self.hlwd.gx.bp.ind_order(stage);
            if textures[map as usize].is_none() {
                textures[map as usize] = self.gx_texture_binding(map)?;
            }
            coord_mask |= 1 << coord;
        }
        // The second color channel travels in a texture coordinate set that's otherwise unused
        let color1 = (uses_color1 && coord_mask != 0xff).then(|| coord_mask.trailing_ones() as u8);

        let gx = &self.hlwd.gx;
        let texgens = coord_mask & ((1u32 << (gx.bp.read_reg(0x00) & 0xf).min(8)) - 1) as u8;
        let layout = gx.cp.vertex_layout(vat);
        let g0 = gx.cp.vat_group0[vat as usize];

        // Bit 30 (ByteDequant) decides whether the fraction bits apply to byte formats
        let is_byte = matches!(layout.pos_format, VtxCompFormat::UByte | VtxCompFormat::Byte);
        let frac = if is_byte && g0 & (1 << 30) == 0 { 0 } else { (g0 >> 4) & 0x1f };
        let scale = 1.0 / (1u64 << frac) as f32;
        let comp_size = layout.pos_format.size() as usize;
        let pos_size = comp_size * layout.pos_elements as usize;

        let mut data = vec![0u8; (layout.size * count) as usize];
        self.gx_fifo_read_buf(offset, &mut data)?;

        let mut vertices = Vec::with_capacity(count as usize);
        for vtx in data.chunks_exact(layout.size.max(1) as usize) {
            let mut raw = [0u8; 12];
            self.gx_vertex_attr(layout.pos_presence, 0, &vtx[layout.pos_offset as usize..], &mut raw[..pos_size])?;
            let mut pos = [0.0f32; 3];
            for (i, v) in pos.iter_mut().enumerate().take(layout.pos_elements as usize) {
                *v = layout.pos_format.decode(&raw[i * comp_size..], scale);
            }

            // Position matrix index: per-vertex if enabled, else from MatrixIndexA
            let mtx = if gx.cp.vcd_lo & 1 != 0 { vtx[0] as u32 } else { gx.xf.read_reg(0x1018) } & 0x3f;
            let eye = core::array::from_fn(|row| {
                let m = |col: usize| f32::from_bits(gx.xf.read_reg(mtx as u16 * 4 + (row * 4 + col) as u16));
                m(0) * pos[0] + m(1) * pos[1] + m(2) * pos[2] + m(3)
            });

            // Normal matrices are 3x3, indexed like the position matrices
            let raw_normal = self.gx_vertex_normal(&layout, vtx)?;
            let normal = normalize(core::array::from_fn(|row| {
                let m = |col: usize| f32::from_bits(gx.xf.read_reg(0x400 + (mtx as u16 & 31) * 3 + (row * 3 + col) as u16));
                m(0) * raw_normal[0] + m(1) * raw_normal[1] + m(2) * raw_normal[2]
            }));

            let color = self.gx_vertex_color(0, &layout, vtx, eye, normal)?;

            let mut tex = [[0.0, 0.0, 0.0, 1.0]; 8];
            for (coord, tex) in tex.iter_mut().enumerate() {
                if texgens & (1 << coord) != 0 {
                    *tex = self.gx_texgen(coord, &layout, vtx, pos, raw_normal, g0 & (1 << 30) != 0)?;
                }
            }
            if let Some(slot) = color1 {
                tex[slot as usize] = self.gx_vertex_color(1, &layout, vtx, eye, normal)?.map(|v| v as f32 / 255.0);
            }

            vertices.push(Vertex { pos: eye, color, tex });
        }

        let sizes = core::array::from_fn(|i| textures[i].as_ref().map(|t| [t.texture.width, t.texture.height]));
        let state = DrawState::new(&gx.bp, &gx.xf, &sizes, color1);
        Ok(DrawJob { prim, vertices, state, textures })
    }

    /// Advance the CP past `consumed` bytes of FIFO, or of the current display list
    pub fn gx_consume(&mut self, mut consumed: u32) {
        let cp = &mut self.hlwd.gx.cp;
        if cp.dl_remaining != 0 {
            cp.dl_ptr = cp.dl_ptr.wrapping_add(consumed);
            cp.dl_remaining = cp.dl_remaining.saturating_sub(consumed);
            if cp.dl_remaining != 0 {
                return;
            }
            consumed = CALL_DL_LEN;
        }
        self.hlwd.gx.cp.fifo_rd_ptr = self.gx_fifo_addr(consumed);
        self.hlwd.gx.cp.fifo_rw_distance = self.hlwd.gx.cp.fifo_rw_distance.saturating_sub(consumed);
        self.hlwd.gx.cp.update_breakpoint_latch();
    }

    /// Drain the FIFO synchronously, on whoever's calling.  Used when there's no GX worker thread.
    pub fn gx_process_fifo(&mut self) -> anyhow::Result<()> {
        while !matches!(self.gx_step(false)?, GxStep::Idle) {}
        Ok(())
    }

    /// Decode and execute a single command out of the FIFO.
    ///
    /// With `defer` set, commands that can take a long time to execute (see `GxStep::PeCopy`) are
    /// decoded but not executed or consumed, and handed back for the caller to run without
    /// holding the Bus.  Drawing only happens this way, as the renderer belongs to the caller.
    pub fn gx_step(&mut self, defer: bool) -> anyhow::Result<GxStep> {
        let mut deferred = None;
        {
            let in_dl = self.hlwd.gx.cp.dl_remaining != 0;
            let avail = if in_dl { self.hlwd.gx.cp.dl_remaining } else { self.hlwd.gx.cp.fifo_rw_distance };
            if avail == 0 {
                return Ok(GxStep::Idle);
            }
            // We at least have an opcode, handle it
            let opc_byte = self.read8(Requester::Soc, self.gx_fifo_addr(0))?;
            let mut consumed = 1;
            let mut needed = 0;

            'opc_match: {
                match GxCpOpcode::try_from(opc_byte) {
                    Ok(opc) => match opc {
                        GxCpOpcode::Nop => {
                            debug!(target: "CP", "nop")
                        },
                        GxCpOpcode::LoadCpReg => {
                            debug!(target: "CP", "Load CP Reg");
                            if avail < 6 {
                                needed = 6 - avail;
                                break 'opc_match;
                            }
                            consumed = 6;

                            let reg = self.read8(Requester::Soc, self.gx_fifo_addr(1))?;
                            let data = self.gx_fifo_read(2, 4)?;
                            debug!(target: "CP", " -> reg = {reg:02x}, data = {data:08x}");
                            self.hlwd.gx.cp.write_reg(reg, data);
                        },
                        GxCpOpcode::LoadXfReg => {
                            debug!(target: "CP", "Load XF Reg");
                            if avail < 3 {
                                needed = 3 - avail;
                                break 'opc_match;
                            }

                            let len: u32 = self.gx_fifo_read(1, 2)? + 1;
                            if avail < 1 + 2 + 2 + (4 * len) {
                                needed = (1 + 2 + 2 + (4 * len)) - avail;
                                break 'opc_match;
                            }

                            consumed = 1 + 2 + 2 + (4 * len);
                            let addr = self.gx_fifo_read(3, 2)?;
                            debug!(target: "CP", " -> len = {len}, addr = {addr:04x}");

                            for i in 0..len {
                                let data = self.gx_fifo_read(5 + 4 * i, 4)?;
                                self.hlwd.gx.xf.write_reg((addr + i) as u16, data);
                            }
                        }
                        GxCpOpcode::LoadIndxA | GxCpOpcode::LoadIndxB | GxCpOpcode::LoadIndxC | GxCpOpcode::LoadIndxD => {
                            debug!(target: "CP", "Load Indx {opc:?}");
                            if avail < 5 {
                                needed = 5 - avail;
                                break 'opc_match;
                            }
                            consumed = 5;

                            let operand = self.gx_fifo_read(1, 4)?;
                            let array = 12 + ((opc_byte - GxCpOpcode::LoadIndxA as u8) >> 3) as usize;
                            let len = ((operand >> 12) & 0xf) + 1;
                            let addr = operand & 0xfff;
                            let src = self.hlwd.gx.cp.array_base[array]
                                .wrapping_add((operand >> 16) * self.hlwd.gx.cp.array_stride[array]);
                            for i in 0..len {
                                let data = self.read32(Requester::Soc, src.wrapping_add(i * 4))?;
                                self.hlwd.gx.xf.write_reg((addr + i) as u16, data);
                            }
                        },
                        GxCpOpcode::CmdCallDl => {
                            debug!(target: "CP", "Call DL");
                            if avail < CALL_DL_LEN {
                                needed = CALL_DL_LEN - avail;
                                break 'opc_match;
                            }
                            consumed = CALL_DL_LEN;

                            let addr = self.gx_fifo_read(1, 4)? & self.hlwd.gx.cp.addr_mask.0;
                            let size = self.gx_fifo_read(5, 4)?;
                            debug!(target: "CP", " -> addr = {addr:08x}, size = {size:x}");
                            if in_dl {
                                warn!(target: "CP", "Ignoring Call DL inside of a display list");
                            } else if size != 0 {
                                // Consumed once the list is done
                                self.hlwd.gx.cp.dl_ptr = addr;
                                self.hlwd.gx.cp.dl_remaining = size;
                                return Ok(GxStep::Done);
                            }
                        },
                        GxCpOpcode::CmdUnknownMetrics => debug!(target: "CP", "Unknown Metrics"),
                        GxCpOpcode::CmdInvlVc => debug!(target: "CP", "Invalidate VC"),
                        GxCpOpcode::LoadBpReg => {
                            debug!(target: "CP", "Load BP Reg");
                            if avail < 5 {
                                needed = 5 - avail;
                                break 'opc_match;
                            }
                            consumed = 5;

                            let operand = self.gx_fifo_read(1, 4)?;
                            let reg = ((operand & 0xff00_0000) >> 24) as u8;
                            let data = operand & 0x00ff_ffff;
                            debug!(target: "CP", " -> reg = {reg:02x}, data = {data:06x}");
                            // Frame boundaries, and the guest invalidating the texture cache
                            if matches!(reg, 0x45 | 0x52 | 0x65 | 0x66) {
                                self.hlwd.gx.tex.invalidate();
                            }
                            match self.hlwd.gx.bp.write_reg(reg, data) {
                                Some(BpEvent::PeFinish) => {
                                    if defer && self.hlwd.gx.rendering {
                                        deferred = Some(GxStep::PeFinish { consumed });
                                    } else {
                                        self.hlwd.gx.pe.request_finish_irq();
                                    }
                                },
                                Some(BpEvent::PeCopy(val)) => {
                                    if defer {
                                        let job = PeCopyJob::new(&self.hlwd.gx.bp.regs, val);
                                        deferred = Some(GxStep::PeCopy { job, consumed });
                                    } else {
                                        let job = PeCopyJob::new(&self.hlwd.gx.bp.regs, val);
                                        let lines = job.render(&self.hlwd.gx.efb);
                                        self.gx_pe_copy_write(&job, &lines)?;
                                    }
                                },
                                Some(BpEvent::LoadTlut) => self.gx_load_tlut()?,
                                None => {},
                            }
                        },
                    }
                    Err(opc) => {
                        match opc {
                            // primitive data
                            0x80..=0xbf => {
                                let prim_type_raw = (opc >> 3) & 0x7;
                                let vat = opc & 0x07;

                                if avail < 3 {
                                    needed = 3 - avail;
                                    break 'opc_match;
                                }

                                let num_vtx = self.gx_fifo_read(1, 2)?;

                                let prim_type = match GxPrimType::try_from(prim_type_raw) {
                                    Ok(prim_type) => prim_type,
                                    Err(prim_type) => bail!("Unknown GX primitive type {:x}", prim_type),
                                };

                                let vtx_size = self.hlwd.gx.cp.vertex_layout(vat).size;
                                let total = 3 + vtx_size * num_vtx;
                                if avail < total {
                                    needed = total - avail;
                                    break 'opc_match;
                                }
                                consumed = total;

                                match prim_type {
                                    GxPrimType::Quads => debug!(target: "CP", "Prim: Quads (num={num_vtx})"),
                                    GxPrimType::Quads2 => debug!(target: "CP", "Prim: Quads2 (num={num_vtx})"),
                                    GxPrimType::Triangles => debug!(target: "CP", "Prim: Triangles (num={num_vtx})"),
                                    GxPrimType::TriangleStrip => debug!(target: "CP", "Prim: TriangleStrip (num={num_vtx})"),
                                    GxPrimType::TriangleFan => debug!(target: "CP", "Prim: TriangleFan (num={num_vtx})"),
                                    GxPrimType::Lines => debug!(target: "CP", "Prim: Lines (num={num_vtx})"),
                                    GxPrimType::LineStrip => debug!(target: "CP", "Prim: LineStrip (num={num_vtx})"),
                                    GxPrimType::Points => debug!(target: "CP", "Prim: Points (num={num_vtx})"),
                                }

                                if defer && self.hlwd.gx.rendering {
                                    let job = self.gx_draw_job(3, prim_type as u8, vat, num_vtx)?;
                                    deferred = Some(GxStep::Draw { job: Box::new(job), consumed });
                                }
                            },
                            _ => {
                                let rd_ptr = self.hlwd.gx.cp.fifo_rd_ptr;
                                let mut dump = String::new();
                                for i in 0..48u32 {
                                    let byte = self.read8(Requester::Soc, self.gx_fifo_addr(i)).unwrap_or(0xee);
                                    dump.push_str(&format!("{byte:02x} "));
                                }
                                error!(target: "CP",
                                    "Unknown GX opcode {:x} @ fifo_rd_ptr={:08x} (mapped={:08x}), \
                                    fifo_rw_distance={:08x}, cp.fifo_wr_ptr={:08x}, cp.fifo_base={:08x}, cp.fifo_end={:08x}, \
                                    pi.fifo_base_start={:08x}, pi.fifo_base_end={:08x}, pi.fifo_cur_write_ptr={:08x}\n\
                                    next 48 bytes from rd_ptr: {dump}",
                                    opc, rd_ptr, self.gx_fifo_addr(0),
                                    self.hlwd.gx.cp.fifo_rw_distance, self.hlwd.gx.cp.fifo_wr_ptr,
                                    self.hlwd.gx.cp.fifo_base, self.hlwd.gx.cp.fifo_end,
                                    self.hlwd.pi.fifo_base_start, self.hlwd.pi.fifo_base_end, self.hlwd.pi.fifo_cur_write_ptr,
                                );
                                bail!("Unknown GX opcode {:x}", opc);
                            },
                        }
                    }
                }
            }

            // A display list can't be continued from anywhere, so give up on the rest of it
            if needed > 0 && in_dl {
                warn!(target: "CP", "Display list ends in a truncated command");
                self.gx_consume(avail);
                return Ok(GxStep::Done);
            }
            if needed > 0 {
                debug!(target: "CP", "Need {} more bytes for this command", needed);
                return Ok(GxStep::Idle);
            }

            if let Some(step) = deferred {
                return Ok(step);
            }
            self.gx_consume(consumed);
        }
        Ok(GxStep::Done)
    }
}
impl MmioDeviceMultiWidth for CommandProcessor {
    fn read8(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        bail!("CP 8-bit read to undefined offset {off:x}")
    }
    fn read16(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x00 => self.status(),
            0x02 => self.cr,
            0x04 => self.clear,
            0x06 => self.perf_select,
            0x0e => self.token,
            0x10 => self.bbox_l,
            0x12 => self.bbox_r,
            0x14 => self.bbox_t,
            0x16 => self.bbox_b,
            0x20 => (self.fifo_base & 0xffff) as u16,
            0x22 => (self.fifo_base >> 16) as u16,
            0x24 => (self.fifo_end & 0xffff) as u16,
            0x26 => (self.fifo_end >> 16) as u16,
            0x28 => (self.fifo_hi_watermark & 0xffff) as u16,
            0x2a => (self.fifo_hi_watermark >> 16) as u16,
            0x2c => (self.fifo_lo_watermark & 0xffff) as u16,
            0x2e => (self.fifo_lo_watermark >> 16) as u16,
            0x30 => (self.fifo_rw_distance & 0xffff) as u16,
            0x32 => (self.fifo_rw_distance >> 16) as u16,
            0x34 => (self.fifo_wr_ptr & 0xffff) as u16,
            0x36 => (self.fifo_wr_ptr >> 16) as u16,
            0x38 => (self.fifo_rd_ptr & 0xffff) as u16,
            0x3a => (self.fifo_rd_ptr >> 16) as u16,
            0x3c => (self.fifo_bp & 0xffff) as u16,
            0x3e => (self.fifo_bp >> 16) as u16,
            _ => bail!("CP 16-bit read to undefined offset {off:x}"),
        };
        Ok(BusPacket::Half(val))
    }
    fn read32(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x20 => self.fifo_base,
            0x24 => self.fifo_end,
            0x28 => self.fifo_hi_watermark,
            0x2c => self.fifo_lo_watermark,
            0x30 => self.fifo_rw_distance,
            0x34 => self.fifo_wr_ptr,
            0x38 => self.fifo_rd_ptr,
            0x3c => self.fifo_bp,
            _ => bail!("CP 32-bit read to undefined offset {off:x}"),
        };
        Ok(BusPacket::Word(val))
    }
    fn write8(&mut self, _access: AccessContext, off: usize, _val: u8) -> anyhow::Result<Option<BusTask>> {
        bail!("CP 8-bit write to undefined offset {off:x}")
    }
    fn write16(&mut self, _access: AccessContext, off: usize, val: u16) -> anyhow::Result<Option<BusTask>> {
        match off {
            // Only bits 0-5 are defined, the rest are masked off, matching Dolphin
            0x02 => self.cr = val & 0x3f,
            0x04 => self.clear = val,
            // this is what Dolphin does for this register; YAGCD doesn't document it
            0x06 => self.perf_select = val & 0x7,
            0x0e => self.token = val,
            0x10 => self.bbox_l = val,
            0x12 => self.bbox_r = val,
            0x14 => self.bbox_t = val,
            0x16 => self.bbox_b = val,
            0x20 => { self.fifo_base &= 0xffff0000; self.fifo_base |= val as u32; },
            0x22 => { self.fifo_base &= 0x0000ffff; self.fifo_base |= (val as u32) << 16; self.fifo_base &= self.addr_mask.0; },
            0x24 => { self.fifo_end &= 0xffff0000; self.fifo_end |= val as u32; },
            0x26 => { self.fifo_end &= 0x0000ffff; self.fifo_end |= (val as u32) << 16; self.fifo_end &= self.addr_mask.0; },
            0x28 => { self.fifo_hi_watermark &= 0xffff0000; self.fifo_hi_watermark |= val as u32; },
            0x2a => { self.fifo_hi_watermark &= 0x0000ffff; self.fifo_hi_watermark |= (val as u32) << 16; },
            0x2c => { self.fifo_lo_watermark &= 0xffff0000; self.fifo_lo_watermark |= val as u32; },
            0x2e => { self.fifo_lo_watermark &= 0x0000ffff; self.fifo_lo_watermark |= (val as u32) << 16; },
            0x30 => { self.fifo_rw_distance &= 0xffff0000; self.fifo_rw_distance |= val as u32; },
            0x32 => { self.fifo_rw_distance &= 0x0000ffff; self.fifo_rw_distance |= (val as u32) << 16; },
            0x34 => { self.fifo_wr_ptr &= 0xffff0000; self.fifo_wr_ptr |= val as u32; },
            0x36 => { self.fifo_wr_ptr &= 0x0000ffff; self.fifo_wr_ptr |= (val as u32) << 16; self.fifo_wr_ptr &= self.addr_mask.0; },
            0x38 => { self.fifo_rd_ptr &= 0xffff0000; self.fifo_rd_ptr |= val as u32; },
            0x3a => { self.fifo_rd_ptr &= 0x0000ffff; self.fifo_rd_ptr |= (val as u32) << 16; self.fifo_rd_ptr &= self.addr_mask.0; },
            0x3c => { self.fifo_bp &= 0xffff0000; self.fifo_bp |= val as u32; },
            0x3e => { self.fifo_bp &= 0x0000ffff; self.fifo_bp |= (val as u32) << 16; self.fifo_bp &= self.addr_mask.0; },
            _ => bail!("CP 16-bit write to undefined offset {off:x}"),
        };
        if matches!(off, 0x30..=0x32 | 0x38..=0x3a) {
            self.dl_remaining = 0;
        }
        self.update_breakpoint_latch();
        Ok(None)
    }
    fn write32(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x20 => self.fifo_base = val & self.addr_mask.0,
            0x24 => self.fifo_end = val & self.addr_mask.0,
            0x28 => self.fifo_hi_watermark = val,
            0x2c => self.fifo_lo_watermark = val,
            0x30 => self.fifo_rw_distance = val,
            0x34 => self.fifo_wr_ptr = val & self.addr_mask.0,
            0x38 => self.fifo_rd_ptr = val & self.addr_mask.0,
            0x3c => self.fifo_bp = val & self.addr_mask.0,
            _ => bail!("CP 32-bit write {val:08x} to undefined offset {off:x}"),
        }
        if matches!(off, 0x30 | 0x38) {
            self.dl_remaining = 0;
        }
        self.update_breakpoint_latch();
        Ok(None)
    }
}

/// Convert an ARGB EFB pixel to broadcast-level YCbCr.  This is the exact inverse of VI's
/// `ycbcr_to_rgb`, which the XFB dump uses to display it.  Values are left unrounded so chroma can
/// be averaged across a pixel pair.
fn argb_to_ycbcr(argb: u32) -> (f64, f64, f64) {
    let (r, g, b) = (((argb >> 16) & 0xff) as f64, ((argb >> 8) & 0xff) as f64, (argb & 0xff) as f64);
    // ycbcr_to_rgb derives G from Y, Cb and Cr, so solve for full-range Y from G first, then
    // recover the chroma from R and B.
    let a = 0.698 / 1.371;
    let c = 0.336 / 1.732;
    let y_full = (g + a * r + c * b) / (1.0 + a + c);
    (
        y_full * 219.0 / 255.0 + 16.0,
        (b - y_full) / 1.732 + 128.0,
        (r - y_full) / 1.371 + 128.0,
    )
}

/// BP 0x52: PE Copy Execute, with everything it needs captured out of the BP registers so that
/// it can be run without access to the rest of GX.
///
/// TODO: no copy filter or gamma; XFB copies can't half-scale, and
/// their vertical scaling is nearest-neighbor
#[derive(Debug, Clone)]
pub struct PeCopyJob {
    cmd: u32,
    src_x: usize,
    src_y: usize,
    width: usize,
    height: usize,
    dest: u32,
    stride: usize,
    y_step: usize,
    clear_argb: u32,
    clear_z: u32,
    /// PE control, for the EFB's pixel format
    pe_control: u32,
}
impl PeCopyJob {
    const COPY_HALF_SCALE: u32 = 1 << 9;
    const COPY_Y_SCALE: u32 = 1 << 10;
    const COPY_CLEAR: u32 = 1 << 11;
    const COPY_TO_XFB: u32 = 1 << 14;
    const COPY_INTENSITY: u32 = 1 << 15;

    pub fn new(regs: &[u32; 0x100], cmd: u32) -> Self {
        let src_x = (regs[0x49] & 0x3ff) as usize;
        let src_y = ((regs[0x49] >> 10) & 0x3ff) as usize;
        let width = ((regs[0x4a] & 0x3ff) + 1) as usize;
        let height = (((regs[0x4a] >> 10) & 0x3ff) + 1) as usize;
        let dest = (regs[0x4b] & 0x00ff_ffff) << 5;
        let stride = ((regs[0x4d] & 0x3ff) as usize) << 5;

        // Source lines per destination line, 8.8 fixed point.  The SDK
        // writes (256 / vscale) here, and sets copy command bit 10 only when
        // that isn't 256; the scale is ignored otherwise.
        let y_step = match (cmd & Self::COPY_Y_SCALE != 0, regs[0x4e] & 0x1ff) {
            (true, s) if s != 0 => s as usize,
            _ => 0x100,
        };
        let clear_argb = ((regs[0x4f] >> 8) & 0xff) << 24
            | (regs[0x4f] & 0xff) << 16
            | (regs[0x50] >> 8 & 0xff) << 8
            | (regs[0x50] & 0xff);
        let clear_z = regs[0x51] & 0x00ff_ffff;

        debug!(target: "PE", "Copy Execute {cmd:06x}: src ({src_x},{src_y}) {width}x{height} -> {dest:08x} stride {stride:x}");
        Self { cmd, src_x, src_y, width, height, dest, stride, y_step, clear_argb, clear_z, pe_control: regs[0x43] }
    }

    /// Do the EFB side of the copy: convert the source to YUV422 lines or texture tiles, and
    /// perform the optional clear.  Returns the lines to be written out `stride` apart.
    pub fn render(&self, efb: &efb::Efb) -> Vec<Vec<u8>> {
        let Self { cmd, src_x, src_y, width, height, y_step, .. } = *self;
        let mut out = Vec::new();
        let mut planes = efb.lock();

        if cmd & Self::COPY_TO_XFB != 0 {
            // Same line count as the SDK's __GXGetNumXfbLines
            let mut dst_lines = (height - 1) * 0x100 / y_step + 1;
            if y_step > 0x80 && y_step < 0x100 {
                let mut odd = y_step;
                while odd % 2 == 0 {
                    odd /= 2;
                }
                if height.is_multiple_of(odd) {
                    dst_lines += 1;
                }
            }

            dst_lines = dst_lines.min(0x400);

            // YUV422 packs two pixels per 4 bytes
            let pairs = width / 2;
            let mut line = vec![0u8; pairs * 4];
            out.reserve(dst_lines);

            for dy in 0..dst_lines {
                let sy = src_y + dy * y_step / 0x100;
                if sy >= efb::EFB_HEIGHT {
                    break;
                }

                for p in 0..pairs {
                    let x0 = src_x + p * 2;
                    if x0 + 1 >= efb::EFB_WIDTH {
                        break;
                    }
                    let (y0, cb0, cr0) = argb_to_ycbcr(planes.pixel(x0, sy));
                    let (y1, cb1, cr1) = argb_to_ycbcr(planes.pixel(x0 + 1, sy));
                    line[p * 4]     = y0.round().clamp(0.0, 255.0) as u8;
                    line[p * 4 + 1] = ((cb0 + cb1) / 2.0).round().clamp(0.0, 255.0) as u8;
                    line[p * 4 + 2] = y1.round().clamp(0.0, 255.0) as u8;
                    line[p * 4 + 3] = ((cr0 + cr1) / 2.0).round().clamp(0.0, 255.0) as u8;
                }
                out.push(line.clone());
            }
        } else {
            out = self.texture_lines(&planes);
        }

        if cmd & Self::COPY_CLEAR != 0 {
            planes.clear_rect(src_x, src_y, width, height, self.clear_argb, self.clear_z);
        }
        out
    }

    fn texture_lines(&self, planes: &efb::EfbPlanes) -> Vec<Vec<u8>> {
        let cmd = self.cmd;
        let format = ((cmd >> 4) & 7) | (cmd & (1 << 3));
        let scale = if cmd & Self::COPY_HALF_SCALE != 0 { 2 } else { 1 };
        // Only RGBA6 has anywhere to keep alpha
        let has_alpha = self.pe_control & 7 == 1;
        let is_depth = self.pe_control & 7 == 3;

        let pixel = |x: u32, y: u32| {
            // Depth reads as a color with the high byte in red.  Not averaged when half scaling.
            if is_depth {
                let sx = (self.src_x + x as usize * scale).min(efb::EFB_WIDTH - 1);
                let sy = (self.src_y + y as usize * scale).min(efb::EFB_HEIGHT - 1);
                let [_, r, g, b] = planes.depth()[sy * efb::EFB_WIDTH + sx].to_be_bytes();
                return [r, g, b, 0xff];
            }
            let mut sum = [0u32; 4];
            for i in 0..scale * scale {
                let sx = (self.src_x + x as usize * scale + i % scale).min(efb::EFB_WIDTH - 1);
                let sy = (self.src_y + y as usize * scale + i / scale).min(efb::EFB_HEIGHT - 1);
                let [a, r, g, b] = planes.pixel(sx, sy).to_be_bytes();
                let a = if has_alpha { a } else { 0xff };
                for (sum, v) in sum.iter_mut().zip([r, g, b, a]) {
                    *sum += v as u32;
                }
            }
            let [r, g, b, a] = sum.map(|v| (v / (scale * scale) as u32) as u8);
            if cmd & Self::COPY_INTENSITY != 0 {
                let (y, _, _) = argb_to_ycbcr(u32::from_be_bytes([a, r, g, b]));
                let y = y.round() as u8;
                [y, y, y, a]
            } else {
                [r, g, b, a]
            }
        };
        encode_efb_copy(format, (self.width / scale) as u32, (self.height / scale) as u32, pixel)
    }
}

impl Bus {
    /// Write the lines produced by `PeCopyJob::render` out to memory
    pub fn gx_pe_copy_write(&mut self, job: &PeCopyJob, lines: &[Vec<u8>]) -> anyhow::Result<()> {
        for (i, l) in lines.iter().enumerate() {
            self.dma_write(Requester::Soc, job.dest.wrapping_add((i * job.stride) as u32), l)?;
        }
        Ok(())
    }
}
