use anyhow::bail;
use log::{debug, info, warn};

use crate::bus::Bus;
use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;

const DI_STATUS: u32 = 1 << 31;
const DI_ENABLE: u32 = 1 << 28;
const DI_VERTICAL_SHIFT: u32 = 16;
const DI_VERTICAL_MASK: u32 = 0x03ff << DI_VERTICAL_SHIFT;
const DI_HORIZONTAL_MASK: u32 = 0x03ff;

/// Legacy Video Interface
///
/// Yes, it sadly needs to support all of this weird incorrect-size access stuff,
/// some software like CEIL1NG_CAT, other ppcskel-derived software, and everything
/// built with PowerBlocks, relies on dumping a blob of 16-bit values into VI, and this
/// technically works on real hardware.
///
/// https://www.gc-forever.com/yagcd/chap5.html#sec5.3
#[derive(Default, Debug, Clone)]
pub struct VideoInterface {
    /// Virtical Timing Register
    pub vtr: u16,
    /// Display Configuration Register
    pub dcr: u16,
    /// Horizontal Timing 0
    pub htr0: u32,
    /// Horizontal Timing 1
    pub htr1: u32,
    /// Odd Field Vertical Timing Register
    pub vto: u32,
    /// Even Field Vertical Timing Register
    pub vte: u32,
    /// Odd Field Burst Blanking Interval Register
    pub bbei: u32,
    /// Even Field Burst Blanking Interval Register
    pub bboi: u32,
    /// Top Field Base Register (L) (External Framebuffer Half 1)
    pub tfbl: u32,
    /// Top Field Base Register (R) (Only valid in 3D Mode)
    pub tfbr: u32,
    /// Bottom Field Base Register (L) (External Framebuffer Half 2)
    pub bfbl: u32,
    /// Bottom Field Base Register (R) (Only valid in 3D Mode)
    pub bfbr: u32,
    /// current vertical Position (of raster beam)
    pub dpv: u16,
    /// current horizontal Position (of raster beam) (?)
    pub dph: u16,
    /// Video dot clock tick count for VI timing
    dot_ticks: u64,
    /// FIFO of DI register indices (0-3) detected as crossed by `fire_crossed()` but not
    /// yet actually fired.
    pending_di_queue: [usize; 4],
    pending_di_head: usize,
    pending_di_len: usize,
    /// Display Interrupt 0
    pub di0: u32,
    /// Display Interrupt 1
    pub di1: u32,
    /// Display Interrupt 2
    pub di2: u32,
    /// Display Interrupt 3
    pub di3: u32,
    /// Display Latch Register 0
    pub dl0: u32,
    /// /// Display Latch Register 1
    pub dl1: u32,
    /// Scaling Width Register
    pub hsw: u16,
    /// Horizontal Scaling Register
    pub hsr: u16,
    /// Filter Coefficient Table 0 (AA)
    pub fct0: u32,
    /// Filter Coefficient Table 1
    pub fct1: u32,
    /// Filter Coefficient Table 2
    pub fct2: u32,
    /// Filter Coefficient Table 3
    pub fct3: u32,
    /// Filter Coefficient Table 4
    pub fct4: u32,
    /// Filter Coefficient Table 5
    pub fct5: u32,
    /// Filter Coefficient Table 6
    pub fct6: u32,
    pub unk_68: u32,
    /// VI Clock Select Register
    pub viclk: u16,
    /// VI DTV Status Register
    pub visel: u16,
    pub unk_70: u16,
    /// Border HBE (Horizontal Blank End)
    pub hbe: u16,
    /// Border HBS (Horizontal Blank Start)
    pub hbs: u16,
    pub unk_76: u16,
    pub unk_78: u32,
    pub unk_7c: u32,

    /// Misc VI-related Hollywood Registers
    pub vi1cfg: u32,
    pub vidim: u32,
    pub visolid: u32
}

#[derive(Debug, Clone, Copy)]
struct DisplayInterrupt {
    reg: u32,
}

impl DisplayInterrupt {
    fn new(reg: u32) -> Self {
        Self { reg }
    }

    fn enabled(self) -> bool {
        (self.reg & DI_ENABLE) != 0
    }

    fn vertical(self) -> u32 {
        (self.reg & DI_VERTICAL_MASK) >> DI_VERTICAL_SHIFT
    }

    fn horizontal(self) -> u32 {
        self.reg & DI_HORIZONTAL_MASK
    }

    fn position(self, frame_lines: u32) -> u64 {
        let line = self.vertical().min(frame_lines.saturating_sub(1));
        let dot = self.horizontal().min(1023);
        (line as u64 * 1024) + dot as u64
    }
}

impl VideoInterface {
    fn frame_lines(&self) -> u32 {
        match (self.dcr & 0x0300) >> 8 {
            1 => 625,
            _ => 525,
        }
    }

    fn frame_dots(&self) -> u64 {
        self.frame_lines() as u64 * 1024
    }

    /// Advance VI's clock by `dots` ticks and fire any display interrupts
    /// whose target position gets crossed along the way.
    pub fn step(&mut self, dots: u64) {
        if dots == 0 {
            return;
        }

        let frame_dots = self.frame_dots();
        if frame_dots == 0 {
            self.dot_ticks += dots;
            return;
        }

        let old_ticks = self.dot_ticks;
        let new_ticks = old_ticks + dots;
        self.dot_ticks = new_ticks;

        let old_frame = old_ticks / frame_dots;
        let new_frame = new_ticks / frame_dots;

        if new_frame == old_frame {
            self.fire_crossed(old_ticks % frame_dots, new_ticks % frame_dots);
        } else {
            self.fire_crossed(old_ticks % frame_dots, frame_dots);
            // Any frames fully skipped over in one step (only possible with a very large
            // `dots`) still need every interrupt in them fired exactly once.
            for _ in 0..(new_frame - old_frame - 1) {
                self.fire_crossed(0, frame_dots);
            }
            self.fire_crossed(0, new_ticks % frame_dots);
        }
    }

    fn fire_crossed(&mut self, from: u64, to: u64) {
        let frame_lines = self.frame_lines();
        for idx in 0..4 {
            let reg = match idx {
                0 => self.di0,
                1 => self.di1,
                2 => self.di2,
                3 => self.di3,
                _ => unreachable!(),
            };
            let di = DisplayInterrupt::new(reg);
            if !di.enabled() {
                continue;
            }
            let pos = di.position(frame_lines);
            if pos >= from && pos < to {
                self.enqueue_pending_di(idx);
            }
        }
        if let Some(idx) = self.dequeue_pending_di() {
            let reg = match idx {
                0 => &mut self.di0,
                1 => &mut self.di1,
                2 => &mut self.di2,
                3 => &mut self.di3,
                _ => unreachable!(),
            };
            *reg |= DI_STATUS;
            debug!(target: "VI", "Firing DI{}", idx);
        }
    }

    /// Pushes `idx` onto `pending_di_queue` if it isn't already waiting in it. The queue
    /// only ever holds up to 4 entries (one per DI register).
    fn enqueue_pending_di(&mut self, idx: usize) {
        if self.pending_di_queue[..self.pending_di_len].contains(&idx) {
            return;
        }
        if self.pending_di_len < self.pending_di_queue.len() {
            let slot = (self.pending_di_head + self.pending_di_len) % 4;
            self.pending_di_queue[slot] = idx;
            self.pending_di_len += 1;
        }
    }

    fn dequeue_pending_di(&mut self) -> Option<usize> {
        if self.pending_di_len == 0 {
            return None;
        }
        let idx = self.pending_di_queue[self.pending_di_head];
        self.pending_di_head = (self.pending_di_head + 1) % 4;
        self.pending_di_len -= 1;
        Some(idx)
    }

    fn beam_position(&self) -> (u16, u16) {
        let frame_dots = self.frame_dots();
        if frame_dots == 0 {
            return (1, 1);
        }
        let position = self.dot_ticks % frame_dots;

        // Both beam-position registers are one-based on the real VI.
        let vertical = 1 + position / 1024;
        let horizontal = 1 + position % 1024;
        (vertical as u16, horizontal as u16)
    }

    pub fn irq_pending(&self) -> bool {
        [self.di0, self.di1, self.di2, self.di3]
            .into_iter()
            .any(|reg| (reg & DI_STATUS) != 0)
    }

    // STATUS is a latch set only when the beam crosses the target (with ENABLE set at that time).
    // Writing bit 31 = 0 clears it.  Writing bit 31 = 1 has no effect (can neither clear nor set
    // it).  ENABLE does not gate the PI line once latched.
    fn write_di_register(reg: &mut u32, val: u32) {
        let status = if val & DI_STATUS == 0 { 0 } else { *reg & DI_STATUS };
        *reg = (val & !DI_STATUS) | status;
    }

    fn write_di_register_hi(reg: &mut u32, val: u16) {
        Self::write_di_register(reg, (*reg & 0x0000ffff) | ((val as u32) << 16));
    }

    fn write_di_register_lo(reg: &mut u32, val: u16) {
        *reg = (*reg & 0xffff0000) | val as u32;
    }
}

impl MmioDeviceMultiWidth for VideoInterface {
    fn read8(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        bail!("VI unsupported 8-bit read from offset {off:x}");
    }

    fn read16(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let beam_position = if matches!(off, 0x2c | 0x2e) {
            Some(self.beam_position())
        } else {
            None
        };
        let val = match off {
            0x00 => self.vtr,
            0x02 => self.dcr,
            0x04 => (self.htr0 >> 16) as u16,
            0x06 => (self.htr0 & 0xffff) as u16,
            0x08 => (self.htr1 >> 16) as u16,
            0x0a => (self.htr1 & 0xffff) as u16,
            0x0c => (self.vto >> 16) as u16,
            0x0e => (self.vto & 0xffff) as u16,
            0x10 => (self.vte >> 16) as u16,
            0x12 => (self.vte & 0xffff) as u16,
            0x14 => (self.bbei >> 16) as u16,
            0x16 => (self.bbei & 0xffff) as u16,
            0x18 => (self.bboi >> 16) as u16,
            0x1a => (self.bboi & 0xffff) as u16,
            0x1c => (self.tfbl >> 16) as u16,
            0x1e => (self.tfbl & 0xffff) as u16,
            0x20 => (self.tfbr >> 16) as u16,
            0x22 => (self.tfbr & 0xffff) as u16,
            0x24 => (self.bfbl >> 16) as u16,
            0x26 => (self.bfbl & 0xfff) as u16,
            0x28 => (self.bfbr >> 16) as u16,
            0x2a => (self.bfbr & 0xffff) as u16,
            0x2c => beam_position.unwrap().0,
            0x2e => beam_position.unwrap().1,
            0x30 => (self.di0 >> 16) as u16,
            0x32 => (self.di0 & 0xffff) as u16,
            0x34 => (self.di1 >> 16) as u16,
            0x36 => (self.di1 & 0xffff) as u16,
            0x38 => (self.di2 >> 16) as u16,
            0x3a => (self.di2 & 0xffff) as u16,
            0x3c => (self.di3 >> 16) as u16,
            0x3e => (self.di3 & 0xffff) as u16,
            0x40 => (self.dl0 >> 16) as u16,
            0x42 => (self.dl0 & 0xffff) as u16,
            0x44 => (self.dl1 >> 16) as u16,
            0x46 => (self.dl1 & 0xffff) as u16,
            0x48 => self.hsw,
            0x4a => self.hsr,
            0x4c => (self.fct0 >> 16) as u16,
            0x4e => (self.fct0 & 0xffff) as u16,
            0x50 => (self.fct1 >> 16) as u16,
            0x52 => (self.fct1 & 0xffff) as u16,
            0x54 => (self.fct2 >> 16) as u16,
            0x56 => (self.fct2 & 0xffff) as u16,
            0x58 => (self.fct3 >> 16) as u16,
            0x5a => (self.fct3 & 0xffff) as u16,
            0x5c => (self.fct4 >> 16) as u16,
            0x5e => (self.fct4 & 0xffff) as u16,
            0x60 => (self.fct5 >> 16) as u16,
            0x62 => (self.fct5 & 0xffff) as u16,
            0x64 => (self.fct6 >> 16) as u16,
            0x66 => (self.fct6 & 0xffff) as u16,
            0x68 => (self.unk_68 >> 16) as u16,
            0x6a => (self.unk_68 & 0xffff) as u16,
            0x6c => self.viclk,
            0x6e => self.visel,
            0x70 => self.unk_70,
            0x72 => self.hbe,
            0x74 => self.hbs,
            0x76 => self.unk_76,
            0x78 => (self.unk_78 >> 16) as u16,
            0x7a => (self.unk_78 & 0xffff) as u16,
            0x7c => (self.unk_7c >> 16) as u16,
            0x7e => (self.unk_7c & 0xffff) as u16,
            _ => { bail!("VI 16-bit read from undefined offset {off:x}"); },
        };
        Ok(BusPacket::Half(val))
    }
    fn read32(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let beam_position = if off == 0x2c {
            Some(self.beam_position())
        }
        else {
            None
        };
        let val = match off {
            0x00 => ((self.vtr as u32) << 16) | (self.dcr as u32),
            0x04 => self.htr0,
            0x08 => self.htr1,
            0x0c => self.vto,
            0x10 => self.vte,
            0x14 => self.bbei,
            0x18 => self.bboi,
            0x1c => self.tfbl,
            0x20 => self.tfbr,
            0x24 => self.bfbl,
            0x28 => self.bfbr,
            0x2c => {
                let (vertical, horizontal) = beam_position.unwrap();
                ((vertical as u32) << 16) | horizontal as u32
            },
            0x30 => self.di0,
            0x34 => self.di1,
            0x38 => self.di2,
            0x3c => self.di3,
            0x40 => self.dl0,
            0x44 => self.dl1,
            0x48 => ((self.hsw as u32) << 16) | (self.hsr as u32),
            0x4c => self.fct0,
            0x50 => self.fct1,
            0x54 => self.fct2,
            0x58 => self.fct3,
            0x5c => self.fct4,
            0x60 => self.fct5,
            0x64 => self.fct6,
            0x68 => self.unk_68,
            0x6c => ((self.viclk as u32) << 16) | (self.visel as u32),
            0x70 => ((self.unk_70 as u32) << 16) | (self.hbe as u32),
            0x74 => ((self.hbs as u32) << 16) | (self.unk_76 as u32),
            0x78 => self.unk_78,
            0x7c => self.unk_7c,
            _ => { bail!("VI 32-bit read from undefined offset {off:x}"); },
        };
        Ok(BusPacket::Word(val))
    }


    fn write8(&mut self, _access: AccessContext, off: usize, val: u8) -> anyhow::Result<Option<BusTask>> {
        bail!("VI unsupported 8-bit write {val:02x} to offset {off:x}");
    }

    fn write16(&mut self, _access: AccessContext, off: usize, val: u16) -> anyhow::Result<Option<BusTask>> {
        if matches!(off, 0x30 | 0x32 | 0x34 | 0x36 | 0x38 | 0x3a | 0x3c | 0x3e) {
            match off {
                0x30 => Self::write_di_register_hi(&mut self.di0, val),
                0x32 => Self::write_di_register_lo(&mut self.di0, val),
                0x34 => Self::write_di_register_hi(&mut self.di1, val),
                0x36 => Self::write_di_register_lo(&mut self.di1, val),
                0x38 => Self::write_di_register_hi(&mut self.di2, val),
                0x3a => Self::write_di_register_lo(&mut self.di2, val),
                0x3c => Self::write_di_register_hi(&mut self.di3, val),
                0x3e => Self::write_di_register_lo(&mut self.di3, val),
                _ => unreachable!(),
            }
            return Ok(Some(BusTask::ViIrqSync));
        }
        match off {
            0x00 => self.vtr = val,
            0x02 => {
                debug!(target: "VI", "DCR={:04x}", val);
                if ((val & 0x0300) >> 8) != ((self.dcr & 0x0300) >> 8) {
                    match (val & 0x0300) >> 8 {
                        0 => info!(target: "VI", "New video mode: NTSC"),
                        1 => info!(target: "VI", "New video mode: PAL"),
                        2 => info!(target: "VI", "New video mode: MPAL"),
                        3 => info!(target: "VI", "New video mode: DEBUG"),
                        _ => unreachable!()
                    };
                };
                self.dcr = val;
            },
            0x04 => { self.htr0 &= 0x0000ffff; self.htr0 |= (val as u32) << 16; },
            0x06 => { self.htr0 &= 0xffff0000; self.htr0 |= val as u32; },
            0x08 => { self.htr1 &= 0x0000ffff; self.htr1 |= (val as u32) << 16; },
            0x0a => { self.htr1 &= 0xffff0000; self.htr1 |= val as u32; },
            0x0c => { self.vto &= 0x0000ffff; self.vto |= (val as u32) << 16; },
            0x0e => { self.vto &= 0xffff0000; self.vto |= val as u32; },
            0x10 => { self.vte &= 0x0000ffff; self.vte |= (val as u32) << 16; },
            0x12 => { self.vte &= 0xffff0000; self.vte |= val as u32; },
            0x14 => { self.bbei &= 0x0000ffff; self.bbei |= (val as u32) << 16; },
            0x16 => { self.bbei &= 0xffff0000; self.bbei |= val as u32; },
            0x18 => { self.bboi &= 0x0000ffff; self.bboi |= (val as u32) << 16; },
            0x1a => { self.bboi &= 0xffff0000; self.bboi |= val as u32; },
            0x1c => { self.tfbl &= 0x0000ffff; self.tfbl |= (val as u32) << 16; info!(target: "VI", "TFBL @ {:08x}", self.tfbl); },
            0x1e => { self.tfbl &= 0xffff0000; self.tfbl |= val as u32; info!(target: "VI", "TFBL @ {:08x}", self.tfbl); },
            0x20 => { self.tfbr &= 0x0000ffff; self.tfbr |= (val as u32) << 16; },
            0x22 => { self.tfbr &= 0xffff0000; self.tfbr |= val as u32; },
            0x24 => { self.bfbl &= 0x0000ffff; self.bfbl |= (val as u32) << 16; },
            0x26 => { self.bfbl &= 0xffff0000; self.bfbl |= val as u32; },
            0x28 => { self.bfbr &= 0x0000ffff; self.bfbr |= (val as u32) << 16; },
            0x2a => { self.bfbr &= 0xffff0000; self.bfbr |= val as u32; },
            0x2c => warn!(target: "VI", "Writing to DPV makes no sense"),
            0x2e => warn!(target: "VI", "Writing to DPH makes no sense"),
            0x40 => { self.dl0 &= 0x0000ffff; self.dl0 |= (val as u32) << 16; },
            0x42 => { self.dl0 &= 0xffff0000; self.dl0 |= val as u32; },
            0x44 => { self.dl1 &= 0x0000ffff; self.dl1 |= (val as u32) << 16; },
            0x46 => { self.dl1 &= 0xffff0000; self.dl1 |= val as u32; },
            0x48 => self.hsw = val,
            0x4a => self.hsr = val,
            0x4c => { self.fct0 &= 0x0000ffff; self.fct0 |= (val as u32) << 16; },
            0x4e => { self.fct0 &= 0xffff0000; self.fct0 |= val as u32; },
            0x50 => { self.fct1 &= 0x0000ffff; self.fct1 |= (val as u32) << 16; },
            0x52 => { self.fct1 &= 0xffff0000; self.fct1 |= val as u32; },
            0x54 => { self.fct2 &= 0x0000ffff; self.fct2 |= (val as u32) << 16; },
            0x56 => { self.fct2 &= 0xffff0000; self.fct2 |= val as u32; },
            0x58 => { self.fct3 &= 0x0000ffff; self.fct3 |= (val as u32) << 16; },
            0x5a => { self.fct3 &= 0xffff0000; self.fct3 |= val as u32; },
            0x5c => { self.fct4 &= 0x0000ffff; self.fct4 |= (val as u32) << 16; },
            0x5e => { self.fct4 &= 0xffff0000; self.fct4 |= val as u32; },
            0x60 => { self.fct5 &= 0x0000ffff; self.fct5 |= (val as u32) << 16; },
            0x62 => { self.fct5 &= 0xffff0000; self.fct5 |= val as u32; },
            0x64 => { self.fct6 &= 0x0000ffff; self.fct6 |= (val as u32) << 16; },
            0x66 => { self.fct6 &= 0xffff0000; self.fct6 |= val as u32; },
            0x68 => { self.unk_68 &= 0x0000ffff; self.unk_68 |= (val as u32) << 16; },
            0x6a => { self.unk_68 &= 0xffff0000; self.unk_68 |= val as u32; },
            0x6c => {
                if val == 1 {
                    info!(target: "VI", "Setting video clock to 54MHz");
                } else if val == 0 {
                    info!(target: "VI", "Setting video clock to 27MHz");
                } else {
                    warn!(target: "VI", "Trying to set bogus VI clock speed {val:x}");
                }
                self.viclk = val;
            },
            0x6e => self.visel = val,
            0x70 => self.unk_70 = val,
            0x72 => self.hbe = val,
            0x74 => self.hbs = val,
            0x76 => self.unk_76 = val,
            0x78 => { self.unk_78 &= 0x0000ffff; self.unk_78 |= (val as u32) << 16; },
            0x7a => { self.unk_78 &= 0xffff0000; self.unk_78 |= val as u32; },
            0x7c => { self.unk_7c &= 0x0000ffff; self.unk_7c |= (val as u32) << 16; },
            0x7e => { self.unk_7c &= 0xffff0000; self.unk_7c |= val as u32; },
            _ => { bail!("VI 16-bit write {val:04x} to undefined offset {off:x}"); },
        }
        Ok(None)
    }

    fn write32(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        if matches!(off, 0x30 | 0x34 | 0x38 | 0x3c) {
            match off {
                0x30 => Self::write_di_register(&mut self.di0, val),
                0x34 => Self::write_di_register(&mut self.di1, val),
                0x38 => Self::write_di_register(&mut self.di2, val),
                0x3c => Self::write_di_register(&mut self.di3, val),
                _ => unreachable!(),
            }
            return Ok(Some(BusTask::ViIrqSync));
        }
        match off {
            0x00 => { self.vtr = (val >> 16) as u16; self.dcr = (val & 0xffff) as u16; },
            0x04 => self.htr0 = val,
            0x08 => self.htr1 = val,
            0x0c => self.vto = val,
            0x10 => self.vte = val,
            0x14 => self.bbei = val,
            0x18 => self.bboi = val,
            0x1c => { self.tfbl = val; info!(target: "VI", "TFBL @ {:08x}", self.tfbl); },
            0x20 => self.tfbr = val,
            0x24 => self.bfbl = val,
            0x28 => self.bfbr = val,
            0x2c => warn!(target: "VI", "Writing to DPV/DPH makes no sense"),
            0x40 => self.dl0 = val,
            0x44 => self.dl1 = val,
            0x48 => { self.hsw = (val >> 16) as u16; self.hsr = (val & 0xffff) as u16; },
            0x4c => self.fct0 = val,
            0x50 => self.fct1 = val,
            0x54 => self.fct2 = val,
            0x58 => self.fct3 = val,
            0x5c => self.fct4 = val,
            0x60 => self.fct5 = val,
            0x64 => self.fct6 = val,
            0x68 => self.unk_68 = val,
            0x6c => { self.viclk = (val >> 16) as u16; self.visel = (val & 0xffff) as u16; },
            0x70 => { self.unk_70 = (val >> 16) as u16; self.hbe = (val & 0xffff) as u16; },
            0x74 => { self.hbs = (val >> 16) as u16; self.unk_76 = (val & 0xffff) as u16; },
            0x78 => self.unk_78 = val,
            0x7c => self.unk_7c = val,
            _ => { bail!("VI 32-bit write {val:08x} to undefined offset {off:x}"); },
        }
        Ok(None)
    }
}

/// Helper Utility to convert broadcast level YCbCr to RGB
pub fn ycbcr_to_rgb(y: u8, cb: u8, cr: u8) -> (u8, u8, u8) {
    let y = (y as f64 - 16.0) * 255.0 / 219.0; // scale luminance from studio to full
    let cb = cb as f64 - 128.0;
    let cr = cr as f64 - 128.0;
    let r = (y + 1.371 * cr).clamp(0.0, 255.0) as u8;
    let g = (y - 0.698 * cr - 0.336 * cb).clamp(0.0, 255.0) as u8;
    let b = (y + 1.732 * cb).clamp(0.0,255.0) as u8;
    (r, g, b)
}

impl Bus {
    pub fn handle_task_vi_irq_sync(&mut self) {
        let irq = self.hlwd.vi.irq_pending();
        self.hlwd.pi.set_level(crate::dev::hlwd::compat::pi::FlipperIrq::Vi, irq);
    }

    pub fn dump_xfb(&self) -> Box<[u8]> {
        self.hlwd.vi.dump_xfb(&self.memories.mem1.read().data, &self.memories.mem2.read().data)
    }
}

impl VideoInterface {
    fn dump_xfb(&self, mem1: &[u8], mem2: &[u8]) -> Box<[u8]> {
        use bmp::{Image, Pixel, px};
        // FBA is a byte address unless POB selects 32-byte units. XOF and
        // other control bits are not part of the address.
        let field_address = |reg: u32| {
            let addr = (reg & 0x00ff_ffff) as usize;
            if reg & 0x1000_0000 != 0 { addr << 5 } else { addr }
        };
        let mut fields = [field_address(self.tfbl), field_address(self.bfbl)];
        let interlaced = self.dcr & (1 << 2) == 0;
        // An odd vertical origin makes the bottom field contain the first
        // image row (gcnfb swaps the bases and the preblanking bias together).
        if interlaced && (self.vto & 0x3ff) > (self.vte & 0x3ff) {
            fields.swap(0, 1);
        }

        let pcr = self.hsw;
        let wpl = ((pcr >> 8) & 0xff) as usize;
        let std = (pcr & 0xff) as usize;
        let width = wpl * 16;
        let stride = if std == 0 { width } else { std * 16 };
        let field_height = ((self.vtr >> 4) & 0x3ff) as usize;
        let field_count = if interlaced { 2 } else { 1 };
        let height = field_height * field_count;

        if width == 0 || height == 0 {
            log::error!(target: "VI",
                "XFB dump: VI not configured yet (PCR={pcr:04x}, VTR={:04x}, DCR={:04x})",
                self.vtr, self.dcr,
            );
            return Box::default();
        }

        // STD is the distance between rows within a field, not necessarily
        // the distance between adjacent output rows. Check each field's last
        // visible row, without requiring padding after it.
        let len = (field_height - 1) * stride * 2 + width * 2;
        let mut field_data = [&[][..]; 2];
        for (field, &addr) in fields[..field_count].iter().enumerate() {
            let (memory, offset) = match addr {
                0x0000_0000..=0x017f_ffff => (mem1, addr),
                0x1000_0000..=0x13ff_ffff => (mem2, addr - 0x1000_0000),
                _ => (&[][..], 0),
            };
            let data = offset.checked_add(len).and_then(|end| memory.get(offset..end));
            let Some(data) = data else {
                log::error!(target: "VI",
                    "XFB dump: {width}x{height} (field stride {stride}) @ {addr:08x} runs out of bounds",
                );
                return Box::default();
            };
            field_data[field] = data;
        }

        let mut img = Image::new(width as u32, height as u32);
        for row in 0..height {
            let data = field_data[row % field_count];
            let row_base = (row / field_count) * stride * 2;
            for packed in 0..(width / 2) {
                let off = row_base + packed * 4;
                let (y1, cb, y2, cr) = (data[off], data[off + 1], data[off + 2], data[off + 3]);
                let (r, g, b) = ycbcr_to_rgb(y1, cb, cr);
                img.set_pixel((packed * 2) as u32, row as u32, px!(r, g, b));
                let (r, g, b) = ycbcr_to_rgb(y2, cb, cr);
                img.set_pixel((packed * 2 + 1) as u32, row as u32, px!(r, g, b));
            }
        }
        // stupid
        let mut cur = std::io::Cursor::new(Vec::with_capacity(width * height * 3 + 64));
        if let Err(e) = img.to_writer(&mut cur) {
            log::error!(target: "VI", "Failed to save XFB dump {e}");
            return Box::default();
        }
        let mut ret = cur.into_inner();
        ret.shrink_to_fit();
        ret.into_boxed_slice()
    }
}
