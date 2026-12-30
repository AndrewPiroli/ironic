//! GX Blitting Processor (BP)
//!
//! Accessed only by GX FIFO commands by the CP

/// Cross-unit events that can result from a BP register write, which the
/// caller (which has access to the rest of the GX pipeline) is responsible
/// for actually acting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpEvent {
    // Fire the PE Finish IRQ
    PeFinish,
    // Execute an EFB copy, with the raw PE Copy Execute (0x52) value
    PeCopy(u32),
    // Load a palette into TMEM
    LoadTlut,
}

/// What one TEV stage takes as input
#[derive(Debug, Clone, Copy)]
pub struct TevOrder {
    /// Texture map and texture coordinate set
    pub texture: Option<(u8, u8)>,
    /// The coordinate set, which matters to indirect stages even without a texture
    pub coord: u8,
    pub channel: u8,
}

#[derive(Debug, Clone)]
pub struct BlittingProcessor {
    // Internal register file, indexed by BP register address.
    pub regs: [u32; 0x100],
    /// Bits affected by the next write, set through register 0xfe
    mask: u32,
    /// TEV color and konst registers, which share the addresses 0xe0..=0xe7
    pub tev_color: [[u32; 2]; 4],
    pub tev_konst: [[u32; 2]; 4],
}
impl Default for BlittingProcessor {
    fn default() -> Self {
        let mut regs = [0; 0x100];
        // Not every guest sets up the TEV swap tables, and all-zero ones turn everything gray.
        // Start with identity tables.  This seems to match real hardware.
        for table in regs[0xf6..=0xfd].as_chunks_mut::<2>().0 {
            table.copy_from_slice(&[0b01_00, 0b11_10]);
        }
        Self { regs, mask: 0x00ff_ffff, tev_color: [[0; 2]; 4], tev_konst: [[0; 2]; 4] }
    }
}
impl BlittingProcessor {
    pub fn read_reg(&self, addr: u8) -> u32 {
        self.regs[addr as usize]
    }
    /// Number of active TEV stages
    pub fn tev_stages(&self) -> usize {
        ((self.regs[0x00] >> 10) & 0xf) as usize + 1
    }
    /// Number of active indirect stages
    pub fn ind_stages(&self) -> usize {
        (((self.regs[0x00] >> 16) & 7) as usize).min(4)
    }
    /// Texture map and texture coordinate set of an indirect stage
    pub fn ind_order(&self, stage: usize) -> (u8, u8) {
        let order = self.regs[0x27] >> (stage * 6);
        ((order & 7) as u8, ((order >> 3) & 7) as u8)
    }
    /// The TEV order registers hold two stages each
    pub fn tev_order(&self, stage: usize) -> TevOrder {
        let order = self.regs[0x28 + stage / 2] >> ((stage % 2) * 12);
        TevOrder {
            texture: (order & (1 << 6) != 0).then_some(((order & 7) as u8, ((order >> 3) & 7) as u8)),
            coord: ((order >> 3) & 7) as u8,
            channel: ((order >> 7) & 7) as u8,
        }
    }
    pub fn write_reg(&mut self, addr: u8, val: u32) -> Option<BpEvent> {
        let val = (self.regs[addr as usize] & !self.mask) | (val & self.mask);
        self.mask = if addr == 0xfe { val } else { 0x00ff_ffff };
        self.regs[addr as usize] = val;
        if let 0xe0..=0xe7 = addr {
            let file = if val & (1 << 23) != 0 { &mut self.tev_konst } else { &mut self.tev_color };
            file[(addr as usize - 0xe0) / 2][(addr & 1) as usize] = val;
        }
        if addr == 0x45 && (val & 2) == 2 {
            return Some(BpEvent::PeFinish);
        }
        if addr == 0x65 {
            return Some(BpEvent::LoadTlut);
        }
        if addr == 0x52 {
            return Some(BpEvent::PeCopy(val));
        }
        None
    }
}
