use anyhow::bail;

use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;

const DDR_REG_LEN: usize = 0xca + 1;
const SEQ_REG_LEN: usize = 0x4c + 1;
/// DDR_SEQ_VENDORID0, with one memory vendor ID in [0:7] and another in [8:15]
pub const DDR_SEQ_VENDORID0: usize = 0x29;

#[derive(Clone)]
pub struct DdrInterface {
    pub ddr_reg: Box<[u16; DDR_REG_LEN]>,
    pub seq_reg: Box<[u16; SEQ_REG_LEN]>,

    pub seq_addr: u16,
    pub seq_data: u16,

    pub ahmflush: u16,
    pub ahmflush_ack: u16,
}

impl Default for DdrInterface {
    fn default() -> Self {
        Self::new()
    }
}

impl DdrInterface {
    pub fn new() -> Self {
        let mut ddr = DdrInterface {
            ddr_reg: Box::new([0; DDR_REG_LEN]),
            seq_reg: Box::new([0; SEQ_REG_LEN]),
            seq_addr: 0,
            seq_data: 0,
            ahmflush: 0,
            ahmflush_ack: 0,
        };
        // default to single-rank (64M) Qimonda
        ddr.set_vendor_ids(2, 0);
        ddr
    }
}

impl DdrInterface {
    pub fn set_vendor_ids(&mut self, lo: u8, hi: u8) {
        self.seq_reg[DDR_SEQ_VENDORID0] = u16::from_le_bytes([lo, hi]);
    }
    pub fn seq_read(&mut self, data: u16) {
        self.seq_addr = data;
        self.seq_data = self.seq_reg[data as usize];
    }
    pub fn seq_write(&mut self, data: u16) {
        self.seq_reg[self.seq_addr as usize] = data;
    }
}


impl MmioDevice for DdrInterface {
    type Width = u16;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x28 => { bail!("DDR ahmflush read unimplemented"); },
            0x2a => self.ahmflush_ack,
            0xc4 => self.seq_data,
            0xc6 => self.seq_addr,
            _ => self.ddr_reg[off / 2],
        };
        Ok(BusPacket::Half(val))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u16) -> anyhow::Result<Option<BusTask>> {
        match off {
            // Always immediately ACK some request
            0x28 => {
                self.ahmflush = val;
                self.ahmflush_ack = val;
            },
            0x2a => { bail!("DDR ahmflush_ack write unimplemented"); },
            0xc4 => self.seq_write(val),
            0xc6 => self.seq_read(val),
            _ => self.ddr_reg[off / 2] = val,
        }
        Ok(None)
    }
}
