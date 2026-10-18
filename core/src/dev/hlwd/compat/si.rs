use anyhow::bail;

use crate::bus::Bus;
use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;
use crate::dev::hlwd::compat::pi::FlipperIrq;

/// COMCSR Transfer-Complete Interrupt status (W1C).
const COMCSR_TCINT:    u32 = 0x8000_0000;
/// COMCSR Transfer-Complete Interrupt Mask.
const COMCSR_TCINTMSK: u32 = 0x4000_0000;
/// COMCSR Channel select.
const COMCSR_CHANNEL_SHIFT: u32 = 1;
const COMCSR_CHANNEL_MASK:  u32 = 0x3;
/// COMCSR Communication-error (summary of errors in SISR)
const COMCSR_COMERR: u32 = 0x2000_0000;

/// No Response
fn sisr_norep_bit(channel: u32) -> u32 {
    0x08 << ((3 - channel) * 8)
}

/// Legacy Serial interface
/// TODO: This is nowhere near accurrate, these registers all have real side effects.
/// However, this is good enough to at least get software that uses them booting, until it can be
/// properly implemented.
#[derive(Debug, Clone)]
pub struct SerialInterface {
    pub outbuf: [u32; 4],
    pub inbuf_h: [u32; 4],
    pub inbuf_l: [u32; 4],
    pub poll: u32,
    pub comcsr: u32,
    pub sr: u32,
    pub exilk: u32,
    pub iobuf: [u32; 0x20],
}
impl Default for SerialInterface {
    fn default() -> Self {
        Self::new()
    }
}
impl SerialInterface {
    pub fn new() -> Self {
        SerialInterface {
            outbuf: [0; 4],
            inbuf_h: [0; 4],
            inbuf_l: [0; 4],
            poll: 0,
            comcsr: 0,
            sr: 0,
            exilk: 0,
            iobuf: [0; 0x20],
        }
    }

    pub fn irq_pending(&self) -> bool {
        self.comcsr & COMCSR_TCINT != 0 && self.comcsr & COMCSR_TCINTMSK != 0
    }
}
impl MmioDevice for SerialInterface {
    type Width = u32;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x00 | 0x0c | 0x18 | 0x24 => self.outbuf[off / 0xc],
            0x04 | 0x10 | 0x1c | 0x28 => self.inbuf_h[off / 0xc],
            0x08 | 0x14 | 0x20 | 0x2c => self.inbuf_l[off / 0xc],
            0x30 => self.poll,
            0x34 => self.comcsr,
            0x38 => self.sr,
            0x3c => self.exilk,
            0x80..=0xfc => self.iobuf[(off - 0x80) / 4],
            _ => { bail!("SI read from undefined offset {off:x}"); },
        };
        Ok(BusPacket::Word(val))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x00 | 0x0c | 0x18 | 0x24 => self.outbuf[off / 0xc] = val,
            0x04 | 0x10 | 0x1c | 0x28 => self.inbuf_h[off / 0xc] = val,
            0x08 | 0x14 | 0x20 | 0x2c => self.inbuf_l[off / 0xc] = val,
            0x30 => self.poll = val,
            0x34 => {
                const COMCSR_W1C_MASK: u32 = 0x9000_0000;
                let mut new_val = val;

                if new_val & COMCSR_W1C_MASK != 0 {
                    // Ack W1C bits
                    new_val &= !(new_val & COMCSR_W1C_MASK);
                }

                if new_val & 0x0000_0001 == 0x0000_0001 {
                    /*
                     * TSTART, transfer OUTLNGTH/INLNGTH bytes on channel
                     * CHANNEL.
                     * TODO: actually xfer
                     */
                    new_val &= !1;

                    // set TCINT
                    new_val |= 0x8000_0000;

                    let channel = (new_val >> COMCSR_CHANNEL_SHIFT) & COMCSR_CHANNEL_MASK;

                    // No real controller is emulated here, so report NOREP
                    new_val |= COMCSR_COMERR;
                    self.sr |= sisr_norep_bit(channel);
                }

                self.comcsr = new_val;
                return Ok(Some(BusTask::SiIrqSync));
            }
            0x38 => {
                if val & 0x8000_0000 == 0x8000_0000 {
                    // WR=1, write all outbufs
                    // TODO: handle xfer
                }
                self.sr &= !(val & 0x7fff_ffff);
            },
            0x3c => self.exilk = val,
            0x80..=0xfc => self.iobuf[(off - 0x80) / 4] = val,
            _ => { bail!("SI write {val:08x} to undefined offset {off:x}"); },
        }
        Ok(None)
    }
}

impl Bus {
    pub fn handle_task_si_irq_sync(&mut self) {
        let pending = self.hlwd.si.irq_pending();
        self.hlwd.pi.set_level(FlipperIrq::Si, pending);
        self.hlwd.irq.set_level(crate::dev::hlwd::irq::HollywoodIrq::Si, pending, &mut self.hlwd.pi);
    }
}
