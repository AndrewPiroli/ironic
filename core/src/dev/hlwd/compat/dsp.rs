use anyhow::bail;
use std::time::{Duration, Instant};
use log::{debug, info};

use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;

/// Legacy DSP
/// TODO: This is a crappy stub of the DSP that just pretends that everything is "fine".
/// This thing is kind of weird, Wiibrew and YAGCD list it's registers as all 16-bit, yet some of
/// them behave like 32-bit registers, and 32-bit writes to them are also valid.  So, this ended up
/// being kind of a mess in order to accomodate that.
/// TODO: Clean up?
/// Also, we begrudgingly need to emulate ARAM transfers here, since, even though ARAM physically
/// doesn't exist in the Wii, some software relies on ARAM transfers to
/// claim to complete (even though they don't go anywhere), which technically
/// happens on real hardware,  even though it really shouldn't be relied on.....
#[derive(Debug, Clone)]
pub struct DigitalSignalProcessor {
    pub mailbox_in_h: u16,
    pub mailbox_in_l: u16,
    pub mailbox_out_h: u16,
    pub mailbox_out_l: u16,
    pub unk_08: u16,
    pub control_status: u16,
    pub unk_0c: u16,
    pub unk_0e: u16,
    pub unk_10: u16,
    pub ar_size: u16,
    pub unk_14: u16,
    pub ar_mode: u16,
    pub unk_18: u16,
    pub ar_refresh: u16,
    pub unk_1c: u16,
    pub unk_1e: u16,
    pub ar_dma_mmaddr_h: u16,
    pub ar_dma_mmaddr_l: u16,
    pub ar_dma_araddr_h: u16,
    pub ar_dma_araddr_l: u16,
    pub ar_dma_size_h: u16,
    pub ar_dma_size_l: u16,
    pub unk_2c: u16,
    pub unk_2e: u16,
    pub dma_start_addr_h: u16,
    pub dma_start_addr_l: u16,
    pub unk_34: u16,
    pub dma_control_length: u16,
    pub unk_38: u16,
    pub dma_bytes_left: u16,

    // internal state
    _iram: Box<[u8]>,
    _dram: Box<[u8]>,
    _irom: Box<[u8]>,
    _drom: Box<[u8]>,

    _dma_dir: bool,
    _dma_src_ptr: u32,
    _dma_dest_ptr: u32,
    halt: bool,
    _reset: bool,

    boot_handshake_count: Option<u32>,

    dspint_autoclear: Option<u32>,

    /// When the currently playing AI DMA buffer finishes (raising AIINT and reloading)
    aidma_deadline: Option<Instant>,

    /// Instructions remaining until a started ARAM DMA raises ARINT
    arint_delay: Option<u32>,
}
impl Default for DigitalSignalProcessor {
    fn default() -> Self {
        Self::new()
    }
}

// CSR bits
const CSR_AIINT: u16 = 0x0008;
const CSR_AIINTMSK: u16 = 0x0010;
const CSR_ARINT: u16 = 0x0020;
const CSR_ARINTMSK: u16 = 0x0040;
const CSR_DSPINT: u16 = 0x0080;
const CSR_DSPINTMSK: u16 = 0x0100;

const DSPINT_AUTOCLEAR_DELAY: u32 = 64;

/// Real ARAM DMAs take a while to finish, so ARINT must not be raised in the same instant the DMA
/// is started.  Dolphin SDK relies on this to take time, else it breaks.
const ARINT_DELAY: u32 = 8192;

/// AI DMA control (offset 0x36): bit 15 = enable, low 15 bits = length in 32 byte blocks.
const AIDMA_ENABLE: u16 = 0x8000;
const AIDMA_LEN_MASK: u16 = 0x7fff;
/// The DSP streams stereo 16-bit samples (4 bytes each) to the AI at 32 kHz.
const AIDMA_BYTES_PER_SEC: u64 = 4 * 32000;

impl DigitalSignalProcessor {
    pub fn new() -> Self {
        DigitalSignalProcessor {
            mailbox_in_h: 0,
            mailbox_in_l: 0,
            mailbox_out_h: 0,
            mailbox_out_l: 0,
            unk_08: 0,
            // at least, this is the state that Linux has it in at idle
            control_status: 0x0816,
            unk_0c: 0,
            unk_0e: 0,
            unk_10: 0,
            ar_size: 0,
            unk_14: 0,
            // SDK depends on bit0 to be set for something?
            ar_mode: 0x0001,
            unk_18: 0,
            ar_refresh: 0,
            unk_1c: 0,
            unk_1e: 0,
            ar_dma_mmaddr_h: 0,
            ar_dma_mmaddr_l: 0,
            ar_dma_araddr_h: 0,
            ar_dma_araddr_l: 0,
            ar_dma_size_h: 0,
            ar_dma_size_l: 0,
            unk_2c: 0,
            unk_2e: 0,
            dma_start_addr_h: 0,
            dma_start_addr_l: 0,
            unk_34: 0,
            dma_control_length: 0,
            unk_38: 0,
            dma_bytes_left: 0,

            _iram: vec![0; 8 * 1024].into_boxed_slice(),
            _dram: vec![0; 8 * 1024].into_boxed_slice(),
            _irom: vec![0; 8 * 1024].into_boxed_slice(),
            _drom: vec![0; 4 * 1024].into_boxed_slice(),

            halt: false,
            _reset: false,
            _dma_dir: false,
            boot_handshake_count: None,
            _dma_src_ptr: 0,
            _dma_dest_ptr: 0,
            dspint_autoclear: None,
            aidma_deadline: None,
            arint_delay: None,
        }
    }

    /// Latch the programmed ARAM DMA and hand it to the bus to carry out (it only actually
    /// moves data if ARAM emulation is enabled in the memory controller).
    fn start_aram_dma(&mut self) -> BusTask {
        let to_main = self.ar_dma_size_h & 0x8000 != 0;
        let aram = (self.ar_dma_araddr_h as u32) << 16 | self.ar_dma_araddr_l as u32;
        let main = (self.ar_dma_mmaddr_h as u32) << 16 | self.ar_dma_mmaddr_l as u32;
        let len = (((self.ar_dma_size_h & 0x03ff) as u32) << 16 | self.ar_dma_size_l as u32) & !0x1f;
        if to_main {
            info!(target: "DSP", "ARAM DMA operation: transfer from ARAM to Main Memory: {aram:x} (ARAM) to {main:x} (Main Memory), {len:x} bytes");
        }
        else {
            info!(target: "DSP", "ARAM DMA operation: transfer from Main Memory to ARAM: {aram:x} (ARAM) from {main:x} (Main Memory), {len:x} bytes");
        }

        // TODO: once emulating timing, raise ARDMASTAT for a bit first
        self.arint_delay = Some(ARINT_DELAY);
        BusTask::AramDma { to_main, aram, main, len }
    }

    /// Collapse all IRQ causes into the single PI IRQ line
    pub fn irq_pending(&self) -> bool {
        let cs = self.control_status;
        (cs & CSR_AIINT != 0 && cs & CSR_AIINTMSK != 0)
            || (cs & CSR_ARINT != 0 && cs & CSR_ARINTMSK != 0)
            || (cs & CSR_DSPINT != 0 && cs & CSR_DSPINTMSK != 0)
    }

    fn aidma_period(&self) -> Duration {
        let bytes = (self.dma_control_length & AIDMA_LEN_MASK) as u64 * 32;
        Duration::from_nanos(bytes * 1_000_000_000 / AIDMA_BYTES_PER_SEC)
    }

    pub fn tick(&mut self, instrs: u32) {
        if let Some(remaining) = self.arint_delay {
            if remaining <= instrs {
                self.control_status |= CSR_ARINT;
                self.arint_delay = None;
            } else {
                self.arint_delay = Some(remaining - instrs);
            }
        }
        // AI DMA: each time a buffer finishes playing, raise AIINT and reload the same buffer,
        // which is what drives AX's audio frame callback
        if let Some(deadline) = self.aidma_deadline {
            let now = Instant::now();
            if now >= deadline {
                if self.dma_control_length & AIDMA_ENABLE != 0 {
                    self.control_status |= CSR_AIINT;
                    self.aidma_deadline = Some(now + self.aidma_period());
                } else {
                    self.aidma_deadline = None;
                }
            }
        }

        if let Some(remaining) = self.dspint_autoclear {
            if remaining <= instrs {
                self.control_status &= !CSR_DSPINT;
                self.dspint_autoclear = None;
            } else {
                self.dspint_autoclear = Some(remaining - instrs);
            }
        }
    }
}

/*
 * TODO: port over DMA and timing-related code from
 * https://github.com/Wii-Linux/dol-tools/blob/main/src/dol-run/mmio/dsp.c
 */

impl MmioDeviceMultiWidth for DigitalSignalProcessor {
    fn read8(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        bail!("DSP unsupported 8-bit read from offset {off:x}");
    }
    fn read16(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x00 => self.mailbox_in_h,
            0x02 => self.mailbox_in_l,
            0x04 => self.mailbox_out_h,
            0x06 => self.mailbox_out_l,
            0x08 => self.unk_08,
            0x0a => self.control_status,
            0x0c => self.unk_0c,
            0x0e => self.unk_0e,
            0x10 => self.unk_10,
            0x12 => self.ar_size,
            0x14 => self.unk_14,
            0x16 => self.ar_mode,
            0x18 => self.unk_18,
            0x1a => self.ar_refresh,
            0x1c => self.unk_1c,
            0x1e => self.unk_1e,
            0x20 => self.ar_dma_mmaddr_h,
            0x22 => self.ar_dma_mmaddr_l,
            0x24 => self.ar_dma_araddr_h,
            0x26 => self.ar_dma_araddr_l,
            0x28 => self.ar_dma_size_h,
            0x2a => self.ar_dma_size_l,
            0x2c => self.unk_2c,
            0x2e => self.unk_2e,
            0x30 => self.dma_start_addr_h,
            0x32 => self.dma_start_addr_l,
            0x34 => self.unk_34,
            0x36 => self.dma_control_length,
            0x38 => self.unk_38,
            0x3a => match self.aidma_deadline {
                Some(deadline) => {
                    let period = self.aidma_period().as_nanos().max(1);
                    let left = deadline.saturating_duration_since(Instant::now()).as_nanos().min(period);
                    ((self.dma_control_length & AIDMA_LEN_MASK) as u128 * left / period) as u16
                },
                None => 0,
            },
            _ => { bail!("DSP 16-bit read from undefined offset {off:x}"); },
        };
        Ok(BusPacket::Half(val))
    }
    fn read32(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val: u32 = match off {
            0x00 => (self.mailbox_in_h as u32) << 16 & self.mailbox_in_l as u32,
            0x04 => (self.mailbox_out_h as u32) << 16 & self.mailbox_out_l as u32,
            0x20 => (self.ar_dma_mmaddr_h as u32) << 16 & self.ar_dma_mmaddr_l as u32,
            0x24 => (self.ar_dma_araddr_h as u32) << 16 & self.ar_dma_araddr_l as u32,
            0x30 => (self.dma_start_addr_h as u32) << 16 & self.dma_start_addr_l as u32,
            _ => { bail!("DSP 32-bit read from undefined offset {off:x}"); },
        };
        Ok(BusPacket::Word(val))
    }

    fn write8(&mut self, _access: AccessContext, off: usize, val: u8) -> anyhow::Result<Option<BusTask>> {
        bail!("DSP unsupported 8-bit write {val:02x} to offset {off:x}");
    }
    fn write16(&mut self, _access: AccessContext, off: usize, val: u16) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x00 => {
                // Bit 15 means a CPU->DSP message is pending.  We don't run any real DSP firmware,
                // yet, so pretend it's just consumed immediately
                self.mailbox_in_h = val & 0x7fff;
                if val & 0x8000 == 0 {
                    self.mailbox_out_h &= 0x7fff;
                }

                // Pretend to be the DSP ucode just enough to fool the SDK
                // TODO: should probably just implement an actual DSP core emulator at some point
                // before this gets too much more complicated
                if let Some(count) = self.boot_handshake_count.as_mut() {
                    *count += 1;
                    if *count >= 10 {
                        self.boot_handshake_count = None;
                        self.mailbox_out_h = 0xdcd1;
                        self.mailbox_out_l = 0x0000;
                        self.control_status |= CSR_DSPINT;
                        self.dspint_autoclear = Some(DSPINT_AUTOCLEAR_DELAY);
                    }
                }
            },
            0x02 => self.mailbox_in_l = val,
            0x04 => {
                // only allow writes to the MSb, keep the rest the same
                if val & 0x8000 == 0 {
                    self.mailbox_out_h |= 0x8000;
                }
                else {
                    self.mailbox_out_h &= 0x7fff;
                }
            }
            0x06 => self.mailbox_out_l = val,
            0x08 => self.unk_08 = val,
            0x0a => {
                debug!(target: "DSP", "CSR written with {val:x}");
                // check RES bit
                if val & 0x0001 == 0x0001 {
                    info!(target: "DSP", "DSP Reset");
                    self.mailbox_out_h &= 0x7fff;
                }

                // check HALT bit
                if val & 0x0004 == 0x0004 && self.control_status & 0x0004 == 0x0000 {
                    info!(target: "DSP", "DSP Halted");
                    self.halt = true;
                }
                else if val & 0x0004 == 0x0000 && self.control_status & 0x0004 == 0x0004 {
                    info!(target: "DSP", "DSP Resumed");
                    self.halt = false;
                    // Pretend to be the DSP ucode just enough to fool the SDK
                    self.mailbox_out_h = 0x8071;
                    self.mailbox_out_l = 0xfeed;
                    self.boot_handshake_count = Some(0);
                }

                // sent interrupt bits
                if val & 0x0008 == 0x0008 {
                    debug!(target: "DSP", "Clear AI Interrupt");
                    self.control_status &= 0xfff7;
                }

                if val & 0x0020 == 0x0020 {
                    debug!(target: "DSP", "Clear ARAM Interrupt");
                    self.control_status &= 0xffdf;
                }

                if val & 0x0080 == 0x0080 {
                    debug!(target: "DSP", "Clear DSP Interrupt");
                    self.control_status &= 0xff7f;
                }

                // keep existing (potentially-updated) values of AIDINT/ARINT/DSPINT, always clear
                // RES bit
                self.control_status = (val & 0xff56) | (self.control_status & 0x00a8);
            },
            0x0c => self.unk_0c = val,
            0x0e => self.unk_0e = val,
            0x10 => self.unk_10 = val,
            0x12 => self.ar_size = val,
            0x14 => self.unk_14 = val,
            0x16 => self.ar_mode = val,
            0x18 => self.unk_18 = val,
            0x1a => self.ar_refresh = val,
            0x1c => self.unk_1c = val,
            0x1e => self.unk_1e = val,
            0x20 => self.ar_dma_mmaddr_h = val,
            0x22 => self.ar_dma_mmaddr_l = val,
            0x24 => self.ar_dma_araddr_h = val,
            0x26 => self.ar_dma_araddr_l = val,
            0x28 => self.ar_dma_size_h = val,
            0x2a => {
                self.ar_dma_size_l = val;
                return Ok(Some(self.start_aram_dma()));
            }
            0x2c => self.unk_2c = val,
            0x2e => self.unk_2e = val,
            0x30 => self.dma_start_addr_h = val,
            0x32 => self.dma_start_addr_l = val,
            0x34 => self.unk_34 = val,
            0x36 => {
                let was_enabled = self.dma_control_length & AIDMA_ENABLE != 0;
                self.dma_control_length = val;
                if val & AIDMA_ENABLE != 0 && val & AIDMA_LEN_MASK != 0 {
                    if !was_enabled || self.aidma_deadline.is_none() {
                        info!(target: "DSP", "AI DMA started: addr={:04x}{:04x}, len={:x} blocks", self.dma_start_addr_h, self.dma_start_addr_l, val & AIDMA_LEN_MASK);
                        self.aidma_deadline = Some(Instant::now() + self.aidma_period());
                    }
                } else {
                    self.aidma_deadline = None;
                }
            },
            0x38 => self.unk_38 = val,
            0x3a => self.dma_bytes_left = val,
            _ => { bail!("DSP 16-bit write {val:04x} to undefined offset {off:x}"); },
        }
        Ok(None)
    }
    fn write32(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x00 => {
                self.mailbox_in_h = ((val & 0xffff0000) >> 16) as u16;
                self.mailbox_in_l = (val & 0x0000ffff) as u16;
            },
            0x04 => {
                self.mailbox_out_h = ((val & 0xffff0000) >> 16) as u16;
                self.mailbox_out_l = (val & 0x0000ffff) as u16;
            },
            0x20 => {
                self.ar_dma_mmaddr_h = ((val & 0xffff0000) >> 16) as u16;
                self.ar_dma_mmaddr_l = (val & 0x0000ffff) as u16;
            },
            0x24 => {
                self.ar_dma_araddr_h = ((val & 0xffff0000) >> 16) as u16;
                self.ar_dma_araddr_l = (val & 0x0000ffff) as u16;
            },
            0x28 => {
                self.ar_dma_size_h = ((val & 0xffff0000) >> 16) as u16;
                self.ar_dma_size_l = (val & 0x0000ffff) as u16;
                return Ok(Some(self.start_aram_dma()));
            },
            0x30 => {
                self.dma_start_addr_h = ((val & 0xffff0000) >> 16) as u16;
                self.dma_start_addr_l = (val & 0x0000ffff) as u16;
            },
            _ => { bail!("DSP 32-bit write {val:08x} to undefined offset {off:x}"); },
        };
        Ok(None)
    }
}

