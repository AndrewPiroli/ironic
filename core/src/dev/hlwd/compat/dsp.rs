use anyhow::bail;
use std::time::{Duration, Instant};
use log::{debug, info};

use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;
use crate::bus::Bus;

mod accel;
mod interp;
pub mod state;

use state::{DspCore, DspHost};

/// Dolphin's free replacement ROMs dsp-free-rom/, used unless dumps of the real ones are
/// loaded
const FREE_IROM: &[u8] = include_bytes!("../../../../../dsp-free-rom/dsp_rom.bin");
const FREE_DROM: &[u8] = include_bytes!("../../../../../dsp-free-rom/dsp_coef.bin");

pub const IROM_SIZE: usize = state::IROM_WORDS * 2;
pub const DROM_SIZE: usize = state::COEF_WORDS * 2;

/// Legacy DSP: the CPU-facing registers, with the processor itself in [DspCore].
/// This thing is kind of weird, Wiibrew and YAGCD list it's registers as all 16-bit, yet some of
/// them behave like 32-bit registers, and 32-bit writes to them are also valid.  So, this ended up
/// being kind of a mess in order to accomodate that.
/// TODO: Clean up?
/// Also, we begrudgingly need to emulate ARAM transfers here, since, even though ARAM physically
/// doesn't exist in the Wii, some software relies on ARAM transfers to
/// claim to complete (even though they don't go anywhere), which technically
/// happens on real hardware,  even though it really shouldn't be relied on.....
#[derive(Debug)]
pub struct DigitalSignalProcessor {
    pub unk_08: u16,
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
    /// The DSP processor itself, which also holds the mailboxes and control/status register
    pub core: DspCore,

    /// When the currently playing AI DMA buffer finishes (raising AIINT and reloading)
    aidma_deadline: Option<Instant>,

    /// Instructions remaining until a started ARAM DMA raises ARINT
    arint_delay: Option<u32>,

    /// Instructions remaining until the init code bit reads back as clear
    init_code_delay: Option<u32>,
}
impl Default for DigitalSignalProcessor {
    fn default() -> Self {
        Self::new()
    }
}

// CSR bits
const CSR_RESET: u16 = 0x0001;
const CSR_PIINT: u16 = 0x0002;
const CSR_HALT: u16 = 0x0004;
const CSR_AIINT: u16 = 0x0008;
const CSR_AIINTMSK: u16 = 0x0010;
const CSR_ARINT: u16 = 0x0020;
const CSR_ARINTMSK: u16 = 0x0040;
const CSR_DSPINT: u16 = 0x0080;
const CSR_DSPINTMSK: u16 = 0x0100;
const CSR_INIT_CODE: u16 = 0x0400;
const CSR_INIT: u16 = 0x0800;

const INIT_CODE_DELAY: u32 = 512;

/// PPC instructions per DSP instruction (the DSP runs at 1/6th of the PPC's clock, and we assume 3
/// cycles per PPC instruction)
const PPC_INSTRS_PER_DSP_INSTR: u32 = 2;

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
        let mut core = DspCore::new();
        core.load_roms(Some(FREE_IROM), Some(FREE_DROM));
        DigitalSignalProcessor {
            unk_08: 0,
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

            core,
            aidma_deadline: None,
            arint_delay: None,
            init_code_delay: None,
        }
    }

    /// Replace either of the built-in free ROMs
    pub fn load_roms(&mut self, irom: Option<&[u8]>, drom: Option<&[u8]>) {
        self.core.load_roms(irom, drom);
    }

    /// Return to power-on state, keeping the loaded ROMs
    pub fn reset(&mut self) {
        let mut core = std::mem::take(&mut self.core);
        core.power_on_reset();
        *self = Self { core, ..Self::new() };
    }

    fn write_csr(&mut self, val: u16) -> Option<BusTask> {
        debug!(target: "DSP", "CSR written with {val:x}");
        let old = self.core.csr;
        if val & CSR_RESET != 0 {
            info!(target: "DSP", "DSP Reset");
            self.core.reset();
            self.dma_control_length = 0;
            self.aidma_deadline = None;
        }
        if (val ^ old) & CSR_HALT != 0 {
            info!(target: "DSP", "DSP {}", if val & CSR_HALT != 0 { "Halted" } else { "Resumed" });
        }

        // interrupt status bits are write-1-to-clear
        let pending = old & (CSR_AIINT | CSR_ARINT | CSR_DSPINT) & !val;
        let writable = CSR_PIINT | CSR_HALT | CSR_AIINTMSK | CSR_ARINTMSK | CSR_DSPINTMSK | CSR_INIT;
        self.core.csr = pending | (old & CSR_INIT_CODE) | (val & writable);

        if old & CSR_INIT != 0 && val & CSR_INIT == 0 {
            self.core.csr |= CSR_INIT_CODE;
            self.init_code_delay = Some(INIT_CODE_DELAY);
            return Some(BusTask::DspInit);
        }
        None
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
        let cs = self.core.csr;
        (cs & CSR_AIINT != 0 && cs & CSR_AIINTMSK != 0)
            || (cs & CSR_ARINT != 0 && cs & CSR_ARINTMSK != 0)
            || (cs & CSR_DSPINT != 0 && cs & CSR_DSPINTMSK != 0)
    }

    fn aidma_period(&self) -> Duration {
        let bytes = (self.dma_control_length & AIDMA_LEN_MASK) as u64 * 32;
        Duration::from_nanos(bytes * 1_000_000_000 / AIDMA_BYTES_PER_SEC)
    }

    /// Advance by the time taken to execute `instrs` PPC instructions
    pub fn tick(&mut self, instrs: u32, host: &DspHost) {
        self.core.run(host, instrs / PPC_INSTRS_PER_DSP_INSTR);

        if let Some(remaining) = self.init_code_delay {
            if remaining <= instrs {
                self.core.csr &= !CSR_INIT_CODE;
                self.init_code_delay = None;
            } else {
                self.init_code_delay = Some(remaining - instrs);
            }
        }

        if let Some(remaining) = self.arint_delay {
            if remaining <= instrs {
                self.core.csr |= CSR_ARINT;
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
                    self.core.csr |= CSR_AIINT;
                    self.aidma_deadline = Some(now + self.aidma_period());
                } else {
                    self.aidma_deadline = None;
                }
            }
        }
    }
}

impl Bus {
    fn dsp_host(mem: &crate::bus::SystemMemories, aram_emul: bool) -> DspHost<'_> {
        DspHost { mem, aram_emul }
    }

    pub fn step_dsp(&mut self, ppc_instrs: u32) {
        let aram_emul = self.aram_emul_enabled();
        let host = Self::dsp_host(&self.memories, aram_emul);
        self.hlwd.dsp.tick(ppc_instrs, &host);
    }

    pub fn handle_task_dsp_init(&mut self) {
        let aram_emul = self.aram_emul_enabled();
        let host = Self::dsp_host(&self.memories, aram_emul);
        self.hlwd.dsp.core.init_boot(&host);
    }
}

impl MmioDeviceMultiWidth for DigitalSignalProcessor {
    fn read8(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        bail!("DSP unsupported 8-bit read from offset {off:x}");
    }
    fn read16(&self, access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x00 => self.core.cpu_mbox.read_high(),
            0x02 => self.core.cpu_mbox.peek() as u16,
            0x04 => self.core.dsp_mbox.read_high(),
            // reading the low half consumes the mail
            0x06 if access.requester == Requester::Debugger => self.core.dsp_mbox.peek() as u16,
            0x06 => self.core.dsp_mbox.read_low(),
            0x08 => self.unk_08,
            0x0a => self.core.csr,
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
    fn read32(&self, access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let (BusPacket::Half(hi), BusPacket::Half(lo)) = (self.read16(access, off)?, self.read16(access, off + 2)?) else {
            bail!("DSP 32-bit read from offset {off:x} failed");
        };
        Ok(BusPacket::Word((hi as u32) << 16 | lo as u32))
    }

    fn write8(&mut self, _access: AccessContext, off: usize, val: u8) -> anyhow::Result<Option<BusTask>> {
        bail!("DSP unsupported 8-bit write {val:02x} to offset {off:x}");
    }
    fn write16(&mut self, _access: AccessContext, off: usize, val: u16) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x00 => self.core.cpu_mbox.write_high(val),
            0x02 => {
                self.core.cpu_mbox.write_low(val);
                debug!(target: "DSP", "CPU -> DSP mail {:08x}", self.core.cpu_mbox.peek());
            },
            // only the DSP can write its mailbox
            0x04 | 0x06 => {},
            0x08 => self.unk_08 = val,
            0x0a => return Ok(self.write_csr(val)),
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
    fn write32(&mut self, access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        let hi = self.write16(access, off, (val >> 16) as u16)?;
        let lo = self.write16(access, off + 2, val as u16)?;
        Ok(lo.or(hi))
    }
}
