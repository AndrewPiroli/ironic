use anyhow::bail;
use log::{debug, info, warn};

use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;
use crate::bus::{Bus, SystemMemories};
use crate::dev::{PI_FIFO_BASE, PI_FIFO_TAIL};
use crate::dev::hlwd::irq::IrqCallback;

/// Flipper IRQ lines for INTSR/INTMR
#[derive(Debug, Copy, Clone)]
#[repr(u32)]
pub enum FlipperIrq {
    PiError          = 0x0000_0001,
    ResetSwitch      = 0x0000_0002,
    Di               = 0x0000_0004,
    Si               = 0x0000_0008,
    Exi              = 0x0000_0010,
    Ai               = 0x0000_0020,
    Dsp              = 0x0000_0040,
    Mi               = 0x0000_0080,
    Vi               = 0x0000_0100,
    PeToken          = 0x0000_0200,
    PeFinish         = 0x0000_0400,
    CpFifo           = 0x0000_0800,
    Debugger         = 0x0000_1000,
    Hsp              = 0x0000_2000,
    HollywoodIrqs    = 0x0000_4000,

    // Not technically an IRQ
    ResetSwitchState = 0x0001_0000
}

#[derive(Debug, Default, Clone)]
#[repr(transparent)]
pub struct IrqBits(pub u32);
impl IrqBits {
    pub fn set(&mut self, irqnum: FlipperIrq) { 
        self.0 |= irqnum as u32; 
    }
    pub fn toggle(&mut self, irqnum: FlipperIrq) { 
        self.0 ^= irqnum as u32; 
    }
    pub fn unset(&mut self, irqnum: FlipperIrq) { 
        self.0 &= !(irqnum as u32); 
    }
    pub fn is_set(&self, irqnum: FlipperIrq) -> bool {
        (self.0 & irqnum as u32) != 0
    }

    pub fn pi_error(&self) -> bool          { (self.0 & 0x0000_0001) != 0 }
    pub fn reset_switch(&self) -> bool      { (self.0 & 0x0000_0002) != 0 }
    pub fn di(&self) -> bool                { (self.0 & 0x0000_0004) != 0 }
    pub fn si(&self) -> bool                { (self.0 & 0x0000_0008) != 0 }
    pub fn exi(&self) -> bool               { (self.0 & 0x0000_0010) != 0 }
    pub fn ai(&self) -> bool                { (self.0 & 0x0000_0020) != 0 }
    pub fn dsp(&self) -> bool               { (self.0 & 0x0000_0040) != 0 }
    pub fn mi(&self) -> bool                { (self.0 & 0x0000_0080) != 0 }
    pub fn vi(&self) -> bool                { (self.0 & 0x0000_0100) != 0 }
    pub fn pe_token(&self) -> bool          { (self.0 & 0x0000_0200) != 0 }
    pub fn pe_finish(&self) -> bool         { (self.0 & 0x0000_0400) != 0 }
    pub fn cp_fifo(&self) -> bool           { (self.0 & 0x0000_0800) != 0 }
    pub fn debugger(&self) -> bool          { (self.0 & 0x0000_1000) != 0 }
    pub fn hsp(&self) -> bool               { (self.0 & 0x0000_2000) != 0 }
    pub fn hollywood_irqs(&self) -> bool    { (self.0 & 0x0000_4000) != 0 }
}

/// PI_ESR causes.  Cause 2 (incorrect transfer type) can't be produced here since we don't emulate
/// the actual 60x bus down to the protocol level.
/// See https://github.com/doldecomp/dolsdk2004/blob/2328b4164b1a98422a2255d83ce9a5a7548990cc/src/os/OSInterrupt.c#L68
#[derive(Debug, Copy, Clone)]
#[repr(u32)]
pub enum PiErrorCause {
    MisalignedAddress = 1,
    UnsupportedSize   = 3,
    AddressOutOfRange = 4,
    WriteToRom        = 5,
    ReadFromPiFifo    = 6,
}

/// See https://github.com/Wii-Linux/NPLL/blob/50102006a18287ecf22abba48757e88eb4a57191/include/npll/soc.h#L142
const PI_CHIPID_FLIPPER_REVC: u32 = 0x2465_00b1;

/// Legacy Processor Interface
/// SYSRSTB requests a system reset through Hollywood IRQ 15
#[derive(Default, Debug, Clone)]
pub struct ProcessorInterface {
    /// Currently asserted device inputs, independent of INTMR.
    input_levels: u32,
    /// PI error: event latch cleared by writing 1 to INTSR bit 0.
    error_latch: u32,
    pub intsr: IrqBits,
    pub intmr: IrqBits,
    pub fifo_base_start: u32,
    pub fifo_base_end: u32,
    pub fifo_cur_write_ptr: u32,
    pub unk_18: u32,
    /// Cause of the last PI error
    pub esr: u32,
    /// Address of the last PI error
    pub ear: u32,
    pub reset: u32,
    pub unk_28: u32,
    pub unk_2c: u32,

    /// At least one unmasked IRQ is pending (INTSR & INTMR != 0).
    /// This is the steady-state level for the output line.
    pub irq_output: bool,

    /// To avoid needing to poll for it in the LLE
    pub pi_irq_callback: Option<IrqCallback>,
}

impl ProcessorInterface {
    pub fn set_level(&mut self, irq: FlipperIrq, asserted: bool) {
        if asserted {
            self.input_levels |= irq as u32;
            self.intsr.set(irq);
        } else {
            self.input_levels &= !(irq as u32);
            self.intsr.unset(irq);
        }
        self.update_irq_lines();
    }

    /// Raise the PI error event (latched until acked via INTSR bit 0).
    pub fn raise_error(&mut self, cause: PiErrorCause, addr: u32) {
        // Don't spam the log if nothing is acking these
        if self.error_latch == 0 {
            warn!(target: "PI", "PI error: {cause:?} at {addr:08x}");
        }
        self.esr = cause as u32;
        self.ear = addr;
        self.error_latch = FlipperIrq::PiError as u32;
        self.intsr.set(FlipperIrq::PiError);
        self.update_irq_lines();
    }

    /// Recalculate irq_output after a register write.
    fn update_irq_lines(&mut self) {
        // Ignore Reset Switch State
        let new_output = ((self.intsr.0 & !0x0001_0000) & self.intmr.0) != 0;
        if new_output != self.irq_output && 
            let Some(cb) = &self.pi_irq_callback
        {
            (cb.0)(new_output);
        }
        self.irq_output = new_output;
    }
}

impl MmioDevice for ProcessorInterface {
    type Width = u32;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x00 => self.intsr.0 | FlipperIrq::ResetSwitchState as u32,
            0x04 => self.intmr.0,
            0x0c => self.fifo_base_start,
            0x10 => self.fifo_base_end,
            0x14 => self.fifo_cur_write_ptr,
            0x18 => self.unk_18,
            0x1c => self.esr,
            0x20 => self.ear,
            0x24 => self.reset & !1,
            0x28 => self.unk_28,
            0x2c => PI_CHIPID_FLIPPER_REVC,
            _ => { bail!("PI read from undefined offset {off:x}"); },
        };
        Ok(BusPacket::Word(val))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x00 => {
                debug!(target: "PI", "status bits {:08x} cleared", val);
                // Every INTSR bit is a live level (W1C is a no-op), except bit 0 (PI Error), which
                // is an event latch.
                self.error_latch &= !(val & FlipperIrq::PiError as u32);
                self.intsr.0 = (self.intsr.0 & !val) | self.input_levels | self.error_latch
                    | FlipperIrq::ResetSwitchState as u32;
            },
            0x04 => {
                info!(target: "PI", "INTMR={val:08x}");
                self.intmr.0 = val;
            },
            0x0c => self.fifo_base_start = val,
            0x10 => self.fifo_base_end = val,
            0x14 => self.fifo_cur_write_ptr = val,
            0x18 => self.unk_18 = val,
            // PI_ESR and PI_EAR are read-only
            0x1c | 0x20 => {},
            0x24 => {
                // SYSRSTB always reads zero; every write with it clear requests reset
                self.reset = val & !1;
                if val & 1 == 0 {
                    return Ok(Some(BusTask::SysReset));
                }
            },
            0x28 => self.unk_28 = val,
            0x2c => self.unk_2c = val,
            _ => { bail!("PI write {val:08x} to undefined offset {off:x}"); },
        }
        self.update_irq_lines();
        Ok(None)
    }
}

impl SystemMemories {
    /// Whether PI would flag an error for this access.  Only applies to accesses made by Broadway,
    /// not Starlet or DMA.
    pub fn pi_error_cause(&self, addr: u32, len: u32, is_write: bool) -> Option<PiErrorCause> {
        // Boot ROM as seen by Broadway
        if addr >= 0xfff0_0000 {
            return is_write.then_some(PiErrorCause::WriteToRom);
        }

        match self.decode_mem_addr(addr).map(|handle| handle.dev) {
            // Only uncached accesses are smaller than a cacheline, and RAM only takes aligned words
            // that way.
            Some(Device::Mem(MemDevice::Mem1 | MemDevice::Mem2)) if len <= 4 => {
                if !addr.is_multiple_of(len) {
                    Some(PiErrorCause::MisalignedAddress)
                } else {
                    (len < 4).then_some(PiErrorCause::UnsupportedSize)
                }
            }
            Some(_) => None,
            // The FIFO is write-only
            None if (PI_FIFO_BASE..=PI_FIFO_TAIL).contains(&addr) => {
                (!is_write).then_some(PiErrorCause::ReadFromPiFifo)
            }
            // Unimplemented MMIO registers aren't necessarily out of range
            // TODO: something BC/MIOS sets makes AHB accesses illegal to PI as well
            None if (0x0c00_0000..=0x0dff_ffff).contains(&addr) => None,
            // EFB
            None if (0x0800_0000..=0x08ff_ffff).contains(&addr) => None,
            None => Some(PiErrorCause::AddressOutOfRange),
        }
    }
}

impl Bus {
    /// Report a Broadway access to PI, raising an error if it's a bad one.
    pub fn check_ppc_access(&mut self, addr: u32, len: u32, is_write: bool) {
        if let Some(cause) = self.memories.pi_error_cause(addr, len, is_write) {
            self.hlwd.pi.raise_error(cause, addr);
        }
    }
}
