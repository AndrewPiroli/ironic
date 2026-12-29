use super::{SDHCTask, SdhcSlot};
use crate::bus::prim::AccessContext;
use crate::bus::io::IoRequest;


/// Some type of indirect access (from memory interface to the DDR interface).
#[derive(Debug)]
pub enum IndirAccess { Read, Write }

/// Representing some device and piece of work to-be-completed by the bus.
#[derive(Debug)]
pub enum BusTask {
    /// A NAND interface command.
    Nand(u32),
    /// An AES interface command.
    Aes(u32),
    /// A SHA interface command.
    Sha(u32),

    /// Change the state of the boot ROM mapping
    SetRomDisabled(bool),
    /// Change the state of the SRAM mappings
    SetMirrorEnabled(bool),

    /// A read/write access request on the DDR interface.
    Mi { kind: IndirAccess, data: u16 },

    // SD Host Controller
    SDHC(SdhcSlot, SDHCTask),

    /// A DSP ARAM DMA; only moves data when ARAM emulation is enabled.
    AramDma { to_main: bool, aram: u32, main: u32, len: u32 },

    /// The DSP's init bit was cleared, load and start the stub in memory
    DspInit,

    /// A completed 32-byte burst from the PI FIFO.
    PiFifo([u8; 32]),

    /// Hand a request to the host I/O worker.
    IoSubmit(Box<IoRequest>),

    /// DI command finished
    Di { error: bool, dma: Option<Vec<u8>> },
    /// DI's DISR was written to (status W1C and/or mask bits) - recompute
    /// whether its PI line should still be asserted.
    DiIrqSync,

    /// SI COMCSR written to, recompute PI line
    SiIrqSync,

    /// EXI DMA transfer
    ExiDma { channel: usize },

    /// VI DIx register was written to, recompute PI line
    ViIrqSync,

    /// PE interrupt status register was written to, recompute PI line
    PeIrqSync,

    /// PI_RESET[SYSRSTB] was written low, raise Hollywood IRQ 15
    /// TODO: this seems to trigger in other situations as well, yet this is undoubtedly its
    /// purpose, since MIOS uses it as such, and IOS ignores it
    SysReset,

    /// HW_RESET_AHB changed
    AhbReset(u32, u32),

    /// OHCI registers were written to, recompute its IRQ line
    OhciIrqSync(usize),
}

/// An entry kept by the [Bus], representing some task to-be-completed.
pub struct Task {
    pub kind: BusTask,
    pub target_cycle: usize,
    pub access: AccessContext,
}

