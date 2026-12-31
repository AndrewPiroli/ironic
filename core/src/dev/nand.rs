pub mod util;
use anyhow::bail;
use log::{info, debug, warn};
use std::path::Path;

use crate::dev::nand::util::*;

use std::sync::Arc;
use parking_lot::Mutex;
use crate::mem::*;
use crate::bus::io::*;
use crate::bus::*;
use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;
use crate::dev::hlwd::irq::*;

/// The length of each page in the NAND flash, in bytes.
const NAND_PAGE_LEN: usize = 0x0000_0840;

/// The length of each block in the NAND flash, in bytes.
const NAND_BLOCK_LEN: usize = NAND_PAGE_LEN * 64;

/// The number of pages in the NAND flash.
const NUM_NAND_PAGES: usize = 0x0004_0000;

/// The total length of the NAND flash, in bytes.
const NAND_SIZE: usize = NAND_PAGE_LEN * NUM_NAND_PAGES;

/// NAND device ID.
const NAND_ID: [u8; 4] = [ 0xad, 0xdc, 0x80, 0x95 ]; // HY27UF084G2M


/// NAND command opcodes.
#[derive(Debug)]
pub enum NandOpcd {
    /// Page read setup
    PrefixRead,
    /// Page read command
    Read,

    /// Read status register
    ReadStatus,
    /// Read ID command (manufacturer code, device code, etc).
    ReadId,

    /// Block erase setup
    PrefixErase,
    /// Block erase
    Erase,

    SerialInput,
    RandInput,
    Program,

    /// Reset command
    Reset,
}

/// Represents a NAND command.
#[derive(Debug)]
pub struct NandCmd {
    /// Set when an IRQ should be asserted on command completion.
    pub irq: bool,
    pub err: bool,
    pub addr: u32,
    /// The type of command.
    pub opcd: NandOpcd,
    pub wait: bool,
    /// Write flag.
    pub wr: bool,
    /// Read flag.
    pub rd: bool,
    pub ecc: bool,
    /// Length of the associated read or write.
    pub len: u32,
}
impl NandCmd {
    pub fn new(x: u32) -> anyhow::Result<Self> {
        use NandOpcd::*;
        let irq  = (x & 0x4000_0000) != 0;
        let err  = (x & 0x2000_0000) != 0;
        let addr = (x & 0x1f00_0000) >> 24;
        let opcd = match (x & 0x00ff_0000) >> 16 {
            0x00 => PrefixRead, 
            0x10 => Program,
            0x30 => Read, 
            0x60 => PrefixErase,
            0x70 => ReadStatus,
            0x80 => SerialInput,
            0x85 => RandInput,
            0x90 => ReadId, 
            0xd0 => Erase, 
            0xff => Reset,
            _ => { bail!("unhandled NAND opcd {:02x}", (x & 0x00ff_0000) >> 16); },
        };
        let wait = (x & 0x0000_8000) != 0;
        let wr   = (x & 0x0000_4000) != 0;
        let rd   = (x & 0x0000_2000) != 0;
        let ecc  = (x & 0x0000_1000) != 0;
        let len  =  x & 0x0000_0fff;
        Ok(NandCmd { irq, err, addr, opcd, wait, wr, rd, ecc, len })
    }
}

#[derive(Clone, Copy)]
pub enum NandState {
    Wait, Cmd, Addr
}

/// Set of registers exposed by the NAND interface.
#[derive(Clone, Copy)]
pub struct NandRegisters {
    pub ctrl: u32,
    pub cfg: u32,
    pub addr1: u32, 
    pub addr2: u32,
    pub databuf: u32,
    pub eccbuf: u32,
    pub unk: u32,

    /// Naive cycle counter for managing state.
    pub _cycle: usize,
    /// Internal address bits
    pub current_page: u32,
    pub current_poff: u32,
}

/// Representing the state of the NAND interface.
pub struct NandInterface {
    /// Actual backing data for the NAND flash.
    pub data: Backing,
    /// Set of registers associated with this interface.
    pub reg: NandRegisters,
    pub(crate) ahb_reset_asserted: bool,
    io_gen: u32,
}
impl NandInterface {
    /// Create a new instance of the NAND interface.
    pub fn new(filename: &Path) -> anyhow::Result<Self> {
        let reg = NandRegisters {
            ctrl: 0,
            cfg: 0,
            addr1: 0,
            addr2: 0,
            databuf: 0,
            eccbuf: 0,
            unk: 0,
            _cycle: 0,
            current_page: 0,
            current_poff: 0,
        };
        let data = BigEndianMemory::from_file(filename, WriteOption::Overlay)?;
        if data.len() < NAND_SIZE {
            log::error!(target: "Other", "nand.bin incorrect size: < {NAND_SIZE}");
        }        
        Ok(NandInterface {
            data: Arc::new(Mutex::new(data)),
            reg,
            ahb_reset_asserted: false,
            io_gen: 0,
        })
    }
    /// Reset the controller registers. The flash contents are untouched.
    pub fn reset(&mut self) {
        self.io_gen = self.io_gen.wrapping_add(1);
        self.reg = NandRegisters {
            ctrl: 0, cfg: 0, addr1: 0, addr2: 0, databuf: 0, eccbuf: 0, unk: 0,
            _cycle: 0, current_page: 0, current_poff: 0,
        };
    }
    pub fn send_addr(&mut self, x: u32) -> anyhow::Result<()> {
        let cmd = NandCmd::new(x)?;
        let addr2 = self.reg.addr2;
        let addr1 = self.reg.addr1;

        // The top three bits send a particular page (addr2 & 0x00ff_ffff)
        if cmd.addr & 0b00100 != 0 { 
            self.reg.current_page = (addr2 & 0x0000_00ff) | 
                (self.reg.current_page & !0x0000_00ff);
        }
        if cmd.addr & 0b01000 != 0 { 
            self.reg.current_page = (addr2 & 0x0000_ff00) | 
                (self.reg.current_page & !0x0000_ff00);
        }
        if cmd.addr & 0b10000 != 0 { 
            self.reg.current_page = (addr2 & 0x00ff_0000) | 
                (self.reg.current_page & !0x00ff_0000);
        }

        // The bottom two bits send an offset into the page
        if cmd.addr & 0b00001 != 0 { 
            self.reg.current_poff = (addr1 & 0x0000_00ff) |
                (self.reg.current_poff & !0x0000_00ff);
        }
        if cmd.addr & 0b00010 != 0 { 
            self.reg.current_poff = (addr1 & 0x0000_ff00) |
                (self.reg.current_poff & !0x0000_ff00);
        }
        Ok(())
    }
}

impl MmioDevice for NandInterface {
    type Width = u32;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        if self.ahb_reset_asserted {
            warn!(target: "NAND", "Attempted to read NAND interface while under AHB reset");
            return Ok(BusPacket::Word(0));
        }
        let val = match off { 
            //0x00 => self.reg.ctrl,
            // The busy bit stays set until the I/O worker finishes the command
            0x00 => 0x0000_0001 | (self.reg.ctrl & 0x8000_0000),
            0x04 => self.reg.cfg,
            0x08 => self.reg.addr1,
            0x0c => self.reg.addr2,
            0x10 => self.reg.databuf,
            0x14 => self.reg.eccbuf,
            0x18 => {
                info!(target: "Other", "NND unimpl read from 0x18");
                self.reg.unk
            },
            _ => { bail!("Unhandled NND read at {off:x} "); },
        };
        Ok(BusPacket::Word(val))
    }

    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        if self.ahb_reset_asserted {
            warn!(target: "NAND", "Attempted to write NAND interface while under AHB reset");
            return Ok(None);
        }
        match off {
            0x00 => {
                // When this bit is set, emit command to NAND flash
                if val & 0x8000_0000 != 0 {
                    self.reg.ctrl = val;
                    self.send_addr(val)?;
                    return Ok(Some(BusTask::Nand(val)));
                } 
            },
            0x04 => self.reg.cfg = val,
            0x08 => self.reg.addr1 = val,
            0x0c => self.reg.addr2 = val,
            0x10 => self.reg.databuf = val,
            0x14 => self.reg.eccbuf = val,
            0x18 => {
                info!(target: "Other", "NND unimpl write to 0x18");
                self.reg.unk = val;
            }
            _ => { bail!("Unhandled write32 on {off:08x}"); },
        }
        Ok(None)
    }
}


impl Bus {
    fn read_nand_regs(&mut self) -> NandRegisters {
        self.nand.reg
    }

    /// Erase a block. The flash is updated by the I/O worker (posted).
    fn nand_erase_page(&mut self, cmd: &NandCmd, reg: &NandRegisters) -> anyhow::Result<()> {
        assert!(!cmd.ecc);
        assert!(!cmd.rd);
        let off = reg.addr2 as usize * NAND_PAGE_LEN;
        self.io.submit(IoRequest {
            backing: self.nand.data.clone(),
            off,
            op: IoOp::Fill { len: NAND_BLOCK_LEN, val: 0xff },
            kind: IoKind::Posted,
        });
        Ok(())
    }

    /// Start a NAND page read. The flash is read by the I/O worker; the DMA
    /// into memory and the command's completion happen in [Self::handle_io_nand_read].
    fn nand_read_page(&mut self, cmd: &NandCmd, reg: &NandRegisters) -> anyhow::Result<()> {
        let mut len = cmd.len as usize;
        // Ok, I have no idea why official software is trying to read with size != 0x800 or 0x840
        // but it happens. I feel reasonably confident about reads sized 0x40, since they probably
        // want the ECC. Anything else I have no idea, and I just bail. This should probably be
        // addressed at some point.
        if len != 0x800 && len != 0x840 {
            if len != 0x40 {
                bail!("Refusing to process a really weird read size {len:#06x} from the NAND interface");
            }
            len = 0x840;
        }
        let off = reg.addr2 as usize * NAND_PAGE_LEN;
        self.io.submit(IoRequest {
            backing: self.nand.data.clone(),
            off,
            op: IoOp::Read { len },
            kind: IoKind::NandRead {
                databuf: reg.databuf, eccbuf: reg.eccbuf, len, irq: cmd.irq,
                io_gen: self.nand.io_gen,
            },
        });
        Ok(())
    }

    /// The NAND page read finished on the I/O worker: do the DMA and complete the command.
    pub(crate) fn handle_io_nand_read(&mut self, databuf: u32, eccbuf: u32, len: usize, irq: bool, io_gen: u32, result: Result<Vec<u8>, String>) -> anyhow::Result<()> {
        if io_gen != self.nand.io_gen {
            return Ok(());
        }
        let mut local_buf = match result {
            Ok(b) => b,
            Err(e) => bail!("NAND read failed on host: {e}"),
        };
        debug_assert_eq!(local_buf.len(), len);

        // Do the DMA writes to memory
        self.dma_write(Requester::Soc, databuf, &local_buf[..0x800])?;
        self.dma_write(Requester::Soc, eccbuf, &local_buf[0x800..])?;

        // Compute and write the ECC bytes for the data
        for i in 0..4 {
            let addr = (eccbuf ^ 0x40) + (i as u32 * 4);
            let new_ecc = calc_ecc(&mut local_buf[(i * 0x200)..]);
            self.dma_write(Requester::Soc, addr, &new_ecc.to_be_bytes())?;
        }
        self.finish_nand_cmd(irq);
        Ok(())
    }

    /// Write a NAND page (its okay that this is a mess, for now..)
    /// The guest's data is snapshotted here, the flash itself is updated by the I/O worker (posted).
    fn nand_write_page(&mut self, cmd: &NandCmd, reg: &NandRegisters) -> anyhow::Result<()> {
        // Read from memory
        let mut local_buf = vec![0; cmd.len as usize];
        self.dma_read(Requester::Soc, reg.databuf, &mut local_buf)?;

        let off = (reg.current_page as usize * NAND_PAGE_LEN) +
            reg.current_poff as usize;

        if cmd.ecc {
            assert!(cmd.len == 0x800);
            for i in 0..4 {
                let addr = (reg.eccbuf ^ 0x40) + (i as u32 * 4);
                let new_ecc = calc_ecc(&mut local_buf[(i * 0x200)..]);
                self.dma_write(Requester::Soc, addr, &new_ecc.to_be_bytes())?;
            }
        }
        self.io.post_write(self.nand.data.clone(), off, local_buf);
        Ok(())
    }

    /// Mark the current command completed, and raise the interrupt if the command asked for one.
    fn finish_nand_cmd(&mut self, irq: bool) {
        // Only on request: software that polls the IRQ (e.g. MINI) would otherwise see the one from
        // a prefix command and consume a still-in-flight read.
        if irq {
            self.hlwd.irq.assert(HollywoodIrq::Nand, &mut self.hlwd.pi);
        }
        // Mark this command as completed
        self.nand.reg.ctrl &= 0x7fff_ffff;
    }

    /// Handle a NAND command
    pub fn handle_task_nand(&mut self, val: u32) -> anyhow::Result<()> {
        use NandOpcd::*;
        let cmd = NandCmd::new(val)?;
        let reg = self.read_nand_regs();
        let mut next_cycle = 0;
        // Commands that need host reads complete later, from the I/O worker.
        let mut deferred = false;

        debug!(target: "NAND", "NND cmd={:?} addr={:05b} addr1={:08x} addr2={:08x} databuf={:08x} eccbuf={:08x} len={:08x}",
            cmd.opcd, cmd.addr, reg.addr1, reg.addr2, reg.databuf, reg.eccbuf, cmd.len);

        // Execute a NAND command.
        // This is kind of messed up because it's nicer to think about some
        // [NandInterface] having state that changes in the MMIO handler,
        // and then *maybe* tells the bus that it needs to do something
        match reg._cycle {
            0 => {
                match cmd.opcd {
                    SerialInput => {
                        next_cycle = reg._cycle + 1;
                        self.nand_write_page(&cmd, &reg)?;
                    },
                    PrefixRead  => next_cycle = reg._cycle + 1,
                    PrefixErase => next_cycle = reg._cycle + 1,
                    ReadId      => self.dma_write(Requester::Soc, reg.databuf, &NAND_ID)?,
                    ReadStatus  => {
                        let status_register: [u8;1] = [0xe0];
                        self.dma_write(Requester::Soc, reg.databuf, &status_register)?;
                    },
                    Reset       => {},
                    _ => { bail!("NAND unknown cycle 0 opcd {:?}", cmd.opcd); },
                }
            },
            1 => match cmd.opcd {
                RandInput => {
                    next_cycle = reg._cycle + 1;
                    self.nand_write_page(&cmd, &reg)?;
                },
                Read    => { self.nand_read_page(&cmd, &reg)?; deferred = true; },
                Erase   => self.nand_erase_page(&cmd, &reg)?,
                _ => { bail!("NAND unknown cycle 1 opcd {:?}", cmd.opcd); },
            },
            2 => match cmd.opcd {
                // NOTE: For now, we can probably just do the page programming
                // when the Serial/Random input commands arrive, and just not
                // do anything when we see the actual program command
                Program => {
                },
                _ => { bail!("NAND unknown cycle 2 opcd {:?}", cmd.opcd); },
            },
            _ => { bail!("NAND desync cycle {}", reg._cycle); },
        }

        // Increment cycle counter for NAND state machine
        self.nand.reg._cycle = next_cycle;
        if !deferred {
            self.finish_nand_cmd(cmd.irq);
        }
        Ok(())
    }
}
