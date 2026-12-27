// State of the DSP processor core: registers, memories, and the memory-mapped I/O registers as seen
// from the DSP's side.
//
// Based on Dolphin Emulator's DSP code:
// Copyright 2008 Dolphin Emulator Project
// Copyright 2004 Duddie & Tratax


use std::sync::atomic::{AtomicU32, Ordering};

use log::{debug, error, info, warn};

use super::accel::Accelerator;
use super::{CSR_DSPINT, CSR_HALT, CSR_PIINT};
use crate::bus::SystemMemories;

pub const IRAM_WORDS: usize = 0x1000;
pub const IROM_WORDS: usize = 0x1000;
pub const DRAM_WORDS: usize = 0x1000;
pub const COEF_WORDS: usize = 0x800;

const RESET_VECTOR: u16 = 0x8000;
const OP_HALT: u16 = 0x0021;

// Status register bits
pub const SR_CARRY: u16          = 0x0001;
pub const SR_OVERFLOW: u16       = 0x0002;
pub const SR_ARITH_ZERO: u16     = 0x0004;
pub const SR_SIGN: u16           = 0x0008;
pub const SR_OVER_S32: u16       = 0x0010;
pub const SR_TOP2BITS: u16       = 0x0020;
pub const SR_LOGIC_ZERO: u16     = 0x0040;
pub const SR_OVERFLOW_STICKY: u16 = 0x0080;
pub const SR_INT_ENABLE: u16     = 0x0200;
pub const SR_EXT_INT_ENABLE: u16 = 0x0800;
pub const SR_MUL_MODIFY: u16     = 0x2000;
pub const SR_40_MODE: u16        = 0x4000;
pub const SR_MUL_UNSIGNED: u16   = 0x8000;
pub const SR_CMP_MASK: u16       = 0x003f;

// Exception numbers
pub const EXP_ACCEL_RAW_READ: u8 = 3;
pub const EXP_ACCEL_RAW_WRITE: u8 = 4;
pub const EXP_ACCEL_SAMPLE_READ: u8 = 5;
pub const EXP_EXTERNAL: u8 = 7;

/// Stack indices
pub const ST_CALL: usize = 0;
pub const ST_DATA: usize = 1;
pub const ST_LOOP_ADDR: usize = 2;
pub const ST_LOOP_COUNT: usize = 3;

const STACK_DEPTH: usize = 0x20;

/// A second poll of the same unready mailbox within this many instructions means the ucode is just
/// spinning, waiting for the CPU
const IDLE_POLL_WINDOW: u64 = 16;

/// Host memory accessible to the DSP while it runs
pub struct DspHost<'a> {
    pub mem: &'a SystemMemories,
    /// Whether ARAM is being emulated (GC mode), rather than the accelerator addressing MEM1/MEM2
    pub aram_emul: bool,
}

impl DspHost<'_> {
    fn accel_addr(&self, addr: u32) -> u32 {
        if self.aram_emul {
            crate::dev::MEM2_BASE + (addr & 0x00ff_ffff)
        } else if addr & 0x1000_0000 != 0 {
            crate::dev::MEM2_BASE + (addr & 0x03ff_ffff)
        } else {
            addr & crate::dev::MEM1_MASK
        }
    }

    pub fn accel_read(&self, addr: u32) -> u8 {
        let mut buf = [0u8];
        self.read(self.accel_addr(addr), &mut buf);
        buf[0]
    }

    pub fn accel_write(&self, addr: u32, val: u8) {
        self.write(self.accel_addr(addr), &[val]);
    }

    pub fn read(&self, addr: u32, buf: &mut [u8]) {
        match self.mem.dma_read(addr, buf) {
            Some(Ok(())) => {},
            res => error!(target: "DSP", "Failed to read {:x} bytes from {addr:08x}: {res:?}", buf.len()),
        }
    }

    pub fn write(&self, addr: u32, buf: &[u8]) {
        match self.mem.dma_write(addr, buf) {
            Some(Ok(())) => {},
            res => error!(target: "DSP", "Failed to write {:x} bytes to {addr:08x}: {res:?}", buf.len()),
        }
    }
}

/// One of the two mailboxes between the CPU and the DSP.  Reading the low half consumes the mail,
/// which the CPU side does through a shared reference, hence the atomic.
#[derive(Debug, Default)]
pub struct Mailbox(AtomicU32);

impl Mailbox {
    pub fn peek(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }
    pub fn read_high(&self) -> u16 {
        (self.peek() >> 16) as u16
    }
    pub fn read_low(&self) -> u16 {
        self.0.fetch_and(!0x8000_0000, Ordering::AcqRel) as u16
    }
    pub fn write_high(&self, val: u16) {
        let old = self.peek();
        self.0.store(((old & 0xffff) | (val as u32) << 16) & !0x8000_0000, Ordering::Release);
    }
    pub fn write_low(&self, val: u16) {
        let old = self.peek();
        self.0.store((old & !0xffff) | val as u32 | 0x8000_0000, Ordering::Release);
    }
    pub fn clear(&self) {
        self.0.store(0, Ordering::Release);
    }
}

#[derive(Debug, Default)]
struct DspDma {
    main_h: u16,
    main_l: u16,
    dsp_addr: u16,
    control: u16,
}

#[derive(Debug)]
pub struct DspCore {
    pub pc: u16,
    pub ar: [u16; 4],
    pub ix: [u16; 4],
    pub wr: [u16; 4],
    pub st: [u16; 4],
    /// Accumulators, kept sign extended from 40 bits
    pub ac: [i64; 2],
    pub axl: [u16; 2],
    pub axh: [u16; 2],
    pub cr: u16,
    pub sr: u16,
    pub prod_l: u16,
    pub prod_m: u16,
    pub prod_h: u16,
    pub prod_m2: u16,

    stacks: [[u16; STACK_DEPTH]; 4],
    stack_ptrs: [usize; 4],

    iram: Box<[u16]>,
    irom: Box<[u16]>,
    dram: Box<[u16]>,
    coef: Box<[u16]>,

    /// CPU -> DSP
    pub cpu_mbox: Mailbox,
    /// DSP -> CPU
    pub dsp_mbox: Mailbox,

    /// The DSP control/status register, shared with the CPU
    pub csr: u16,
    pub exceptions: u8,

    accel: Accelerator,
    dma: DspDma,
    /// Catch-all for registers with no particular behaviour
    ifx: [u16; 0x100],

    /// Instructions executed
    pub steps: u64,
    /// Set when the ucode is spinning on a mailbox, so there is no point in running it further
    /// until the CPU has had a chance to run
    pub idle: bool,
    last_poll: (u16, u64),
}

fn to_words(bytes: &[u8], words: usize) -> Box<[u16]> {
    let mut res = vec![0; words].into_boxed_slice();
    for (word, b) in res.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *word = u16::from_be_bytes(*b);
    }
    res
}

impl Default for DspCore {
    fn default() -> Self {
        Self::new()
    }
}

impl DspCore {
    pub fn new() -> Self {
        DspCore {
            pc: RESET_VECTOR,
            ar: [0; 4],
            ix: [0; 4],
            wr: [0xffff; 4],
            st: [0; 4],
            ac: [0; 2],
            axl: [0; 2],
            axh: [0; 2],
            cr: 0,
            sr: SR_INT_ENABLE | SR_EXT_INT_ENABLE,
            prod_l: 0,
            prod_m: 0,
            prod_h: 0,
            prod_m2: 0,
            stacks: [[0; STACK_DEPTH]; 4],
            stack_ptrs: [0; 4],
            iram: vec![OP_HALT; IRAM_WORDS].into_boxed_slice(),
            irom: vec![OP_HALT; IROM_WORDS].into_boxed_slice(),
            dram: vec![0; DRAM_WORDS].into_boxed_slice(),
            coef: vec![0; COEF_WORDS].into_boxed_slice(),
            cpu_mbox: Mailbox::default(),
            dsp_mbox: Mailbox::default(),
            csr: super::CSR_INIT | CSR_HALT,
            exceptions: 0,
            accel: Accelerator::default(),
            dma: DspDma::default(),
            ifx: [0; 0x100],
            steps: 0,
            idle: false,
            last_poll: (0, 0),
        }
    }

    /// Load the (big endian) instruction and coefficient ROMs
    pub fn load_roms(&mut self, irom: Option<&[u8]>, drom: Option<&[u8]>) {
        if let Some(irom) = irom {
            self.irom = to_words(irom, IROM_WORDS);
        }
        if let Some(drom) = drom {
            self.coef = to_words(drom, COEF_WORDS);
        }
    }

    /// Back to power-on state, keeping the ROMs
    pub fn power_on_reset(&mut self) {
        let irom = std::mem::take(&mut self.irom);
        let coef = std::mem::take(&mut self.coef);
        *self = Self::new();
        self.irom = irom;
        self.coef = coef;
    }

    /// The reset bit in the control register, which leaves memory and most registers alone
    pub fn reset(&mut self) {
        self.pc = RESET_VECTOR;
        self.wr = [0xffff; 4];
        self.exceptions = 0;
    }

    /// Boot the stub found at the start of ARAM/16MB, as done when the CSR init bit is cleared
    pub fn init_boot(&mut self, host: &DspHost) {
        self.pc = 0;
        self.dma_imem(host, 0x0100_0000, 0, 0x1000);
    }

    pub fn imem(&self, addr: u16) -> u16 {
        match addr >> 12 {
            0x0 => self.iram[addr as usize & (IRAM_WORDS - 1)],
            0x8 => self.irom[addr as usize & (IROM_WORDS - 1)],
            _ => {
                error!(target: "DSP", "Instruction read from unmapped address {addr:04x}");
                0
            },
        }
    }

    pub fn fetch(&mut self) -> u16 {
        let val = self.imem(self.pc);
        self.pc = self.pc.wrapping_add(1);
        val
    }

    pub fn dmem_read(&mut self, host: &DspHost, addr: u16) -> u16 {
        match addr >> 12 {
            0x0 => self.dram[addr as usize & (DRAM_WORDS - 1)],
            0x1 => self.coef[addr as usize & (COEF_WORDS - 1)],
            0xf => self.ifx_read(host, addr),
            _ => {
                error!(target: "DSP", "Data read from unmapped address {addr:04x}, pc={:04x}", self.pc);
                0
            },
        }
    }

    pub fn dmem_write(&mut self, host: &DspHost, addr: u16, val: u16) {
        match addr >> 12 {
            0x0 => self.dram[addr as usize & (DRAM_WORDS - 1)] = val,
            0xf => self.ifx_write(host, addr, val),
            _ => error!(target: "DSP", "Data write {val:04x} to unmapped address {addr:04x}, pc={:04x}", self.pc),
        }
    }

    pub fn push(&mut self, stack: usize, val: u16) {
        self.stack_ptrs[stack] = (self.stack_ptrs[stack] + 1) % STACK_DEPTH;
        self.stacks[stack][self.stack_ptrs[stack]] = self.st[stack];
        self.st[stack] = val;
    }

    pub fn pop(&mut self, stack: usize) -> u16 {
        let val = self.st[stack];
        self.st[stack] = self.stacks[stack][self.stack_ptrs[stack]];
        self.stack_ptrs[stack] = (self.stack_ptrs[stack] + STACK_DEPTH - 1) % STACK_DEPTH;
        val
    }

    /// Note a mailbox poll that didn't find what it was looking for
    fn poll_failed(&mut self) {
        let (pc, steps) = self.last_poll;
        if pc == self.pc && self.steps - steps < IDLE_POLL_WINDOW {
            self.idle = true;
        }
        self.last_poll = (self.pc, self.steps);
    }

    fn ifx_read(&mut self, host: &DspHost, addr: u16) -> u16 {
        match addr & 0xff {
            // DMA control: transfers complete instantly, so never busy
            0xc9 => self.dma.control,
            0xd1..=0xdf => {
                let coefs: [i16; 16] = std::array::from_fn(|i| self.ifx[0xa0 + i] as i16);
                self.accel.read(host, addr as u8, &coefs, &mut self.exceptions)
            },
            0xfc => {
                let val = self.dsp_mbox.read_high();
                if val & 0x8000 != 0 {
                    self.poll_failed();
                }
                val
            },
            0xfd => self.dsp_mbox.read_low(),
            0xfe => {
                let val = self.cpu_mbox.read_high();
                if val & 0x8000 == 0 {
                    self.poll_failed();
                }
                val
            },
            0xff => self.cpu_mbox.read_low(),
            reg => {
                if reg < 0xa0 {
                    warn!(target: "DSP", "Read from unknown register {addr:04x}, pc={:04x}", self.pc);
                }
                self.ifx[reg as usize]
            },
        }
    }

    fn ifx_write(&mut self, host: &DspHost, addr: u16, val: u16) {
        match addr & 0xff {
            0xc9 => self.dma.control = val,
            0xcb => self.do_dma(host, val),
            0xcd => self.dma.dsp_addr = val,
            0xce => self.dma.main_h = val,
            0xcf => self.dma.main_l = val,
            0xd1..=0xdf => self.accel.write(host, addr as u8, val, &mut self.exceptions),
            0xfb => {
                if val & 1 != 0 {
                    debug!(target: "DSP", "DSP raised an interrupt");
                    self.csr |= CSR_DSPINT;
                    // give the CPU a chance to service it
                    self.idle = true;
                }
            },
            0xfc => self.dsp_mbox.write_high(val),
            0xfd => {
                self.dsp_mbox.write_low(val);
                debug!(target: "DSP", "DSP -> CPU mail {:08x}", self.dsp_mbox.peek());
            },
            0xfe => self.cpu_mbox.write_high(val),
            0xff => self.cpu_mbox.write_low(val),
            reg => {
                if reg < 0xa0 {
                    warn!(target: "DSP", "Write of {val:04x} to unknown register {addr:04x}, pc={:04x}", self.pc);
                }
                self.ifx[reg as usize] = val;
            },
        }
    }

    fn dma_imem(&mut self, host: &DspHost, addr: u32, dsp_addr: u16, len: u16) {
        let mut buf = vec![0; len as usize & !1];
        host.read(addr, &mut buf);
        info!(target: "DSP", "Loading ucode from {addr:08x} to IRAM {dsp_addr:04x}, {len:x} bytes, crc32 {:08x}", crc32fast::hash(&buf));
        for (i, b) in buf.as_chunks::<2>().0.iter().enumerate() {
            self.iram[(dsp_addr as usize + i) & (IRAM_WORDS - 1)] = u16::from_be_bytes(*b);
        }
    }

    fn do_dma(&mut self, host: &DspHost, len: u16) {
        // DMA request mask
        if self.ifx[0xef] != 0 {
            warn!(target: "DSP", "Masked DMA skipped");
            return;
        }
        let addr = ((self.dma.main_h as u32) << 16 | self.dma.main_l as u32) & 0x1fff_ffff;
        let dsp_addr = self.dma.dsp_addr;
        if len > 0x4000 {
            error!(target: "DSP", "DMA of {len:x} bytes is too large, pc={:04x}", self.pc);
            return;
        }
        debug!(target: "DSP", "DMA: control={:x} main={addr:08x} dsp={dsp_addr:04x} len={len:x}", self.dma.control);

        let words = len as usize / 2;
        match self.dma.control & 0x3 {
            // DRAM -> main memory
            0x1 => {
                let buf: Vec<u8> = (0..words)
                    .flat_map(|i| self.dram[(dsp_addr as usize + i) & (DRAM_WORDS - 1)].to_be_bytes())
                    .collect();
                host.write(addr, &buf);
            },
            // main memory -> DRAM
            0x0 => {
                let mut buf = vec![0; words * 2];
                host.read(addr, &mut buf);
                for (i, b) in buf.as_chunks::<2>().0.iter().enumerate() {
                    self.dram[(dsp_addr as usize + i) & (DRAM_WORDS - 1)] = u16::from_be_bytes(*b);
                }
            },
            // main memory -> IRAM
            0x2 => self.dma_imem(host, addr, dsp_addr, len),
            _ => error!(target: "DSP", "Unsupported IRAM -> main memory DMA, pc={:04x}", self.pc),
        }
    }

    /// The CPU asked for an external interrupt
    pub fn check_external_interrupt(&mut self) {
        if self.csr & CSR_PIINT != 0 && self.sr & SR_EXT_INT_ENABLE != 0 {
            self.exceptions |= 1 << EXP_EXTERNAL;
            self.csr &= !CSR_PIINT;
        }
    }

    pub fn check_exceptions(&mut self) {
        for i in (1..=7u8).rev() {
            if self.exceptions & (1 << i) == 0 {
                continue;
            }
            if self.sr & SR_INT_ENABLE != 0 || i == EXP_EXTERNAL {
                self.push(ST_CALL, self.pc);
                self.push(ST_DATA, self.sr);
                self.pc = i as u16 * 2;
                self.exceptions &= !(1 << i);
                if i == EXP_EXTERNAL {
                    self.sr &= !SR_EXT_INT_ENABLE;
                } else {
                    self.sr &= !SR_INT_ENABLE;
                }
                return;
            }
        }
    }

    /// Execute up to `count` instructions
    pub fn run(&mut self, host: &DspHost, count: u32) {
        self.idle = false;
        for _ in 0..count {
            if self.csr & CSR_HALT != 0 || self.idle {
                break;
            }
            self.check_external_interrupt();
            self.step(host);
        }
    }
}
