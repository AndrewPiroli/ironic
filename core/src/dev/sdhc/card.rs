use std::{num::NonZeroU16, path::Path, sync::atomic::{AtomicUsize, Ordering}};
use log::{debug, error, warn};

use std::sync::Arc;
use crate::bus::io::Backing;
use crate::mem::{BigEndianMemory, WriteOption};
use super::device::{CmdRes, Command, Response, TxDir};

const LOG: &str = super::SdhcSlot::Sd0.log_target();

const TWO_GB: usize = 2 * 1024 * 1024 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CardCapacity {
    /// Standard Capacity SD Memory Card (up to and including 2 GB).
    /// Uses byte addressing for memory access commands.
    /// Uses CSD Version 1.0.
    /// Does not respond to CMD8 (presents as a v1.x card).
    StandardCapacity,
    /// High Capacity SD Memory Card (more than 2 GB, up to 32 GB).
    /// Uses block (512 byte) addressing for memory access commands.
    /// Uses CSD Version 2.0.
    /// Responds to CMD8.
    HighCapacity,
}
impl CardCapacity {
    fn from_bytes(len: usize) -> Self {
        if len > TWO_GB {
            CardCapacity::HighCapacity
        } else {
            CardCapacity::StandardCapacity
        }
    }
}

use parking_lot::Mutex;
#[derive(Debug)]
pub(super) struct Card {
    available: bool,
    state: CardState,
    backing_mem: Backing,
    acmd: bool,
    ocr: OcrReg,
    cid: CidReg,
    /// Relative Card Address. The Host Driver will help us assign one and then use this to select us as the Active card.
    rca: Option<NonZeroU16>,
    csd: CsdReg,
    /// Whether this card is SDSC (<=2GB) or SDHC (>2GB).
    capacity: CardCapacity,
    /// The Card is selected by the Host Driver
    selected: bool,
    /// Cursor into the backing memory for the transfer in progress.
    rw_index: AtomicUsize,
    /// SD bus width encoding: 0 for one bit, 2 for four bits.
    bus_width: u8,
    /// Redirect Reads to SD Status Buffer
    reading_status: bool,
    /// Buffer for SD Status Reads (CMD6 status, ACMD13 SD Status, ACMD51 SCR, ACMD22)
    sd_status_buf: [u8; 64],
    /// Number of blocks requested by the most recent CMD24/CMD25.
    pub(super) last_wr_blocks: u32,
}

impl Drop for Card {
    fn drop(&mut self) {
        let mem = self.backing_mem.lock();
        if let Err(err) = mem.flush() {
            error!(target: LOG, "Cannot flush SD image: {err}");
        }
        let _ = mem.dump_writes();
    }
}

impl Card {
    pub(super) fn new(sd: Option<&Path>) -> anyhow::Result<Self> {
        let card_inserted;
        let backing_mem = if let Some(filename) = sd {
            card_inserted = true;
            // Disk writes must survive a restart. Fall back to write tracking if the image is read-only.
            BigEndianMemory::from_file(filename, WriteOption::WriteBack).or_else(|err| {
                error!(target: LOG, "Cannot open writable SD image: {err:#}");
                BigEndianMemory::from_file(filename, WriteOption::Overlay)
            })?
        }
        else {
            card_inserted = false;
            BigEndianMemory::new(0)
        };
        let len = backing_mem.len();
        let capacity = CardCapacity::from_bytes(len);
        debug!(target: LOG, "SD card image size: {} bytes, capacity type: {:?}", len, capacity);
        Ok(Self {
            available: card_inserted,
            state: Default::default(),
            backing_mem: Arc::new(Mutex::new(backing_mem)),
            acmd: Default::default(),
            ocr: OcrReg::new(capacity),
            cid: Default::default(),
            rca: Default::default(),
            csd: CsdReg::new(len),
            capacity,
            selected: Default::default(),
            rw_index: Default::default(),
            bus_width: 0,
            reading_status: false,
            sd_status_buf: [0;64],
            last_wr_blocks: 0,
        })
    }
}

impl Card {
    /// Return the card to its power-on state. The backing image (and therefore its
    /// contents, capacity and CSD) is kept, exactly like pulling the power on a real card.
    pub(super) fn reset(&mut self) {
        self.state = Default::default();
        self.acmd = false;
        self.ocr = OcrReg::new(self.capacity);
        self.cid = Default::default();
        self.rca = None;
        self.selected = false;
        self.rw_index = Default::default();
        self.bus_width = 0;
        self.reading_status = false;
        self.sd_status_buf = [0; 64];
        self.last_wr_blocks = 0;
    }

    pub(super) fn present(&self) -> bool {
        self.available
    }

    pub(super) fn command(&mut self, cmd: Command, argument: u32) -> CmdRes {
        let acmd = std::mem::replace(&mut self.acmd, false);
        let (response, transfer) = match (acmd, cmd.index) {
            // GO_IDLE_STATE also resets an outstanding CMD55 prefix. TODO: check
            (_, 0)  => (Some(self.cmd0(argument)), None),
            // Hosts probe/reset SDIO before identifying the card. A memory-only
            // card does not answer IO_SEND_OP_COND or IO_RW_DIRECT.
            (false, 5 | 52) => (Some(Response::Timeout), None),
            (false, 8)  => (self.cmd8(argument), None),
            (true, 41)  => (Some(self.acmd41(argument)), None),
            (false, 2)  => (self.cmd2(argument), None),
            (false, 3)  => (Some(self.cmd3(argument)), None),
            (false, 9)  => (Some(self.cmd9(argument)), None),
            (false, 7)  => (self.cmd7(argument), None),
            (false, 10) => (Some(self.cmd10(argument)), None),
            (false, 16) => (Some(self.cmd16(argument)), None),
            (false, 18) => (Some(self.cmd18(argument)), Some(TxDir::Read)),
            (false, 25) => (Some(self.cmd25(argument)), Some(TxDir::Write)),
            (true, 6)   => (Some(self.acmd6(argument)), None),
            (false, 6)  => (Some(self.cmd6(argument)), Some(TxDir::Read)),
            (false, 13) => (Some(self.cmd13(argument)), None),
            (false, 12) => {
                // Transfers complete synchronously, so this only has to leave Data/Rcv state.
                self.reading_status = false;
                self.state = CardState::Trans;
                (Some(self.cmd13(argument)), None)
            },
            (true, 13)  => (Some(self.acmd13(argument)), Some(TxDir::Read)),
            (true, 22)  => (Some(self.acmd22(argument)), Some(TxDir::Read)),
            (true, 51)  => (Some(self.acmd51(argument)), Some(TxDir::Read)),
            // SET_WR_BLK_ERASE_COUNT is a pre-erase optimization hint.
            (true, 23)  => (Some(self.cmd13(argument)), None),
            (false, 17) => (Some(self.cmd17(argument)), Some(TxDir::Read)),
            (false, 24) => (Some(self.cmd24(argument)), Some(TxDir::Write)),
            (_, 55) => {
                self.acmd = true;
                // APP_CMD bit 5 set in the card status
                (Some(Response::Regular(((self.state.bits_for_card_status() as u32) << 9) | (1 << 5))), None)
            }
            _ => {
                error!(target: LOG, "SD Card {}CMD{} not implemented", match acmd { true => "A", false => ""}, cmd.index);
                panic!();
            },
        };
        CmdRes { response, transfer }
    }

    pub(super) fn read_data(&self, buf: &mut [u8]) -> anyhow::Result<()> {
        let index = self.rw_index.load(Ordering::Relaxed);
        if self.reading_status {
            if index + buf.len() > self.sd_status_buf.len() {
                anyhow::bail!("SD Status Buffer read out of range");
            }
            buf.copy_from_slice(&self.sd_status_buf[index..index+buf.len()]);
        }
        else {
            self.backing_mem.lock().read_buf(index, buf)?;
        }
        self.rw_index.store(index + buf.len(), Ordering::Relaxed);
        Ok(())
    }

    /// Claim the next `len` bytes of the current transfer on the backing image, for
    /// an access performed by the I/O worker: returns the storage and the byte offset,
    /// and advances the transfer cursor. `None` when the data doesn't live in the
    /// image (register/status reads) and must go through `read_data`/`write_data`.
    pub(super) fn io_span(&mut self, len: usize) -> Option<(Backing, usize)> {
        if self.reading_status || !self.available {
            return None;
        }
        let index = self.rw_index.load(Ordering::Relaxed);
        self.rw_index.store(index + len, Ordering::Relaxed);
        Some((self.backing_mem.clone(), index))
    }

    pub(super) fn write_data(&mut self, buf: &[u8]) -> anyhow::Result<()> {
        let index = self.rw_index.load(Ordering::Relaxed);
        self.backing_mem.lock().write_buf(index, buf)?;
        self.rw_index.store(index + buf.len(), Ordering::Relaxed);
        Ok(())
    }

    pub(super) fn end_transfer(&mut self, aborted: bool) {
        if aborted {
            warn!(target: LOG, "card transfer aborted at byte offset {}",
                self.rw_index.load(Ordering::Relaxed));
        }
        self.reading_status = false;
        self.state = CardState::Trans;
    }
    fn cmd8(&mut self, argument: u32) -> Option<Response> {
        match self.capacity {
            CardCapacity::HighCapacity => {
                Some(Response::Regular(argument & 0xfff))
            },
            // SDSC cards do not answer CMD8
            CardCapacity::StandardCapacity => {
                Some(Response::Timeout)
            },
        }
    }
    fn cmd0(&mut self, _argument: u32) -> Response {
        self.state = CardState::Idle;
        self.bus_width = 0;
        self.rca = None;
        self.selected = false;
        Response::Regular(0)
    }
    fn acmd41(&mut self, _argument: u32) -> Response {
        self.state = CardState::Ready;
        Response::Regular(self.ocr.0)
    }
    fn cmd2(&mut self, _argument: u32) -> Option<Response> {
        // ALL_SEND_CID identifies only cards in Ready. Once CMD3 assigns an
        // RCA, this card must stay silent so hosts can finish scanning the bus.
        if self.state != CardState::Ready {
            return Some(Response::Timeout);
        }
        self.state = CardState::Ident;
        Some(Response::R2(self.cid.0))
    }
    fn cmd3(&mut self, _argument: u32) -> Response {
        self.state = CardState::Stby;
        let rca = self.rca.get_or_insert(NonZeroU16::new(0x4321).unwrap());
        Response::Regular((rca.get() as u32) << 16 | (self.state.bits_for_card_status() as u32) << 9)
    }
    fn cmd9(&mut self, _argument: u32) -> Response {
        Response::R2(self.csd.0)
    }
    fn cmd10(&mut self, _argument: u32) -> Response {
        Response::R2(self.cid.0)
    }
    fn cmd7(&mut self, argument: u32) -> Option<Response> {
        let selected_addr = (argument >> 16) as u16;
        if let Some(rca) = self.rca && selected_addr == rca.get() {
            if self.state == CardState::Dis {
                self.state = CardState::Prg;
            }
            else {
                self.state = CardState::Trans;
            }
            debug!(target: LOG, "card selected");
            self.selected = true;
            return None;
        }
        else {
            self.selected = false;
            debug!(target: LOG, "card diselected");
            if self.state == CardState::Prg {
                self.state = CardState::Dis;
            }
            else {
                self.state = CardState::Stby;
            }
        }
        None
    }
    fn cmd16(&self, argument: u32) -> Response {
        let mut response = (self.state.bits_for_card_status() as u32) << 9;
        if argument != 512 {
            error!(target: LOG, "CMD16 with block len != 512 is not currently supported");
            response |= 1 << 29; // block len error
        }
        Response::Regular(response)
    }
    /// SDHC: argument is a block address
    /// SDSC: argument is already a byte address
    fn argument_to_byte_offset(&self, argument: u32) -> usize {
        match self.capacity {
            CardCapacity::HighCapacity => argument as usize * 512,
            CardCapacity::StandardCapacity => argument as usize,
        }
    }
    fn cmd18(&mut self, argument: u32) -> Response {
        let byte_offset = self.argument_to_byte_offset(argument);
        log::debug!(target: LOG, "Issued multi block transfer(R): byte offset {} (arg=0x{:x}, {:?})", byte_offset, argument, self.capacity);
        self.state = CardState::Data;
        self.rw_index.store(byte_offset, Ordering::Relaxed);
        Response::Regular((self.state.bits_for_card_status() as u32) << 9)
    }
    fn cmd25(&mut self, argument: u32) -> Response {
        let byte_offset = self.argument_to_byte_offset(argument);
        log::debug!(target: LOG, "Issued multi block transfer(W): byte offset {} (arg=0x{:x}, {:?})", byte_offset, argument, self.capacity);
        self.state = CardState::Rcv;
        self.rw_index.store(byte_offset, Ordering::Relaxed);
        Response::Regular((self.state.bits_for_card_status() as u32) << 9)
    }
    fn acmd6(&mut self, argument: u32) -> Response {
        match argument & 3 {
            0 => self.bus_width = 0,
            2 => self.bus_width = 2,
            _ => return Response::Regular(
                ((self.state.bits_for_card_status() as u32) << 9) | (1 << 22)
            ), // ILLEGAL_COMMAND: reserved bus width
        }
        Response::Regular((self.state.bits_for_card_status() as u32) << 9)
    }
    /// Start a PIO/DMA read out of `sd_status_buf`.
    fn begin_register_read(&mut self) -> Response {
        self.reading_status = true;
        self.state = CardState::Data;
        self.rw_index.store(0, Ordering::Relaxed);
        Response::Regular((self.state.bits_for_card_status() as u32) << 9)
    }
    /// SEND_SCR: register structure 0, SD 1.10 (SDSC) or 2.00 (SDHC),
    /// with mandatory 1-bit and 4-bit bus widths and no optional commands.
    fn acmd51(&mut self, _argument: u32) -> Response {
        self.sd_status_buf = [0; 64];
        self.sd_status_buf[0] = match self.capacity {
            CardCapacity::StandardCapacity => 1,
            CardCapacity::HighCapacity => 2,
        };
        self.sd_status_buf[1] = 0x05;
        self.begin_register_read()
    }
    /// SD_STATUS: ordinary writable SD memory, no protected area, speed class 0,
    /// and no optional performance features.
    fn acmd13(&mut self, _argument: u32) -> Response {
        self.sd_status_buf = [0; 64];
        self.sd_status_buf[0] = self.bus_width << 6;
        self.begin_register_read()
    }
    /// SEND_NUM_WR_BLOCKS
    fn acmd22(&mut self, _argument: u32) -> Response {
        self.sd_status_buf = [0; 64];
        self.sd_status_buf[0..4].copy_from_slice(&self.last_wr_blocks.to_be_bytes());
        self.begin_register_read()
    }
    fn cmd6(&mut self, _argument: u32) -> Response {
        self.sd_status_buf = [0;64];
        self.reading_status = true;
        self.state = CardState::Data;
        self.rw_index.store(0, std::sync::atomic::Ordering::Relaxed);
        let response = (self.state.bits_for_card_status() as u32) << 9;
        Response::Regular(response)
    }
    fn cmd13(&mut self, _argument: u32) -> Response {
        let mut status = (self.state.bits_for_card_status() as u32) << 9;
        // Transfers complete before returning to Trans. Without READY_FOR_DATA,
        // hosts such as NetBSD poll SEND_STATUS forever.
        if self.state == CardState::Trans {
            status |= 1 << 8;
        }
        Response::Regular(status)
    }
    fn cmd17(&mut self, argument: u32) -> Response {
        let byte_offset = self.argument_to_byte_offset(argument);
        log::debug!(target: LOG, "Issued single block transfer(R): byte offset {} (arg=0x{:x}, {:?})", byte_offset, argument, self.capacity);
        self.state = CardState::Data;
        self.rw_index.store(byte_offset, Ordering::Relaxed);
        Response::Regular((self.state.bits_for_card_status() as u32) << 9)
    }
    fn cmd24(&mut self, argument: u32) -> Response {
        let byte_offset = self.argument_to_byte_offset(argument);
        log::debug!(target: LOG, "Issued single block transfer(W): byte offset {} (arg=0x{:x}, {:?})", byte_offset, argument, self.capacity);
        self.state = CardState::Rcv;
        self.rw_index.store(byte_offset, Ordering::Relaxed);
        Response::Regular((self.state.bits_for_card_status() as u32) << 9)
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
/// Card States as defined in Part 1
enum CardState {
    #[default]
    Idle,
    Ready,
    Ident,
    Stby,
    Trans,
    Data,
    Rcv,
    Prg,
    Dis,
    Ina,
}

impl CardState {
    // Part1 simplified version 2 - Table 4-35
    fn bits_for_card_status(&self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Ready => 1,
            Self::Ident => 2,
            Self::Stby => 3,
            Self::Trans => 4,
            Self::Data => 5,
            Self::Rcv => 6,
            Self::Prg => 7,
            Self::Dis => 8,
            Self::Ina => panic!(),
            // 9-14 reserved
            // 15 reserved for io mode
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
/// Operation Condition Register of the emulated SD card.
/// Mostly does not matter.
struct OcrReg(u32);

impl OcrReg {
    fn new(capacity: CardCapacity) -> Self {
        let ccs = match capacity {
            CardCapacity::HighCapacity => 1 << 30, // CCS = 1: High Capacity
            CardCapacity::StandardCapacity => 0,    // CCS = 0: Standard Capacity
        };
        const VDD_WINDOW_2V7_3V6: u32 = 0x00ff_8000;
        Self((1 << 31 /* powerup complete */) | ccs | VDD_WINDOW_2V7_3V6)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CidReg(u128);

impl Default for CidReg {
    fn default() -> Self {
        let man_id:u128 = 0xffff << 120;
        let oid: u128 = (65 << 119) | (80 << 118); // AP
        let pnm: u128 = (73 << 117) | (82 << 116) | (79 << 115) | (78 << 114) | (89 << 113);
        let crc = 0; // FIXME !!
        Self(man_id | oid | pnm | crc | 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
/// Card Specific Data Register of the emulated SD card.
/// Defines to the Host Driver what kind of card we are and what we support.
struct CsdReg(u128);

impl CsdReg {
    fn new(len: usize) -> Self {
        if len > TWO_GB {
            Self::new_v2(len)
        }
        else {
            Self::new_v1(len)
        }
    }

    /// Build CSD Version 2.0 for SDHC cards (>2GB).
    fn new_v2(len: usize) -> Self {
        // C_SIZE counts 512KiB units (1024 sectors), minus one
        let num_blocks = ((len / 512 / 1024).saturating_sub(1) & 0x3fffff) as u128;
        let x =
            (1 << 126) | //structure ver 2
            (0xe << 112) | // TAAC fixed defintion
            (0x32 << 96) | // trans speed for 25Mhz
            (0b010110110101 << 84) | // command classes - mandatory only
            (0x9 << 80) | // block len fixed to 512
            (num_blocks << 48) | // card size in blocks
            (1 << 46) | // erase block en fixed
            (0x7f << 39) | // sector size fixed
            (0b10 << 26) | //write speed factor fixed
            (9 << 22) | // write bl len fixed
            (3 << 10) // file format other
        ;
        Self(x >> 8) /* mini is off, or we are - probably us!! */
    }

    /// Build CSD Version 1.0 for SDSC cards (<=2GB).
    fn new_v1(len: usize) -> Self {
        // Uses the C_SIZE / C_SIZE_MULT / READ_BL_LEN encoding per SD Physical Layer spec Table 5-4.
        //
        // memory capacity = BLOCKNR * BLOCK_LEN
        // BLOCKNR = (C_SIZE+1) * MULT
        // MULT = 2^(C_SIZE_MULT+2)
        // BLOCK_LEN = 2^READ_BL_LEN
        // ?? worth supporting oddly sized cards ??
        //
        // C_SIZE is 12 bits (0..4095), C_SIZE_MULT is 3 bits (0..7), READ_BL_LEN is 9,10, or 11.
        //
        // try READ_BL_LEN = 9 (512 bytes) first, then 10 (1024), then 11 (2048).
        // for each, try C_SIZE_MULT from 0..7.
        // Pick the first combination that works.
        //
        let mut read_bl_len: u128 = 9;
        let mut c_size: u128 = 0;
        let mut c_size_mult: u128 = 0;
        let mut found = false;

        for bl_len in [9u32, 10, 11] {
            let block_len = 1usize << bl_len;
            if !len.is_multiple_of(block_len) {
                continue;
            }
            let total_blocks = len / block_len;
            for mult_val in 0u32..=7 {
                let mult = 1usize << (mult_val + 2);
                if !total_blocks.is_multiple_of(mult) {
                    continue;
                }
                let cs = (total_blocks / mult).saturating_sub(1); // C_SIZE = BLOCKNR/MULT - 1
                if cs <= 0xFFF { // C_SIZE fits in 12 bits
                    read_bl_len = bl_len as u128;
                    c_size = cs as u128;
                    c_size_mult = mult_val as u128;
                    found = true;
                    break;
                }
            }
            if found { break; }
        }

        if !found {
            // Fallback: pick something reasonable. Use 512-byte blocks and max out C_SIZE_MULT.
            // This handles odd-sized images by rounding down
            let block_len = 512usize;
            let mult = 1usize << 9; // C_SIZE_MULT=7 -> MULT=512
            let total_blocks = len / block_len;
            c_size = ((total_blocks / mult).saturating_sub(1).min(0xFFF)) as u128;
            c_size_mult = 7;
            read_bl_len = 9;
            warn!(target: LOG, "CSD v1: using fallback encoding, capacity may not match exactly");
        }

        debug!(target: LOG, "CSD v1: READ_BL_LEN={}, C_SIZE={}, C_SIZE_MULT={}", read_bl_len, c_size, c_size_mult);

        // CSD v1.0 bit layout (128 bits, [127:0]):
        //  [127:126] CSD_STRUCTURE = 0 (v1.0)
        //  [125:120] reserved = 0
        //  [119:112] TAAC
        //  [111:104] NSAC
        //  [103:96]  TRAN_SPEED
        //  [95:84]   CCC
        //  [83:80]   READ_BL_LEN
        //  [79]      READ_BL_PARTIAL = 1
        //  [78]      WRITE_BLK_MISALIGN = 0
        //  [77]      READ_BLK_MISALIGN = 0
        //  [76]      DSR_IMP = 0
        //  [75:74]   reserved = 0
        //  [73:62]   C_SIZE (12 bits)
        //  [61:59]   VDD_R_CURR_MIN
        //  [58:56]   VDD_R_CURR_MAX
        //  [55:53]   VDD_W_CURR_MIN
        //  [52:50]   VDD_W_CURR_MAX
        //  [49:47]   C_SIZE_MULT (3 bits)
        //  [46]      ERASE_BLK_EN = 1
        //  [45:39]   SECTOR_SIZE = 0x7f (128 write blocks)
        //  [38:32]   WP_GRP_SIZE = 0
        //  [31]      WP_GRP_ENABLE = 0
        //  [30:29]   reserved = 0
        //  [28:26]   R2W_FACTOR = 0b010 (4x)
        //  [25:22]   WRITE_BL_LEN = READ_BL_LEN
        //  [21]      WRITE_BL_PARTIAL = 0
        //  [20:16]   reserved = 0
        //  [15]      FILE_FORMAT_GRP = 0
        //  [14]      COPY = 0
        //  [13]      PERM_WRITE_PROTECT = 0
        //  [12]      TMP_WRITE_PROTECT = 0
        //  [11:10]   FILE_FORMAT = 0b11 (other)
        //  [9:8]     reserved = 0
        //  [7:1]     CRC = 0 (not checked ????)
        //  [0]       always 1
        let x: u128 =
            (0u128 << 126) |                    // CSD_STRUCTURE = 0 (v1.0)
            (0x26u128 << 112) |                 // TAAC = 0x26 (1ms, matches typical SDSC)
            (0x00u128 << 104) |                 // NSAC = 0
            (0x32u128 << 96) |                  // TRAN_SPEED = 25MHz
            (0b010110110101u128 << 84) |        // CCC - mandatory classes
            (read_bl_len << 80) |               // READ_BL_LEN
            (0u128 << 79) |                     // READ_BL_PARTIAL = 0
            (0u128 << 78) |                     // WRITE_BLK_MISALIGN = 0
            (0u128 << 77) |                     // READ_BLK_MISALIGN = 0
            (0u128 << 76) |                     // DSR_IMP = 0
            (c_size << 62) |                    // C_SIZE (12 bits)
            (0b011u128 << 59) |                 // VDD_R_CURR_MIN = 10mA
            (0b011u128 << 56) |                 // VDD_R_CURR_MAX = 25mA
            (0b011u128 << 53) |                 // VDD_W_CURR_MIN = 10mA
            (0b011u128 << 50) |                 // VDD_W_CURR_MAX = 25mA
            (c_size_mult << 47) |               // C_SIZE_MULT
            (1u128 << 46) |                     // ERASE_BLK_EN = 1
            (0x7fu128 << 39) |                  // SECTOR_SIZE = 127 (128 blocks)
            (0u128 << 32) |                     // WP_GRP_SIZE = 0
            (0u128 << 31) |                     // WP_GRP_ENABLE = 0
            (0b010u128 << 26) |                 // R2W_FACTOR = 4x
            (read_bl_len << 22) |               // WRITE_BL_LEN = READ_BL_LEN
            (0u128 << 21) |                     // WRITE_BL_PARTIAL = 0
            (0b11u128 << 10) |                  // FILE_FORMAT = other
            1u128                               // always 1 bit
        ;
        Self(x >> 8) /* fuck me idk */
    }
}
