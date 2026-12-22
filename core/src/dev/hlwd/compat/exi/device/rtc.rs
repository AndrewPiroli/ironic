// Based on https://github.com/Wii-Linux/NPLL/blob/main/include/npll/rtc.h,
// plus the references it lists

use super::EXITransferRequest;
use super::super::EXITransfer;
use log::{debug, info, warn};
use std::time::{SystemTime, UNIX_EPOCH};

// This ia a write request
const RTC_WR: u32 = 1 << 31;

// base of the IPL ROM
//const RTC_ROM_BASE: u32 = 0x0000_0000;
// base of the RTC regs, SRAM kinda cuts in the middle though
//const RTC_REGS_BASE: u32 = 0x2000_0000;
// base of SRAM
const RTC_SRAM_BASE: u32 = 0x2000_0100;
// legacy GameCube RTC UART ("Barnacle"?)
//const RTC_UART_BASE: u32 = 0x2001_0000;
// Wii RTC "EUART"
//const RTC_EUART_BASE: u32 = 0x3000_0000;

//
// RTC and control registers
//

// after software accounts of the bias in SRAM, this provides the number of seconds which have passed since 1/1/2000
const RTC_COUNTER: u32 = 0x2000_0000;
// WiiUbrew claims its a snapshot of RTC_COUNTER but I can't get this to work
const RTC_SNAPSHOT: u32 = 0x2040_0000;
// same locking effect and bits as OFFTMR, see below
const RTC_ONTMR: u32 = 0x2100_0000;
// Weird effects on Wii:
//   - When EN=0, writes with SET=X and/or EN=X apply immediately
//   - When EN=1, SET cannot be modified; EN=0 must be written first, which
//     retains SET, then SET can be modified (potentially setting EN=1 at the
//     same time)
//   - When SHUTDOWN GPIO is asserted while EN=1, green+red (yellow) power LED
//     is lit, seemingly without Hollywood remaining active?!
const RTC_OFFTMR: u32 = 0x2100_0100;
    const RTC_TMR_SET: u32 = 0x3fff_ffff;
    //const RTC_TMR_DTCT: u32 = 0x4000_0000;
    const RTC_TMR_EN: u32 = 0x8000_0000;
// from WiiUbrew - name suggests these were not "compat" on the Wii's RTC, but I have no better name for them
const RTC_COMPATSET: u32 = 0x2100_0400;
// DI flags, mirrored per byte
// They're sticky flags, cleared by writing 0:
//   0x01010101 - eject button pressed
//   0x02020202 - disc changed
//   0x03030303 - both
const RTC_COMPATINT: u32 = 0x2100_0800;
    //const RTC_COMPATINT_EJECT_BTN: u32 = 0x0000_0001;
    //const RTC_COMPATINT_DISC_CHANGE: u32 = 0x0000_0002;

//
// SRAM
//
const SRAM_SIZE: u32 = 0x44;
const SRAM_OFF_CHECKSUM: usize = 0x04;
const SRAM_OFF_CHECKSUM_INV: usize = 0x06;
const SRAM_OFF_RTC_BIAS: usize = 0x10;
const SRAM_OFF_LANGUAGE: usize = 0x16;
const SRAM_OFF_FLAGS: usize = 0x17;
// unknown (something related to RTC bias), RTC bias is valid, stereo audio
const SRAM_DEFAULT_FLAGS: u8 = 0x20 | 0x08 | 0x04;

fn compute_sram_checksums(sram: &[u8; SRAM_SIZE as usize]) -> (u16, u16) {
    let mut checksum: u16 = 0;
    let mut checksum_inv: u16 = 0;
    for word in sram[SRAM_OFF_RTC_BIAS..SRAM_OFF_FLAGS + 1].as_chunks::<2>().0 {
        let value = u16::from_be_bytes([word[0], word[1]]);
        checksum = checksum.wrapping_add(value);
        checksum_inv = checksum_inv.wrapping_add(!value);
    }
    (checksum, checksum_inv)
}

fn default_sram() -> [u8; SRAM_SIZE as usize] {
    let mut sram = [0u8; SRAM_SIZE as usize];
    sram[SRAM_OFF_LANGUAGE] = 0; // English
    sram[SRAM_OFF_FLAGS] = SRAM_DEFAULT_FLAGS;
    let (checksum, checksum_inv) = compute_sram_checksums(&sram);
    sram[SRAM_OFF_CHECKSUM..SRAM_OFF_CHECKSUM + 2].copy_from_slice(&checksum.to_be_bytes());
    sram[SRAM_OFF_CHECKSUM_INV..SRAM_OFF_CHECKSUM_INV + 2].copy_from_slice(&checksum_inv.to_be_bytes());
    sram
}


//
// UART - Dolphin SDK 12-17-2001 decomp, as well as Dolphin Emulator, call this a "Barnacle"
//
const RTC_UART_FIFO: u32 = 0x2001_0000;
// According to Dolphin Emulator: "Seen being written to after reading 4 bytes from barnacle"
const RTC_UART_UNK: u32 = 0x2001_0300;
const RTC_UART_REVISION: u32 = 0x2001_1300;

//
// EUART - only on Wii/Wii U RTC?
// The FIFO seems to behave identically to the old UART
//
const RTC_EUART_CTRL: u32 = 0x3000_0000;
    // unlabeled init writes from RVL_SDK decomp
    //const RTC_EUART_CTRL_INIT1: u32 = 0x0000_000f2;
    //const RTC_EUART_CTRL_INIT2: u32 = 0x0000_000f3;
const RTC_EUART_FIFO: u32 = 0x3000_0100;

// Seconds between the UNIX epoch and the RTC epoch (2000-01-01)
const RTC_EPOCH_UNIX: u64 = 946_684_800;

fn now_rtc_seconds() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().wrapping_sub(RTC_EPOCH_UNIX) as u32)
        .unwrap_or(0)
}

// While EN=1, SET is locked, and EN=0 must be written first (which retains SET)
fn timer_write(cur: u32, new: u32) -> u32 {
    if cur & RTC_TMR_EN != 0 {
        (cur & RTC_TMR_SET) | (new & RTC_TMR_EN)
    } else {
        new & (RTC_TMR_SET | RTC_TMR_EN)
    }
}

#[derive(Debug, Clone, Copy)]
enum RtcMode {
    // SRAM, byte cursor
    Sram { cursor: u32 },
    // A single 32-bit RTC control register
    Reg(u32),
    // GC UART / Wii EUART FIFO
    UartFifo,
    // Anything else on the UART/EUART blocks that reads 0 and ignores writes
    UartMisc,
}

#[derive(Debug, Clone)]
pub struct RtcDevice {
    mode: Option<RtcMode>,
    euart_line: String,
    sram: [u8; SRAM_SIZE as usize],
    // Added to the host clock to get RTC_COUNTER, utilizes intentional 32-bit unsigned overflow
    counter_bias: u32,
    ontmr: u32,
    offtmr: u32,
    compatset: u32,
    compatint: u32,
}

impl Default for RtcDevice {
    fn default() -> Self {
        RtcDevice {
            mode: None,
            euart_line: String::new(),
            sram: default_sram(),
            counter_bias: 0,
            ontmr: 0,
            offtmr: 0,
            compatset: 0,
            compatint: 0,
        }
    }
}

impl RtcDevice {
    pub fn transfer_imm(&mut self, req: EXITransferRequest) -> anyhow::Result<u32> {
        if let Some(mode) = self.mode {
            return Ok(self.access(mode, req));
        }

        if req.kind == EXITransfer::Write && req.len == 4 {
            let reg = req.data & !RTC_WR & !0x3f;
            let sram_pos = (req.data >> 6) & 0x01ff_ffff;

            let mode = if (RTC_SRAM_BASE..RTC_SRAM_BASE + SRAM_SIZE).contains(&sram_pos) {
                Some(RtcMode::Sram { cursor: sram_pos - RTC_SRAM_BASE })
            } else {
                match reg {
                    RTC_COUNTER | RTC_SNAPSHOT | RTC_ONTMR | RTC_OFFTMR | RTC_COMPATSET |
                        RTC_COMPATINT => Some(RtcMode::Reg(reg)),
                    RTC_UART_FIFO | RTC_EUART_FIFO => Some(RtcMode::UartFifo),
                    RTC_UART_UNK | RTC_UART_REVISION | RTC_EUART_CTRL => Some(RtcMode::UartMisc),
                    _ => None,
                }
            };

            if let Some(mode) = mode {
                self.mode = Some(mode);
                return Ok(0x0000_0000);
            }
        }

        debug!(target: "EXI", "weird RTC transfer: {req:?}");
        Ok(0xffff_ffff)
    }

    pub fn on_deselect(&mut self) {
        self.mode = None;
    }

    fn access(&mut self, mode: RtcMode, req: EXITransferRequest) -> u32 {
        match (mode, req.kind) {
            (RtcMode::Sram { cursor }, EXITransfer::Read) => {
                let mut bytes = [0u8; 4];
                for (i, byte) in bytes.iter_mut().enumerate().take(req.len as usize) {
                    *byte = self.sram_read(cursor + i as u32);
                }
                self.mode = Some(RtcMode::Sram { cursor: cursor + req.len });
                u32::from_be_bytes(bytes)
            },
            (RtcMode::Sram { cursor }, EXITransfer::Write) => {
                let bytes = req.data.to_be_bytes();
                for (i, &byte) in bytes.iter().enumerate().take(req.len as usize) {
                    self.sram_write(cursor + i as u32, byte);
                }
                self.mode = Some(RtcMode::Sram { cursor: cursor + req.len });
                0x0000_0000
            },
            (RtcMode::Reg(reg), EXITransfer::Read) => self.reg_read(reg),
            (RtcMode::Reg(reg), EXITransfer::Write) => {
                self.reg_write(reg, req.data);
                0x0000_0000
            },
            (RtcMode::UartFifo, EXITransfer::Write) => {
                let bytes = req.data.to_be_bytes();
                for &ch in bytes.iter().take(req.len as usize) {
                    self.euart_push_char(ch);
                }
                0x0000_0000
            },
            (RtcMode::UartFifo | RtcMode::UartMisc, _) => 0x0000_0000,
            _ => {
                warn!(target: "RTC", "unexpected access in mode {mode:?}: {req:?}");
                0x0000_0000
            },
        }
    }

    fn sram_read(&self, idx: u32) -> u8 {
        let idx = idx % SRAM_SIZE;
        self.sram[idx as usize]
    }

    fn sram_write(&mut self, idx: u32, byte: u8) {
        let idx = idx % SRAM_SIZE;
        self.sram[idx as usize] = byte;
    }

    fn reg_read(&self, reg: u32) -> u32 {
        match reg {
            RTC_COUNTER => now_rtc_seconds().wrapping_add(self.counter_bias).to_be(),
            // TODO: figure out how this works
            RTC_SNAPSHOT => 0x0000_0000,
            RTC_ONTMR => self.ontmr,
            RTC_OFFTMR => self.offtmr,
            RTC_COMPATSET => self.compatset,
            RTC_COMPATINT => self.compatint,
            _ => {
                warn!(target: "RTC", "unhandled read from reg {reg:x}");
                0xffff_ffff
            }
        }
    }

    fn reg_write(&mut self, reg: u32, val: u32) {
        match reg {
            // TODO
            RTC_COUNTER => {},
            // TODO: figure out how this works
            RTC_SNAPSHOT => {},
            RTC_ONTMR => self.ontmr = timer_write(self.ontmr, val),
            RTC_OFFTMR => self.offtmr = timer_write(self.offtmr, val),
            RTC_COMPATSET => self.compatset = val,
            // sticky flags, can only be cleared
            RTC_COMPATINT => self.compatint &= val,
            _ => warn!(target: "RTC", "unhandled write to reg {reg:x} with value {val:x}")
        }
    }

    fn euart_push_char(&mut self, ch: u8) {
        if ch == b'\r' {
            if !self.euart_line.is_empty() {
                info!(target: "OSR", "{}", self.euart_line);
                self.euart_line.clear();
            }
        } else {
            self.euart_line.push(ch as char);
        }
    }
}
