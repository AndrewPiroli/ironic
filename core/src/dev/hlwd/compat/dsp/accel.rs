// The DSP's sample accelerator, which streams (and optionally decodes) data from ARAM.
// Based on Dolphin Emulator's DSP code:
// Copyright 2008 Dolphin Emulator Project
// Copyright 2004 Duddie & Tratax

use log::{error, warn};

use super::state::{DspHost, EXP_ACCEL_RAW_READ, EXP_ACCEL_RAW_WRITE, EXP_ACCEL_SAMPLE_READ};

const START_END_MASK: u32 = 0x3fff_ffff;
const CURRENT_MASK: u32 = 0xbfff_ffff;

#[derive(Debug, Default)]
pub struct Accelerator {
    start: u32,
    end: u32,
    current: u32,
    /// bits 0-1: access size, bits 2-3: decode mode, bits 4-5: gain scale
    format: u16,
    gain: i16,
    yn1: i16,
    yn2: i16,
    pred_scale: u16,
    input: u16,
    /// After the end of a sample is hit, nothing more is read until YN2 is written
    stopped: bool,
}

fn set_high(reg: u32, val: u16) -> u32 {
    (val as u32) << 16 | (reg & 0xffff)
}

fn set_low(reg: u32, val: u16) -> u32 {
    (reg & 0xffff_0000) | val as u32
}

impl Accelerator {
    pub fn read(&mut self, host: &DspHost, reg: u8, coefs: &[i16; 16], exceptions: &mut u8) -> u16 {
        match reg {
            0xd1 => self.format,
            0xd3 => self.read_raw(host, exceptions),
            0xd4 => (self.start >> 16) as u16,
            0xd5 => self.start as u16,
            0xd6 => (self.end >> 16) as u16,
            0xd7 => self.end as u16,
            0xd8 => (self.current >> 16) as u16,
            0xd9 => self.current as u16,
            0xda => self.pred_scale,
            0xdb => self.yn1 as u16,
            0xdc => self.yn2 as u16,
            0xdd => self.read_sample(host, coefs, exceptions),
            0xde => self.gain as u16,
            0xdf => self.input,
            _ => {
                warn!(target: "DSP", "Read from unknown accelerator register {reg:02x}");
                0
            },
        }
    }

    pub fn write(&mut self, host: &DspHost, reg: u8, val: u16, exceptions: &mut u8) {
        match reg {
            0xd1 => self.format = val,
            0xd3 => self.write_raw(host, val, exceptions),
            0xd4 => self.start = set_high(self.start, val) & START_END_MASK,
            0xd5 => self.start = set_low(self.start, val),
            0xd6 => self.end = set_high(self.end, val) & START_END_MASK,
            0xd7 => self.end = set_low(self.end, val),
            0xd8 => self.current = set_high(self.current, val) & CURRENT_MASK,
            0xd9 => self.current = set_low(self.current, val),
            0xda => self.pred_scale = val & 0x7f,
            0xdb => self.yn1 = val as i16,
            0xdc => {
                self.yn2 = val as i16;
                self.stopped = false;
            },
            0xde => self.gain = val as i16,
            0xdf => self.input = val,
            _ => {},
        }
    }

    fn current_sample(&self, host: &DspHost) -> u16 {
        let addr = self.current;
        match self.format & 0x3 {
            0 => {
                let val = host.accel_read(addr >> 1) as u16;
                if addr & 1 != 0 { val & 0xf } else { val >> 4 }
            },
            1 => host.accel_read(addr) as u16,
            2 => (host.accel_read(addr.wrapping_mul(2)) as u16) << 8
                | host.accel_read(addr.wrapping_mul(2).wrapping_add(1)) as u16,
            _ => {
                error!(target: "DSP", "Bad accelerator format {:x}", self.format);
                0
            },
        }
    }

    fn read_raw(&mut self, host: &DspHost, exceptions: &mut u8) -> u16 {
        let val = self.current_sample(host);
        if self.format & 0x3 != 0x3 {
            self.current = self.current.wrapping_add(1);
        } else {
            self.current = (self.current & !3) | (self.current.wrapping_add(1) & 3);
        }

        if self.current.wrapping_sub(1) == self.end {
            self.current = self.start;
            *exceptions |= 1 << EXP_ACCEL_RAW_READ;
        }
        self.current &= CURRENT_MASK;
        val
    }

    /// Writes are only accepted with the top address bit set, and are always 16-bit
    fn write_raw(&mut self, host: &DspHost, val: u16, exceptions: &mut u8) {
        if self.current & 0x8000_0000 == 0 {
            error!(target: "DSP", "Accelerator write to {:08x} without the high bit set", self.current);
            return;
        }
        let [hi, lo] = val.to_be_bytes();
        host.accel_write(self.current.wrapping_mul(2), hi);
        host.accel_write(self.current.wrapping_mul(2).wrapping_add(1), lo);
        self.current = self.current.wrapping_add(1);
        *exceptions |= 1 << EXP_ACCEL_RAW_WRITE;
    }

    fn read_sample(&mut self, host: &DspHost, coefs: &[i16; 16], exceptions: &mut u8) -> u16 {
        if self.stopped {
            return 0;
        }

        let decode = (self.format >> 2) & 0x3;
        // Modes 1 and 3 take their input from ACIN rather than from memory
        let mut raw = if decode & 1 != 0 { self.input as i16 } else { self.current_sample(host) as i16 };

        let coef_idx = ((self.pred_scale >> 4) & 0x7) as usize;
        let coef1 = coefs[coef_idx * 2] as i32;
        let coef2 = coefs[coef_idx * 2 + 1] as i32;

        let val: i16;
        let step_size: u32;
        if decode == 0 {
            // ADPCM
            raw &= 0xf;
            if raw >= 8 {
                raw -= 16;
            }
            let scale = 1i32 << (self.pred_scale & 0xf);
            let pred = (0x400 + coef1 * self.yn1 as i32 + coef2 * self.yn2 as i32) >> 11;
            val = (scale * raw as i32 + pred).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            let mut step = 2;

            self.yn2 = self.yn1;
            self.yn1 = val;
            self.current = self.current.wrapping_add(1);

            if self.end & 0xf == 0x0 && self.current == self.end {
                self.current = self.start.wrapping_add(1);
            } else if self.end & 0xf == 0x1 && self.current == self.end.wrapping_sub(1) {
                self.current = self.start;
            } else if self.current & 15 == 0 {
                // Frame header
                self.pred_scale = host.accel_read((self.current & !15) >> 1) as u16;
                self.current = self.current.wrapping_add(2);
                step += 2;
            }
            step_size = step;
        } else {
            // PCM
            let gain_shift = match (self.format >> 4) & 0x3 {
                0 => 11,
                1 => 0,
                2 => 16,
                _ => {
                    error!(target: "DSP", "Bad accelerator gain mode in format {:x}", self.format);
                    0
                },
            };
            let val32 = ((self.gain as i32 * raw as i32) >> gain_shift)
                .wrapping_add((coef1 * self.yn1 as i32) >> gain_shift)
                .wrapping_add((coef2 * self.yn2 as i32) >> gain_shift);
            val = val32 as i16;
            self.yn2 = self.yn1;
            self.yn1 = val;
            step_size = 2;
            if decode != 1 {
                self.current = self.current.wrapping_add(1);
            }
        }

        if self.current == self.end.wrapping_add(step_size).wrapping_sub(1) {
            self.current = self.start;
            self.stopped = true;
            *exceptions |= 1 << EXP_ACCEL_SAMPLE_READ;
        }
        self.current &= CURRENT_MASK;
        val as u16
    }
}
