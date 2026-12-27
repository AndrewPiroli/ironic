// Interpreter for the GameCube/Wii DSP instruction set.
// Based on Dolphin Emulator's DSP code:
// Copyright 2008 Dolphin Emulator Project
// Copyright 2004 Duddie & Tratax


use log::error;

use super::CSR_HALT;
use super::state::*;

const REG_AXL0: u8 = 0x18;
const REG_ACL0: u8 = 0x1c;
const REG_ACM0: u8 = 0x1e;

/// Sign extend from 40 bits
fn sext40(val: i64) -> i64 {
    (val << 24) >> 24
}

fn round40(val: i64) -> i64 {
    if val & 0x10000 != 0 {
        val.wrapping_add(0x8000) & !0xffff
    } else {
        val.wrapping_add(0x7fff) & !0xffff
    }
}

fn over_s32(val: i64) -> bool {
    val != val as i32 as i64
}

fn overflow(a: i64, b: i64, res: i64) -> bool {
    (a ^ res) & (b ^ res) < 0
}

/// Signed 7-bit shift amount, as used by the register-specified shifts
fn shift7(val: u16) -> i32 {
    if val & 0x3f == 0 {
        0
    } else if val & 0x40 != 0 {
        (val & 0x3f) as i32 - 0x40
    } else {
        (val & 0x3f) as i32
    }
}

/// Positive is left
fn lsh40(val: i64, shift: i32) -> i64 {
    let val = val as u64 & 0xff_ffff_ffff;
    (if shift >= 0 { val << shift } else { val >> -shift }) as i64
}

/// Positive is left
fn ash40(val: i64, shift: i32) -> i64 {
    if shift >= 0 { val << shift } else { val >> -shift }
}

/// Register writes from an extended opcode, applied after the main opcode
#[derive(Default)]
struct WriteBack {
    regs: [(u8, u16); 4],
    len: usize,
}

impl WriteBack {
    fn push(&mut self, reg: u8, val: u16) {
        self.regs[self.len] = (reg, val);
        self.len += 1;
    }
}

impl DspCore {
    pub(super) fn step(&mut self, host: &DspHost) {
        if self.exceptions != 0 {
            self.check_exceptions();
        }
        self.steps += 1;
        let op = self.fetch();

        if op >= 0x3000 {
            let ext = if op >> 12 == 0x3 { op & 0x7f } else { op & 0xff };
            let mut wb = WriteBack::default();
            self.exec_ext(host, ext, &mut wb);
            self.exec_arith(op);
            for &(reg, val) in &wb.regs[..wb.len] {
                self.write_reg(reg, val);
            }
        } else {
            match op >> 12 {
                0x0 => self.exec_misc(host, op),
                0x1 => self.exec_group1(host, op),
                _ => self.exec_short_mem(host, op),
            }
        }

        // Hardware loops
        if self.st[ST_LOOP_COUNT] > 0
            && self.st[ST_LOOP_ADDR] > 0
            && self.pc.wrapping_sub(1) == self.st[ST_LOOP_ADDR]
        {
            self.st[ST_LOOP_COUNT] -= 1;
            if self.st[ST_LOOP_COUNT] > 0 {
                self.pc = self.st[ST_CALL];
            } else {
                self.pop(ST_CALL);
                self.pop(ST_LOOP_ADDR);
                self.pop(ST_LOOP_COUNT);
            }
        }
    }

    fn read_reg(&mut self, reg: u8) -> u16 {
        let i = reg as usize;
        match reg & 0x1f {
            0x00..=0x03 => self.ar[i & 3],
            0x04..=0x07 => self.ix[i & 3],
            0x08..=0x0b => self.wr[i & 3],
            0x0c..=0x0f => self.pop(i & 3),
            0x10..=0x11 => (self.ac[i & 1] >> 32) as u16,
            0x12 => self.cr,
            0x13 => self.sr,
            0x14 => self.prod_l,
            0x15 => self.prod_m,
            0x16 => self.prod_h,
            0x17 => self.prod_m2,
            0x18..=0x19 => self.axl[i & 1],
            0x1a..=0x1b => self.axh[i & 1],
            0x1c..=0x1d => self.ac[i & 1] as u16,
            _ => {
                let acc = self.ac[i & 1];
                // saturate, if in 40-bit mode
                if self.sr & SR_40_MODE != 0 && over_s32(acc) {
                    if acc > 0 { 0x7fff } else { 0x8000 }
                } else {
                    (acc >> 16) as u16
                }
            },
        }
    }

    fn write_reg(&mut self, reg: u8, val: u16) {
        let i = reg as usize;
        match reg & 0x1f {
            0x00..=0x03 => self.ar[i & 3] = val,
            0x04..=0x07 => self.ix[i & 3] = val,
            0x08..=0x0b => self.wr[i & 3] = val,
            0x0c..=0x0f => self.push(i & 3, val),
            // 8-bit, sign extended
            0x10..=0x11 => self.ac[i & 1] = (self.ac[i & 1] & 0xffff_ffff) | ((val as i8 as i64) << 32),
            0x12 => self.cr = val & 0x00ff,
            0x13 => self.sr = val & !0x0100,
            0x14 => self.prod_l = val,
            0x15 => self.prod_m = val,
            0x16 => self.prod_h = val & 0x00ff,
            0x17 => self.prod_m2 = val,
            0x18..=0x19 => self.axl[i & 1] = val,
            0x1a..=0x1b => self.axh[i & 1] = val,
            0x1c..=0x1d => self.ac[i & 1] = (self.ac[i & 1] & !0xffff) | val as i64,
            _ => self.ac[i & 1] = (self.ac[i & 1] & !0xffff_0000) | ((val as i64) << 16),
        }
    }

    /// In 40-bit mode, loads to the middle of an accumulator fill the whole thing
    fn extend_acc(&mut self, reg: u8) {
        if reg >= REG_ACM0 && self.sr & SR_40_MODE != 0 {
            let i = (reg - REG_ACM0) as usize;
            self.ac[i] = ((self.ac[i] >> 16) as i16 as i64) << 16;
        }
    }

    fn load_reg(&mut self, reg: u8, val: u16) {
        self.write_reg(reg, val);
        self.extend_acc(reg);
    }

    fn acc_mid(&self, i: usize) -> u16 {
        (self.ac[i] >> 16) as u16
    }

    fn set_acc_mid(&mut self, i: usize, val: u16) {
        self.write_reg(REG_ACM0 + i as u8, val);
    }

    fn acx(&self, i: usize) -> i64 {
        (((self.axh[i] as u32) << 16) | self.axl[i] as u32) as i32 as i64
    }

    /// AXL0, AXL1, AXH0, AXH1
    fn ax_part(&self, i: u16) -> i64 {
        let val = if i < 2 { self.axl[i as usize] } else { self.axh[(i - 2) as usize] };
        (val as i16 as i64) << 16
    }

    // Address register arithmetic

    fn inc_ar(&self, i: usize) -> u16 {
        let (ar, wr) = (self.ar[i] as u32, self.wr[i] as u32);
        let mut nar = ar + 1;
        if (nar ^ ar) > ((wr | 1) << 1) {
            nar = nar.wrapping_sub(wr + 1);
        }
        nar as u16
    }

    fn dec_ar(&self, i: usize) -> u16 {
        let (ar, wr) = (self.ar[i] as u32, self.wr[i] as u32);
        let mut nar = ar + wr;
        if ((nar ^ ar) & ((wr | 1) << 1)) > wr {
            nar = nar.wrapping_sub(wr + 1);
        }
        nar as u16
    }

    fn add_ar(&self, i: usize, ix: u16) -> u16 {
        let (ar, wr) = (self.ar[i] as u32, self.wr[i] as u32);
        let ix = ix as i16 as i32;
        let mx = (wr | 1) << 1;
        let mut nar = ar.wrapping_add(ix as u32);
        let dar = (nar ^ ar ^ ix as u32) & mx;
        if ix >= 0 {
            if dar > wr {
                nar = nar.wrapping_sub(wr + 1);
            }
        } else if ((nar.wrapping_add(wr + 1) ^ nar) & dar) <= wr {
            nar = nar.wrapping_add(wr + 1);
        }
        nar as u16
    }

    fn sub_ar(&self, i: usize, ix: u16) -> u16 {
        let (ar, wr) = (self.ar[i] as u32, self.wr[i] as u32);
        let ix = ix as i16 as i32;
        let mx = (wr | 1) << 1;
        let mut nar = ar.wrapping_sub(ix as u32);
        let dar = (nar ^ ar ^ !ix as u32) & mx;
        if (ix as u32) > 0xffff_8000 {
            if dar > wr {
                nar = nar.wrapping_sub(wr + 1);
            }
        } else if ((nar.wrapping_add(wr + 1) ^ nar) & dar) <= wr {
            nar = nar.wrapping_add(wr + 1);
        }
        nar as u16
    }

    // Flags

    fn set_flags(&mut self, flags: u16) {
        self.sr = (self.sr & !SR_CMP_MASK) | flags;
        if flags & SR_OVERFLOW != 0 {
            self.sr |= SR_OVERFLOW_STICKY;
        }
    }

    fn flags16(&mut self, val: u16, is_over_s32: bool) {
        let mut flags = 0;
        if val == 0 { flags |= SR_ARITH_ZERO; }
        if val & 0x8000 != 0 { flags |= SR_SIGN; }
        if is_over_s32 { flags |= SR_OVER_S32; }
        if matches!(val >> 14, 0 | 3) { flags |= SR_TOP2BITS; }
        self.set_flags(flags);
    }

    fn flags64(&mut self, val: i64, carry: bool, ovf: bool) {
        let mut flags = 0;
        if carry { flags |= SR_CARRY; }
        if ovf { flags |= SR_OVERFLOW; }
        if val == 0 { flags |= SR_ARITH_ZERO; }
        if val < 0 { flags |= SR_SIGN; }
        if over_s32(val) { flags |= SR_OVER_S32; }
        if matches!(val & 0xc000_0000, 0 | 0xc000_0000) { flags |= SR_TOP2BITS; }
        self.set_flags(flags);
    }

    fn set_acc(&mut self, i: usize, val: i64) {
        self.ac[i] = sext40(val);
        self.flags64(self.ac[i], false, false);
    }

    fn add_flags(&mut self, a: i64, b: i64, res: i64) {
        self.flags64(res, a as u64 > res as u64, overflow(a, b, res));
    }

    fn sub_flags(&mut self, a: i64, b: i64, res: i64) {
        self.flags64(res, a as u64 >= res as u64, overflow(a, b.wrapping_neg(), res));
    }

    fn add_acc(&mut self, i: usize, b: i64) {
        let a = self.ac[i];
        self.ac[i] = sext40(a.wrapping_add(b));
        self.add_flags(a, b, self.ac[i]);
    }

    fn sub_acc(&mut self, i: usize, b: i64) {
        let a = self.ac[i];
        self.ac[i] = sext40(a.wrapping_sub(b));
        self.sub_flags(a, b, self.ac[i]);
    }

    fn compare(&mut self, a: i64, b: i64) {
        self.sub_flags(a, b, sext40(a.wrapping_sub(b)));
    }

    fn set_logic_zero(&mut self, val: bool) {
        self.sr = (self.sr & !SR_LOGIC_ZERO) | if val { SR_LOGIC_ZERO } else { 0 };
    }

    fn logic_result(&mut self, i: usize, val: u16) {
        self.set_acc_mid(i, val);
        self.flags16(val, over_s32(self.ac[i]));
    }

    // Product register

    fn product(&self) -> i64 {
        let low = ((self.prod_m as i64 + self.prod_m2 as i64) << 16) | self.prod_l as i64;
        ((self.prod_h as i8 as i64) << 32) + low
    }

    fn set_product(&mut self, val: i64) {
        self.prod_l = val as u16;
        self.prod_m = (val >> 16) as u16;
        self.prod_h = (val >> 32) as u16 & 0xff;
        self.prod_m2 = 0;
    }

    /// `sign`: 0 = signed, 1 = unsigned, 2 = mixed (`a` unsigned, `b` signed), the latter two only
    /// taking effect in unsigned mode
    fn multiply(&self, a: u16, b: u16, sign: u8) -> i64 {
        let unsigned_mode = self.sr & SR_MUL_UNSIGNED != 0;
        let prod = match sign {
            1 if unsigned_mode => a as i64 * b as i64,
            2 if unsigned_mode => a as i64 * b as i16 as i64,
            _ => a as i16 as i64 * b as i16 as i64,
        };
        if self.sr & SR_MUL_MODIFY == 0 { prod << 1 } else { prod }
    }

    /// Operands for the "X" forms of multiply, with their halves chosen by bits 12 and 11
    fn mulx_product(&self, s: bool, t: bool) -> i64 {
        let a = if s { self.axh[0] } else { self.axl[0] };
        let b = if t { self.axh[1] } else { self.axl[1] };
        match (s, t) {
            (false, false) => self.multiply(a, b, 1),
            (false, true) => self.multiply(a, b, 2),
            (true, false) => self.multiply(b, a, 2),
            (true, true) => self.multiply(a, b, 0),
        }
    }

    fn condition(&self, cc: u16) -> bool {
        let sr = self.sr;
        let flag = |f| sr & f != 0;
        let less = || flag(SR_OVERFLOW) != flag(SR_SIGN);
        let zero = || flag(SR_ARITH_ZERO);
        let cond_b = || !(flag(SR_OVER_S32) || flag(SR_TOP2BITS)) || zero();
        match cc & 0xf {
            0x0 => !less(),
            0x1 => less(),
            0x2 => !less() && !zero(),
            0x3 => less() || zero(),
            0x4 => !zero(),
            0x5 => zero(),
            0x6 => !flag(SR_CARRY),
            0x7 => flag(SR_CARRY),
            0x8 => !flag(SR_OVER_S32),
            0x9 => flag(SR_OVER_S32),
            0xa => !cond_b(),
            0xb => cond_b(),
            0xc => !flag(SR_LOGIC_ZERO),
            0xd => flag(SR_LOGIC_ZERO),
            0xe => flag(SR_OVERFLOW),
            _ => true,
        }
    }

    /// Skip over the next instruction
    fn skip(&mut self) {
        let op = self.imem(self.pc);
        let two_words = matches!(op, 0x0060..=0x009f | 0x00c0..=0x00ff | 0x0290..=0x029f | 0x02b0..=0x02bf)
            || matches!(op & 0xfeff, 0x0200 | 0x0220 | 0x0240 | 0x0260 | 0x0280 | 0x02a0 | 0x02c0)
            || matches!(op >> 8, 0x11 | 0x16);
        self.pc = self.pc.wrapping_add(if two_words { 2 } else { 1 });
    }

    fn start_loop(&mut self, count: u16, end: u16) {
        if count != 0 {
            self.push(ST_CALL, self.pc);
            self.push(ST_LOOP_ADDR, end);
            self.push(ST_LOOP_COUNT, count);
        } else {
            self.pc = end;
            self.skip();
        }
    }

    fn unknown(&self, op: u16) {
        error!(target: "DSP", "Unknown opcode {op:04x} at pc={:04x}", self.pc.wrapping_sub(1));
    }

    /// 0x0000 - 0x0fff
    fn exec_misc(&mut self, host: &DspHost, op: u16) {
        let reg = (op & 0x1f) as u8;
        let ar = (op & 3) as usize;
        match op {
            0x0000..=0x0003 => {},
            0x0004..=0x0007 => self.ar[ar] = self.dec_ar(ar),
            0x0008..=0x000b => self.ar[ar] = self.inc_ar(ar),
            0x000c..=0x000f => self.ar[ar] = self.sub_ar(ar, self.ix[ar]),
            0x0010..=0x001f => self.ar[ar] = self.add_ar(ar, self.ix[((op >> 2) & 3) as usize]),
            0x0021 => {
                self.csr |= CSR_HALT;
                self.pc = self.pc.wrapping_sub(1);
            },
            // LOOP
            0x0040..=0x005f => {
                let count = self.read_reg(reg);
                let end = self.pc;
                self.start_loop(count, end);
            },
            // BLOOP
            0x0060..=0x007f => {
                let count = self.read_reg(reg);
                let end = self.fetch();
                self.start_loop(count, end);
            },
            // LRI
            0x0080..=0x009f => {
                let imm = self.fetch();
                self.load_reg(reg, imm);
            },
            // LR
            0x00c0..=0x00df => {
                let addr = self.fetch();
                let val = self.dmem_read(host, addr);
                self.load_reg(reg, val);
            },
            // SR
            0x00e0..=0x00ff => {
                let addr = self.fetch();
                let val = self.read_reg(reg);
                self.dmem_write(host, addr, val);
            },
            0x0200..=0x03ff => self.exec_imm(op),
            // ADDIS
            0x0400..=0x05ff => self.add_acc(((op >> 8) & 1) as usize, (op as i8 as i64) << 16),
            // CMPIS
            0x0600..=0x07ff => self.compare(self.ac[((op >> 8) & 1) as usize], (op as i8 as i64) << 16),
            // LRIS
            0x0800..=0x0fff => self.load_reg(REG_AXL0 + ((op >> 8) & 7) as u8, op as i8 as u16),
            _ => self.unknown(op),
        }
    }

    /// 0x0200 - 0x03ff
    fn exec_imm(&mut self, op: u16) {
        let i = ((op >> 8) & 1) as usize;
        // ILRR and friends
        if op & 0x00f0 == 0x0010 {
            let ar = (op & 3) as usize;
            let val = self.imem(self.ar[ar]);
            self.set_acc_mid(i, val);
            self.extend_acc(REG_ACM0 + i as u8);
            match (op >> 2) & 3 {
                1 => self.ar[ar] = self.dec_ar(ar),
                2 => self.ar[ar] = self.inc_ar(ar),
                3 => self.ar[ar] = self.add_ar(ar, self.ix[ar]),
                _ => {},
            }
            return;
        }
        match op & 0xfeff {
            // ADDI
            0x0200 => {
                let imm = (self.fetch() as i16 as i64) << 16;
                self.add_acc(i, imm);
            },
            // XORI, ANDI, ORI
            0x0220 | 0x0240 | 0x0260 => {
                let imm = self.fetch();
                let mid = self.acc_mid(i);
                let val = match op & 0xfeff {
                    0x0220 => mid ^ imm,
                    0x0240 => mid & imm,
                    _ => mid | imm,
                };
                self.logic_result(i, val);
            },
            // CMPI
            0x0280 => {
                let imm = (self.fetch() as i16 as i64) << 16;
                self.compare(self.ac[i], imm);
            },
            // ANDF
            0x02a0 => {
                let imm = self.fetch();
                self.set_logic_zero(self.acc_mid(i) & imm == 0);
            },
            // ANDCF
            0x02c0 => {
                let imm = self.fetch();
                self.set_logic_zero(self.acc_mid(i) & imm == imm);
            },
            _ => match op {
                // IFcc
                0x0270..=0x027f => if !self.condition(op) {
                    self.skip();
                },
                // Jcc
                0x0290..=0x029f => {
                    let dest = self.fetch();
                    if self.condition(op) {
                        self.pc = dest;
                    }
                },
                // CALLcc
                0x02b0..=0x02bf => {
                    let dest = self.fetch();
                    if self.condition(op) {
                        self.push(ST_CALL, self.pc);
                        self.pc = dest;
                    }
                },
                // LSRN, ASRN
                0x02ca | 0x02cb => {
                    // Note that the direction is opposite to that of the *NRX/*NR forms
                    let shift = -shift7(self.acc_mid(1));
                    let val = if op == 0x02ca { lsh40(self.ac[0], shift) } else { ash40(self.ac[0], shift) };
                    self.set_acc(0, val);
                },
                // RETcc
                0x02d0..=0x02df => if self.condition(op) {
                    self.pc = self.pop(ST_CALL);
                },
                // RTIcc
                0x02f0..=0x02ff => if self.condition(op) {
                    self.sr = self.pop(ST_DATA);
                    self.pc = self.pop(ST_CALL);
                },
                _ => self.unknown(op),
            },
        }
    }

    /// 0x1000 - 0x1fff
    fn exec_group1(&mut self, host: &DspHost, op: u16) {
        match op >> 8 {
            // LOOPI
            0x10 => {
                let end = self.pc;
                self.start_loop(op & 0xff, end);
            },
            // BLOOPI
            0x11 => {
                let end = self.fetch();
                self.start_loop(op & 0xff, end);
            },
            // SBCLR, SBSET
            0x12 => self.sr &= !(1 << ((op & 7) + 6)),
            0x13 => self.sr |= 1 << ((op & 7) + 6),
            // LSL, LSR, ASL, ASR
            0x14 | 0x15 => {
                let i = ((op >> 8) & 1) as usize;
                let left = (op & 0x3f) as i32;
                let right = if left == 0 { 0 } else { left - 0x40 };
                let val = match (op >> 6) & 3 {
                    1 => lsh40(self.ac[i], right),
                    3 => ash40(self.ac[i], right),
                    _ => self.ac[i] << left,
                };
                self.set_acc(i, val);
            },
            // SI
            0x16 => {
                let imm = self.fetch();
                self.dmem_write(host, op as i8 as u16, imm);
            },
            // JMPRcc, CALLRcc
            0x17 => {
                if self.condition(op) {
                    let dest = self.read_reg(((op >> 5) & 7) as u8);
                    if op & 0x10 != 0 {
                        self.push(ST_CALL, self.pc);
                    }
                    self.pc = dest;
                }
            },
            // LRR, LRRD, LRRI, LRRN
            0x18 | 0x19 => {
                let ar = ((op >> 5) & 3) as usize;
                let dreg = (op & 0x1f) as u8;
                let addr = self.ar[ar];
                let val = self.dmem_read(host, addr);
                self.load_reg(dreg, val);
                self.step_ar(ar, (op >> 7) & 3);
            },
            // SRR, SRRD, SRRI, SRRN
            0x1a | 0x1b => {
                let ar = ((op >> 5) & 3) as usize;
                let val = self.read_reg((op & 0x1f) as u8);
                let addr = self.ar[ar];
                self.dmem_write(host, addr, val);
                self.step_ar(ar, (op >> 7) & 3);
            },
            // MRR
            _ => {
                let val = self.read_reg((op & 0x1f) as u8);
                self.load_reg(((op >> 5) & 0x1f) as u8, val);
            },
        }
    }

    fn step_ar(&mut self, ar: usize, mode: u16) {
        match mode {
            1 => self.ar[ar] = self.dec_ar(ar),
            2 => self.ar[ar] = self.inc_ar(ar),
            3 => self.ar[ar] = self.add_ar(ar, self.ix[ar]),
            _ => {},
        }
    }

    /// 0x2000 - 0x2fff: LRS, SRSH, SRS
    fn exec_short_mem(&mut self, host: &DspHost, op: u16) {
        let addr = (self.cr << 8) | (op & 0xff);
        match op >> 8 {
            0x20..=0x27 => {
                let val = self.dmem_read(host, addr);
                self.load_reg(REG_AXL0 + ((op >> 8) & 7) as u8, val);
            },
            0x28..=0x29 => {
                let val = self.read_reg(0x10 + ((op >> 8) & 1) as u8);
                self.dmem_write(host, addr, val);
            },
            0x2c..=0x2f => {
                let val = self.read_reg(REG_ACL0 + ((op >> 8) & 3) as u8);
                self.dmem_write(host, addr, val);
            },
            _ => self.unknown(op),
        }
    }

    /// Load two operands at once; `ax` selects the LDAX forms
    fn ext_load_dual(&mut self, host: &DspHost, ext: u16, wb: &mut WriteBack) {
        let ax = ext & 3 == 3;
        let (src, first, second) = if ax {
            let src = ((ext >> 5) & 1) as usize;
            let r = ((ext >> 4) & 1) as u8;
            (src, 0x1a + r, REG_AXL0 + r)
        } else {
            let d = ((ext >> 5) & 1) as u8;
            let r = ((ext >> 4) & 1) as u8;
            ((ext & 3) as usize, REG_AXL0 + (d << 1), 0x19 + (r << 1))
        };
        let addr = self.ar[src];
        let val = self.dmem_read(host, addr);
        wb.push(first, val);
        // the second load uses the first address if both are in the same 1k region
        let addr2 = if addr >> 10 == self.ar[3] >> 10 { addr } else { self.ar[3] };
        let val = self.dmem_read(host, addr2);
        wb.push(second, val);
        let next = if ext & 0x4 != 0 { self.add_ar(src, self.ix[src]) } else { self.inc_ar(src) };
        wb.push(src as u8, next);
        let next = if ext & 0x8 != 0 { self.add_ar(3, self.ix[3]) } else { self.inc_ar(3) };
        wb.push(3, next);
    }

    fn exec_ext(&mut self, host: &DspHost, ext: u16, wb: &mut WriteBack) {
        let ar = (ext & 3) as usize;
        match ext {
            0x00..=0x03 => {},
            0x04..=0x07 => wb.push(ar as u8, self.dec_ar(ar)),
            0x08..=0x0b => wb.push(ar as u8, self.inc_ar(ar)),
            0x0c..=0x0f => wb.push(ar as u8, self.add_ar(ar, self.ix[ar])),
            // MV
            0x10..=0x1f => {
                let val = self.read_reg(REG_ACL0 + (ext & 3) as u8);
                wb.push(REG_AXL0 + ((ext >> 2) & 3) as u8, val);
            },
            // S, SN
            0x20..=0x3f => {
                let val = self.read_reg(REG_ACL0 + ((ext >> 3) & 3) as u8);
                let addr = self.ar[ar];
                self.dmem_write(host, addr, val);
                let next = if ext & 4 != 0 { self.add_ar(ar, self.ix[ar]) } else { self.inc_ar(ar) };
                wb.push(ar as u8, next);
            },
            // L, LN
            0x40..=0x7f => {
                let dreg = REG_AXL0 + ((ext >> 3) & 7) as u8;
                let addr = self.ar[ar];
                let val = self.dmem_read(host, addr);
                if dreg >= REG_ACM0 && self.sr & SR_40_MODE != 0 {
                    let i = dreg - REG_ACM0;
                    wb.push(0x10 + i, if val & 0x8000 != 0 { 0xffff } else { 0 });
                    wb.push(dreg, val);
                    wb.push(REG_ACL0 + i, 0);
                } else {
                    wb.push(dreg, val);
                }
                let next = if ext & 4 != 0 { self.add_ar(ar, self.ix[ar]) } else { self.inc_ar(ar) };
                wb.push(ar as u8, next);
            },
            // LS, SL and variants: one load and one store using $ar0 and $ar3
            0x80..=0xbf => {
                let val = self.read_reg(REG_ACM0 + (ext & 1) as u8);
                let dreg = REG_AXL0 + ((ext >> 4) & 3) as u8;
                let (store, load) = if ext & 2 != 0 { (0, 3) } else { (3, 0) };
                let addr = self.ar[store];
                self.dmem_write(host, addr, val);
                let addr = self.ar[load];
                let val = self.dmem_read(host, addr);
                wb.push(dreg, val);
                let next = if ext & 8 != 0 { self.add_ar(3, self.ix[3]) } else { self.inc_ar(3) };
                wb.push(3, next);
                let next = if ext & 4 != 0 { self.add_ar(0, self.ix[0]) } else { self.inc_ar(0) };
                wb.push(0, next);
            },
            _ => self.ext_load_dual(host, ext, wb),
        }
    }

    /// 0x3000 - 0xffff, the opcodes which may be extended
    fn exec_arith(&mut self, op: u16) {
        // accumulator selected by bit 8 or bit 11, depending on the instruction
        let d = ((op >> 8) & 1) as usize;
        let h = ((op >> 11) & 1) as usize;
        let s = ((op >> 9) & 1) as usize;
        let hi = (op >> 8) as u8;
        match hi {
            // logic with $axS.h
            0x30..=0x3b if op & 0x80 == 0 => {
                let mid = self.acc_mid(d);
                let val = match hi & 0xfc {
                    0x30 => mid ^ self.axh[s],
                    0x34 => mid & self.axh[s],
                    _ => mid | self.axh[s],
                };
                self.logic_result(d, val);
            },
            // logic between accumulators, and NOT
            0x30..=0x31 => self.logic_result(d, self.acc_mid(d) ^ self.acc_mid(1 - d)),
            0x32..=0x33 => self.logic_result(d, !self.acc_mid(d)),
            0x3c..=0x3d if op & 0x80 == 0 => self.logic_result(d, self.acc_mid(d) & self.acc_mid(1 - d)),
            0x3e..=0x3f if op & 0x80 == 0 => self.logic_result(d, self.acc_mid(d) | self.acc_mid(1 - d)),
            // LSRNRX, ASRNRX
            0x34..=0x3b => {
                let shift = shift7(self.axh[s]);
                let val = if hi < 0x38 { lsh40(self.ac[d], shift) } else { ash40(self.ac[d], shift) };
                self.set_acc(d, val);
            },
            // LSRNR, ASRNR
            0x3c..=0x3f => {
                let shift = shift7(self.acc_mid(1 - d));
                let val = if hi < 0x3e { lsh40(self.ac[d], shift) } else { ash40(self.ac[d], shift) };
                self.set_acc(d, val);
            },
            // ADDR, SUBR, MOVR
            0x40..=0x47 => self.add_acc(d, self.ax_part((op >> 9) & 3)),
            0x50..=0x57 => self.sub_acc(d, self.ax_part((op >> 9) & 3)),
            0x60..=0x67 => self.set_acc(d, self.ax_part((op >> 9) & 3)),
            // ADDAX, SUBAX, MOVAX
            0x48..=0x4b => self.add_acc(d, self.acx(s)),
            0x58..=0x5b => self.sub_acc(d, self.acx(s)),
            0x68..=0x6b => self.set_acc(d, self.acx(s)),
            // ADD, SUB, MOV
            0x4c..=0x4d => self.add_acc(d, self.ac[1 - d]),
            0x5c..=0x5d => self.sub_acc(d, self.ac[1 - d]),
            0x6c..=0x6d => self.set_acc(d, self.ac[1 - d]),
            // ADDP, SUBP, MOVP
            0x4e..=0x4f => self.add_acc(d, self.product()),
            0x5e..=0x5f => self.sub_acc(d, self.product()),
            0x6e..=0x6f => self.set_acc(d, self.product()),
            // ADDAXL
            0x70..=0x73 => self.add_acc(d, self.axl[s] as i64),
            // INCM, INC, DECM, DEC
            0x74..=0x75 => self.add_acc(d, 0x10000),
            0x76..=0x77 => self.add_acc(d, 1),
            0x78..=0x79 => self.sub_acc(d, 0x10000),
            0x7a..=0x7b => self.sub_acc(d, 1),
            // NEG
            0x7c..=0x7d => {
                let acc = self.ac[d];
                self.ac[d] = sext40(-acc);
                self.sub_flags(0, acc, self.ac[d]);
            },
            // MOVNP
            0x7e..=0x7f => self.set_acc(d, -self.product()),
            // NX
            0x80 | 0x88 => {},
            // CLR
            0x81 | 0x89 => self.set_acc(h, 0),
            // CMP
            0x82 => self.compare(self.ac[0], self.ac[1]),
            // MULAXH
            0x83 => self.set_product(self.multiply(self.axh[0], self.axh[0], 0)),
            // CLRP
            0x84 => {
                self.prod_l = 0x0000;
                self.prod_m = 0xfff0;
                self.prod_h = 0x00ff;
                self.prod_m2 = 0x0010;
            },
            // TSTPROD
            0x85 => self.flags64(self.product(), false, false),
            // TSTAXH
            0x86..=0x87 => self.flags16(self.axh[d], false),
            // M2, M0, CLR15, SET15, SET16, SET40
            0x8a => self.sr &= !SR_MUL_MODIFY,
            0x8b => self.sr |= SR_MUL_MODIFY,
            0x8c => self.sr &= !SR_MUL_UNSIGNED,
            0x8d => self.sr |= SR_MUL_UNSIGNED,
            0x8e => self.sr &= !SR_40_MODE,
            0x8f => self.sr |= SR_40_MODE,
            // MUL
            0x90 | 0x98 => self.set_product(self.multiply(self.axh[h], self.axl[h], 0)),
            // ASR16
            0x91 | 0x99 => self.set_acc(h, self.ac[h] >> 16),
            // MULMVZ, MULAC, MULMV
            0x92..=0x97 | 0x9a..=0x9f => {
                let acc = match hi & 0x6 {
                    0x2 => round40(self.product()),
                    0x4 => self.ac[d] + self.product(),
                    _ => self.product(),
                };
                let prod = self.multiply(self.axl[h], self.axh[h], 0);
                self.set_product(prod);
                self.set_acc(d, acc);
            },
            // ABS
            0xa1 | 0xa9 => {
                let val = self.ac[h].abs();
                self.set_acc(h, val);
            },
            // TST
            0xb1 | 0xb9 => self.flags64(self.ac[h], false, false),
            // MULX, MULXMVZ, MULXAC, MULXMV
            0xa0..=0xbf => {
                let acc = match hi & 0x6 {
                    0x2 => Some(round40(self.product())),
                    0x4 => Some(self.ac[d] + self.product()),
                    0x6 => Some(self.product()),
                    _ => None,
                };
                let prod = self.mulx_product(op & 0x1000 != 0, op & 0x0800 != 0);
                self.set_product(prod);
                if let Some(acc) = acc {
                    self.set_acc(d, acc);
                }
            },
            // CMPAXH
            0xc1 | 0xc9 | 0xd1 | 0xd9 => {
                let ax = (self.axh[((op >> 12) & 1) as usize] as i16 as i64) << 16;
                self.compare(self.ac[h], ax);
            },
            // MULC, MULCMVZ, MULCAC, MULCMV
            0xc0..=0xdf => {
                let acc = match hi & 0x6 {
                    0x2 => Some(round40(self.product())),
                    0x4 => Some(self.ac[d] + self.product()),
                    0x6 => Some(self.product()),
                    _ => None,
                };
                let accm = self.acc_mid(((op >> 12) & 1) as usize);
                let prod = self.multiply(accm, self.axh[h], 0);
                self.set_product(prod);
                if let Some(acc) = acc {
                    self.set_acc(d, acc);
                }
            },
            // MADDX, MSUBX
            0xe0..=0xe7 => {
                let a = if s != 0 { self.axh[0] } else { self.axl[0] };
                let b = if d != 0 { self.axh[1] } else { self.axl[1] };
                self.accumulate_product(a, b, hi >= 0xe4);
            },
            // MADDC, MSUBC
            0xe8..=0xef => self.accumulate_product(self.acc_mid(s), self.axh[d], hi >= 0xec),
            // LSL16, LSR16
            0xf0..=0xf1 => self.set_acc(d, self.ac[d] << 16),
            0xf4..=0xf5 => self.set_acc(d, lsh40(self.ac[d], -16)),
            // MADD, MSUB
            0xf2..=0xf3 => self.accumulate_product(self.axl[d], self.axh[d], false),
            0xf6..=0xf7 => self.accumulate_product(self.axl[d], self.axh[d], true),
            // ADDPAXZ
            0xf8..=0xfb => {
                let old = self.product();
                self.ac[d] = sext40(round40(old) + (self.acx(s) & !0xffff));
                self.flags64(self.ac[d], old as u64 > self.ac[d] as u64, false);
            },
            // CLRL
            0xfc..=0xfd => self.set_acc(d, round40(self.ac[d])),
            // MOVPZ
            0xfe..=0xff => self.set_acc(d, round40(self.product())),
            _ => self.unknown(op),
        }
    }

    fn accumulate_product(&mut self, a: u16, b: u16, subtract: bool) {
        let prod = self.multiply(a, b, 0);
        let prod = if subtract { self.product() - prod } else { self.product() + prod };
        self.set_product(prod);
    }
}
