
use ironic_core::cpu::Cpu;
use crate::bits::arm::*;
use crate::interp::DispatchRes;

pub fn smull(cpu: &mut Cpu, op: SignedMlBits) -> DispatchRes {
    let res = (cpu.reg[op.rm()] as i32 as i64)
        .wrapping_mul(cpu.reg[op.rn()] as i32 as i64) as u64;
    cpu.reg[op.rdhi()] = (res >> 32) as u32;
    cpu.reg[op.rdlo()] = res as u32;
    if op.s() {
        cpu.reg.cpsr.set_n(res & (1 << 63) != 0);
        cpu.reg.cpsr.set_z(res == 0);
    }
    DispatchRes::RetireOk
}

pub fn smlal(cpu: &mut Cpu, op: SignedMlBits) -> DispatchRes {
    let product = (cpu.reg[op.rm()] as i32 as i64)
        .wrapping_mul(cpu.reg[op.rn()] as i32 as i64) as u64;
    let existing = ((cpu.reg[op.rdhi()] as u64) << 32) | cpu.reg[op.rdlo()] as u64;
    let res = existing.wrapping_add(product);
    cpu.reg[op.rdhi()] = (res >> 32) as u32;
    cpu.reg[op.rdlo()] = res as u32;
    if op.s() {
        cpu.reg.cpsr.set_n(res & (1 << 63) != 0);
        cpu.reg.cpsr.set_z(res == 0);
    }
    DispatchRes::RetireOk
}

pub fn umull(cpu: &mut Cpu, op: SignedMlBits) -> DispatchRes {
    let rm_val = cpu.reg[op.rm()] as u64;
    let rn_val = cpu.reg[op.rn()] as u64;
    let res = rm_val * rn_val;

    let res_hi = ((res & 0xffff_ffff_0000_0000) >> 32) as u32;
    let res_lo =  (res & 0x0000_0000_ffff_ffff) as u32;
    cpu.reg[op.rdhi()] = res_hi;
    cpu.reg[op.rdlo()] = res_lo;
    if op.s() {
        cpu.reg.cpsr.set_n((res_hi & 0x8000_0000) != 0);
        cpu.reg.cpsr.set_z((res_hi == 0) && (res_lo == 0));
    }
    DispatchRes::RetireOk
}


pub fn mul(cpu: &mut Cpu, op: MulBits) -> DispatchRes {
    let rm_val = cpu.reg[op.rm()] as u64;
    let rn_val = cpu.reg[op.rn()] as u64;
    let res = ((rm_val * rn_val) & 0x0000_0000_ffff_ffff) as u32;
    cpu.reg[op.rd()] = res;
    if op.s() {
        cpu.reg.cpsr.set_n((res & 0x8000_0000) != 0);
        cpu.reg.cpsr.set_z(res == 0);
    }
    DispatchRes::RetireOk
}

pub fn mla(cpu: &mut Cpu, op: MlaBits) -> DispatchRes {
    if op.rd() == 15 {
        return DispatchRes::FatalErr(anyhow::anyhow!("mla can not use PC as destination register"));
    }
    let factor1 = cpu.reg[op.rn()] as u64;
    let factor2 = cpu.reg[op.rm()] as u64;
    let addend  = cpu.reg[op.ra()] as u64;
    let val = ((factor1 * factor2 + addend) & 0xffffffff) as u32;
    cpu.reg[op.rd()] = val;
    if op.s() {
        cpu.reg.cpsr.set_n((val & 0x8000_0000) != 0);
        cpu.reg.cpsr.set_z(val == 0);
    }
    DispatchRes::RetireOk
}

pub fn umlal(cpu: &mut Cpu, op: SignedMlBits) -> DispatchRes {
    let rm_val = cpu.reg[op.rm()] as u64;
    let rn_val = cpu.reg[op.rn()] as u64;
    let existing: u64 = ((cpu.reg[op.rdhi()] as u64) << 32) | cpu.reg[op.rdlo()] as u64;

    let res = (rm_val*rn_val)+existing;
    let res_hi = ((res & 0xffff_ffff_0000_0000) >> 32) as u32;
    let res_lo =  (res & 0x0000_0000_ffff_ffff) as u32;

    cpu.reg[op.rdhi()] = res_hi;
    cpu.reg[op.rdlo()] = res_lo;
    if op.s() {
        cpu.reg.cpsr.set_n((res_hi & 0x8000_0000) != 0);
        cpu.reg.cpsr.set_z((res_hi == 0) && (res_lo == 0));
    }
    DispatchRes::RetireOk
}

pub fn smulbb(cpu: &mut Cpu, op: SmulbbBits) -> DispatchRes {
    let lhs = (cpu.reg[op.rm()] >> if op.m() { 16 } else { 0 }) as i16 as i32;
    let rhs = (cpu.reg[op.rn()] >> if op.n() { 16 } else { 0 }) as i16 as i32;
    cpu.reg[op.rd()] = lhs.wrapping_mul(rhs) as u32;
    DispatchRes::RetireOk
}

pub fn smlaxy(cpu: &mut Cpu, op: SmlaxyBits) -> DispatchRes {
    let operand1 = (cpu.reg[op.rn()] >> if op.x() { 16 } else { 0 }) as i16 as i32;
    let operand2 = (cpu.reg[op.rm()] >> if op.y() { 16 } else { 0 }) as i16 as i32;
    let acc = cpu.reg[op.ra()] as i32;
    let mul = (operand1 * operand2) as i32;
    let (res, overflow) = mul.overflowing_add(acc);
    if overflow {
        cpu.reg.cpsr.set_q(true);
    }
    cpu.reg[op.rd()] = res as u32;
    DispatchRes::RetireOk
}
