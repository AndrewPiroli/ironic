//! Implementation of the memory-management unit.

pub mod prim;

use crate::cpu::mmu::prim::*;
use crate::cpu::Cpu;
use crate::bus::Bus;
use crate::bus::prim::Requester;
use crate::bus::decode::{decode_ram_addr, mem1_oob};
use crate::bus::prim::{Device, MemDevice};

use parking_lot::RawRwLock;
use parking_lot::lock_api::RwLockReadGuard;

use anyhow::{bail, Context};

pub(crate) struct Translation {
    pub paddr: u32,
    pub cacheable: bool,
}

/// These are the top-level "public" functions providing read/write accesses.
impl Cpu {
    pub fn read32(&self, addr: u32) -> anyhow::Result<u32> {
        let paddr = self.translate(TLBReq::new(addr, Access::Read))?;
        if let Some(handle) = decode_ram_addr(paddr) {
            let off = (paddr & handle.mask) as usize;
            return match handle.dev {
                Device::Mem(MemDevice::Mem1) => {
                    if mem1_oob(off, 4) { return Ok(0xffff_ffff); }
                    Ok(self.mem1.read().read::<u32>(off)?)
                },
                Device::Mem(MemDevice::Mem2) => Ok(self.mem2.read().read::<u32>(off)?),
                _ => unreachable!(),
            };
        }
        let res = self.bus.read().read32(Requester::Arm, paddr)?;
        Ok(res)
    }
    pub fn read16(&self, addr: u32) -> anyhow::Result<u16> {
        let paddr = self.translate(TLBReq::new(addr, Access::Read))?;
        if let Some(handle) = decode_ram_addr(paddr) {
            let off = (paddr & handle.mask) as usize;
            return match handle.dev {
                Device::Mem(MemDevice::Mem1) => {
                    if mem1_oob(off, 2) { return Ok(0xffff); }
                    Ok(self.mem1.read().read::<u16>(off)?)
                },
                Device::Mem(MemDevice::Mem2) => Ok(self.mem2.read().read::<u16>(off)?),
                _ => unreachable!(),
            };
        }
        let res = self.bus.read().read16(Requester::Arm, paddr)?;
        Ok(res)
    }
    pub fn read8(&self, addr: u32) -> anyhow::Result<u8> {
        let paddr = self.translate(TLBReq::new(addr, Access::Read))?;
        if let Some(handle) = decode_ram_addr(paddr) {
            let off = (paddr & handle.mask) as usize;
            return match handle.dev {
                Device::Mem(MemDevice::Mem1) => {
                    if mem1_oob(off, 1) { return Ok(0xff); }
                    Ok(self.mem1.read().read::<u8>(off)?)
                },
                Device::Mem(MemDevice::Mem2) => Ok(self.mem2.read().read::<u8>(off)?),
                _ => unreachable!(),
            };
        }
        let res = self.bus.read().read8(Requester::Arm, paddr)?;
        Ok(res)
    }

    pub fn write32(&mut self, addr: u32, val: u32) -> anyhow::Result<()> {
        let paddr = self.translate(TLBReq::new(addr, Access::Write))?;
        if let Some(handle) = decode_ram_addr(paddr) {
            let off = (paddr & handle.mask) as usize;
            return match handle.dev {
                Device::Mem(MemDevice::Mem1) => {
                    if mem1_oob(off, 4) { return Ok(()); }
                    self.mem1.write().write::<u32>(off, val)
                },
                Device::Mem(MemDevice::Mem2) => self.mem2.write().write::<u32>(off, val),
                _ => unreachable!(),
            };
        }
        self.bus.write().write32(Requester::Arm, paddr, val)
    }
    pub fn write16(&mut self, addr: u32, val: u32) -> anyhow::Result<()> {
        let paddr = self.translate(TLBReq::new(addr, Access::Write))?;
        if let Some(handle) = decode_ram_addr(paddr) {
            let off = (paddr & handle.mask) as usize;
            return match handle.dev {
                Device::Mem(MemDevice::Mem1) => {
                    if mem1_oob(off, 2) { return Ok(()); }
                    self.mem1.write().write::<u16>(off, val as u16)
                },
                Device::Mem(MemDevice::Mem2) => self.mem2.write().write::<u16>(off, val as u16),
                _ => unreachable!(),
            };
        }
        self.bus.write().write16(Requester::Arm, paddr, val as u16)
    }
    pub fn write8(&mut self, addr: u32, val: u32) -> anyhow::Result<()> {
        let paddr = self.translate(TLBReq::new(addr, Access::Write))?;
        if let Some(handle) = decode_ram_addr(paddr) {
            let off = (paddr & handle.mask) as usize;
            return match handle.dev {
                Device::Mem(MemDevice::Mem1) => {
                    if mem1_oob(off, 1) { return Ok(()); }
                    self.mem1.write().write::<u8>(off, val as u8)
                },
                Device::Mem(MemDevice::Mem2) => self.mem2.write().write::<u8>(off, val as u8),
                _ => unreachable!(),
            };
        }
        self.bus.write().write8(Requester::Arm, paddr, val as u8)
    }
}

/// These are the functions used to perform virtual-to-physical translation.
impl Cpu {
    /// Resolve a section descriptor, returning a physical address.
    fn resolve_section(&self, req: TLBReq, d: SectionDescriptor) -> anyhow::Result<Translation> {
        let ctx = self.get_ctx(d.domain());
        if ctx.validate(&req, d.ap()) {
            Ok(Translation { paddr: d.base_addr() | req.vaddr.section_idx(), cacheable: d.cacheable() })
        } else {
            bail!("resolve_section: Domain access faults are unimplemented, vaddr={:08x}", req.vaddr.0)
        }
    }

    /// Resolve a page table descriptor, returning a physical address.
    fn resolve_page_table(&self, req: TLBReq, d: L1Descriptor, bus: &RwLockReadGuard<'_, RawRwLock, Bus>) -> anyhow::Result<Translation> {
        let domain = match d {
            L1Descriptor::Coarse(ref e) => e.domain(),
            L1Descriptor::Fine(ref e)   => e.domain(),
            _ => bail!("resolve_page_table: expected Coarse or Fine descriptor"),
        };
        let desc = match self.l2_fetch(req.vaddr, d, bus) {
            Ok(val) => val,
            Err(reason) => return Err(reason),
        };
        match desc {
            L2Descriptor::SmallPage(entry) => {
                let ctx = self.get_ctx(domain);
                if ctx.validate(&req, entry.get_ap(req.vaddr)) {
                    Ok(Translation { paddr: entry.base_addr() | req.vaddr.small_page_idx(), cacheable: entry.cacheable() })
                } else {
                    dbg!(self.p15.c3_dacr.domain(domain));
                    bail!("resolve_page_table: Domain access faults are unimplemented, vaddr={:08x}", req.vaddr.0)
                }
            },
        }
    }

    /// Get the context for computing permissions associated with some PTE.
    fn get_ctx(&self, dom: u32) -> PermissionContext {
        PermissionContext { 
            domain_mode: self.p15.c3_dacr.domain(dom),
            is_priv: self.reg.cpsr.mode().is_privileged(),
            sysprot: self.p15.c1_ctrl.sysprot_enabled(),
            romprot: self.p15.c1_ctrl.romprot_enabled(),
        }
    }

    /// Given some virtual address, return the first-level PTE.
    fn l1_fetch(&self, vaddr: VirtAddr, bus: &RwLockReadGuard<'_, RawRwLock, Bus>) -> anyhow::Result<L1Descriptor> {
        let addr = (self.p15.read_ttbr() & 0xffff_c000) | vaddr.l1_idx() << 2;
        let val = self.p15.l1_fetch(addr, bus)?;

        let res = L1Descriptor::from_u32(val);
        if let L1Descriptor::Fault(_) = res {
            bail!(format!("pc={:08x} L1 Fault descriptor unimpl, vaddr={:08x}",
                self.read_fetch_pc(), vaddr.0));
        }
        Ok(res)
    }

    /// Given some virtual address and a particular first-level PTE, return
    /// the second-level PTE.
    fn l2_fetch(&self, vaddr: VirtAddr, d: L1Descriptor, bus: &RwLockReadGuard<'_, RawRwLock, Bus>) -> anyhow::Result<L2Descriptor> {
        let addr = match d {
            L1Descriptor::Coarse(e) => {
                e.base_addr() | (vaddr.l2_idx_coarse() << 2)
            },
            L1Descriptor::Fine(e) => {
                e.base_addr() | (vaddr.l2_idx_fine() << 2)
            }
            _ => bail!("l2_fetch requires an L1::Coarse or L1::Fine descriptor"),
        };
        let val = bus.read32(Requester::Arm, addr)?;

        L2Descriptor::from_u32_checked(val).with_context(|| format!("l2_fetch: VirtualAddr: 0x{:x} L1Descriptor: {d:?}", vaddr.0))
    }

    /// Translate a virtual address into a physical address.
    pub fn translate(&self, req: TLBReq) -> anyhow::Result<u32> {
        if !self.p15.c1_ctrl.mmu_enabled() {
            return Ok(req.vaddr.0);
        }
        Ok(self.translate_with_bus(req, &self.bus.read())?.paddr)
    }

    pub(crate) fn translate_with_bus(&self, req: TLBReq, bus: &RwLockReadGuard<'_, RawRwLock, Bus>) -> anyhow::Result<Translation> {
        if self.p15.c1_ctrl.mmu_enabled() {
            match self.l1_fetch(req.vaddr, bus)? {
                L1Descriptor::Section(entry) => Ok(self.resolve_section(req, entry)?),
                L1Descriptor::Coarse(entry) => self.resolve_page_table(req, L1Descriptor::Coarse(entry), bus),
                L1Descriptor::Fine(entry) => self.resolve_page_table(req, L1Descriptor::Fine(entry), bus),
                other => bail!("TLB first-level descriptor {other:?} unimplemented"),
            }
        } else {
            Ok(Translation { paddr: req.vaddr.0, cacheable: true })
        }
    }
}

