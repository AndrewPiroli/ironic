//! ## Notes
//! I've re-written this code more times than I'd like to admit, in an attempt
//! to make it less ugly. I guess this is fine.

use anyhow::bail;

use crate::bus::*;
use crate::bus::prim::*;

/// Top-level read/write functions for performing physical memory accesses.
impl Bus {
    /// Memory Read for execution
    pub(crate) fn fetch_memory<R>(&self, addr: u32, len: usize, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let handle = self.decode_phys_addr(addr)?;
        let off = (addr & handle.mask) as usize;
        let end = off.checked_add(len)?;
        match handle.dev {
            Device::Mem(MemDevice::MaskRom) => Some(f(self.mrom.data.get(off..end)?)),
            Device::Mem(MemDevice::Sram0) => Some(f(self.sram0.data.get(off..end)?)),
            Device::Mem(MemDevice::Sram1) => Some(f(self.sram1.data.get(off..end)?)),
            Device::Mem(MemDevice::Mem1) => Some(f(self.mem1.read().data.get(off..end)?)),
            Device::Mem(MemDevice::Mem2) => Some(f(self.mem2.read().data.get(off..end)?)),
            Device::Io(_) => None,
        }
    }

    pub(crate) fn same_fetchable_memory(&self, start: u32, addr: u32, distance: usize) -> bool {
        let (Some(a), Some(b)) = (self.decode_phys_addr(start), self.decode_phys_addr(addr)) else {
            return false;
        };
        matches!((a.dev, b.dev), (Device::Mem(x), Device::Mem(y)) if x == y)
            && (start & a.mask) as usize + distance == (addr & b.mask) as usize
    }

    pub(crate) fn line_for_instr(&self, addr: u32) -> Option<[u8; 32]> {
        let last = addr.checked_add(31)?;
        if !self.same_fetchable_memory(addr, last, 31) {
            return None;
        }
        self.fetch_memory(addr, 32, |b| b.try_into().ok())?
    }

    /// Helper for external software to write code and clear the icache
    pub fn patch_code(&mut self, addr: u32, bytes: &[u8]) -> anyhow::Result<()> {
        if bytes.is_empty() || self.fetch_memory(addr, bytes.len(), |b| b == bytes) == Some(true) {
            return Ok(());
        }
        if self.fetch_memory(addr, bytes.len(), |_| ()).is_none() {
            bail!("Code patch requires backed memory at {addr:08x}");
        }
        self.dma_write(Requester::Debugger, addr, bytes)?;
        self.cache_control.invalidate();
        Ok(())
    }

    /// Perform a 32-bit physical memory read.
    pub fn read32(&self, requester: Requester, addr: u32) -> anyhow::Result<u32> {
        let msg = self.do_read(requester, addr, BusWidth::W)?;
        match msg {
            BusPacket::Word(res) => Ok(res),
            _ => unreachable!(),
        }
    }

    /// Perform a 16-bit physical memory read.
    pub fn read16(&self, requester: Requester, addr: u32) -> anyhow::Result<u16> {
        let msg = self.do_read(requester, addr, BusWidth::H)?;
        match msg {
            BusPacket::Half(res) => Ok(res),
            _ => unreachable!(),
        }
    }

    /// Perform an 8-bit physical memory read.
    pub fn read8(&self, requester: Requester, addr: u32) -> anyhow::Result<u8> {
        let msg = self.do_read(requester, addr, BusWidth::B)?;
        match msg {
            BusPacket::Byte(res) => Ok(res),
            _ => unreachable!(),
        }
    }

    /// Perform a 32-bit physical memory write.
    pub fn write32(&mut self, requester: Requester, addr: u32, val: u32) -> anyhow::Result<()> {
        self.do_write(requester, addr, BusPacket::Word(val))
    }
    /// Perform a 16-bit physical memory write.
    pub fn write16(&mut self, requester: Requester, addr: u32, val: u16) -> anyhow::Result<()> {
        self.do_write(requester, addr, BusPacket::Half(val))
    }
    /// Perform an 8-bit physical memory write.
    pub fn write8(&mut self, requester: Requester, addr: u32, val: u8) -> anyhow::Result<()> {
        self.do_write(requester, addr, BusPacket::Byte(val))
    }

    /// Perform a DMA write operation.
    pub fn dma_write(&mut self, requester: Requester, addr: u32, buf: &[u8]) -> anyhow::Result<()> {
        self.do_dma_write(requester, addr, buf)
    }
    /// Perform a DMA read operation.
    pub fn dma_read(&self, requester: Requester, addr: u32, buf: &mut [u8]) -> anyhow::Result<()> {
        self.do_dma_read(requester, addr, buf)
    }

}

impl Bus {
    /// Derive the security attributes placed on a transaction.
    fn access_context(&self, requester: Requester, addr: u32, dev: Device) -> AccessContext {
        if !matches!(dev, Device::Io(_)) || (addr & 0xff00_0000) != 0x0d00_0000 {
            return AccessContext::new(requester, None);
        }

        AccessContext::ahb(
            requester,
            (addr & 0x0080_0000) != 0,
            (self.hlwd.busctrl.ahbprot & (1 << 31)) != 0,
        )
    }

    /// Dispatch a physical read access (to memory, or some I/O device).
    fn do_read(&self, requester: Requester, addr: u32, width: BusWidth) -> anyhow::Result<BusPacket> {
        let handle = match self.decode_phys_addr(addr) {
            Some (h)=> {h},
            None => { bail!("Unresolved physical address {addr:08x}. current cycle count: {}", self.cycle.load(std::sync::atomic::Ordering::Relaxed)); }
        };

        let access = self.access_context(requester, addr, handle.dev);
        let off = (addr & handle.mask) as usize;
        let resp = match handle.dev {
            Device::Mem(dev) => self.do_mem_read(access, dev, off, width)?,
            Device::Io(dev) => self.do_mmio_read(access, dev, off, width)?,
        };
        Ok(resp)
    }

    /// Dispatch a physical write access (to memory, or some I/O device).
    fn do_write(&mut self, requester: Requester, addr: u32, msg: BusPacket) -> anyhow::Result<()> {
        let handle = match self.decode_phys_addr(addr) {
            Some(val) => val,
            None => { bail!("Unresolved physical address {addr:08x}"); },
        };

        let access = self.access_context(requester, addr, handle.dev);
        let off = (addr & handle.mask) as usize;
        match handle.dev {
            Device::Mem(dev) => self.do_mem_write(access, dev, off, msg)?,
            Device::Io(dev) => self.do_mmio_write(access, dev, off, msg)?,
        };
        Ok(())
    }
}

impl Bus {
    /// Dispatch a physical read access to some memory device.
    fn do_mem_read(&self, _access: AccessContext, dev: MemDevice, off: usize, width: BusWidth) -> anyhow::Result<BusPacket> {
        use MemDevice::*;
        use BusPacket::*;

        let width_len = match width {
            BusWidth::W => 4,
            BusWidth::H => 2,
            BusWidth::B => 1,
            BusWidth::_32B => bail!("Invalid Access Width for memory reads"),
        };
        if dev == Mem1 && crate::bus::decode::mem1_oob(off, width_len) { // TODO: should this return entropy?
            return Ok(match width {
                BusWidth::W => Word(0xffff_ffff),
                BusWidth::H => Half(0xffff),
                BusWidth::B => Byte(0xff),
                BusWidth::_32B => unreachable!(),
            });
        }

        let mem1_guard;
        let mem2_guard;
        let target_ref = match dev {
            MaskRom => &self.mrom,
            Sram0   => &self.sram0,
            Sram1   => &self.sram1,
            Mem1    => { mem1_guard = self.mem1.read(); &*mem1_guard },
            Mem2    => { mem2_guard = self.mem2.read(); &*mem2_guard },
        };
        Ok(match width {
            BusWidth::W => Word(target_ref.read::<u32>(off)?),
            BusWidth::H => Half(target_ref.read::<u16>(off)?),
            BusWidth::B => Byte(target_ref.read::<u8>(off)?),
            BusWidth::_32B => unreachable!(),
        })
    }

    /// Dispatch a physical write access to some memory device.
    fn do_mem_write(&mut self, _access: AccessContext, dev: MemDevice, off: usize, msg: BusPacket) -> anyhow::Result<()> {
        use MemDevice::*;
        use BusPacket::*;

        let width_len = match msg {
            Word(_) => 4,
            Half(_) => 2,
            Byte(_) => 1,
            _ => bail!("Invalid write width"),
        };
        if dev == Mem1 && crate::bus::decode::mem1_oob(off, width_len) {
            return Ok(());
        }

        let mut mem1_guard;
        let mut mem2_guard;
        let target_ref = match dev {
            MaskRom => { bail!("Writes on mask ROM are unsupported"); },
            Sram0   => &mut self.sram0,
            Sram1   => &mut self.sram1,
            Mem1    => { mem1_guard = self.mem1.write(); &mut *mem1_guard },
            Mem2    => { mem2_guard = self.mem2.write(); &mut *mem2_guard },
        };
        match msg {
            Word(val) => target_ref.write::<u32>(off, val)?,
            Half(val) => target_ref.write::<u16>(off, val)?,
            Byte(val) => target_ref.write::<u8>(off, val)?,
            _ => bail!("Invalid write width"),
        };
        Ok(())
    }

    fn do_mem_dma_write(&mut self, _access: AccessContext, dev: MemDevice, off: usize, buf: &[u8]) -> anyhow::Result<()> {
        if dev == MemDevice::Mem1 && crate::bus::decode::mem1_oob(off, buf.len()) {
            return Ok(());
        }
        match dev {
            MemDevice::MaskRom => bail!("Bus error: DMA write on mask ROM"),
            MemDevice::Sram0 => self.sram0.write_buf(off, buf)?,
            MemDevice::Sram1 => self.sram1.write_buf(off, buf)?,
            MemDevice::Mem1 => self.mem1.write().write_buf(off, buf)?,
            MemDevice::Mem2 => self.mem2.write().write_buf(off, buf)?,
        }
        Ok(())
    }

    fn do_mem_dma_read(&self, _access: AccessContext, dev: MemDevice, off: usize, buf: &mut [u8]) -> anyhow::Result<()> {
        if dev == MemDevice::Mem1 && crate::bus::decode::mem1_oob(off, buf.len()) {
            buf.fill(0xff);
            return Ok(());
        }
        match dev {
            MemDevice::MaskRom => bail!("Bus error: DMA read on mask ROM"),
            MemDevice::Sram0 => self.sram0.read_buf(off, buf)?,
            MemDevice::Sram1 => self.sram1.read_buf(off, buf)?,
            MemDevice::Mem1 => self.mem1.read().read_buf(off, buf)?,
            MemDevice::Mem2 => self.mem2.read().read_buf(off, buf)?,
        }
        Ok(())
    }
}

impl Bus {
    /// Dispatch a DMA write to some memory device.
    fn do_dma_write(&mut self, requester: Requester, addr: u32, buf: &[u8]) -> anyhow::Result<()> {
        let access = AccessContext::new(requester, None);
        // SRAM DMA check - not sure about this one
        if self.resolve_dma_sram(addr).is_some() {
            let mut addr = addr;
            let mut buf = buf;
            while !buf.is_empty() {
                let Some((dev, off, available)) = self.resolve_dma_sram(addr) else {
                    bail!("DMA write crossed the end of the SRAM aperture at {addr:08x}");
                };
                let len = available.min(buf.len());
                self.do_mem_dma_write(access, dev, off, &buf[..len])?;
                addr = addr.checked_add(len as u32)
                    .ok_or_else(|| anyhow::anyhow!("DMA write address overflow"))?;
                buf = &buf[len..];
            }
            return Ok(());
        }

        let handle = match self.decode_phys_addr(addr){
            Some(val) => val,
            None => {
                bail!("Unresolved physical address {addr:08x}");
            }
        };

        let off = (addr & handle.mask) as usize;
        match handle.dev {
            Device::Mem(dev) => self.do_mem_dma_write(access, dev, off, buf)?,
            Device::Io(dev) => {
                let Ok(burst) = <[u8; 32]>::try_from(buf) else {
                    bail!("Bus error: unsupported {}B DMA write to I/O device {dev:?}", buf.len());
                };
                let mmio_access = self.access_context(requester, addr, handle.dev);
                self.do_mmio_write(mmio_access, dev, off, BusPacket::_32Byte(burst))?;
            },
        }
        Ok(())
    }

    /// Dispatch a DMA read to some memory device.
    fn do_dma_read(&self, requester: Requester, addr: u32, buf: &mut [u8]) -> anyhow::Result<()> {
        let access = AccessContext::new(requester, None);
        // SRAM DMA check - not sure about this one
        if self.resolve_dma_sram(addr).is_some() {
            let mut addr = addr;
            let mut buf = buf;
            while !buf.is_empty() {
                let Some((dev, off, available)) = self.resolve_dma_sram(addr) else {
                    bail!("DMA read crossed the end of the SRAM aperture at {addr:08x}");
                };
                let len = available.min(buf.len());
                self.do_mem_dma_read(access, dev, off, &mut buf[..len])?;
                addr = addr.checked_add(len as u32)
                    .ok_or_else(|| anyhow::anyhow!("DMA read address overflow"))?;
                buf = &mut buf[len..];
            }
            return Ok(());
        }

        let handle = match self.decode_phys_addr(addr) {
                Some(val) => val,
                None => { bail!("Unresolved physical address {addr:08x}"); }
        };

        let off = (addr & handle.mask) as usize;
        match handle.dev {
            Device::Mem(dev) => self.do_mem_dma_read(access, dev, off, buf)?,
            _ => { bail!("Bus error: DMA read on memory-mapped I/O region".to_string()); },
        }
        Ok(())
    }
}


