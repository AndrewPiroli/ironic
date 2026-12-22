//! ## Notes
//! I've re-written this code more times than I'd like to admit, in an attempt
//! to make it less ugly. I guess this is fine.
//!
//! 2026......still going -AP

use anyhow::bail;

use crate::bus::*;
use crate::bus::prim::*;
use crate::mem::BigEndianMemory;

impl SystemMemories {
    fn with_memory<R>(&self, dev: MemDevice, f: impl FnOnce(&BigEndianMemory) -> R) -> R {
        match dev {
            MemDevice::MaskRom => f(&self.mrom),
            MemDevice::Sram0 => f(&self.sram0.read()),
            MemDevice::Sram1 => f(&self.sram1.read()),
            MemDevice::Mem1 => f(&self.mem1.read()),
            MemDevice::Mem2 => f(&self.mem2.read()),
        }
    }

    fn with_memory_mut<R>(&self, dev: MemDevice, f: impl FnOnce(&mut BigEndianMemory) -> R) -> R {
        match dev {
            MemDevice::MaskRom => unreachable!("Can not write to mask ROM."),
            MemDevice::Sram0 => f(&mut self.sram0.write()),
            MemDevice::Sram1 => f(&mut self.sram1.write()),
            MemDevice::Mem1 => f(&mut self.mem1.write()),
            MemDevice::Mem2 => f(&mut self.mem2.write()),
        }
    }

    /// Memory Read for execution
    pub(crate) fn fetch_memory<R>(&self, addr: u32, len: usize, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let handle = self.decode_mem_addr(addr)?;
        let Device::Mem(dev) = handle.dev else { return None; };
        let off = (addr & handle.mask) as usize;
        let end = off.checked_add(len)?;
        self.with_memory(dev, |memory| Some(f(memory.data.get(off..end)?)))
    }

    pub(crate) fn same_fetchable_memory(&self, start: u32, addr: u32, distance: usize) -> bool {
        let (Some(a), Some(b)) = (self.decode_mem_addr(start), self.decode_mem_addr(addr)) else {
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
}

/// Top-level read/write functions for performing physical memory accesses.
impl Bus {
    /// Helper for external software to write code and clear the icache
    pub fn patch_code(&mut self, addr: u32, bytes: &[u8]) -> anyhow::Result<()> {
        if bytes.is_empty() || self.memories.fetch_memory(addr, bytes.len(), |b| b == bytes) == Some(true) {
            return Ok(());
        }
        if self.memories.fetch_memory(addr, bytes.len(), |_| ()).is_none() {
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
            Device::Mem(dev) => match width {
                BusWidth::W => BusPacket::Word(self.memories.read::<u32>(dev, off)?),
                BusWidth::H => BusPacket::Half(self.memories.read::<u16>(dev, off)?),
                BusWidth::B => BusPacket::Byte(self.memories.read::<u8>(dev, off)?),
                BusWidth::_32B => bail!("Invalid Access Width for memory reads"),
            },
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
            Device::Mem(dev) => match msg {
                BusPacket::Word(val) => self.memories.write(dev, off, val)?,
                BusPacket::Half(val) => self.memories.write(dev, off, val)?,
                BusPacket::Byte(val) => self.memories.write(dev, off, val)?,
                _ => bail!("Invalid write width"),
            },
            Device::Io(dev) => self.do_mmio_write(access, dev, off, msg)?,
        };
        Ok(())
    }
}

impl SystemMemories {
    pub fn read<T: AccessWidth>(&self, dev: MemDevice, off: usize) -> anyhow::Result<T> {
        let len = std::mem::size_of::<T>();
        if dev == MemDevice::Mem1 && crate::bus::decode::mem1_oob(off, len) {
            // TODO: should this return entropy?
            return Ok(T::from_be_bytes(&vec![0xff; len]));
        }
        self.with_memory(dev, |memory| memory.read::<T>(off))
    }

    pub fn write<T: AccessWidth>(&self, dev: MemDevice, off: usize, val: T) -> anyhow::Result<()> {
        if dev == MemDevice::MaskRom {
            bail!("Writes on mask ROM are unsupported");
        }
        if dev == MemDevice::Mem1 && crate::bus::decode::mem1_oob(off, std::mem::size_of::<T>()) {
            return Ok(());
        }
        self.with_memory_mut(dev, |memory| memory.write::<T>(off, val))
    }

    fn dma_write_mem(&self, dev: MemDevice, off: usize, buf: &[u8]) -> anyhow::Result<()> {
        if dev == MemDevice::MaskRom {
            bail!("Bus error: DMA write on mask ROM");
        }
        if dev == MemDevice::Mem1 && crate::bus::decode::mem1_oob(off, buf.len()) {
            return Ok(());
        }
        self.with_memory_mut(dev, |memory| memory.write_buf(off, buf))
    }

    fn dma_read_mem(&self, dev: MemDevice, off: usize, buf: &mut [u8]) -> anyhow::Result<()> {
        if dev == MemDevice::MaskRom {
            bail!("Bus error: DMA read on mask ROM");
        }
        if dev == MemDevice::Mem1 && crate::bus::decode::mem1_oob(off, buf.len()) {
            buf.fill(0xff);
            return Ok(());
        }
        self.with_memory(dev, |memory| memory.read_buf(off, buf))
    }

    fn dma_sram_write(&self, mut addr: u32, mut buf: &[u8]) -> anyhow::Result<()> {
        while !buf.is_empty() {
            let Some((dev, off, available)) = self.resolve_dma_sram(addr) else {
                bail!("DMA write crossed the end of the SRAM aperture at {addr:08x}");
            };
            let len = available.min(buf.len());
            self.dma_write_mem(dev, off, &buf[..len])?;
            addr = addr.checked_add(len as u32)
                .ok_or_else(|| anyhow::anyhow!("DMA write address overflow"))?;
            buf = &buf[len..];
        }
        Ok(())
    }

    fn dma_sram_read(&self, mut addr: u32, mut buf: &mut [u8]) -> anyhow::Result<()> {
        while !buf.is_empty() {
            let Some((dev, off, available)) = self.resolve_dma_sram(addr) else {
                bail!("DMA read crossed the end of the SRAM aperture at {addr:08x}");
            };
            let len = available.min(buf.len());
            self.dma_read_mem(dev, off, &mut buf[..len])?;
            addr = addr.checked_add(len as u32)
                .ok_or_else(|| anyhow::anyhow!("DMA read address overflow"))?;
            buf = &mut buf[len..];
        }
        Ok(())
    }

    /// DMA to backed memory. `None` means the address belongs to another device.
    pub fn dma_write(&self, addr: u32, buf: &[u8]) -> Option<anyhow::Result<()>> {
        if self.resolve_dma_sram(addr).is_some() {
            return Some(self.dma_sram_write(addr, buf));
        }
        let handle = self.decode_mem_addr(addr)?;
        let Device::Mem(dev) = handle.dev else { return None; };
        let off = (addr & handle.mask) as usize;
        Some(self.dma_write_mem(dev, off, buf))
    }

    /// DMA from backed memory. `None` means the address belongs to another device.
    pub fn dma_read(&self, addr: u32, buf: &mut [u8]) -> Option<anyhow::Result<()>> {
        if self.resolve_dma_sram(addr).is_some() {
            return Some(self.dma_sram_read(addr, buf));
        }
        let handle = self.decode_mem_addr(addr)?;
        let Device::Mem(dev) = handle.dev else { return None; };
        let off = (addr & handle.mask) as usize;
        Some(self.dma_read_mem(dev, off, buf))
    }
}

impl Bus {
    /// Dispatch a DMA write to memory or an I/O device.
    fn do_dma_write(&mut self, requester: Requester, addr: u32, buf: &[u8]) -> anyhow::Result<()> {
        if let Some(result) = self.memories.dma_write(addr, buf) {
            return result;
        }

        let handle = match self.decode_phys_addr(addr) {
            Some(val) => val,
            None => bail!("Unresolved physical address {addr:08x}"),
        };
        let off = (addr & handle.mask) as usize;
        match handle.dev {
            Device::Mem(dev) => self.memories.dma_write_mem(dev, off, buf),
            Device::Io(dev) => {
                let Ok(burst) = <[u8; 32]>::try_from(buf) else {
                    bail!("Bus error: unsupported {}B DMA write to I/O device {dev:?}", buf.len());
                };
                let access = self.access_context(requester, addr, handle.dev);
                self.do_mmio_write(access, dev, off, BusPacket::_32Byte(burst))
            },
        }
    }

    /// Dispatch a DMA read to some memory device.
    fn do_dma_read(&self, _requester: Requester, addr: u32, buf: &mut [u8]) -> anyhow::Result<()> {
        if let Some(result) = self.memories.dma_read(addr, buf) {
            return result;
        }

        let handle = match self.decode_phys_addr(addr) {
            Some(handle) => handle,
            None => bail!("Unresolved physical address {addr:08x}"),
        };
        let off = (addr & handle.mask) as usize;
        match handle.dev {
            Device::Mem(dev) => self.memories.dma_read_mem(dev, off, buf),
            Device::Io(_) => bail!("Bus error: DMA read on memory-mapped I/O region".to_string()),
        }
    }
}
