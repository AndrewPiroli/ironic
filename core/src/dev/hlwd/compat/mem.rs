use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;
use crate::bus::Bus;

/// Legacy memory interface.
#[derive(Clone)]
pub struct MemInterface {
    pub reg: [u16; 0x40],
    pub ddr_data: u16,
    pub ddr_addr: u16,
}

impl Default for MemInterface {
    fn default() -> Self {
        Self::new()
    }
}

impl MemInterface {
    pub fn new() -> Self {
        let mut reg = [0; 0x40];
        // MEM_CONFIG, retail reports 24MiB of MEM1 as 0x0002
        reg[0x28 / 2] = 0x0002;
        MemInterface {
            reg,
            ddr_data: 0,
            ddr_addr: 0,
        }
    }
}
impl MmioDevice for MemInterface {
    type Width = u16;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x74 => self.ddr_addr,
            0x76 => self.ddr_data,
            _ => self.reg[off / 2],
        };
        Ok(BusPacket::Half(val))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u16) -> anyhow::Result<Option<BusTask>> {
        let task = match off {
            0x74 => Some(BusTask::Mi { kind: IndirAccess::Read, data: val }),
            0x76 => Some(BusTask::Mi { kind: IndirAccess::Write, data: val }),
            _ => { self.reg[off / 2] = val; None }
        };
        Ok(task)
    }
}

impl Bus {
    pub fn handle_task_mi(&mut self, access: AccessContext, kind: IndirAccess, data: u16) -> anyhow::Result<()> {
        match kind {
            IndirAccess::Read => {
                assert!(data >= 0x0100);
                self.hlwd.mi.ddr_addr = data;
                let off = ((data * 2) - 0x0200) as usize;
                let res = self.hlwd.ddr.read(access, off)?;
                self.hlwd.mi.ddr_data = match res {
                    BusPacket::Half(val) => val,
                    _ => unreachable!(),
                };
            },
            IndirAccess::Write => {
                let ddr_addr = self.hlwd.mi.ddr_addr;
                assert!(ddr_addr >= 0x0100);
                let off = ((self.hlwd.mi.ddr_addr * 2) - 0x200) as usize;
                self.hlwd.ddr.write(access, off, data)?;
            }
        }
        Ok(())
    }
}


/// ARAM is 16MiB, emulated by the lowest 16MiB of MEM2.
const ARAM_SIZE: u32 = 0x0100_0000;
/// DDR_SEQ_ARAM, a DDR sequencer register.  MIOS writes 0xe then 0xf to it when entering GC mode.
const DDR_SEQ_ARAM: usize = 0x49;

impl Bus {
    pub fn aram_emul_enabled(&self) -> bool {
        // TODO: this is a complete guess, Wiibrew doesn't document what this does, and I didn't
        // check it on hardware.  MEM_ARAM_EMUL isn't it though (neither BC nor MIOS ever write it),
        // and this is the only other ARAM-related thing I could find that something (in this case
        // MIOS) in the GC-mode boot chain actually writes, that the normal one doesn't.
        self.hlwd.ddr.seq_reg[DDR_SEQ_ARAM] & 1 != 0
    }

    pub fn handle_task_aram_dma(&mut self, to_main: bool, aram: u32, main: u32, len: u32) -> anyhow::Result<()> {
        if !self.aram_emul_enabled() {
            return Ok(());
        }

        let mut aram = aram & (ARAM_SIZE - 1);
        let mut main = main & 0x1fff_ffff;
        let mut left = len;
        let mut buf = Vec::new();

        while left != 0 {
            // ARAM wraps around at its end
            let chunk = left.min(ARAM_SIZE - aram);
            buf.resize(chunk as usize, 0);
            let aram_addr = crate::dev::MEM2_BASE + aram;
            if to_main {
                self.dma_read(Requester::Soc, aram_addr, &mut buf)?;
                self.dma_write(Requester::Soc, main, &buf)?;
            }
            else {
                self.dma_read(Requester::Soc, main, &mut buf)?;
                self.dma_write(Requester::Soc, aram_addr, &buf)?;
            }
            aram = (aram + chunk) & (ARAM_SIZE - 1);
            main += chunk;
            left -= chunk;
        }
        Ok(())
    }
}
