pub mod bt;

use anyhow::bail;
use log::{debug, warn};

use crate::bus::Bus;
use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;
use crate::dev::hlwd::irq::HollywoodIrq;
use bt::{BluetoothDevice, Pid, Response};

const CTRL_PLE: u32 = 1 << 2;
const CTRL_CLE: u32 = 1 << 4;
const CTRL_BLE: u32 = 1 << 5;
const CTRL_HCFS: u32 = 3 << 6;
const HCFS_OPERATIONAL: u32 = 2 << 6;
const HCFS_SUSPEND: u32 = 3 << 6;

const CMD_HCR: u32 = 1 << 0;
const CMD_CLF: u32 = 1 << 1;
const CMD_BLF: u32 = 1 << 2;

const INT_WDH: u32 = 1 << 1;
const INT_SF: u32 = 1 << 2;
const INT_FNO: u32 = 1 << 5;
const INT_RHSC: u32 = 1 << 6;
const INT_MIE: u32 = 1 << 31;
const INT_SOURCES: u32 = 0x4000_007f;

const PORT_CCS: u32 = 1 << 0;
const PORT_PES: u32 = 1 << 1;
const PORT_PSS: u32 = 1 << 2;
const PORT_PRS: u32 = 1 << 4;
const PORT_PPS: u32 = 1 << 8;
const PORT_CSC: u32 = 1 << 16;
const PORT_PSSC: u32 = 1 << 18;
const PORT_PRSC: u32 = 1 << 20;
const PORT_CHANGE_BITS: u32 = 0x001f_0000;

const CC_STALL: u32 = 4;
const CC_NOT_RESPONDING: u32 = 5;
const CC_DATA_UNDERRUN: u32 = 9;

/// 1ms, in CPU cycles.
const FRAME_CYCLES: usize = 1898 * crate::dev::hlwd::TimerInterface::CPU_CLK_DIV;
/// Bound on list walks, in case the guest links a list into a loop.
const MAX_LIST_LEN: usize = 64;

#[derive(Default)]
pub struct OhcInterface {
    pub idx: usize,

    pub ctrl: u32,
    pub cmd_status: u32,
    pub int_status: u32,
    pub int_en: u32,

    pub hcca: u32,
    pub ed_ctrl_head: u32,
    pub ed_bulk_head: u32,
    pub done_head: u32,

    pub frame_interval: u32,
    pub frame_number: u32,
    pub period_start: u32,
    pub ls_threshold: u32,

    pub rh_desc_a: u32,
    pub rh_desc_b: u32,
    pub rh_port_status: [u32; 2],

    /// The Bluetooth module, soldered to the first port of OH1
    pub bt: Option<BluetoothDevice>,
    next_frame: usize,
    pub(crate) ahb_reset_asserted: bool,
}

impl OhcInterface {
    pub fn new(idx: usize) -> Self {
        OhcInterface {
            idx,
            // PowerOnToPowerGoodTime (2ms units).  IOS's bus scan hangs on a zero-length timer
            // if this is 0.
            rh_desc_a: 0x0200_0000,
            frame_interval: 0x2edf,
            ls_threshold: 0x0628,
            bt: (idx == 1).then(BluetoothDevice::default),
            ..Default::default()
        }
    }

    fn num_ports(&self) -> usize {
        if self.bt.is_some() { self.rh_port_status.len() } else { 0 }
    }

    fn irq_level(&self) -> bool {
        self.int_en & INT_MIE != 0 && self.int_status & self.int_en & INT_SOURCES != 0
    }

    pub fn frame_due(&self, cpu_cycle: usize) -> bool {
        // No list processing while held in reset
        !self.ahb_reset_asserted
            && self.ctrl & CTRL_HCFS == HCFS_OPERATIONAL
            && cpu_cycle >= self.next_frame
    }

    /// HostControllerReset leaves the root hub alone
    fn soft_reset(&mut self) {
        let bt = self.bt.take();
        let ahb_reset = self.ahb_reset_asserted;
        *self = OhcInterface {
            idx: self.idx,
            ctrl: HCFS_SUSPEND,
            rh_desc_a: self.rh_desc_a,
            rh_desc_b: self.rh_desc_b,
            rh_port_status: self.rh_port_status,
            bt,
            ..OhcInterface::new(0)
        };
        self.ahb_reset_asserted = ahb_reset;
    }

    fn write_port(&mut self, port: usize, val: u32) {
        let attached = port == 0 && self.bt.is_some();
        let old = self.rh_port_status[port];
        let mut status = old & !(val & PORT_CHANGE_BITS);
        if val & (1 << 0) != 0 { status &= !PORT_PES; }
        if val & (1 << 3) != 0 && status & PORT_PSS != 0 { status = (status & !PORT_PSS) | PORT_PSSC; }
        if val & (1 << 9) != 0 { status &= !(PORT_PPS | PORT_CCS | PORT_PES | PORT_PSS); }
        if val & PORT_PPS != 0 {
            status |= PORT_PPS;
            if attached && status & PORT_CCS == 0 { status |= PORT_CCS | PORT_CSC; }
        }
        if status & PORT_CCS != 0 {
            if val & PORT_PES != 0 { status |= PORT_PES; }
            if val & PORT_PSS != 0 { status |= PORT_PSS; }
            // Reset completes immediately
            if val & PORT_PRS != 0 {
                status |= PORT_PES | PORT_PRSC;
                if let Some(bt) = self.bt.as_mut() { bt.bus_reset(); }
            }
        }
        self.rh_port_status[port] = status;
        if status & !old & PORT_CHANGE_BITS != 0 {
            self.int_status |= INT_RHSC;
        }
    }
}

impl MmioDevice for OhcInterface {
    type Width = u32;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        if self.ahb_reset_asserted {
            warn!(target: "XHCI", "Attempted to access OhciInterface while under AHB reset");
            return Ok(BusPacket::Word(0));
        }
        let val = match off {
            0x00 => 0x0000_0110,
            0x04 => self.ctrl,
            0x08 => self.cmd_status,
            0x0c => self.int_status,
            0x10 | 0x14 => self.int_en,
            0x18 => self.hcca,
            // Lists are processed atomically, so there is never a current ED
            0x1c | 0x24 | 0x2c => 0,
            0x20 => self.ed_ctrl_head,
            0x28 => self.ed_bulk_head,
            0x30 => self.done_head,
            0x34 => self.frame_interval,
            0x38 => self.frame_interval & 0x8000_0000,
            0x3c => self.frame_number,
            0x40 => self.period_start,
            0x44 => self.ls_threshold,
            0x48 => (self.rh_desc_a & !0xff) | self.num_ports() as u32,
            0x4c => self.rh_desc_b,
            0x50 => 0,
            0x54 | 0x58 => self.rh_port_status[(off - 0x54) / 4],
            _ => { bail!("OHCI#{} read at {off:x} unimpl", self.idx); },
        };
        debug!(target: "XHCI", "OH{} read {val:08x} at {off:x}", self.idx);
        Ok(BusPacket::Word(val))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        if self.ahb_reset_asserted {
            warn!(target: "HLWD", "Attempted to access OhciInterface while under AHB reset");
            return Ok(None);
        }
        debug!(target: "XHCI", "OH{} write {val:08x} at {off:x}", self.idx);
        match off {
            0x04 => self.ctrl = val,
            0x08 => {
                if val & CMD_HCR != 0 {
                    self.soft_reset();
                } else {
                    self.cmd_status |= val;
                }
            },
            0x0c => self.int_status &= !val,
            0x10 => self.int_en |= val,
            0x14 => self.int_en &= !val,
            0x18 => self.hcca = val & !0xff,
            0x1c | 0x24 | 0x2c => {},
            0x20 => self.ed_ctrl_head = val & !0xf,
            0x28 => self.ed_bulk_head = val & !0xf,
            0x34 => self.frame_interval = val,
            0x40 => self.period_start = val,
            0x44 => self.ls_threshold = val,
            0x48 => self.rh_desc_a = val,
            0x4c => self.rh_desc_b = val,
            // Ports are always powered individually; nothing to do for the global bits
            0x50 => {},
            0x54 | 0x58 => self.write_port((off - 0x54) / 4, val),
            _ => { bail!("OHCI#{} write {val:08x} at {off:x} unimpl", self.idx); },
        }
        Ok(Some(BusTask::OhciIrqSync(self.idx)))
    }
}

impl Bus {
    fn ohci(&mut self, idx: usize) -> &mut OhcInterface {
        if idx == 0 { &mut self.ohci0 } else { &mut self.ohci1 }
    }

    pub fn handle_task_ohci_irq_sync(&mut self, idx: usize) {
        let level = self.ohci(idx).irq_level();
        let irq = if idx == 0 { HollywoodIrq::Ohci0 } else { HollywoodIrq::Ohci1 };
        self.hlwd.irq.set_level(irq, level, &mut self.hlwd.pi);
    }

    // Descriptors are little-endian, unlike everything else in memory
    fn ohci_read_words<const N: usize>(&self, addr: u32) -> anyhow::Result<[u32; N]> {
        let mut buf = [0u8; 16];
        self.dma_read(Requester::Soc, addr, &mut buf[..N * 4])?;
        Ok(std::array::from_fn(|i| u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap())))
    }

    fn ohci_write_word(&mut self, addr: u32, val: u32) -> anyhow::Result<()> {
        self.dma_write(Requester::Soc, addr, &val.to_le_bytes())
    }

    /// Run one USB frame's worth of work.
    pub fn handle_ohci_frame(&mut self, idx: usize, cpu_cycle: usize) -> anyhow::Result<()> {
        let hc = self.ohci(idx);
        hc.next_frame = cpu_cycle + FRAME_CYCLES;
        let old_frame = hc.frame_number;
        hc.frame_number = (old_frame + 1) & 0xffff;
        hc.int_status |= INT_SF;
        if (old_frame ^ hc.frame_number) & 0x8000 != 0 {
            hc.int_status |= INT_FNO;
        }
        hc.cmd_status &= !(CMD_CLF | CMD_BLF);
        let (ctrl, hcca, frame) = (hc.ctrl, hc.hcca, hc.frame_number);
        let (control_head, bulk_head) = (hc.ed_ctrl_head, hc.ed_bulk_head);

        if hcca != 0 {
            self.ohci_write_word(hcca + 0x80, frame)?;
            if ctrl & CTRL_PLE != 0 {
                let [head] = self.ohci_read_words(hcca + (frame & 31) * 4)?;
                self.ohci_run_list(idx, head)?;
            }
        }
        if ctrl & CTRL_CLE != 0 {
            self.ohci_run_list(idx, control_head)?;
        }
        if ctrl & CTRL_BLE != 0 {
            self.ohci_run_list(idx, bulk_head)?;
        }

        // Hand retired TDs back, once the driver has taken the previous batch
        let hc = self.ohci(idx);
        if hcca != 0 && hc.done_head != 0 && hc.int_status & INT_WDH == 0 {
            let other_pending = hc.int_status & hc.int_en & INT_SOURCES != 0;
            let done = hc.done_head | other_pending as u32;
            hc.done_head = 0;
            hc.int_status |= INT_WDH;
            self.ohci_write_word(hcca + 0x84, done)?;
        }
        self.handle_task_ohci_irq_sync(idx);
        Ok(())
    }

    fn ohci_run_list(&mut self, idx: usize, mut ed_addr: u32) -> anyhow::Result<()> {
        for _ in 0..MAX_LIST_LEN {
            ed_addr &= !0xf;
            if ed_addr == 0 {
                break;
            }
            let [flags, tail, mut head, next] = self.ohci_read_words(ed_addr)?;
            let skip = flags & (1 << 14) != 0;
            for _ in 0..MAX_LIST_LEN {
                // Halted, or queue empty
                if skip || head & 1 != 0 || head & !0xf == tail & !0xf {
                    break;
                }
                match self.ohci_run_td(idx, flags, head)? {
                    Some(new_head) => {
                        head = new_head;
                        self.ohci_write_word(ed_addr + 8, head)?;
                    },
                    None => break,
                }
            }
            ed_addr = next;
        }
        Ok(())
    }

    /// Attempt the TD at the head of an ED.  Returns the ED's new head pointer if it was
    /// retired, or `None` if the device NAKed and it stays queued.
    fn ohci_run_td(&mut self, idx: usize, ed_flags: u32, ed_head: u32) -> anyhow::Result<Option<u32>> {
        let td_addr = ed_head & !0xf;
        let [flags, cbp, next, be] = self.ohci_read_words(td_addr)?;
        let address = (ed_flags & 0x7f) as u8;
        let endpoint = ((ed_flags >> 7) & 0xf) as u8;
        let max_packet = ((ed_flags >> 16) & 0x7ff).max(1) as usize;
        let pid = match ((ed_flags >> 11) & 3, (flags >> 19) & 3) {
            (1, _) | (0 | 3, 1) => Pid::Out,
            (2, _) | (0 | 3, 2) => Pid::In,
            _ => Pid::Setup,
        };

        // The buffer may span two pages, which need not be adjacent
        let len = if cbp == 0 {
            0
        } else if cbp & !0xfff == be & !0xfff {
            (be + 1).saturating_sub(cbp) as usize
        } else {
            (0x1000 - (cbp & 0xfff) + (be & 0xfff) + 1) as usize
        };
        let first = len.min(0x1000 - (cbp & 0xfff) as usize);

        let mut data = vec![0u8; len];
        if pid != Pid::In && len != 0 {
            self.dma_read(Requester::Soc, cbp, &mut data[..first])?;
            if len > first {
                self.dma_read(Requester::Soc, be & !0xfff, &mut data[first..])?;
            }
        }

        let hc = self.ohci(idx);
        let enabled = hc.rh_port_status[0] & (PORT_PES | PORT_PSS) == PORT_PES;
        let response = match hc.bt.as_mut() {
            Some(bt) if enabled && bt.address == address => Some(bt.transfer(endpoint, pid, &data)),
            _ => None,
        };

        let mut transferred = len;
        let cc = match response {
            Some(Response::Nak) => return Ok(None),
            Some(Response::Ack) => 0,
            Some(Response::In(reply)) => {
                transferred = reply.len().min(len);
                let split = transferred.min(first);
                if split != 0 {
                    self.dma_write(Requester::Soc, cbp, &reply[..split])?;
                }
                if transferred > first {
                    self.dma_write(Requester::Soc, be & !0xfff, &reply[first..transferred])?;
                }
                // bufferRounding
                if transferred < len && flags & (1 << 18) == 0 { CC_DATA_UNDERRUN } else { 0 }
            },
            Some(Response::Stall) => CC_STALL,
            None => {
                warn!(target: "XHCI", "OH{idx} no device at address {address}");
                CC_NOT_RESPONDING
            },
        };
        debug!(target: "XHCI", "OH{idx} TD {td_addr:08x} {pid:?} ep{endpoint} len={len} done={transferred} cc={cc}");

        let toggle = if flags & (1 << 25) != 0 { (flags >> 24) & 1 } else { (ed_head >> 1) & 1 };
        let toggle = (toggle ^ transferred.div_ceil(max_packet).max(1) as u32) & 1;
        let new_cbp = if transferred == len {
            0
        } else if transferred < first {
            cbp + transferred as u32
        } else {
            (be & !0xfff) + (transferred - first) as u32
        };
        let new_flags = (flags & 0x00ff_ffff) | (cc << 28) | ((2 | toggle) << 24);

        let done_head = self.ohci(idx).done_head;
        self.ohci_write_word(td_addr, new_flags)?;
        self.ohci_write_word(td_addr + 4, new_cbp)?;
        self.ohci_write_word(td_addr + 8, done_head)?;
        self.ohci(idx).done_head = td_addr;

        Ok(Some((next & !0xf) | (toggle << 1) | (cc != 0) as u32))
    }
}
