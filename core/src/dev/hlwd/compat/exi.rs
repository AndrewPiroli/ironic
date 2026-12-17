pub mod device;
use anyhow::bail;
use device::*;
pub use device::sdgecko::*;
pub use device::usbgecko::*;
pub use device::rtc::*;
pub use device::memorycard::*;

use crate::bus::Bus;
use crate::bus::mmio::*;
use crate::bus::prim::*;
use crate::bus::task::*;

/// Representing user-configurable EXI clock freqencies.
#[derive(Debug, Clone, Copy)]
pub enum EXIFreq {
    Clk1Mhz, Clk2Mhz, Clk4Mhz, Clk8Mhz, Clk16Mhz, Clk32Mhz, Undef
}
impl From<u32> for EXIFreq {
    fn from(x: u32) -> Self {
        match x {
            0b000 => Self::Clk1Mhz,
            0b001 => Self::Clk2Mhz,
            0b010 => Self::Clk4Mhz,
            0b011 => Self::Clk8Mhz,
            0b100 => Self::Clk16Mhz,
            0b101 => Self::Clk32Mhz,
            0b110 | 0b111 => Self::Undef,
            _ => unreachable!(),
        }
    }
}

/// Representing an EXI transfer type.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum EXITransfer {
    Read, Write, ReadWrite, Undef,
}
impl From<u32> for EXITransfer {
    fn from(x: u32) -> Self {
        match x {
            0b00 => Self::Read,
            0b01 => Self::Write,
            0b10 => Self::ReadWrite,
            0b11 => Self::Undef,
            _ => unreachable!(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum EXIChannelAction {
    None,
    ImmediateTransfer(EXITransferRequest),
    DmaTransfer { channel: usize },
    // CS just went low
    Deselect { channel: usize, cs: usize },
}

/// Container for the state associated with an EXI channel, determined by the
/// current value of the channel's status and control registers.
#[derive(Debug, Clone, Copy)]
pub struct ChannelState {
    /// Device connected flag
    pub ext: bool,

    /// External Insertion Interrupt Flag
    pub ext_int: bool,
    /// External Insertion Interrupt Mask
    pub ext_msk: bool,

    /// Currently-selected EXI chip-select, if any.
    pub cs: Option<usize>,
    /// The logical device mapped to the selected chip-select.
    pub dev: Option<EXIDeviceKind>,
    /// Channel clock frequency
    pub clk: EXIFreq,

    /// Transfer Complete Interrupt Flag
    pub tc_int: bool,
    /// Transfer Complete Interrupt Mask
    pub tc_msk: bool,

    /// EXI Interrupt flag
    pub exi_int: bool,
    /// EXI Interrupt mask
    pub exi_msk: bool,

    /// Size of pending immediate transfer in bytes
    pub imm_len: u32,
    /// The type of pending transfer
    pub transfer_type: EXITransfer,
    /// DMA transfer mode (otherwise, immediate transfer)
    pub dma: bool,
    /// Transfer status bit
    pub transfer: bool,
}

impl ChannelState {
    fn decode_cs(sts: u32) -> Option<usize> {
        match (sts & 0x0000_0380) >> 7 {
            0b001 => Some(0),
            0b010 => Some(1),
            0b100 => Some(2),
            _ => None,
        }
    }

    fn from_chn(chn: usize, sts: u32, ctrl: u32) -> Self {
        // Status register bits
        let ext     = sts & 0x0000_1000 != 0;
        let ext_int = sts & 0x0000_0800 != 0;
        let ext_msk = sts & 0x0000_0400 != 0;
        let tc_int  = sts & 0x0000_0008 != 0;
        let tc_msk  = sts & 0x0000_0004 != 0;
        let exi_int = sts & 0x0000_0002 != 0;
        let exi_msk = sts & 0x0000_0001 != 0;

        let cs      = Self::decode_cs(sts);
        let dev     = cs.and_then(|cs| EXIDeviceKind::resolve(chn, cs));
        let clk     = EXIFreq::from((sts & 0x0000_0070) >> 4);

        // Control register bits.
        let imm_len = ((ctrl & 0x0000_0030) >> 4) + 1;
        let transfer_type = EXITransfer::from((ctrl & 0x0000_000c) >> 2);
        let dma = ctrl & 0x0000_0002 != 0;
        let transfer = ctrl & 0x0000_0001 != 0;

        ChannelState {
            ext, ext_int, ext_msk, 
            cs, dev, clk,
            tc_int, tc_msk, 
            exi_int, exi_msk,
            imm_len, transfer_type, dma, transfer
        }
    }
}

/// Representing a single channel on the external interface.
#[derive(Debug, Clone)]
pub struct EXIChannel {
    /// Channel index
    idx: usize,
    /// Channel Status Register value
    pub csr: u32,
    /// DMA address register value
    pub mar: u32,
    /// DMA length register value
    pub len: u32,
    /// Control register value
    pub ctrl: u32,
    /// Immediate data register value
    pub data: u32,
    /// Channel state
    pub state: ChannelState,
}

impl EXIChannel {
    /// CSR bits that are read-only from the guest's point of view:
    /// EXT (device present, bit 12).
    const CSR_RO_BITS: u32 = 0x0000_1000;
    /// CSR interrupt status bits. W1C
    /// EXIINT - bit  1
    /// TCINT  - bit  3
    /// EXTINT - bit 11 
    const CSR_W1C_BITS: u32 = 0x0000_080a;

    pub fn new(idx: usize) -> Self {
        EXIChannel {
            idx, csr: 0, mar: 0, len: 0, data: 0, ctrl: 0,
            state: ChannelState::from_chn(idx, 0, 0),
        }
    }

    fn update_state(&mut self) {
        self.state = ChannelState::from_chn(self.idx, self.csr, self.ctrl);
    }

    fn write_csr(&mut self, val: u32) {
        self.csr = (self.csr & Self::CSR_RO_BITS)
            | (val & !(Self::CSR_RO_BITS | Self::CSR_W1C_BITS))
            | (self.csr & Self::CSR_W1C_BITS & !val);
    }

    /// Assert the transfer-complete interrupt status bit
    /// TODO: Actual delivery of EXI interrupts to Broadway not implemented
    /// this seems to be ok since software polls CSR manually (why?) and doesn't rely on interrupts for immediate transfers
    fn set_transfer_complete(&mut self) {
        self.csr |= 0x0000_0008;
        self.update_state();
    }

    fn update_csr_device_bits(&mut self, has_device: bool) {
        if has_device {
            self.csr |= 0x0000_1000;
        } else {
            self.csr &= !0x0000_1000;
        }
        self.update_state();
    }
}

/// Per-channel read/write handlers.
impl EXIChannel {
    pub fn read(&self, off: usize) -> anyhow::Result<u32> {
        let res = match off {
            0x00 => self.csr,
            0x04 => self.mar,
            0x08 => self.len,
            0x0c => self.ctrl,
            0x10 => self.data,
            _ => bail!("EXI chn{} OOB read at {off:08x}", self.idx),
        };
        log::debug!(target: "EXI", "chn{} read {res:08x} from offset {off:x}", self.idx);
        Ok(res)
    }

    pub fn write(&mut self, off: usize, val: u32) -> anyhow::Result<EXIChannelAction> {
        log::debug!(target: "EXI", "chn{} write {val:08x} at {off:08x}", self.idx);
        let prev_cs = self.state.cs;
        match off {
            0x00 => self.write_csr(val),
            0x04 => self.mar = val,
            0x08 => self.len = val,
            0x0c => self.ctrl = val,
            0x10 => self.data = val,
            _ => bail!("EXI chn{} OOB write {val:08x} at {off:08x}", self.idx),
        }

        self.update_state();

        // Handle some CS going low
        if off == 0x00 && let Some(cs) = prev_cs && self.state.cs != Some(cs) {
            return Ok(EXIChannelAction::Deselect { channel: self.idx, cs });
        }

        if !matches!(off, 0x00 | 0x0c) || !self.state.transfer {
            return Ok(EXIChannelAction::None);
        }

        self.ctrl &= !1;
        self.update_state();

        if self.state.dma {
            return Ok(EXIChannelAction::DmaTransfer { channel: self.idx });
        }

        let Some(cs) = self.state.cs else {
            return Ok(EXIChannelAction::None);
        };

        Ok(EXIChannelAction::ImmediateTransfer(EXITransferRequest {
            channel: self.idx,
            cs,
            len: self.state.imm_len,
            kind: self.state.transfer_type,
            data: self.data,
            clk: self.state.clk,
        }))
    }
}

/// Legacy external interface (EXI).
#[derive(Debug, Clone)]
pub struct EXInterface {
    /// EXI channel state
    pub channels: [EXIChannel; 3],
    /// Attached EXI devices by [channel][chip-select]
    pub devices: [[EXIDeviceSlot; 3]; 3],
    /// Buffer for Broadway bootstrap instructions
    pub ppc_bootstrap: Box<[u32; 0x10]>,
}

impl Default for EXInterface {
    fn default() -> Self {
        Self::new()
    }
}

impl EXInterface {
    fn build_devices() -> [[EXIDeviceSlot; 3]; 3] {
        let mut devices = std::array::from_fn(|_| std::array::from_fn(|_| EXIDeviceSlot::None));

        devices[0][0] = EXIDeviceSlot::MemoryCard(MemoryCardDevice);
        devices[0][1] = EXIDeviceSlot::Rtc(RtcDevice::default());
        devices[2][0] = EXIDeviceSlot::SdGecko(SdGeckoDevice);

        // NOTE: The USB Gecko is not attached by default
        // see `attach_usbgecko`

        devices
    }

    pub fn new() -> Self {
        let devices = Self::build_devices();
        let mut exi = Self {
            channels: [EXIChannel::new(0), EXIChannel::new(1), EXIChannel::new(2)],
            devices,
            ppc_bootstrap: Box::new([0; 0x10]),
        };
        exi.refresh_presence_bits();
        exi
    }

    pub fn attach_usbgecko(&mut self, dev: UsbGeckoDevice) {
        let (chn, cs) = EXIDeviceKind::UsbGecko.location();
        self.devices[chn][cs] = EXIDeviceSlot::UsbGecko(dev);
        self.refresh_presence_bits();
    }

    fn refresh_presence_bits(&mut self) {
        for channel_idx in 0..self.channels.len() {
            let has_device = self.devices[channel_idx][0].kind().is_some();
            self.channels[channel_idx].update_csr_device_bits(has_device);
        }
    }

    fn route_action(&mut self, action: EXIChannelAction) -> anyhow::Result<Option<BusTask>> {
        match action {
            EXIChannelAction::None => Ok(None),
            EXIChannelAction::DmaTransfer { channel } => {
                Ok(Some(BusTask::ExiDma { channel }))
            },
            EXIChannelAction::ImmediateTransfer(req) => {
                let result = self.devices[req.channel][req.cs].transfer_imm(req)?;
                self.channels[req.channel].data = result;
                self.channels[req.channel].set_transfer_complete();
                Ok(None)
            },
            EXIChannelAction::Deselect { channel, cs } => {
                self.devices[channel][cs].on_deselect();
                Ok(None)
            }
        }
    }

    fn write_channel(&mut self, channel_idx: usize, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        let action = self.channels[channel_idx].write(off, val)?;
        self.refresh_presence_bits();
        self.route_action(action)
    }
}

impl MmioDevice for EXInterface {
    type Width = u32;

    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x00..=0x10 => self.channels[0].read(off)?,
            0x14..=0x24 => self.channels[1].read(off - 0x14)?,
            0x28..=0x38 => self.channels[2].read(off - 0x28)?,
            0x40..=0x7c => self.ppc_bootstrap[(off - 0x40) / 4],
            _ => bail!("EXI read to undef offset {off:x}"),
        };
        Ok(BusPacket::Word(val))
    }

    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        let task = match off {
            0x00..=0x10 => self.write_channel(0, off, val)?,
            0x14..=0x24 => self.write_channel(1, off - 0x14, val)?,
            0x28..=0x38 => self.write_channel(2, off - 0x28, val)?,
            0x40..=0x7c => { self.ppc_bootstrap[(off - 0x40) / 4] = val; None },
            _ => bail!("EXI write {val:08x} to {off:x}"),
        };
        Ok(task)
    }
}

impl Bus {
    pub fn handle_task_exi_dma(&mut self, channel: usize) -> anyhow::Result<()> {
        let chan = &self.hlwd.exi.channels[channel];
        // TODO: this changes with HW_COMPAT[11]
        let addr = chan.mar & 0x00ff_ffe0;
        let len = chan.len as usize;
        let kind = chan.state.transfer_type;
        let clk = chan.state.clk;
        let cs = chan.state.cs;

        if let Some(cs) = cs {
            match kind {
                EXITransfer::ReadWrite => {
                    bail!("Attempted EXI DMA RW xfer, which is impossible");
                }
                EXITransfer::Write => {
                    let mut buf = vec![0u8; len];
                    self.dma_read(Requester::Soc, addr, &mut buf)?;
                    let mut off = 0;
                    while off < len {
                        let chunk = (len - off).min(4);
                        let mut word_bytes = [0u8; 4];
                        word_bytes[..chunk].copy_from_slice(&buf[off..off + chunk]);
                        let req = EXITransferRequest {
                            channel, cs, len: chunk as u32, kind: EXITransfer::Write,
                            data: u32::from_be_bytes(word_bytes), clk,
                        };
                        // TODO: this is dumb
                        self.hlwd.exi.devices[channel][cs].transfer_imm(req)?;
                        off += chunk;
                    }
                }
                EXITransfer::Read => {
                    let mut buf = vec![0u8; len];
                    let mut off = 0;
                    while off < len {
                        let chunk = (len - off).min(4);
                        let req = EXITransferRequest {
                            channel, cs, len: chunk as u32, kind: EXITransfer::Read,
                            data: 0, clk,
                        };
                        let word = self.hlwd.exi.devices[channel][cs].transfer_imm(req)?;
                        buf[off..off + chunk].copy_from_slice(&word.to_be_bytes()[..chunk]);
                        off += chunk;
                    }
                    self.dma_write(Requester::Soc, addr, &buf)?;
                }
                _ => bail!("EXI transfer of unknown kind"),
            }
        }

        self.hlwd.exi.channels[channel].set_transfer_complete();
        Ok(())
    }
}
