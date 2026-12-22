mod transmit;

use std::collections::{BTreeMap, VecDeque};
use transmit::Transmit;

const DMA_INTERRUPT_STATUS: u32 = 0x020;
const DMA_INTERRUPT_MASK: u32 = 0x024;
const MAC_CONTROL: u32 = 0x120;
const INTERRUPT_STATUS: u32 = 0x128;
const INTERRUPT_MASK: u32 = 0x12c;
const OBJECT_ADDRESS: u32 = 0x160;
const OBJECT_DATA: u32 = 0x164;
const TRANSMIT_STATUS_LOW: u32 = 0x170;
const TRANSMIT_STATUS_HIGH: u32 = 0x174;
const CFP_START: u32 = 0x18c;
const PIO_TRANSMIT_CONTROL: u32 = 0x300;
const PIO_TRANSMIT_DATA: u32 = 0x304;
const PIO_RECEIVE_CONTROL: u32 = 0x308;
const PIO_RECEIVE_DATA: u32 = 0x30c;
const PHY_VERSION: u32 = 0x3e0;
const CHANNEL: u32 = 0x3f0;
const RADIO_CONTROL: u32 = 0x3f4;
const RADIO_DATA: u32 = 0x3f8;
const PHY_ACCESS: u32 = 0x3fc;
const CFP_START_LOW: u32 = 0x604;

const PIO_STRIDE: u32 = 0x10;
const PIO_COUNT: usize = 6;

const MAC_ENABLED: u32 = 1 << 0;
const MICROCODE_RUN: u32 = 1 << 1;
const MICROCODE_JUMP_ZERO: u32 = 1 << 2;
const MAC_SUSPENDED: u32 = 1 << 0;
const MAC_DMA_INTERRUPT: u32 = 1 << 15;
const MAC_TRANSMIT_STATUS: u32 = 1 << 29;

const OBJECT_INCREMENT_MASK: u32 = 0b11 << 24;
const OBJECT_INCREMENT_NONE: u32 = 0;
const OBJECT_INCREMENT_STREAM: u32 = 3;
const OBJECT_INDEX_MASK: u32 = 0xffff;

const RADIO_ID_REGISTER: u16 = 1;
const G_PHY: u32 = 2;
const PHY_REVISION: u32 = 7;
const RADIO_NUMBER: u32 = 0x2050;
const RADIO_REVISION: u32 = 8;

#[derive(Debug, Default)]
pub(super) struct Mac {
    control: u32,
    interrupt_status: u32,
    interrupt_mask: u32,
    dma_interrupt_status: u32,
    dma_interrupt_mask: u32,

    transmit: [Transmit; PIO_COUNT],
    transmit_status: VecDeque<u32>,

    channel: u16,
    object_address: u32,
    object_data: BTreeMap<u32, u32>,
    cfp_start: u32,
    radio_control: u32,
    phy_address: u16,
    phy_registers: BTreeMap<u16, u16>,
}

impl Mac {
    pub(super) fn interrupt_pending(&self) -> bool {
        self.interrupt_status() & self.interrupt_mask != 0
    }

    pub(super) fn reset(&mut self) {
        self.control = 0;
        self.interrupt_status = 0;
    }

    pub(super) fn write_fifo(&mut self, queue: usize, value: u32) {
        self.transmit[queue].write(value);
    }

    pub(super) fn read_fifo(&mut self, offset: u32, _size: u16) -> Option<u32> {
        match offset {
            // There is no frame producer yet. Complete unexpected reads as zeroes.
            PIO_RECEIVE_DATA => Some(0),
            TRANSMIT_STATUS_HIGH => {
                self.transmit_status.pop_front();
                Some(0)
            }
            _ => None,
        }
    }

    pub(super) fn write_halfword(&mut self, offset: u32, value: u16) -> bool {
        if offset != PHY_ACCESS {
            return false;
        }
        self.phy_address = value;
        true
    }

    pub(super) fn read(&self, offset: u32) -> u32 {
        match offset {
            _ if let Some(queue) = pio_queue(offset, PIO_TRANSMIT_CONTROL) => {
                self.transmit[queue].control()
            }
            DMA_INTERRUPT_STATUS => self.dma_interrupt_status,
            DMA_INTERRUPT_MASK => self.dma_interrupt_mask,
            MAC_CONTROL => self.control,
            INTERRUPT_STATUS => self.interrupt_status(),
            INTERRUPT_MASK => self.interrupt_mask,
            TRANSMIT_STATUS_LOW => self.transmit_status.front().copied().unwrap_or(0),
            PIO_RECEIVE_CONTROL => 0,
            CHANNEL => self.channel as u32,
            OBJECT_ADDRESS => self.object_address,
            OBJECT_DATA => self
                .object_data
                .get(&self.object_key())
                .copied()
                .unwrap_or(0),
            CFP_START | CFP_START_LOW => self.cfp_start,
            PHY_VERSION => (G_PHY << 8) | PHY_REVISION,
            RADIO_CONTROL => self.radio_control,
            RADIO_DATA if (self.radio_control >> 16) as u16 == RADIO_ID_REGISTER => {
                let id = (RADIO_NUMBER << 12) | (RADIO_REVISION << 28);
                id.rotate_left(16)
            }
            PHY_ACCESS => {
                (self.phy_address as u32)
                    | ((self
                        .phy_registers
                        .get(&self.phy_address)
                        .copied()
                        .unwrap_or(0) as u32)
                        << 16)
            }
            _ => {
                log::debug!(target: "SDHC::sd1", "Unhandled WiFi MAC read at {offset:03x}");
                0
            }
        }
    }

    pub(super) fn write(&mut self, offset: u32, value: u32) {
        match offset {
            _ if let Some(queue) = pio_queue(offset, PIO_TRANSMIT_CONTROL) => {
                if let Some(frame_id) = self.transmit[queue].set_control(value) {
                    // Valid, unacknowledged, one attempt, original frame ID.
                    self.transmit_status
                        .push_back(1 | (1 << 12) | ((frame_id as u32) << 16));
                }
            }
            _ if let Some(queue) = pio_queue(offset, PIO_TRANSMIT_DATA) => {
                self.write_fifo(queue, value);
            }
            DMA_INTERRUPT_STATUS => self.dma_interrupt_status &= !value,
            DMA_INTERRUPT_MASK => self.dma_interrupt_mask = value,
            MAC_CONTROL => self.set_control(value),
            INTERRUPT_STATUS => self.interrupt_status &= !value,
            INTERRUPT_MASK => self.interrupt_mask = value,
            PIO_RECEIVE_CONTROL => {
                // Empty receive FIFO: accept control writes without changing state.
            }
            CHANNEL => self.channel = value as u16,
            OBJECT_ADDRESS => self.object_address = value,
            OBJECT_DATA => {
                self.object_data.insert(self.object_key(), value);
                match (self.object_address & OBJECT_INCREMENT_MASK) >> 24 {
                    OBJECT_INCREMENT_NONE => {}
                    OBJECT_INCREMENT_STREAM => {
                        let index = (self.object_address & OBJECT_INDEX_MASK).wrapping_add(1);
                        self.object_address = (self.object_address & !OBJECT_INDEX_MASK)
                            | (index & OBJECT_INDEX_MASK);
                    }
                    mode => log::debug!(target: "SDHC::sd1",
                        "Unsupported WiFi object increment mode {mode}"),
                }
            }
            CFP_START | CFP_START_LOW => self.cfp_start = value,
            RADIO_CONTROL => self.radio_control = value,
            PHY_ACCESS => {
                self.phy_address = value as u16;
                self.phy_registers
                    .insert(self.phy_address, (value >> 16) as u16);
            }
            _ => log::debug!(target: "SDHC::sd1",
                "Unhandled WiFi MAC write at {offset:03x}: {value:08x}"),
        }
    }

    fn set_control(&mut self, value: u32) {
        let running =
            |control: u32| control & MICROCODE_RUN != 0 && control & MICROCODE_JUMP_ZERO == 0;
        if running(value)
            && value & MAC_ENABLED == 0
            && (!running(self.control) || self.control & MAC_ENABLED != 0)
        {
            self.interrupt_status |= MAC_SUSPENDED;
        }
        self.control = value;
    }

    fn interrupt_status(&self) -> u32 {
        let mut status = self.interrupt_status & !(MAC_DMA_INTERRUPT | MAC_TRANSMIT_STATUS);
        if self.dma_interrupt_status & self.dma_interrupt_mask != 0 {
            status |= MAC_DMA_INTERRUPT;
        }
        if !self.transmit_status.is_empty() {
            status |= MAC_TRANSMIT_STATUS;
        }
        status
    }

    fn object_key(&self) -> u32 {
        self.object_address & !OBJECT_INCREMENT_MASK
    }
}

pub(super) fn is_receive_fifo(offset: u32) -> bool {
    offset == PIO_RECEIVE_DATA
}

pub(super) fn transmit_queue(offset: u32) -> Option<usize> {
    pio_queue(offset, PIO_TRANSMIT_DATA)
}

fn pio_queue(offset: u32, register: u32) -> Option<usize> {
    let offset = offset.checked_sub(register)?;
    let queue = (offset / PIO_STRIDE) as usize;
    (offset % PIO_STRIDE == 0 && queue < PIO_COUNT).then_some(queue)
}
