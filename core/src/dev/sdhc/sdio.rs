mod backplane;
mod mac;

use std::collections::VecDeque;
use std::ops::RangeInclusive;

use anyhow::bail;
use parking_lot::Mutex;

use super::device::{CmdRes, Command, Response, TxDir};
use backplane::Backplane;

const SEND_RELATIVE_ADDRESS: u8 = 3;
const IO_SEND_OP_COND: u8 = 5;
const SELECT_CARD: u8 = 7;
const IO_RW_DIRECT: u8 = 52;
const IO_RW_EXTENDED: u8 = 53;

const RELATIVE_CARD_ADDRESS: u16 = 1;
const BACKPLANE_FUNCTION: u8 = 1;
const BACKPLANE_ADDRESS_MASK: u32 = 0x7fff;

const IO_ENABLE: u32 = 0x02;
const IO_READY: u32 = 0x03;
const IO_INTERRUPT_ENABLE: u32 = 0x04;
const IO_ABORT: u32 = 0x06;
const BUS_INTERFACE_CONTROL: u32 = 0x07;
const COMMON_CIS_POINTER: RangeInclusive<u32> = 0x09..=0x0c;
const FUNCTION_CIS_POINTER: RangeInclusive<u32> = 0x109..=0x10c;
const FUNCTION_BLOCK_SIZE: RangeInclusive<u32> = 0x110..=0x111;

const COMMON_CIS: u32 = 0x1000;
const FUNCTION_CIS: u32 = 0x1200;
const CIS_SIZE: u32 = 512;
const STATION_ADDRESS: [u8; 6] = [0x02, 0, 0, 0, 0, 1];

#[rustfmt::skip]
const CIS: &[u8] = &[
    0x80, 2, 2, 1,
    0x80, 2, 6, 1,
    0x22, 8, 4, 6,
    STATION_ADDRESS[0], STATION_ADDRESS[1], STATION_ADDRESS[2],
    STATION_ADDRESS[3], STATION_ADDRESS[4], STATION_ADDRESS[5],
    0xff,
];

#[derive(Debug, Clone, Copy)]
enum WriteTransfer {
    Register { address: u32, size: u16 },
    Fifo { queue: usize },
}

#[derive(Debug, Default)]
pub(super) struct WiFi4318 {
    io_enable: u8,
    io_interrupt_enable: u8,
    bus_control: u8,
    block_size: [u8; 2],
    backplane: Backplane,
    write_transfer: Option<WriteTransfer>,
    read_buffer: Mutex<VecDeque<u8>>,
}

impl WiFi4318 {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn present(&self) -> bool {
        true
    }

    pub(super) fn interrupt_pending(&self) -> bool {
        self.io_interrupt_enable & 0x03 == 0x03 && self.backplane.mac.interrupt_pending()
    }

    pub(super) fn command(&mut self, cmd: Command, arg: u32) -> CmdRes {
        self.write_transfer = None;
        self.read_buffer.lock().clear();

        if cmd.index == IO_RW_EXTENDED {
            return self.io_rw_extended(arg);
        }

        let response = match cmd.index {
            SEND_RELATIVE_ADDRESS if arg == 0 => (RELATIVE_CARD_ADDRESS as u32) << 16,
            IO_SEND_OP_COND => 0x9030_0000,
            SELECT_CARD if (arg >> 16) as u16 == RELATIVE_CARD_ADDRESS => 0x0000_1e00,
            IO_RW_DIRECT => self.io_rw_direct(arg),
            _ => {
                log::debug!(target: super::SdhcSlot::Sd1.log_target(),
                    "Unsupported SDIO command {} with argument {arg:08x}", cmd.index);
                return CmdRes { response: Some(Response::Timeout), transfer: None };
            }
        };

        CmdRes { response: Some(Response::Regular(response)), transfer: None }
    }

    pub(super) fn read_data(&self, buf: &mut [u8]) -> anyhow::Result<()> {
        let mut data = self.read_buffer.lock();
        for byte in buf {
            *byte = data.pop_front().unwrap_or(0);
        }
        Ok(())
    }

    pub(super) fn write_data(&mut self, buf: &[u8]) -> anyhow::Result<()> {
        let Some(transfer) = self.write_transfer else {
            bail!("WiFi data write without a pending CMD53 transfer");
        };

        match transfer {
            WriteTransfer::Register { address, size } => {
                // WL uses a 32-bit Buffer Data Port read-modify-write for
                // two-byte accesses. Ignore the padding in that final word.
                if buf.len() != size as usize && buf.len() != 4 {
                    bail!("WiFi register write length {}, expected {size}", buf.len());
                }
                let mut bytes = [0; 4];
                bytes[..buf.len()].copy_from_slice(buf);
                self.backplane.write(address, size, u32::from_le_bytes(bytes));
                self.write_transfer = None;
            }
            WriteTransfer::Fifo { queue } => {
                if !buf.len().is_multiple_of(4) {
                    bail!("WiFi FIFO write length {} is not word-aligned", buf.len());
                }
                for word in buf.chunks_exact(4) {
                    self.backplane.mac.write_fifo(queue, u32::from_le_bytes(word.try_into().unwrap()));
                }
            }
        }
        Ok(())
    }

    pub(super) fn end_transfer(&mut self, _aborted: bool) {
        self.write_transfer = None;
        self.read_buffer.lock().clear();
    }

    fn io_rw_direct(&mut self, arg: u32) -> u32 {
        let write = arg & (1 << 31) != 0;
        let read_after_write = arg & (1 << 27) != 0;
        let function = ((arg >> 28) & 7) as u8;
        let address = (arg >> 9) & 0x1ffff;
        let data = arg as u8;

        if write {
            self.write_register(function, address, data);
        }
        let response = if !write || read_after_write {
            self.read_register(function, address)
        } else {
            data
        };
        (1 << 12) | response as u32
    }

    fn io_rw_extended(&mut self, arg: u32) -> CmdRes {
        let count = (arg & 0x1ff) as u16;
        let address = ((arg >> 9) & 0x1ffff) & BACKPLANE_ADDRESS_MASK;
        let increment = arg & (1 << 26) != 0;
        let block_mode = arg & (1 << 27) != 0;
        let function = ((arg >> 28) & 7) as u8;
        let write = arg & (1 << 31) != 0;
        let size = if block_mode {
            usize::from(count) * usize::from(u16::from_le_bytes(self.block_size))
        } else {
            usize::from(count)
        };

        let register = increment
            && !block_mode
            && matches!(count, 2 | 4)
            && address.is_multiple_of(count as u32);
        let fifo = !increment && size != 0 && size.is_multiple_of(4);
        let receive_fifo = fifo && !write && backplane::is_receive_fifo(address);
        let transmit_queue = if fifo && write {
            backplane::transmit_queue(address)
        } else {
            None
        };

        if function != BACKPLANE_FUNCTION || !(register || receive_fifo || transmit_queue.is_some()) {
            log::debug!(target: super::SdhcSlot::Sd1.log_target(),
                "Unsupported CMD53 argument {arg:08x}");
            return CmdRes { response: Some(Response::Timeout), transfer: None };
        }

        let direction = if let Some(queue) = transmit_queue {
            self.write_transfer = Some(WriteTransfer::Fifo { queue });
            TxDir::Write
        } else if write {
            self.write_transfer = Some(WriteTransfer::Register { address, size: count });
            TxDir::Write
        } else {
            let data = if receive_fifo {
                vec![0; size]
            } else {
                self.backplane.read(address, count).to_le_bytes()[..count as usize].to_vec()
            };
            *self.read_buffer.lock() = data.into();
            TxDir::Read
        };

        CmdRes {
            response: Some(Response::Regular(1 << 12)),
            transfer: Some(direction),
        }
    }

    fn read_register(&self, function: u8, address: u32) -> u8 {
        let value = match (function, address) {
            (0, IO_ENABLE | IO_READY) => Some(self.io_enable),
            (0, IO_INTERRUPT_ENABLE) => Some(self.io_interrupt_enable),
            (0, IO_ABORT) => Some(0),
            (0, BUS_INTERFACE_CONTROL) => Some(self.bus_control),
            (0, _) if FUNCTION_BLOCK_SIZE.contains(&address) => {
                Some(self.block_size[(address - FUNCTION_BLOCK_SIZE.start()) as usize])
            }
            (0, _) if COMMON_CIS_POINTER.contains(&address) => {
                Some(pointer_byte(COMMON_CIS, &COMMON_CIS_POINTER, address))
            }
            (0, _) if FUNCTION_CIS_POINTER.contains(&address) => {
                Some(pointer_byte(FUNCTION_CIS, &FUNCTION_CIS_POINTER, address))
            }
            (0, _) => read_cis(address),
            _ => None,
        };

        value.unwrap_or_else(|| {
            log::debug!(target: super::SdhcSlot::Sd1.log_target(),
                "Unhandled SDIO register read: function={function}, address={address:05x}");
            0
        })
    }

    fn write_register(&mut self, function: u8, address: u32, value: u8) {
        match (function, address) {
            (0, IO_ENABLE) => self.io_enable = value,
            (0, IO_INTERRUPT_ENABLE) => self.io_interrupt_enable = value,
            (0, IO_ABORT) => {
                if value & 0x08 != 0 {
                    self.io_enable = 0;
                    self.io_interrupt_enable = 0;
                    self.bus_control = 0;
                    self.block_size = [0; 2];
                    self.backplane = Backplane::default();
                }
            }
            (0, BUS_INTERFACE_CONTROL) => self.bus_control = value,
            (0, _) if FUNCTION_BLOCK_SIZE.contains(&address) => {
                self.block_size[(address - FUNCTION_BLOCK_SIZE.start()) as usize] = value;
            }
            _ => log::debug!(target: super::SdhcSlot::Sd1.log_target(),
                "Unhandled SDIO register write: function={function}, address={address:05x}, value={value:02x}"),
        }
    }
}

fn pointer_byte(pointer: u32, range: &RangeInclusive<u32>, address: u32) -> u8 {
    pointer.to_le_bytes()[(address - range.start()) as usize]
}

fn read_cis(address: u32) -> Option<u8> {
    if (COMMON_CIS..COMMON_CIS + CIS_SIZE).contains(&address) {
        return Some(CIS.get((address - COMMON_CIS) as usize).copied().unwrap_or(0xff));
    }
    if (FUNCTION_CIS..FUNCTION_CIS + CIS_SIZE).contains(&address) {
        return Some(0xff);
    }
    None
}
