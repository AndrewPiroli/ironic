use super::mac::Mac;

const CORE_SIZE: u32 = 0x1000;
const CHIP_NUMBER: u16 = 0x4318;
const BROADCOM_VENDOR: u16 = 0x4243;

const CHIPCOMMON: u32 = 0;
const WIRELESS: u32 = 1;

const CHIP_ID: u32 = 0x000;
const TARGET_STATE_LOW: u32 = 0xf98;
const CORE_ID_LOW: u32 = 0xff8;
const CORE_ID_HIGH: u32 = 0xffc;

#[derive(Clone, Copy)]
struct Core {
    code: u8,
    revision: u8,
}

const CORES: [Core; 3] = [
    Core {
        code: 0x00,
        revision: 13,
    },
    Core {
        code: 0x12,
        revision: 9,
    },
    Core {
        code: 0x0d,
        revision: 4,
    },
];

#[derive(Debug, Default)]
pub(super) struct Backplane {
    target_state: [u32; CORES.len()],
    pub(super) mac: Mac,
}

impl Backplane {
    pub(super) fn read(&mut self, address: u32, size: u16) -> u32 {
        let (core, offset) = split(address);
        if core == WIRELESS
            && let Some(value) = self.mac.read_fifo(offset, size)
        {
            return value;
        }

        read_be_subword(self.read_word(core, offset & !3), lane(offset, size), size)
    }

    pub(super) fn write(&mut self, address: u32, size: u16, value: u32) {
        let (core, offset) = split(address);
        if core == WIRELESS && size == 2 && self.mac.write_halfword(offset, value as u16) {
            return;
        }

        let word = offset & !3;
        let current = if size == 4 {
            0
        } else {
            self.read_word(core, word)
        };
        let value = write_be_subword(current, lane(offset, size), size, value);
        self.write_word(core, word, value);
    }

    fn read_word(&self, core: u32, offset: u32) -> u32 {
        match (core, offset) {
            (CHIPCOMMON, CHIP_ID) => (CHIP_NUMBER as u32) | ((CORES.len() as u32) << 24),
            (_, TARGET_STATE_LOW) if (core as usize) < CORES.len() => {
                self.target_state[core as usize]
            }
            (_, CORE_ID_LOW) if (core as usize) < CORES.len() => 0,
            (_, CORE_ID_HIGH) if (core as usize) < CORES.len() => {
                let core = CORES[core as usize];
                (core.revision as u32)
                    | ((core.code as u32) << 4)
                    | (1 << 15)
                    | ((BROADCOM_VENDOR as u32) << 16)
            }
            (WIRELESS, _) => self.mac.read(offset),
            _ => {
                log::debug!(target: "SDHC::sd1",
                    "Unhandled WiFi backplane read: core={core}, offset={offset:03x}");
                0
            }
        }
    }

    fn write_word(&mut self, core: u32, offset: u32, value: u32) {
        match (core, offset) {
            (_, TARGET_STATE_LOW) if (core as usize) < CORES.len() => {
                self.target_state[core as usize] = value;
                if core == WIRELESS && value & 1 != 0 {
                    self.mac.reset();
                }
            }
            (WIRELESS, _) => self.mac.write(offset, value),
            _ => log::debug!(target: "SDHC::sd1",
                "Unhandled WiFi backplane write: core={core}, offset={offset:03x}, value={value:08x}"),
        }
    }
}

pub(super) fn is_receive_fifo(address: u32) -> bool {
    matches!(split(address), (WIRELESS, offset) if super::mac::is_receive_fifo(offset))
}

pub(super) fn transmit_queue(address: u32) -> Option<usize> {
    match split(address) {
        (WIRELESS, offset) => super::mac::transmit_queue(offset),
        _ => None,
    }
}

fn split(address: u32) -> (u32, u32) {
    (address / CORE_SIZE, address % CORE_SIZE)
}

fn lane(offset: u32, size: u16) -> u32 {
    4 - offset % 4 - size as u32
}

fn read_be_subword(word: u32, sub_offset: u32, size: u16) -> u32 {
    let shift = (4 - sub_offset - size as u32) * 8;
    let mask = if size == 4 {
        u32::MAX
    } else {
        (1 << (size * 8)) - 1
    };
    (word >> shift) & mask
}

fn write_be_subword(current: u32, sub_offset: u32, size: u16, value: u32) -> u32 {
    let shift = (4 - sub_offset - size as u32) * 8;
    let mask = if size == 4 {
        u32::MAX
    } else {
        (1 << (size * 8)) - 1
    };
    (current & !(mask << shift)) | ((value & mask) << shift)
}
