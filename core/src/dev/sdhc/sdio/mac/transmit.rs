const HEADER_SIZE: usize = 100;
const PLCP_SIZE: usize = 6;
const FRAME_ID_OFFSET: usize = 0x48;

const READY: u32 = 1 << 4;
const START: u32 = 1 << 7;

#[derive(Debug, Default)]
pub(super) struct Transmit {
    control: u32,
    data: Vec<u8>,
}

impl Transmit {
    pub(super) fn control(&self) -> u32 {
        self.control
    }

    pub(super) fn write(&mut self, value: u32) {
        for (index, byte) in value.to_le_bytes().into_iter().enumerate() {
            if self.control & (1 << index) != 0 {
                self.data.push(byte);
            }
        }
    }

    /// Consume a completed record and return its frame ID for status reporting.
    pub(super) fn set_control(&mut self, value: u32) -> Option<u16> {
        self.control = value & !(READY | START);
        if value & START != 0 {
            self.data.clear();
        }
        if value & READY == 0 {
            return None;
        }

        let frame_id = if self.data.len() >= FRAME_ID_OFFSET + 2 {
            u16::from_le_bytes([self.data[FRAME_ID_OFFSET], self.data[FRAME_ID_OFFSET + 1]])
        } else {
            0
        };

        if self.data.len() < HEADER_SIZE + PLCP_SIZE {
            log::debug!(target: "SDHC::sd1",
                "Short WiFi transmit record: {} bytes", self.data.len());
        }

        self.data.clear();
        Some(frame_id)
    }
}
