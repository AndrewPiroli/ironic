use anyhow::bail;
use log::debug;

use parking_lot::RwLock;

use std::sync::Arc;
use std::thread::{self, Builder, JoinHandle};
use std::time::{Duration, Instant};

use crate::bus::Bus;
use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;

const AI_RATE_48KHZ: u128 = 48000;
const AI_RATE_32KHZ: u128 = 32000;

const AI_CONTROL_AISFR: u32 = 0x02;
const AI_CONTROL_AIINTMSK: u32 = 0x04;
const AI_CONTROL_AIINT: u32 = 0x08;
const AI_CONTROL_SCRESET: u32 = 0x20;

/// Legacy Audio interface
#[derive(Debug, Clone)]
pub struct AudioInterface {
    pub control: u32,
    pub volume: u32,
    /// AISCNT target that raises AIINT (AI_CONTROL bit 3) once reached, gated by AIINTMSK.
    pub int_timing: u32,

    /// AISCNT is computed live from elapsed real time, guest code depends on precision
    epoch: Instant,
    epoch_value: u32,
}

impl Default for AudioInterface {
    fn default() -> Self {
        Self {
            control: 0,
            volume: 0,
            int_timing: 0,
            epoch: Instant::now(),
            epoch_value: 0,
        }
    }
}

impl AudioInterface {
    fn rate_hz(&self) -> u128 {
        if self.control & AI_CONTROL_AISFR != 0 { AI_RATE_32KHZ } else { AI_RATE_48KHZ }
    }

    fn live_sample_cnt(&self) -> u32 {
        let elapsed_nanos = self.epoch.elapsed().as_nanos();
        let delta = (elapsed_nanos * self.rate_hz() / 1_000_000_000) as u32;
        self.epoch_value.wrapping_add(delta)
    }

    fn rebase(&mut self) {
        self.epoch_value = self.live_sample_cnt();
        self.epoch = Instant::now();
    }

    /// Background thread that polls for AISCNT reaching its interrupt-timing target and fires
    /// AIINT, though AISCNT itself is computed live on read, so this thread only needs to be timely
    /// enough for interrupt latency, not counter accuracy.
    pub fn spawn_sample_thread(bus: Arc<RwLock<Bus>>) -> std::io::Result<JoinHandle<()>> {
        Builder::new().name("AiThread".to_owned()).spawn(move || {
            loop {
                thread::sleep(Duration::from_micros(100));

                if let Some(mut bus) = bus.try_write() {
                    let ai = &mut bus.hlwd.ai;
                    let unmasked = ai.control & AI_CONTROL_AIINTMSK != 0;
                    let target_hit = ai.int_timing != 0 && ai.live_sample_cnt() >= ai.int_timing;
                    if unmasked && target_hit && ai.control & AI_CONTROL_AIINT == 0 {
                        debug!(target: "AI", "Firing AIINT (AISCNT={:x} >= AIIT={:x})", ai.live_sample_cnt(), ai.int_timing);
                        ai.control |= AI_CONTROL_AIINT;
                    }
                }
            }
        })
    }

    /// Whether the Audio Interface's PI IRQ line should be asserted.
    pub fn irq_pending(&self) -> bool {
        self.control & AI_CONTROL_AIINT != 0 && self.control & AI_CONTROL_AIINTMSK != 0
    }
}

impl MmioDevice for AudioInterface {
    type Width = u32;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x00 => self.control,
            0x04 => self.volume,
            0x08 => self.live_sample_cnt(),
            0x0c => self.int_timing,
            _ => { bail!("AI read from undefined offset {off:x}"); },
        };
        Ok(BusPacket::Word(val))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x00 => {
                self.rebase();
                self.control = val;
                if val & AI_CONTROL_SCRESET != 0 {
                    self.epoch_value = 0;
                }
            },
            0x04 => self.volume = val,
            0x08 => {
                self.epoch_value = val;
                self.epoch = Instant::now();
            },
            0x0c => self.int_timing = val,
            _ => { bail!("AI write {val:08x} to undefined offset {off:x}"); },
        }
        Ok(None)
    }
}
