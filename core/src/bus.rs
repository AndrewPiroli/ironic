pub mod prim;
pub mod decode;
pub mod dispatch;
pub mod mmio;
pub mod task;
pub mod io;
use std::env::current_dir;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, AtomicU8, Ordering};
use std::sync::OnceLock;
use log::error;
use parking_lot::RwLock;

use crate::bus::task::*;
use crate::bus::io::IoPool;

use crate::mem::{*, wrappers::Boot0};
use crate::dev::hlwd::*;
use crate::dev::aes::*;
use crate::dev::sha::*;
use crate::dev::nand::*;
use crate::dev::ehci::*;
use crate::dev::ohci::*;
use crate::dev::sdhc::*;

use gimli::BigEndian;
use gimli::DebugFrame;
use gimli::Dwarf;
use gimli::EndianArcSlice;

#[derive(Default)]
pub struct DebugInfo {
    pub debuginfo: OnceLock<Dwarf<EndianArcSlice<BigEndian>>>,
    pub debug_frames: OnceLock<DebugFrame<EndianArcSlice<BigEndian>>>,
    pub last_pc: AtomicU32,
    pub last_lr: AtomicU32,
}

pub static DEBUGINFO: DebugInfo = DebugInfo {
    debuginfo: OnceLock::new(),
    debug_frames: OnceLock::new(),
    last_pc: AtomicU32::new(0),
    last_lr: AtomicU32::new(0),
};

const SRON_ROM_DISABLED: u8 = 1 << 0;
const SRON_MIRROR_ENABLED: u8 = 1 << 1;

/// Memory attached to the system bus, with independent locks for each bank.
pub struct SystemMemories {
    pub mrom: Boot0,
    pub sram0: RwLock<BigEndianMemory>,
    pub sram1: RwLock<BigEndianMemory>,
    pub mem1: RwLock<BigEndianMemory>,
    pub mem2: RwLock<BigEndianMemory>,

    /// SRAM/ROM mapping state: ROM disabled and mirror enabled, respectively.
    pub sron: AtomicU8,
}

impl SystemMemories {
    pub fn new(boot0: &Path) -> Self {
        Self {
            mrom: Boot0::new(boot0),
            sram0: RwLock::new(BigEndianMemory::new(0x0001_0000)),
            sram1: RwLock::new(BigEndianMemory::new(0x0001_0000)),
            mem1: RwLock::new(BigEndianMemory::new(0x0180_0000)),
            mem2: RwLock::new(BigEndianMemory::new(0x0400_0000)),
            sron: AtomicU8::new(0),
        }
    }

    pub(crate) fn mapping(&self) -> (bool, bool) {
        let sron = self.sron.load(Ordering::Acquire);
        (sron & SRON_ROM_DISABLED != 0, sron & SRON_MIRROR_ENABLED != 0)
    }

    fn set_sron_bit(&self, mask: u8, enabled: bool) {
        if enabled {
            self.sron.fetch_or(mask, Ordering::AcqRel);
        } else {
            self.sron.fetch_and(!mask, Ordering::AcqRel);
        }
    }

    pub fn set_rom_disabled(&self, disabled: bool) {
        self.set_sron_bit(SRON_ROM_DISABLED, disabled);
    }

    pub fn set_mirror_enabled(&self, enabled: bool) {
        self.set_sron_bit(SRON_MIRROR_ENABLED, enabled);
    }

    pub fn set_mapping(&self, rom_disabled: bool, mirror_enabled: bool) {
        let mut sron = 0;
        if rom_disabled {
            sron |= SRON_ROM_DISABLED;
        }
        if mirror_enabled {
            sron |= SRON_MIRROR_ENABLED;
        }
        self.sron.store(sron, Ordering::Release);
    }
}

/// Implementation of an emulated bus.
///
/// In this model, the bus itself owns all system devices and shares memory (RAM/ROM)
pub struct Bus {
    // Memory
    pub cache_control: std::sync::Arc<crate::cpu::icache::CacheControl>,
    pub memories: Arc<SystemMemories>,

    // System devices
    pub hlwd: Hollywood,
    pub nand: NandInterface,
    pub aes: AesInterface,
    pub sha: ShaInterface,
    pub ehci: EhcInterface,
    pub ohci0: OhcInterface,
    pub ohci1: OhcInterface,
    pub sd0: Box<SDInterface>,
    pub sd1: Box<SDInterface>,

    /// Queue for pending work on I/O devices.
    pub tasks: Vec<Task>,
    /// Worker that performs all host storage I/O off the emulation thread.
    pub io: IoPool,

    pub cycle: Arc<AtomicUsize>,
}
impl Bus {
    pub fn new(boot0: &Path, nand: &Path, otp: &Path, seeprom: &Path, sd: Option<&Path>, dvd: Option<&Path>) -> anyhow::Result<Self> {
        Ok(Bus {
            cache_control: Default::default(),
            memories: Arc::new(SystemMemories::new(boot0)),

            hlwd: Hollywood::new(otp, seeprom, dvd)?,
            nand: NandInterface::new(nand)?,
            aes: AesInterface::new(),
            sha: ShaInterface::new(),
            ehci: EhcInterface::new(),
            ohci0: OhcInterface { idx: 0, ..Default::default() },
            ohci1: OhcInterface { idx: 1, ..Default::default() },
            sd0: SDInterface::new_sd0(sd)?,
            sd1: SDInterface::new_sd1(),

            tasks: Vec::new(),
            io: IoPool::new(),
            cycle: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Reset every SoC block, register, and the boot ROM/SRAM mapping state back to power-on
    /// values.  Memory and storage is left alone.  The CPUs are the caller's responsibility, and
    /// Broadway is left held in reset.
    pub fn reset(&mut self) {
        self.hlwd.reset();
        self.nand.reset();
        self.aes = AesInterface::new();
        self.sha = ShaInterface::new();
        self.ehci = EhcInterface::new();
        self.ohci0 = OhcInterface { idx: 0, ..Default::default() };
        self.ohci1 = OhcInterface { idx: 1, ..Default::default() };
        self.sd0.reset();
        self.sd1.reset();

        self.memories.set_mapping(false, false);
        self.tasks.clear();
        // Commands still waiting on host I/O die with the reset.
        self.io.invalidate();
        self.cache_control.invalidate();
    }

    pub fn install_debuginfo(&mut self, debuginfo: Dwarf<EndianArcSlice<BigEndian>>) {
        if !DEBUGINFO.debuginfo.set(debuginfo).is_ok() {
            error!(target: "Other", "Debug info already installed");
        }
    }

    pub fn install_debug_frames(&mut self, debug_frames: DebugFrame<EndianArcSlice<BigEndian>>) {
        if !DEBUGINFO.debug_frames.set(debug_frames).is_ok() {
            error!(target: "Other", "Debug frames already installed");
        }
    }

    pub fn dump_memory(&self, suffix: &'static str) -> anyhow::Result<std::path::PathBuf> {
        let dir = current_dir()?;

        let mut sram0_dir = dir.clone();
        sram0_dir.push("sram0");
        sram0_dir.set_extension(suffix);
        self.memories.sram0.read().dump(&sram0_dir)?;

        let mut sram1_dir = dir.clone();
        sram1_dir.push("sram1");
        sram1_dir.set_extension(suffix);
        self.memories.sram1.read().dump(&sram1_dir)?;

        let mut mem1_dir = dir.clone();
        mem1_dir.push("mem1");
        mem1_dir.set_extension(suffix);
        self.memories.mem1.read().dump(&mem1_dir)?;

        let mut mem2_dir = dir.clone();
        mem2_dir.push("mem2");
        mem2_dir.set_extension(suffix);
        self.memories.mem2.read().dump(&mem2_dir)?;
        Ok(dir)
    }
}

