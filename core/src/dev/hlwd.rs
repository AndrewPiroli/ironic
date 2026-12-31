use crate::bus::*;
use crate::bus::prim::*;
use crate::bus::mmio::*;
use crate::bus::task::*;
use crate::dev::aes::AesInterface;
use crate::dev::ehci::EhcInterface;
use crate::dev::ohci::OhcInterface;
use crate::dev::sdhc::SdhcSlot;
use crate::dev::sha::ShaInterface;

use anyhow::bail;
use log::{error, warn, info, debug};
use std::path::Path;

/// One-time programmable [fused] memory.
pub mod otp;
/// Interface to GPIO pins.
pub mod gpio;
/// Flipper-compatible interfaces.
pub mod compat;
/// GDDR3 interface.
pub mod ddr;
/// Interrupt controller.
pub mod irq;
/// Inter-processor communication.
pub mod ipc;

/// The timer/alarm interface.
#[derive(Default, Debug, Clone)]
pub struct TimerInterface {
    pub timer: u32,
    pub alarm: u32,

    pub cpu_cycle_prev: usize,
}
impl TimerInterface {
    /// Timer period (some fraction of the CPU clock).
    pub const CPU_CLK_DIV: usize = 128;

    pub fn step(&mut self, current_cpu_cycle: usize) -> bool {
        // Fine as long as bus steps are interleaved with CPU steps I guess?
        if current_cpu_cycle - self.cpu_cycle_prev >= Self::CPU_CLK_DIV {
            self.timer += 1;
            self.cpu_cycle_prev = current_cpu_cycle;
            if self.timer == self.alarm {
                debug!(target: "HLWD", "alarm IRQ {:08x}", self.timer);
                return true;
            } else {
                return false;
            }
        }
        false
    }
}

/// Various clocking registers.
#[derive(Debug, Clone)]
pub struct ClockInterface {
    pub sys: u32,       // 0x1b0
    pub sys_ext: u32,   // 0x1b4
    pub ddr: u32,       // 0x1bc
    pub ddr_ext: u32,   // 0x1c0
    pub vi_ext: u32,    // 0x1c8
    pub ai: u32,        // 0x1cc
    pub ai_ext: u32,    // 0x1d0
    pub usb_ext: u32,   // 0x1d8
}
impl Default for ClockInterface {
    fn default() -> Self {
        ClockInterface {
            sys: 0x0040_11c0,
            sys_ext: 0x1800_0018,
            ddr: 0,
            ddr_ext: 0,
            vi_ext: 0,
            ai: 0,
            ai_ext: 0,
            usb_ext: 0
        }
    }
}


/// Various bus control registers (?)
#[derive(Debug, Clone)]
pub struct BusCtrlInterface {
    pub srnprot: u32,
    pub ahbprot: u32,
    pub aipprot: u32,
}

impl Default for BusCtrlInterface {
    fn default() -> Self {
        Self {
            srnprot: 0,
            // All AHB masters are enabled during the boot stage. IOS narrows
            // these permissions later as part of its normal initialization.
            ahbprot: u32::MAX,
            aipprot: 0xf,
        }
    }
}

#[derive(Default, Debug, Clone)]
pub struct ArbCfgInterface {
    pub m0: u32,
    pub m1: u32,
    pub m2: u32,
    pub m3: u32,
    pub m4: u32,
    pub m5: u32,
    pub m6: u32,
    pub m7: u32,
    pub m8: u32,
    pub m9: u32,
    pub ma: u32,
    pub mb: u32,
    pub mc: u32,
    pub md: u32,
    pub me: u32,
    pub mf: u32,
    pub cpu: u32,
    pub dma: u32,
}
impl ArbCfgInterface {
    fn read_handler(&self, off: usize) -> anyhow::Result<u32>  {
        Ok(match off {
            0x00 => self.m0,
            0x04 => self.m1,
            0x08 => self.m2,
            0x0c => self.m3,
            0x10 => self.m4,
            0x14 => self.m5,
            0x18 => self.m6,
            0x1c => self.m7,
            0x20 => self.m8,
            0x24 => self.m9,
            0x30 => 0x0000_0400,
            0x34 => self.md,
            0x38 => 0x0000_0400,
            _ => { bail!("ARB_CFG read to undefined offset {off:x}"); },
        })
    }
    fn write_handler(&mut self, off: usize, val: u32) -> anyhow::Result<()> {
        match off {
            0x00 => self.m0 = val, 
            0x04 => self.m1 = val,
            0x08 => self.m2 = val, 
            0x0c => self.m3 = val, 
            0x10 => self.m4 = val, 
            0x14 => self.m5 = val, 
            0x18 => self.m6 = val, 
            0x1c => self.m7 = val, 
            0x20 => self.m8 = val, 
            0x24 => self.m9 = val, 
            0x30 => {},
            0x34 => self.md = val, 
            _ => { bail!("ARB_CFG write {val:08x} to undefined offset {off:x}"); },
        };
        Ok(())
    }
}


/// Unknown interface (probably related to the AHB).
#[derive(Default, Debug, Clone)]
pub struct AhbInterface {
    pub unk_08: u32,
    pub unk_10: u32,
}
impl MmioDevice for AhbInterface {
    type Width = u32;
    fn read(&self, _access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        let val = match off {
            0x08 => 0,
            0x10 => self.unk_10,
            0x3fe4 => {
                error!(target: "HLWD", "FIXME: AHB Read from weird (0x3fe4) - returning 0");
                0
            }
            _ => { bail!("AHB read to undefined offset {off:x}"); },
        };
        Ok(BusPacket::Word(val))
    }
    fn write(&mut self, _access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x08 => {
                self.unk_08 = val;
            },
            0x10 => self.unk_10 = val,
            0x3fe4..=0x3fe8 => {
                error!(target: "HLWD", "FIXME: AHB write to weird ({off:x}) offset: {val:x}")
            }
            _ => { bail!("AHB write {val:08x} to undefined offset {off:x}"); },
        }
        Ok(None)
    }
}


/// Which HW_RESETS bit was pulled low to request a system reset.
/// TODO: These probably do different things under the hood?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetLine {
    /// HW_RESETS[RSTBINB]
    Rstbinb,
    /// HW_RESETS[CRSTB]
    Crstb,
    /// Both of the above in the same write.
    RstbinbAndCrstb,
}

/// Who asked for a system reset, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetSource {
    pub requester: Requester,
    pub line: ResetLine,
}
impl std::fmt::Display for ResetSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let who = match self.requester {
            Requester::Arm => "Starlet (ARM)",
            Requester::Ppc => "Broadway (PPC)",
            // TODO: probably impossible?  I don't think any can write regs on real hw
            Requester::Soc => "an SoC DMA master",
            Requester::Debugger => "the debugger / emulator frontend",
        };
        let line = match self.line {
            ResetLine::Rstbinb => "HW_RESETS[RSTBINB]",
            ResetLine::Crstb => "HW_RESETS[CRSTB]",
            ResetLine::RstbinbAndCrstb => "HW_RESETS[RSTBINB] and HW_RESETS[CRSTB]",
        };
        write!(f, "{who} clearing {line}")
    }
}

/// Hollywood memory-mapped registers
pub struct Hollywood {
    pub task: Option<HlwdTask>,

    pub ipc: ipc::IpcInterface,
    pub timer: TimerInterface,
    pub busctrl: BusCtrlInterface,
    pub pll: ClockInterface,
    pub otp: otp::OtpInterface,
    pub gpio: gpio::GpioInterface,
    pub irq: irq::IrqInterface,

    pub vi: compat::vi::VideoInterface,
    pub pi: compat::pi::ProcessorInterface,
    pub gx: compat::gx::GX,
    pub pi_fifo: compat::pi_fifo::ProcessorInterfaceFIFO,
    pub dsp: compat::dsp::DigitalSignalProcessor,
    pub exi: compat::exi::EXInterface,
    pub di: compat::di::DriveInterface,
    pub mi: compat::mem::MemInterface,
    pub si: compat::si::SerialInterface,
    pub ai: compat::ai::AudioInterface,
    pub ahb: AhbInterface,
    pub ddr: ddr::DdrInterface,

    pub arb: ArbCfgInterface,
    pub unk_20: u32,
    pub unk_28: u32,
    pub reset_ahb: u32,
    pub clocks: u32,
    pub resets: u32,
    pub compat: u32,
    pub spare0: u32,
    pub spare1: u32,

    pub io_str_ctrl0: u32,
    pub io_str_ctrl1: u32,

    pub usb_frc_rst: u32,
    pub ppc_on: bool,

    pub shutdown_requested: bool,
    /// A pending system reset request, and who made it. Consumed by the CPU loop.
    pub reset_requested: Option<ResetSource>,
}
impl Hollywood {
    pub fn new(otp: &Path, seeprom: &Path, dvd: Option<&Path>) -> anyhow::Result<Self> {
        // TODO: Where do the initial values for these registers matter?
        Ok(Hollywood {
            task: None,
            ipc: ipc::IpcInterface::new(),
            busctrl: BusCtrlInterface::default(),
            timer: TimerInterface::default(),
            irq: irq::IrqInterface::default(),
            otp: otp::OtpInterface::new(otp)?,
            gpio: gpio::GpioInterface::new(seeprom)?,
            pll: ClockInterface::default(),

            ahb: AhbInterface::default(),
            vi: compat::vi::VideoInterface::default(),
            pi: compat::pi::ProcessorInterface::default(),
            gx: compat::gx::GX::default(),
            pi_fifo: compat::pi_fifo::ProcessorInterfaceFIFO,
            dsp: compat::dsp::DigitalSignalProcessor::default(),
            di: compat::di::DriveInterface::new(dvd),
            exi: compat::exi::EXInterface::new(),
            mi: compat::mem::MemInterface::new(),
            si: compat::si::SerialInterface::default(),
            ai: compat::ai::AudioInterface::default(),
            ddr: ddr::DdrInterface::new(),

            usb_frc_rst: 0,
            arb: ArbCfgInterface::default(),
            unk_20: 0,
            unk_28: 0,
            reset_ahb: 0x0000_ffff,
            resets: 0x0000_0008,
            clocks: 0,
            compat: 0xffff_ffff,
            spare0: 0,
            spare1: 0,
            io_str_ctrl0: 0,
            io_str_ctrl1: 0,
            ppc_on: false,
            shutdown_requested: false,
            reset_requested: None,
        })
    }

    /// Reset every Hollywood register block back to its power-on state.
    /// Broadway is left held in reset (`ppc_on = false`).
    pub fn reset(&mut self) {
        self.task = None;

        self.ipc = ipc::IpcInterface::new();
        // Same initial mailbox state the PPC backends establish at startup.
        self.ipc.state.ppc_ctrl_write(0x36);
        self.busctrl = BusCtrlInterface::default();
        // `cpu_cycle_prev` tracks the CPU loop's own (non-resetting) cycle counter.
        self.timer.timer = 0;
        self.timer.alarm = 0;
        self.irq = irq::IrqInterface::default();
        self.pll = ClockInterface::default();
        self.otp.reset();
        self.gpio.reset();

        self.vi = compat::vi::VideoInterface::default();
        let pi_irq_callback = self.pi.pi_irq_callback.take();
        self.pi = compat::pi::ProcessorInterface::default();
        self.pi.pi_irq_callback = pi_irq_callback;
        self.gx.reset();
        self.pi_fifo = compat::pi_fifo::ProcessorInterfaceFIFO;
        self.dsp.reset();
        self.exi = compat::exi::EXInterface::new();
        self.di.reset();
        self.mi = compat::mem::MemInterface::new();
        self.si = compat::si::SerialInterface::default();
        self.ai = compat::ai::AudioInterface::default();
        self.ahb = AhbInterface::default();
        // The memory chips stay the same across a reset.
        let vendor_id = self.ddr.seq_reg[ddr::DDR_SEQ_VENDORID0];
        self.ddr = ddr::DdrInterface::new();
        self.ddr.seq_reg[ddr::DDR_SEQ_VENDORID0] = vendor_id;
        self.arb = ArbCfgInterface::default();

        self.unk_20 = 0;
        self.unk_28 = 0;
        self.reset_ahb = 0x0000_ffff;
        self.resets = 0x0000_0008;
        self.clocks = 0;
        self.compat = 0xffff_ffff;
        self.spare0 = 0;
        self.spare1 = 0;
        self.io_str_ctrl0 = 0;
        self.io_str_ctrl1 = 0;
        self.usb_frc_rst = 0;
        self.ppc_on = false;
        self.shutdown_requested = false;
        self.reset_requested = None;
    }

    fn ppc_user_can_access_acr(ahbprot: u32, off: usize) -> bool {
        // These protection registers can only be accessed through a kernel
        // transaction, even when general PPC ACR access is enabled.
        if matches!(off, 0x060 | 0x064) {
            return false;
        }

        (ahbprot & 1) != 0
    }

    fn check_register_access(&self, access: AccessContext, off: usize) -> anyhow::Result<()> {
        if access.is_kernel() {
            return Ok(());
        }

        let allowed = match access.requester {
            Requester::Debugger => true,
            Requester::Ppc => Self::ppc_user_can_access_acr(self.busctrl.ahbprot, off),
            Requester::Arm => matches!(off,
                0x008 | 0x00c |
                0x038..=0x044 |
                0x0dc..=0x0fc
            ),
            Requester::Soc => false,
        };
        if !allowed {
            return Err(AccessError(format!(
                "User {access:?} cannot access privileged Hollywood register {off:03x}"
            )).into());
        }
        Ok(())
    }
}


impl MmioDevice for Hollywood {
    type Width = u32;
    fn read(&self, access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        self.check_register_access(access, off)?;
        let val = match off {
            0x000..=0x00c   => self.ipc.read_handler(off)?,
            0x010           => self.timer.timer,
            0x014           => self.timer.alarm,
            0x018           => self.vi.vi1cfg,
            0x01c           => self.vi.vidim,
            0x020           => self.unk_20,
            0x024           => self.vi.visolid,
            0x028           => self.unk_28,
            0x030..=0x05c   => self.irq.read_handler(off - 0x30)?,
            0x060           => self.busctrl.srnprot,
            0x064           => self.busctrl.ahbprot,
            0x070           => self.busctrl.aipprot,
            0x0c0..=0x0d8   => self.gpio.ppc.read_handler(&self.gpio.arm, off - 0xc0)?,
            0x0dc..=0x0fc   => self.gpio.arm.read_handler(off - 0xdc)?,
            0x100..=0x13c   => self.arb.read_handler(off - 0x100)?,
            0x180           => self.compat,
            0x184           => self.reset_ahb,
            0x188           => self.spare0,
            0x18c           => self.spare1,
            0x190           => self.clocks,
            0x194           => self.resets,
            0x1b0           => self.pll.sys,
            0x1b4           => self.pll.sys_ext,
            0x1bc           => self.pll.ddr,
            0x1c0           => self.pll.ddr_ext,
            0x1c8           => self.pll.vi_ext,
            0x1cc           => self.pll.ai,
            0x1d0           => self.pll.ai_ext,
            0x1d8           => self.pll.usb_ext,
            0x1e0           => self.io_str_ctrl0,
            0x1e4           => self.io_str_ctrl1,
            0x1ec           => self.otp.cmd,
            0x1f0           => self.otp.out,
            // See https://wiibrew.org/wiki/Hollywood/Registers#HW_VERSION
            // Valid retail values are 0x11 (Hollywood) and 0x21 (Bollywood)
            0x214           => 0x11,

            // Latte (Wii U) extension range
            //
            // Multiple software has unfortunately gotten in the habit of checking Latte registers on Hollywood
            // This doesn't seem to crash real Wiis
            0x400..=0x70c => {
                error!(target: "HLWD", "I am NOT a Latte, please stop asking!");
                // LT_CHIPREVID - Wii U returns 0xCAFExxxx
                if off == 0x5a0 { 0x8badf00d }
                // Real hardware allegedly reads 0 for most registers
                else { 0 }
            }
            _ => { bail!("Unimplemented Hollywood read at {off:x}"); },
        };
        Ok(BusPacket::Word(val))
    }

    fn write(&mut self, access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        self.check_register_access(access, off)?;
        match off {
            0x000..=0x00c => self.ipc.write_handler(off, val)?,
            0x010 => self.timer.timer = val,
            0x014 => {
                debug!(target: "HLWD", "alarm={val:08x} (timer={:08x})", self.timer.timer);
                self.timer.alarm = val;
            },
            0x018 => self.vi.vi1cfg = val,
            0x01c => self.vi.vidim = val,
            0x020 => self.unk_20 = val,
            0x024 => self.vi.visolid = val,
            0x028 => self.unk_28 = val,
            0x030..=0x05c => self.irq.write_handler(off - 0x30, val, &mut self.pi)?,
            0x060 => {
                info!(target: "HLWD", "SRNPROT={val:08x}");
                let diff = self.busctrl.srnprot ^ val;
                self.busctrl.srnprot = val;
                let task = if (diff & 0x0000_0020) != 0 {
                    Some(BusTask::SetMirrorEnabled((val & 0x0000_0020) != 0))
                } else {
                    None
                };
                return Ok(task);
            }
            0x064 => self.busctrl.ahbprot = val,
            0x070 => self.busctrl.aipprot = val,
            0x088 => self.usb_frc_rst = val,
            0x0c0..=0x0d8 => {
                self.task = self.gpio.ppc.write_handler(&mut self.gpio.arm, off - 0xc0, val)?;
            },
            0x0dc..=0x0fc => {
                self.task = self.gpio.arm.write_handler(off - 0xdc, val)?;
            },
            0x100..=0x13c => self.arb.write_handler(off - 0x100, val)?,
            0x180 => {
                info!(target: "HLWD", "compat={val:08x}");
                self.di.compat_hi_address = (val & 0x0000_1000) == 0x0000_1000;
                self.gx.cp.set_expanded_addressing(val & 0x0000_2000 != 0);
                self.compat = val;
            },
            0x184 => {
                info!(target: "HLWD", "reset_ahb={val:08x}");
                let prev = self.reset_ahb;
                self.reset_ahb = val;
                return Ok(Some(BusTask::AhbReset(val, prev)));
            },
            0x188 => {
                self.spare0 = val;
                // AHB flushing code seems to check these bits?
                if (val & 0x0001_0000) != 0 {
                    self.spare1 &= 0xffff_fff6;
                } else {
                    self.spare1 |= 0x0000_0009;
                }
            },
            0x18c => {
                info!(target: "HLWD", "SPARE1={val:08x}");
                // Potentially toggle the boot ROM mapping
                let diff = self.spare1 ^ val;
                self.spare1 = val;
                let task = if (diff & 0x0000_1000) != 0 {
                    Some(BusTask::SetRomDisabled((val & 0x0000_1000) != 0))
                } else { 
                    None
                };
                return Ok(task);
            },
            0x190 => {
                info!(target: "HLWD", "clocks={val:08x}");
                // Perform sanity checks on the clock change.
                // Doing things in the wrong order on a real hardware results in a crash.
                // The correct order to switch to 486/162 is exactly:
                // 1. Set FX (bit 0) in HW_CLOCKS
                // 2. Clear RSTB_DSKPLL (bit 3) in HW_RESETS
                // 3. Set SPEED (bit 1) in HW_CLOCKS
                // 4. Set RSTB_DSKPLL (bit 3) in HW_RESETS
                // 5. Clear FX (bit 0) in HW_CLOCKS
                // ... and very similar (clear SPEED instead of setting it) to switch
                // back to 729/243.
                //
                // Source: https://wiibrew.org/wiki/Broadway/Clock_Speed_Control
                //
                // So, this should enforce that order here, and complain if the
                // software tries to do it incorrectly.
                // This would all have real side-effects on the actual speed in
                // reality, but I'm not sure that's possible here, so it's not attempted.
                // TODO: This might also affect other registers (PLLs?)

                // Prevent modifying SPEED whilst either FX is not *already* cleared, or whilst
                // RSTB_DSKPLL is not *already* cleared
                if (val & 0x0000_0002) != (self.clocks & 0x0000_0002) {
                    // We're modifying SPEED, ensure valid state
                    if (self.clocks & 0x0000_0001) == 0 {
                        bail!("Trying to modify HW_CLOCKS[SPEED] whilst HW_CLOCKS[FX] is unset, which would crash the system");
                    }

                    if (self.resets & 0x0000_0008) != 0 {
                        bail!("Trying to modify HW_CLOCKS[SPEED] whilst HW_RESETS[RSTB_DSKPLL] is set, which would crash the system");
                    }

                    if (val & 0x0000_0002) == 0 {
                        warn!(target: "HLWD", "Switching clocks to 729MHz (PPC core) / 243MHz (Bus / Hollywood); this is not reflected in actual timing");
                    } else {
                        warn!(target: "HLWD", "Switching clocks to 486MHz (PPC core) / 162MHz (Bus / Hollywood); this is not reflected in actual timing");
                    }
                }

                self.clocks = val;
            },
            0x194 => {
                let diff = self.resets ^ val;
                if diff & 0x0000_0030 != 0 {
                    if (val & 0x0000_0020 != 0) && (val & 0x0000_0010 != 0) {
                        info!(target: "HLWD", "Broadway power on");
                        self.ppc_on = true;
                    } else {
                        info!(target: "HLWD", "Broadway power off");
                        self.ppc_on = false;
                    }
                }

                info!(target: "HLWD", "resets={val:08x}");

                // Prevent invalid state for clocking, see comment of HW_CLOCKS
                // Prevent RSTB_DSKPLL (bit 3) from being cleared whilst FX is unset
                if (val & 0x0000_0008) == 0 && (self.clocks & 0x0000_0001) == 0 {
                    bail!("Trying to clear HW_RESETS[RSTB_DSKPLL] whilst HW_CLOCKS[FX] is unset, which would crash the system");
                }

                // System reset
                if (diff & 0x0000_0003) != 0 {
                    let rstbinb_cleared = (self.resets & 0x0000_0001) != 0 && (val & 0x0000_0001) == 0;
                    let crstb_cleared = (self.resets & 0x0000_0002) != 0 && (val & 0x0000_0002) == 0;
                    let line = match (rstbinb_cleared, crstb_cleared) {
                        (true, true) => Some(ResetLine::RstbinbAndCrstb),
                        (true, false) => Some(ResetLine::Rstbinb),
                        (false, true) => Some(ResetLine::Crstb),
                        (false, false) => None,
                    };
                    if let Some(line) = line {
                        let source = ResetSource { requester: access.requester, line };
                        info!(target: "HLWD", "System reset requested by {source}");
                        self.reset_requested = Some(source);
                    }
                }

                self.resets = val;
            },
            0x1b0 => self.pll.sys = val,
            0x1b4 => self.pll.sys_ext = val,
            0x1bc => self.pll.ddr = val,
            0x1c0 => self.pll.ddr_ext = val,
            0x1c8 => self.pll.vi_ext = val,
            0x1cc => self.pll.ai = val,
            0x1d0 => self.pll.ai_ext = val,
            0x1d8 => self.pll.usb_ext = val,
            0x1e0 => self.io_str_ctrl0 = val,
            0x1e4 => self.io_str_ctrl1 = val,
            0x1ec => self.otp.write_handler(val),
            _ => { bail!("Unimplemented Hollywood write at {off:x}"); },
        }
        Ok(None)
    }

}

#[derive(Copy, Clone, Debug, PartialEq)]
pub enum HlwdTask { 
    GpioOutput(u32) 
}

impl Bus {
    pub fn handle_step_hlwd(&mut self, cpu_cycle: usize) -> anyhow::Result<()> {

        // Potentially assert an IRQ
        let timer_irq = self.hlwd.timer.step(cpu_cycle);
        if timer_irq {
            self.hlwd.irq.assert(irq::HollywoodIrq::Timer, &mut self.hlwd.pi);
        }
        if self.hlwd.ipc.assert_ppc_irq() {
            self.hlwd.irq.assert(irq::HollywoodIrq::PpcIpc, &mut self.hlwd.pi);
        }
        if self.hlwd.ipc.assert_arm_irq() {
            self.hlwd.irq.assert(irq::HollywoodIrq::ArmIpc, &mut self.hlwd.pi);
        }

        //self.sd0.sync_interrupt(&mut self.hlwd.irq, &mut self.hlwd.pi);
        //self.sd1.sync_interrupt(&mut self.hlwd.irq, &mut self.hlwd.pi);
        self.handle_task_di_irq_sync();
        self.handle_task_si_irq_sync();
        let exi_pending = self.hlwd.exi.channels.iter().any(|ch| {
            let csr = ch.csr;
            (csr & 0x3 == 0x3) || (csr & 0xc == 0xc) || (csr & 0xc00 == 0xc00)
        });
        self.hlwd.pi.set_level(compat::pi::FlipperIrq::Exi, exi_pending);
        self.hlwd.irq.set_level(irq::HollywoodIrq::Exi, exi_pending, &mut self.hlwd.pi);

        // Handle VI IRQs from the Display Interrupt registers
        self.hlwd.pi.set_level(
            compat::pi::FlipperIrq::Vi,
            self.hlwd.vi.irq_pending(),
        );

        // Handle PE Finish IRQs
        self.hlwd.pi.set_level(
            compat::pi::FlipperIrq::PeFinish,
            self.hlwd.gx.pe.finish_pending(),
        );

        // Handle CP IRQs
        self.hlwd.pi.set_level(
            compat::pi::FlipperIrq::CpFifo,
            self.hlwd.gx.cp.irq_pending(),
        );

        // Handle DSP IRQs (AIINT/ARINT/DSPINT, cascaded into a single PI line)
        self.hlwd.pi.set_level(
            compat::pi::FlipperIrq::Dsp,
            self.hlwd.dsp.irq_pending(),
        );

        // Handle Audio Interface IRQs (AISCNT reaching its interrupt-timing target)
        self.hlwd.pi.set_level(
            compat::pi::FlipperIrq::Ai,
            self.hlwd.ai.irq_pending(),
        );

        if self.hlwd.task.is_some() {
            match self.hlwd.task.unwrap() {
                HlwdTask::GpioOutput(val) => {
                    if self.hlwd.gpio.handle_output(val)? {
                        self.hlwd.shutdown_requested = true;
                    }
                },
            }
            self.hlwd.task = None;
        }
        Ok(())
    }

    /// FIXME: somewhat wasteful to check these things twice, but does save time on the bus lock
    /// when all are false
    pub fn step_would_mutate(&self, cpu_cycle: usize) -> bool {
        let timer_due = cpu_cycle.wrapping_sub(self.hlwd.timer.cpu_cycle_prev) >= TimerInterface::CPU_CLK_DIV;
        let exi_pending = self.hlwd.exi.channels.iter().any(|ch| {
            let csr = ch.csr;
            (csr & 0x3 == 0x3) || (csr & 0xc == 0xc) || (csr & 0xc00 == 0xc00)
        });
        timer_due
        || self.hlwd.ipc.assert_ppc_irq()
        || self.hlwd.ipc.assert_arm_irq()
        || self.hlwd.di.irq_pending()
        || self.hlwd.si.irq_pending()
        || exi_pending
        || self.hlwd.vi.irq_pending()
        || self.hlwd.gx.pe.finish_pending()
        || self.hlwd.gx.cp.irq_pending()
        || self.hlwd.dsp.irq_pending()
        || self.hlwd.ai.irq_pending()
        || self.hlwd.reset_requested.is_some()
        || self.hlwd.task.is_some()
    }
    pub(crate) fn handle_ahb_reset(&mut self, val: u32, prev: u32) {
        const RST_AES: u32 = 1 << 1;
        const RST_SHA: u32 = 1 << 2;
        const RST_NAND: u32 = 1 << 3;
        const RST_SDI: u32 = 1 << 7;
        const RST_USB: u32 = 1 << 8;

        // These are active-low reset lines
        let entered_reset = prev & !val;

        if entered_reset & RST_AES != 0 {
            self.aes = AesInterface::new();
        }
        self.aes.ahb_reset_asserted = val & RST_AES == 0;

        if entered_reset & RST_SHA != 0 {
            self.sha = ShaInterface::new();
        }
        self.sha.ahb_reset_asserted = val & RST_SHA == 0;

        if entered_reset & RST_NAND != 0 {
            self.nand.reset();
        }
        self.nand.ahb_reset_asserted = val & RST_NAND == 0;

        if entered_reset & RST_SDI != 0 {
            self.sd0.reset();
            self.sd1.reset();
            self.sdhc_sync_irq(SdhcSlot::Sd0);
            self.sdhc_sync_irq(SdhcSlot::Sd1);
        }
        self.sd0.ahb_reset_asserted = val & RST_SDI == 0;
        self.sd1.ahb_reset_asserted = val & RST_SDI == 0;

        if entered_reset & RST_USB != 0 {
            self.ohci0 = OhcInterface { idx: 0, ..Default::default() };//::new(0)
            self.ohci1 = OhcInterface { idx: 1, ..Default::default() };//::new(1)
            self.ehci = EhcInterface::new();
            // self.handle_task_ohci_irq_sync(0);
            // self.handle_task_ohci_irq_sync(1);
        }
        self.ohci0.ahb_reset_asserted = val & RST_USB == 0;
        self.ohci1.ahb_reset_asserted = val & RST_USB == 0;
        self.ehci.ahb_reset_asserted = val & RST_USB == 0;
    }
}

