pub mod cp;
pub mod pe;
pub mod bp;
pub mod xf;
pub mod efb;
pub mod render;
pub mod tex;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

use anyhow::bail;
use log::{error, warn};
use parking_lot::{Condvar, Mutex, RwLock};

use crate::bus::Bus;

use crate::bus::mmio::*;
use crate::bus::prim::*;
use crate::bus::task::*;

use cp::CommandProcessor;
use pe::PixelEngine;
use bp::BlittingProcessor;
use xf::TransformUnit;
use efb::Efb;
use cp::GxStep;
use render::Renderer;
use tex::TextureCache;

/// Max commands the worker runs per hold of the Bus lock, so the CPU doesn't get starved out by
/// a long run of cheap commands
const GX_WORKER_BATCH: usize = 64;

/// Wakes the GX worker thread up when there's new FIFO data
#[derive(Default, Debug)]
pub struct GxSignal {
    pending: Mutex<bool>,
    cv: Condvar,
    attached: AtomicBool,
    /// There's FIFO data the worker hasn't gotten through yet
    busy: AtomicBool,
    idle_cv: Condvar,
}
impl GxSignal {
    /// Whether a worker thread is running and will take care of the FIFO
    pub fn attached(&self) -> bool {
        self.attached.load(Ordering::Acquire)
    }

    pub fn notify(&self) {
        let mut pending = self.pending.lock();
        *pending = true;
        self.busy.store(true, Ordering::Release);
        self.cv.notify_one();
    }

    pub fn busy(&self) -> bool {
        self.busy.load(Ordering::Acquire)
    }

    /// Block until the worker has nothing left to do.  The caller must not be holding the Bus, as
    /// the worker needs it to get there.  Gives up after a while, so a stuck worker can't hang it.
    pub fn wait_idle(&self) {
        let mut pending = self.pending.lock();
        if self.busy() {
            self.idle_cv.wait_for(&mut pending, Duration::from_millis(500));
        }
    }

    fn set_idle(&self) {
        self.busy.store(false, Ordering::Release);
        self.idle_cv.notify_all();
    }

    fn wait(&self) {
        let mut pending = self.pending.lock();
        if !*pending {
            self.set_idle();
        }
        while !*pending {
            self.cv.wait(&mut pending);
        }
        *pending = false;
    }
}

/// Legacy GX GPU
/// XXX: double-check these descriptions, to the best I can tell
/// from checking Dolphin this is where each of these things land,
/// but they're quite interconnected so it's annoying to tell
///
/// This isn't really a single MMIO device, rather a bunch of intertwined
/// units, all a part of the GX pipeline, some of which have MMIO regions.
///
/// - The Command Processor (CP) decodes commands out of the FIFO, sending
///   them off to whichever unit needs them.
/// - The Pixel Engine (PE) does several things, including notably
///   the EFB -> XFB copy.
/// - The Blitting Processor (BP) does several things, notably being an
///   interface for some PE functions (like the EFB -> XFB copy), as well
///   as dealing with texturing, scaling, and more.
#[derive(Default, Debug, Clone)]
pub struct GX {
    pub cp: CommandProcessor,
    pub pe: PixelEngine,
    pub bp: BlittingProcessor,
    pub xf: TransformUnit,
    pub efb: Efb,
    pub tex: TextureCache,
    pub signal: Arc<GxSignal>,
    /// Whether the worker thread has a renderer to draw with
    pub rendering: bool,
}

impl GX {
    /// Return to power-on state.  The worker's signal and the EFB's lock are shared with threads
    /// outside the Bus, which hold on to them across a reset, so those keep their identity.
    pub fn reset(&mut self) {
        let signal = self.signal.clone();
        let rendering = self.rendering;
        self.efb.reset();
        *self = GX { signal, rendering, efb: self.efb.handle(), ..Default::default() };
    }

    /// Start the thread that executes the GX FIFO.
    ///
    /// GX commands can take a very long time to execute, so once this is running the CPU thread
    /// only appends to the FIFO and kicks the worker, instead of stalling on the whole Bus until
    /// the commands are done.  Without it, the FIFO is drained synchronously.
    ///
    /// With `render` set, the worker also sets up a renderer, so that primitives end up in the EFB.
    pub fn spawn_worker(bus: Arc<RwLock<Bus>>, render: bool) -> std::io::Result<JoinHandle<()>> {
        let (signal, efb) = {
            let bus = bus.read();
            (bus.hlwd.gx.signal.clone(), bus.hlwd.gx.efb.handle())
        };
        signal.attached.store(true, Ordering::Release);

        Builder::new().name("GxThread".to_owned()).spawn(move || {
            // The GL context is tied to this thread, so it has to be created here
            let mut renderer = render.then(Renderer::new).and_then(|r| {
                r.inspect_err(|e| warn!(target: "GX", "Not rendering, no renderer: {e:?}")).ok()
            });
            bus.write().hlwd.gx.rendering = renderer.is_some();

            loop {
                signal.wait();
                if let Err(e) = Self::drain(&bus, &efb, renderer.as_mut()) {
                    // Same as before this ran on its own thread: an unknown/bad command is fatal
                    // to GX.  Don't spin on it, just stop executing anything.
                    error!(target: "CP", "GX worker died: {e:?}");
                    signal.attached.store(false, Ordering::Release);
                    signal.set_idle();
                    return;
                }
            }
        })
    }

    fn drain(bus: &RwLock<Bus>, efb: &Efb, mut renderer: Option<&mut Renderer>) -> anyhow::Result<()> {
        loop {
            let mut guard = bus.write();
            for _ in 0..GX_WORKER_BATCH {
                match guard.gx_step(true)? {
                    GxStep::Idle => return Ok(()),
                    GxStep::Done => {},
                    GxStep::PeCopy { job, consumed } => {
                        // The slow part: don't hold up the rest of the system while it runs
                        drop(guard);
                        if let Some(renderer) = renderer.as_deref_mut() {
                            renderer.resolve(efb);
                        }
                        let lines = job.render(efb);
                        guard = bus.write();
                        guard.gx_pe_copy_write(&job, &lines)?;
                        guard.gx_consume(consumed);
                        break;
                    },
                    GxStep::Draw { job, consumed } => {
                        drop(guard);
                        if let Some(renderer) = renderer.as_deref_mut() {
                            renderer.draw(*job, efb);
                        }
                        guard = bus.write();
                        guard.gx_consume(consumed);
                        break;
                    },
                    GxStep::PeFinish { consumed } => {
                        drop(guard);
                        if let Some(renderer) = renderer.as_deref_mut() {
                            renderer.resolve(efb);
                        }
                        guard = bus.write();
                        guard.hlwd.gx.pe.request_finish_irq();
                        guard.gx_consume(consumed);
                        break;
                    },
                }
            }
        }
    }
}

impl MmioDeviceMultiWidth for GX {
    fn read8(&self, access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        match off {
            0x0000..=0x0fff => self.cp.read8(access, off),
            _ => bail!("GX 8-bit read to undefined offset {off:x}"),
        }
    }
    fn read16(&self, access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        match off {
            0x0000..=0x0fff => self.cp.read16(access, off),
            0x1000..=0x1fff => self.pe.read(access, off - 0x1000),
            _ => bail!("GX 16-bit read to undefined offset {off:x}"),
        }
    }
    fn read32(&self, access: AccessContext, off: usize) -> anyhow::Result<BusPacket> {
        match off {
            0x0000..=0x0fff => self.cp.read32(access, off),
            _ => bail!("GX 32-bit read to undefined offset {off:x}"),
        }
    }
    fn write8(&mut self, access: AccessContext, off: usize, val: u8) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x0000..=0x0fff => self.cp.write8(access, off, val),
            _ => bail!("GX 8-bit write {val:08x} to undefined offset {off:x}"),
        }
    }
    fn write16(&mut self, access: AccessContext, off: usize, val: u16) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x0000..=0x0fff => self.cp.write16(access, off, val),
            0x1000..=0x1fff => self.pe.write(access, off - 0x1000, val),
            _ => bail!("GX 16-bit write {val:08x} to undefined offset {off:x}"),
        }
    }
    fn write32(&mut self, access: AccessContext, off: usize, val: u32) -> anyhow::Result<Option<BusTask>> {
        match off {
            0x0000..=0x0fff => self.cp.write32(access, off, val),
            _ => bail!("GX 32-bit write {val:08x} to undefined offset {off:x}"),
        }
    }
}
