//! Asynchronous host I/O.
//!
//! Every device backed by a host file (NAND, SD card, DVD image) used to touch
//! its backing storage directly from the emulation thread. Those backings are
//! memory-mapped, so a cold page means a page fault -- and the whole emulator
//! stalls until the disk answers.
//!
//! Real hardware never worked that way: the CPU kicks off a command, goes on
//! executing, and gets an interrupt when the device is finished. We model it
//! the same way:
//!
//!  - A device that needs host storage submits an [IoRequest] to the [IoPool].
//!    A single worker thread executes requests strictly in submission order
//!    (so a read always observes every earlier write).
//!  - Writes are *posted*: the guest-visible side of the command finishes
//!    immediately (the worker applies the data in the background, like a
//!    drive's write cache) and nobody is notified.
//!  - Reads carry an [IoKind] continuation. When the worker is done it queues an
//!    [IoCompletion]; the next `Bus::step` picks it up and finishes the command
//!    (DMA into guest memory, raise the interrupt) on the emulation thread.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, channel, Sender, SyncSender};

use log::{error, warn};
use parking_lot::Mutex;

use crate::bus::Bus;
use crate::dev::sdhc::SdhcSlot;
use crate::mem::BigEndianMemory;

/// Host storage shared between a device (which owns the guest-visible state)
/// and the I/O worker (which performs the actual access).
pub type Backing = Arc<Mutex<BigEndianMemory>>;

/// Maximum number of requests queued before submitters block. This only exists
/// to bound memory use when a guest posts writes faster than the host disk can
/// absorb them.
const QUEUE_DEPTH: usize = 1024;

#[derive(Debug)]
pub enum IoOp {
    /// Read `len` bytes; the data comes back in the completion.
    Read { len: usize },
    /// Posted write.
    Write { data: Vec<u8> },
    /// Posted fill (NAND erase).
    Fill { len: usize, val: u8 },
}

/// What to do on the emulation thread once a read has finished.
#[derive(Debug)]
pub enum IoKind {
    /// Nobody is waiting on this (posted writes).
    Posted,
    /// A DI read; finish the DI command.
    Di,
    /// A NAND page read; DMA it out and finish the NAND command.
    NandRead { databuf: u32, eccbuf: u32, len: usize, irq: bool, io_gen: u32 },
    /// A block fetched for an SDHC PIO read.
    SdPioRead { slot: SdhcSlot, io_gen: u32 },
    /// Data for an SDHC SDMA read.
    SdDmaRead { slot: SdhcSlot, io_gen: u32, fin: SdDmaFinish },
}

/// State to commit once an SDMA read's data has been delivered.
#[derive(Debug, Clone, Copy)]
pub struct SdDmaFinish {
    pub sysaddr: u32,
    pub stop_addr: u32,
    pub new_addr: u32,
    pub block_count: u32,
    pub done: usize,
}

pub struct IoRequest {
    pub backing: Backing,
    pub off: usize,
    pub op: IoOp,
    pub kind: IoKind,
}
impl std::fmt::Debug for IoRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoRequest").field("off", &self.off).field("op", &self.op).field("kind", &self.kind).finish()
    }
}

pub struct IoCompletion {
    epoch: u64,
    pub kind: IoKind,
    /// The data that was read, or the reason it could not be.
    pub result: Result<Vec<u8>, String>,
}

enum Msg {
    Req(u64, IoRequest),
    Barrier(Sender<()>),
}

pub struct IoPool {
    tx: SyncSender<Msg>,
    done: Arc<Mutex<Vec<IoCompletion>>>,
    /// Set by the worker when `done` has something in it. Lets a CPU loop learn
    /// that work is waiting with one atomic load, no Bus write lock needed.
    ready: Arc<AtomicBool>,
    /// Bumped on a system reset so completions for commands issued before it
    /// are dropped instead of being delivered to freshly reset devices.
    epoch: u64,
}

impl IoPool {
    pub fn new() -> Self {
        let (tx, rx) = sync_channel::<Msg>(QUEUE_DEPTH);
        let done: Arc<Mutex<Vec<IoCompletion>>> = Default::default();
        let ready = Arc::new(AtomicBool::new(false));
        {
            let done = done.clone();
            let ready = ready.clone();
            std::thread::Builder::new().name("IoThread".into()).spawn(move || {
                // Exits (after draining the queue) once the Bus drops its sender.
                while let Ok(msg) = rx.recv() {
                    match msg {
                        Msg::Barrier(ack) => { let _ = ack.send(()); },
                        Msg::Req(epoch, req) => {
                            let result = Self::execute(&req);
                            if matches!(req.kind, IoKind::Posted) {
                                if let Err(e) = result { error!(target: "IO", "posted host I/O failed: {e}"); }
                                continue;
                            }
                            done.lock().push(IoCompletion { epoch, kind: req.kind, result });
                            ready.store(true, Ordering::Release);
                        },
                    }
                }
            }).expect("failed to spawn IoThread");
        }
        Self { tx, done, ready, epoch: 0 }
    }

    fn execute(req: &IoRequest) -> Result<Vec<u8>, String> {
        let mut mem = req.backing.lock();
        match &req.op {
            IoOp::Read { len } => {
                let mut buf = vec![0u8; *len];
                mem.read_buf(req.off, &mut buf).map_err(|e| format!("{e:#}"))?;
                Ok(buf)
            },
            IoOp::Write { data } => mem.write_buf(req.off, data).map(|_| Vec::new()).map_err(|e| format!("{e:#}")),
            IoOp::Fill { len, val } => mem.memset(req.off, *len, *val).map(|_| Vec::new()).map_err(|e| format!("{e:#}")),
        }
    }

    /// Queue a request. Blocks only if the queue is completely full.
    pub fn submit(&self, req: IoRequest) {
        if self.tx.send(Msg::Req(self.epoch, req)).is_err() {
            error!(target: "IO", "I/O worker is gone, dropping request");
        }
    }

    /// Post a write; the guest never waits for it.
    pub fn post_write(&self, backing: Backing, off: usize, data: Vec<u8>) {
        self.submit(IoRequest { backing, off, op: IoOp::Write { data }, kind: IoKind::Posted });
    }

    /// Whether any completion is waiting to be collected.
    pub fn has_completions(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Discard everything in flight as of now (system reset).
    pub fn invalidate(&mut self) {
        self.epoch += 1;
        self.done.lock().clear();
    }

    fn take_completions(&mut self) -> Vec<IoCompletion> {
        if !self.ready.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        let epoch = self.epoch;
        let mut v = std::mem::take(&mut *self.done.lock());
        v.retain(|c| c.epoch == epoch);
        v
    }

    /// Block until the worker has applied every request submitted so far. Only
    /// meant for shutdown/crash paths that are about to persist storage.
    pub fn sync(&self) {
        let (ack_tx, ack_rx) = channel();
        if self.tx.send(Msg::Barrier(ack_tx)).is_ok() {
            let _ = ack_rx.recv();
        }
    }
}
impl Default for IoPool {
    fn default() -> Self { Self::new() }
}

impl Bus {
    /// Finish every command whose host I/O has completed.
    pub(super) fn poll_io(&mut self) -> anyhow::Result<()> {
        for c in self.io.take_completions() {
            let IoCompletion { kind, result, .. } = c;
            if let Err(e) = &result {
                warn!(target: "IO", "host read failed: {e}");
            }
            match kind {
                IoKind::Posted => {},
                IoKind::Di => self.handle_io_di(result)?,
                IoKind::NandRead { databuf, eccbuf, len, irq, io_gen } => self.handle_io_nand_read(databuf, eccbuf, len, irq, io_gen, result)?,
                IoKind::SdPioRead { slot, io_gen } => self.handle_io_sd_pio(slot, io_gen, result),
                IoKind::SdDmaRead { slot, io_gen, fin } => self.handle_io_sd_dma(slot, io_gen, fin, result)?,
            }
        }
        Ok(())
    }
}
