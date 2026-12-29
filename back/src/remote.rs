//! Emulator operations exposed to pyronic over `ironic-remote`.

use ::ironic_remote as rpc;
use ironic_core::bus::prim::Requester;
use ironic_core::bus::*;
use ironic_core::dev::hlwd::irq::*;
use log::{debug, error, info};
use parking_lot::{Mutex, RwLock};
use rpc::{ErrorCode, RpcError, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

pub const DEFAULT_REMOTE_PORT: u16 = 55022;
const MAX_MEMORY_READ: u32 = rpc::DEFAULT_MAX_FRAME_SIZE - 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteMethod {
    MemoryRead,
    MemoryWrite,
    PpcRead,
    PpcWrite,
    IpcSend,
    IpcAck,
    PatchRange,
    DisableProtections,
    CacheControl,
    DumpXfb,
}

impl RemoteMethod {
    const ALL: [Self; 10] = [
        Self::MemoryRead,
        Self::MemoryWrite,
        Self::PpcRead,
        Self::PpcWrite,
        Self::IpcSend,
        Self::IpcAck,
        Self::PatchRange,
        Self::DisableProtections,
        Self::CacheControl,
        Self::DumpXfb,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MemoryRead => "memory.read",
            Self::MemoryWrite => "memory.write",
            Self::PpcRead => "ppc.read",
            Self::PpcWrite => "ppc.write",
            Self::IpcSend => "ipc.send",
            Self::IpcAck => "ipc.ack",
            Self::PatchRange => "patch.range",
            Self::DisableProtections => "ppc.disable_protections",
            Self::CacheControl => "cache.control",
            Self::DumpXfb => "xfb.dump",
        }
    }
}

impl FromStr for RemoteMethod {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "memory.read" => Ok(Self::MemoryRead),
            "memory.write" => Ok(Self::MemoryWrite),
            "ppc.read" => Ok(Self::PpcRead),
            "ppc.write" => Ok(Self::PpcWrite),
            "ipc.send" => Ok(Self::IpcSend),
            "ipc.ack" => Ok(Self::IpcAck),
            "patch.range" => Ok(Self::PatchRange),
            "ppc.disable_protections" => Ok(Self::DisableProtections),
            "cache.control" => Ok(Self::CacheControl),
            "xfb.dump" => Ok(Self::DumpXfb),
            _ => Err(()),
        }
    }
}

type RpcResult<T> = Result<T, RpcError>;
type Map = Vec<(Value, Value)>;

#[derive(Debug)]
pub struct PatchRange<'a> {
    start: u32,
    end: u32,
    old: &'a [u8],
    new: &'a [u8],
    offset: u32,
}

impl<'a> From<&'a [u8]> for PatchRange<'a> {
    fn from(value: &'a [u8]) -> Self {
        fn copy_u32(from: &[u8]) -> u32 {
            u32::from_be_bytes(from[..4].try_into().unwrap())
        }

        let start = copy_u32(&value[0..4]);
        let end = copy_u32(&value[4..8]);
        let old_len = copy_u32(&value[8..0xc]);
        let new_len = copy_u32(&value[0xc..0x10]);
        let offset = copy_u32(&value[0x10..0x14]);
        let old_start = 0x14usize;
        let old_end = old_start + old_len as usize;
        let new_end = old_end + new_len as usize;
        Self {
            start,
            end,
            old: &value[old_start..old_end],
            new: &value[old_end..new_end],
            offset,
        }
    }
}

/// Owns the TCP server. Construct this before starting the emulator thread.
pub struct RemoteBackend {
    handler: Arc<RemoteHandler>,
    _server: rpc::Server,
}

impl RemoteBackend {
    pub fn bind(bus: Arc<RwLock<Bus>>, port: u16) -> anyhow::Result<Self> {
        bus.write().hlwd.ipc.state.ppc_ctrl_write(0x36);
        let handler = Arc::new(RemoteHandler {
            bus,
            ios_ready: AtomicBool::new(false),
            ipc_lock: Mutex::new(()),
        });
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let server = rpc::Server::bind(address, rpc::ServerConfig::default(), handler.clone())?;
        info!(target: "REMOTE", "Pyronic server listening on {}", server.local_addr());
        Ok(Self {
            handler,
            _server: server,
        })
    }

    /// Preserve the original HLE mailbox handshake without delaying TCP startup.
    pub fn run_handshake(&self) {
        loop {
            if self.handler.bus.read().hlwd.ppc_on {
                info!(target: "REMOTE", "Broadway came online");
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }

        self.handler.wait_for_ack();
        self.handler.bus.write().hlwd.ipc.state.arm_ack = true;
        thread::sleep(Duration::from_millis(100));
        self.handler.ios_ready.store(true, Ordering::Release);
        info!(target: "REMOTE", "IOS IPC is ready");
    }
}

struct RemoteHandler {
    bus: Arc<RwLock<Bus>>,
    ios_ready: AtomicBool,
    ipc_lock: Mutex<()>,
}

impl RemoteHandler {
    fn dispatch(&self, method: RemoteMethod, params: &[Value]) -> RpcResult<Value> {
        match method {
            RemoteMethod::MemoryRead => self.memory_read(params),
            RemoteMethod::MemoryWrite => self.memory_write(params),
            RemoteMethod::PpcRead => self.ppc_read(params),
            RemoteMethod::PpcWrite => self.ppc_write(params),
            RemoteMethod::IpcSend => self.ipc_send(params),
            RemoteMethod::IpcAck => self.ipc_ack(params),
            RemoteMethod::PatchRange => self.patch_range(params),
            RemoteMethod::DisableProtections => self.disable_protections(params),
            RemoteMethod::CacheControl => self.cache_control(params),
            RemoteMethod::DumpXfb => self.dump_xfb(params),
        }
    }

    fn memory_read(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let address = u32_field(map, "address")?;
        let length = u32_field(map, "length")?;
        if length > MAX_MEMORY_READ {
            return Err(RpcError::invalid_params(format!(
                "memory read exceeds {MAX_MEMORY_READ} bytes"
            )));
        }
        debug!(target: "REMOTE", "read {length:x} bytes at {address:08x}");
        let mut data = vec![0; length as usize];
        self.bus
            .read()
            .dma_read(Requester::Ppc, address, &mut data)
            .map_err(internal)?;
        Ok(Value::Binary(data))
    }

    fn memory_write(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let address = u32_field(map, "address")?;
        let data = binary_field(map, "data")?;
        debug!(target: "REMOTE", "write {:x} bytes at {address:08x}", data.len());
        self.bus
            .write()
            .dma_write(Requester::Ppc, address, data)
            .map_err(internal)?;
        Ok(Value::Nil)
    }

    fn ppc_read(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let address = u32_field(map, "address")?;
        let width = u32_field(map, "width")?;
        if !matches!(width, 1 | 2 | 4) {
            return Err(RpcError::invalid_params(
                "PPC read width must be 1, 2, or 4",
            ));
        }
        let mut bus = self.bus.write();
        bus.check_ppc_access(address, width, false);
        match width {
            1 => Ok(Value::from(
                bus.read8(Requester::Ppc, address).map_err(internal)?,
            )),
            2 => Ok(Value::from(
                bus.read16(Requester::Ppc, address).map_err(internal)?,
            )),
            4 => Ok(Value::from(
                bus.read32(Requester::Ppc, address).map_err(internal)?,
            )),
            _ => unreachable!(),
        }
    }

    fn ppc_write(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let address = u32_field(map, "address")?;
        let width = u32_field(map, "width")?;
        let value = u32_field(map, "value")?;
        if !matches!(width, 1 | 2 | 4) {
            return Err(RpcError::invalid_params(
                "PPC write width must be 1, 2, or 4",
            ));
        }
        let mut bus = self.bus.write();
        bus.check_ppc_access(address, width, true);
        match width {
            1 if value <= u8::MAX as u32 => bus
                .write8(Requester::Ppc, address, value as u8)
                .map_err(internal)?,
            2 if value <= u16::MAX as u32 => bus
                .write16(Requester::Ppc, address, value as u16)
                .map_err(internal)?,
            4 => bus
                .write32(Requester::Ppc, address, value)
                .map_err(internal)?,
            1 | 2 => {
                return Err(RpcError::invalid_params(
                    "PPC write value exceeds its width",
                ));
            }
            _ => {
                return Err(RpcError::invalid_params(
                    "PPC write width must be 1, 2, or 4",
                ));
            }
        }
        Ok(Value::Nil)
    }

    fn require_ios_ready(&self) -> RpcResult<()> {
        if self.ios_ready.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(RpcError::new(
                ErrorCode::ResourceBusy,
                "IOS IPC is not ready; Broadway and the initial ARM acknowledgement are pending",
            ))
        }
    }

    fn ipc_send(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let request = u32_field(map, "request")?;
        let wait = bool_field(map, "wait")?;
        self.require_ios_ready()?;
        let _ipc = self.ipc_lock.lock();
        {
            let mut bus = self.bus.write();
            bus.hlwd.ipc.ppc_msg = request;
            bus.hlwd.ipc.state.arm_req = true;
            bus.hlwd.ipc.state.arm_ack = true;
        }
        if wait {
            Ok(Value::from(self.wait_for_resp()))
        } else {
            Ok(Value::Nil)
        }
    }

    fn ipc_ack(&self, params: &[Value]) -> RpcResult<Value> {
        one_map(params)?;
        self.require_ios_ready()?;
        let _ipc = self.ipc_lock.lock();
        let mut bus = self.bus.write();
        let ppc_ctrl = bus.hlwd.ipc.read_handler(4).map_err(internal)? & 0x3c;
        bus.hlwd
            .ipc
            .write_handler(4, ppc_ctrl | 0x8)
            .map_err(internal)?;
        Ok(Value::Nil)
    }

    fn patch_range(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let address = u32_field(map, "address")?;
        let length = u32_field(map, "length")?;
        let mut bus = self.bus.write();
        let mut copy = vec![0; length as usize];
        bus.dma_read(Requester::Ppc, address, &mut copy)
            .map_err(internal)?;
        let patch = PatchRange::from(copy.as_slice());
        debug!(target: "RTPATCH", "Decoded runtime patch {patch:?}");
        let mut found = 0u16;
        let mut current = patch.start;
        let mut buf = vec![0; patch.old.len()];
        while current < patch.end - patch.old.len() as u32 {
            if let Err(error) = bus.dma_read(Requester::Ppc, current, &mut buf) {
                error!(target: "RTPATCH", "Failed to read memory at {current:x}: {error}");
                break;
            }
            if buf == patch.old {
                bus.patch_code(current + patch.offset, patch.new)
                    .map_err(internal)?;
                found += 1;
            }
            current += 1;
        }
        info!(target: "RTPATCH", "Applied patch {found} times");
        Ok(Value::from(found))
    }

    fn disable_protections(&self, params: &[Value]) -> RpcResult<Value> {
        one_map(params)?;
        let mut bus = self.bus.write();
        bus.hlwd.busctrl.ahbprot = 0xFFFF_FFFF;
        bus.hlwd.busctrl.srnprot &= 0x1F;
        info!(target: "RTPATCH", "AHBPROT and SRNPROT protections disabled");
        Ok(Value::Nil)
    }

    fn cache_control(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let action = u32_field(map, "action")?;
        let bus = self.bus.write();
        match action {
            0 => bus.cache_control.set_disabled(true),
            1 => bus.cache_control.set_disabled(false),
            2 | 3 => bus.cache_control.invalidate(),
            _ => {
                return Err(RpcError::invalid_params(
                    "cache action must be between 0 and 3",
                ));
            }
        }
        Ok(Value::Nil)
    }

    fn dump_xfb(&self, params: &[Value]) -> RpcResult<Value> {
        let map = one_map(params)?;
        let path = string_field(map, "path")?;
        let bytes = self.bus.read().dump_xfb();
        info!(target: "REMOTE", "Dumping XFB to {path}");
        std::fs::write(PathBuf::from(path), &bytes).map_err(internal)?;
        Ok(Value::Nil)
    }

    fn wait_for_resp(&self) -> u32 {
        debug!(target: "REMOTE", "waiting for response ...");
        loop {
            if self.bus.read().hlwd.irq.ppc_irq_output {
                let mut bus = self.bus.write();
                if bus.hlwd.ipc.state.ppc_ack {
                    bus.hlwd.ipc.state.ppc_ack = false;
                    bus.hlwd.irq.ppc_irq_status.unset(HollywoodIrq::PpcIpc);
                    let hlwd = &mut bus.hlwd;
                    hlwd.irq.update_irq_lines(&mut hlwd.pi);
                    continue;
                }
                if bus.hlwd.ipc.state.ppc_req {
                    let response = bus.hlwd.ipc.arm_msg;
                    bus.hlwd.ipc.state.ppc_req = false;
                    bus.hlwd.ipc.state.arm_ack = true;
                    bus.hlwd.irq.ppc_irq_status.unset(HollywoodIrq::PpcIpc);
                    let hlwd = &mut bus.hlwd;
                    hlwd.irq.update_irq_lines(&mut hlwd.pi);
                    debug!(target: "REMOTE", "Got message from ARM {response:08x}");
                    return response;
                }
                drop(bus);
                error!(target: "REMOTE", "Invalid IRQ state");
                unreachable!("Invalid IRQ state. You forgot to update your IRQ lines somewhere!");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_ack(&self) {
        debug!(target: "REMOTE", "waiting for ACK ...");
        loop {
            if self.bus.read().hlwd.irq.ppc_irq_output {
                let mut bus = self.bus.write();
                if bus.hlwd.ipc.state.ppc_ack {
                    bus.hlwd.ipc.state.ppc_ack = false;
                    bus.hlwd.irq.ppc_irq_status.unset(HollywoodIrq::PpcIpc);
                    let hlwd = &mut bus.hlwd;
                    hlwd.irq.update_irq_lines(&mut hlwd.pi);
                    debug!(target: "REMOTE", "got ACK");
                    break;
                }
                if bus.hlwd.ipc.state.ppc_req {
                    let message = bus.hlwd.ipc.arm_msg;
                    bus.hlwd.ipc.state.ppc_req = false;
                    bus.hlwd.ipc.state.arm_ack = true;
                    bus.hlwd.irq.ppc_irq_status.unset(HollywoodIrq::PpcIpc);
                    let hlwd = &mut bus.hlwd;
                    hlwd.irq.update_irq_lines(&mut hlwd.pi);
                    debug!(target: "REMOTE", "Got extra message from ARM {message:08x}");
                    continue;
                }
                drop(bus);
                error!(target: "REMOTE", "Invalid IRQ state");
                unreachable!("Invalid IRQ state. You forgot to update your IRQ lines somewhere!");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl rpc::Handler for RemoteHandler {
    fn capabilities(&self) -> rpc::Capabilities {
        rpc::Capabilities {
            methods: RemoteMethod::ALL
                .map(|method| method.as_str().to_owned())
                .to_vec(),
            event_topics: Vec::new(),
            stream_kinds: Vec::new(),
        }
    }

    fn call(&self, call: rpc::IncomingCall) {
        let rpc::IncomingCall {
            method,
            params,
            responder,
            ..
        } = call;
        let result = method
            .parse()
            .map_err(|()| {
                RpcError::new(
                    ErrorCode::MethodNotFound,
                    format!("unknown method `{method}`"),
                )
            })
            .and_then(|method| self.dispatch(method, &params));
        responder.respond(result);
    }
}

fn one_map(params: &[Value]) -> RpcResult<&Map> {
    if params.len() != 1 {
        return Err(RpcError::invalid_params("method expects one parameter map"));
    }
    match &params[0] {
        Value::Map(map) => Ok(map),
        _ => Err(RpcError::invalid_params("method params must be a map")),
    }
}

fn field<'a>(map: &'a Map, name: &str) -> RpcResult<&'a Value> {
    map.iter()
        .find(|(key, _)| key.as_str() == Some(name))
        .map(|(_, value)| value)
        .ok_or_else(|| RpcError::invalid_params(format!("missing `{name}`")))
}

fn u32_field(map: &Map, name: &str) -> RpcResult<u32> {
    let value = field(map, name)?
        .as_u64()
        .ok_or_else(|| RpcError::invalid_params(format!("`{name}` must be an unsigned integer")))?;
    u32::try_from(value)
        .map_err(|_| RpcError::invalid_params(format!("`{name}` exceeds the u32 range")))
}

fn bool_field(map: &Map, name: &str) -> RpcResult<bool> {
    field(map, name)?
        .as_bool()
        .ok_or_else(|| RpcError::invalid_params(format!("`{name}` must be a boolean")))
}

fn binary_field<'a>(map: &'a Map, name: &str) -> RpcResult<&'a [u8]> {
    match field(map, name)? {
        Value::Binary(data) => Ok(data),
        _ => Err(RpcError::invalid_params(format!("`{name}` must be binary"))),
    }
}

fn string_field<'a>(map: &'a Map, name: &str) -> RpcResult<&'a str> {
    field(map, name)?
        .as_str()
        .ok_or_else(|| RpcError::invalid_params(format!("`{name}` must be a string")))
}

fn internal(error: impl std::fmt::Display) -> RpcError {
    RpcError::internal(error.to_string())
}
