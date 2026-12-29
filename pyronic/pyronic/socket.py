import socket
import threading
from enum import Enum

import msgpack

from . import MemHandle

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 55022
DEFAULT_MAX_FRAME_SIZE = 16 * 1024 * 1024


class Method(str, Enum):
    SESSION_HELLO = "session.hello"
    SESSION_PING = "session.ping"
    SESSION_CLOSE = "session.close"
    MEMORY_READ = "memory.read"
    MEMORY_WRITE = "memory.write"
    PPC_READ = "ppc.read"
    PPC_WRITE = "ppc.write"
    IPC_SEND = "ipc.send"
    IPC_ACK = "ipc.ack"
    PATCH_RANGE = "patch.range"
    DISABLE_PROTECTIONS = "ppc.disable_protections"
    CACHE_CONTROL = "cache.control"
    DUMP_XFB = "xfb.dump"


class ErrorCode(str, Enum):
    INVALID_REQUEST = "invalid_request"
    INVALID_PARAMS = "invalid_params"
    METHOD_NOT_FOUND = "method_not_found"
    RESOURCE_BUSY = "resource_busy"
    NOT_FOUND = "not_found"
    OVERLOADED = "overloaded"
    INTERNAL_ERROR = "internal_error"


class ProtocolError(RuntimeError):
    """The peer sent an invalid remote-protocol message."""


class RpcError(RuntimeError):
    """A structured error returned by the emulator."""

    def __init__(self, code: ErrorCode, message: str, details=None):
        super().__init__(f"{code.value}: {message}")
        self.code = code
        self.message = message
        self.details = details


class IronicSocket(object):
    """Synchronous pyronic client for the TCP MessagePack-RPC server."""

    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT, timeout=None):
        self.socket = socket.create_connection((host, port), timeout=timeout)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._request_lock = threading.Lock()
        self._request_id = 0
        self._max_frame_size = DEFAULT_MAX_FRAME_SIZE
        self._closed = False
        self._ipc_response = None
        try:
            self.server_info = self._call(Method.SESSION_HELLO, [{"name": "pyronic"}])
            server_frame_size = self.server_info["max_frame_size"]
            if not isinstance(server_frame_size, int) or server_frame_size <= 0:
                raise ProtocolError("server advertised an invalid frame limit")
            self._max_frame_size = min(self._max_frame_size, server_frame_size)
        except Exception:
            self._closed = True
            self.socket.close()
            raise

    def recv(self, size: int) -> bytes:
        if size < 0:
            raise ValueError(f"recv called with negative size: {size}")
        out = bytearray()
        while len(out) < size:
            chunk = self.socket.recv(size - len(out))
            if not chunk:
                raise ConnectionError(
                    f"Socket closed while receiving {size} bytes; got {len(out)} bytes"
                )
            out.extend(chunk)
        return bytes(out)

    def _send(self, message):
        payload = msgpack.packb(message, use_bin_type=True)
        if len(payload) > self._max_frame_size:
            raise ValueError(
                f"RPC frame is {len(payload)} bytes; limit is {self._max_frame_size}"
            )
        self.socket.sendall(len(payload).to_bytes(4, "big") + payload)

    def _recv_message(self):
        length = int.from_bytes(self.recv(4), "big")
        if length == 0 or length > self._max_frame_size:
            raise ProtocolError(f"invalid RPC frame length {length}")
        return msgpack.unpackb(self.recv(length), raw=False, strict_map_key=False)

    def _call(self, method: Method, params):
        if self._closed:
            raise ConnectionError("RPC connection is closed")
        with self._request_lock:
            request_id = self._request_id
            self._request_id = (self._request_id + 1) & 0xFFFFFFFF
            self._send([0, request_id, method.value, params])
            response = self._recv_message()
            if not isinstance(response, list) or len(response) != 4:
                raise ProtocolError("RPC response must be a four-element array")
            if response[0] == 2:
                raise ConnectionError(f"server notification {response[1]!r} closed the session")
            if response[0] != 1:
                raise ProtocolError("expected an RPC response")
            if response[1] != request_id:
                raise ProtocolError(
                    f"expected response {request_id}, received {response[1]!r}"
                )
            error, result = response[2], response[3]
            if error is not None:
                if result is not None:
                    raise ProtocolError("RPC error response also contains a result")
                if not isinstance(error, dict):
                    raise ProtocolError("RPC error must be a map")
                wire_code = error.get("code")
                message = error.get("message")
                if not isinstance(wire_code, str) or not isinstance(message, str):
                    raise ProtocolError("RPC error requires string code and message")
                try:
                    code = ErrorCode(wire_code)
                except ValueError as exc:
                    raise ProtocolError(f"unknown RPC error code {wire_code!r}") from exc
                raise RpcError(code, message, error.get("details"))
            return result

    def ping(self):
        self._call(Method.SESSION_PING, [{}])

    def close(self):
        if self._closed:
            return
        try:
            self._call(Method.SESSION_CLOSE, [{}])
        finally:
            self._closed = True
            self.socket.close()

    def send_guestread(self, paddr, size):
        data = self._call(Method.MEMORY_READ, [{"address": paddr, "length": size}])
        if not isinstance(data, bytes):
            raise ProtocolError("guest read did not return binary data")
        if len(data) != size:
            raise ProtocolError(f"guest read returned {len(data)} bytes, expected {size}")
        return data

    def _send_ppc_read(self, paddr, width):
        value = self._call(Method.PPC_READ, [{"address": paddr, "width": width}])
        if not isinstance(value, int) or not 0 <= value < (1 << (width * 8)):
            raise ProtocolError(f"PPC read returned an invalid {width}-byte value")
        return value.to_bytes(width, "big")

    def send_ppc_read8(self, paddr):
        return self._send_ppc_read(paddr, 1)

    def send_ppc_read16(self, paddr):
        return self._send_ppc_read(paddr, 2)

    def send_ppc_read32(self, paddr):
        return self._send_ppc_read(paddr, 4)

    def _send_ppc_write(self, paddr, width, data):
        self._call(
            Method.PPC_WRITE, [{"address": paddr, "width": width, "value": data}]
        )

    def send_ppc_write8(self, paddr, data):
        self._send_ppc_write(paddr, 1, data)

    def send_ppc_write16(self, paddr, data):
        self._send_ppc_write(paddr, 2, data)

    def send_ppc_write32(self, paddr, data):
        self._send_ppc_write(paddr, 4, data)

    def send_guestwrite(self, paddr, buf):
        self._call(Method.MEMORY_WRITE, [{"address": paddr, "data": bytes(buf)}])

    def send_ipcmsg(self, ptr):
        response = self._call(Method.IPC_SEND, [{"request": ptr, "wait": True}])
        if not isinstance(response, int) or not 0 <= response <= 0xFFFFFFFF:
            raise ProtocolError("IPC response was not a guest pointer")
        self._ipc_response = response

    def send_ipcmsg_noret(self, ptr):
        self._call(Method.IPC_SEND, [{"request": ptr, "wait": False}])

    def recv_ipcmsg(self):
        if self._ipc_response is None:
            raise RuntimeError("no IPC response is pending")
        response = self._ipc_response
        self._ipc_response = None
        return response

    def send_patch_range(self, h: MemHandle) -> int:
        found = self._call(Method.PATCH_RANGE, [{"address": h.paddr, "length": h.size}])
        if not isinstance(found, int) or not 0 <= found <= 0xFFFF:
            raise ProtocolError("patch count was not a u16")
        return found

    def send_disableprot(self):
        self._call(Method.DISABLE_PROTECTIONS, [{}])

    def send_arm_instruction_cache_control(self, action: int):
        if not isinstance(action, int) or action not in (0, 1, 2, 3):
            raise ValueError("Invalid ARM instruction cache action")
        self._call(Method.CACHE_CONTROL, [{"action": action}])

    def send_xfbdump(self, path: bytes):
        if isinstance(path, bytes):
            path = path.decode("utf-8")
        self._call(Method.DUMP_XFB, [{"path": path}])

    def send_ack(self):
        self._call(Method.IPC_ACK, [{}])
