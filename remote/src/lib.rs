//! Ironic's length-delimited MessagePack-RPC protocol.
//!
//! Each TCP frame starts with a four-byte big-endian payload length, followed
//! by one MessagePack-RPC request, response, or notification array.
//!
//! The crate contains the transport and connection machinery only. Emulator
//! operations are supplied by a [`Handler`] implementation.

mod client;
mod message;
mod server;

pub use client::{
    Client, ClientConfig, ClientStream, PendingCall, StreamEvent, Subscription, SubscriptionEvent,
};
pub use message::{
    Capabilities, ClientId, ErrorCode, Event, Message, Method, Notification, Request, RequestId,
    Response, RpcError, ServerInfo, StreamClosed, StreamData, StreamId, StreamInfo, SubscriptionId,
    object,
};
pub use rmpv::Value;
pub use server::{
    Handler, IncomingCall, Responder, Server, ServerConfig, ServerHandle, ServerStream,
    StreamSettings, WriteResponder,
};

use std::fmt;

pub const DEFAULT_MAX_FRAME_SIZE: u32 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_STREAM_WRITE: u32 = 64 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Codec(String),
    Protocol(String),
    InvalidInput(String),
    Rpc(RpcError),
    Timeout,
    Disconnected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Codec(error) => write!(f, "MessagePack error: {error}"),
            Self::Protocol(error) => write!(f, "protocol error: {error}"),
            Self::InvalidInput(error) => write!(f, "invalid input: {error}"),
            Self::Rpc(error) => write!(f, "remote error: {error}"),
            Self::Timeout => f.write_str("operation timed out"),
            Self::Disconnected => f.write_str("connection closed"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Rpc(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<RpcError> for Error {
    fn from(value: RpcError) -> Self {
        Self::Rpc(value)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
