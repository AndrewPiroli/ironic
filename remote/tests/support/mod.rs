#![allow(dead_code)]

use ironic_remote::{
    Capabilities, Client, ClientConfig, ClientId, Error, ErrorCode, Handler, IncomingCall,
    RpcError, Server, ServerConfig, ServerStream, StreamSettings, Value, WriteResponder,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

pub const TIMEOUT: Duration = Duration::from_secs(2);
pub const EVENT_TOPIC: &str = "status";
pub const STREAM_KIND: &str = "disk";
pub const DELAYED_WRITE: &[u8] = b"delayed write";

pub struct DelayedWrite {
    pub data: Vec<u8>,
    pub responder: WriteResponder,
}

struct MockHandler {
    deferred_calls: Sender<IncomingCall>,
    opened_streams: Sender<ServerStream>,
    writes: Sender<Vec<u8>>,
    delayed_writes: Sender<DelayedWrite>,
}

impl Handler for MockHandler {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            methods: ["echo", "defer", "fail"].map(str::to_owned).to_vec(),
            event_topics: vec![EVENT_TOPIC.to_owned()],
            stream_kinds: vec![STREAM_KIND.to_owned()],
        }
    }

    fn call(&self, call: IncomingCall) {
        match call.method.as_str() {
            "echo" => call
                .responder
                .success(call.params.into_iter().next().unwrap_or(Value::Nil)),
            "defer" => {
                let _ = self.deferred_calls.send(call);
            }
            "fail" => call.responder.error(structured_error()),
            _ => call.responder.error(RpcError::new(
                ErrorCode::MethodNotFound,
                "unknown test method",
            )),
        }
    }

    fn open_stream(
        &self,
        _client: ClientId,
        _kind: &str,
    ) -> std::result::Result<StreamSettings, RpcError> {
        Ok(StreamSettings { max_write: 1024 })
    }

    fn stream_opened(&self, stream: ServerStream) {
        let _ = self.opened_streams.send(stream);
    }

    fn write_stream(&self, _stream: ServerStream, data: Vec<u8>, responder: WriteResponder) {
        if data.as_slice() == DELAYED_WRITE {
            let _ = self.delayed_writes.send(DelayedWrite { data, responder });
        } else {
            let _ = self.writes.send(data);
            responder.success();
        }
    }

    fn event_snapshots(&self, client: ClientId, topics: &[String]) -> Vec<(String, Value)> {
        topics
            .iter()
            .map(|topic| (topic.clone(), Value::from(client)))
            .collect()
    }
}

pub struct TestServer {
    pub server: Server,
    pub deferred_calls: Receiver<IncomingCall>,
    pub opened_streams: Receiver<ServerStream>,
    pub writes: Receiver<Vec<u8>>,
    pub delayed_writes: Receiver<DelayedWrite>,
}

impl TestServer {
    pub fn connect(&self) -> Client {
        Client::connect_with_config(
            self.server.local_addr(),
            ClientConfig {
                name: Some("integration-test".to_owned()),
                request_timeout: TIMEOUT,
                write_timeout: TIMEOUT,
                ..ClientConfig::default()
            },
        )
        .expect("client should connect and complete hello")
    }
}

pub fn start_server() -> TestServer {
    let (deferred_calls_tx, deferred_calls) = channel();
    let (opened_streams_tx, opened_streams) = channel();
    let (writes_tx, writes) = channel();
    let (delayed_writes_tx, delayed_writes) = channel();
    let handler = Arc::new(MockHandler {
        deferred_calls: deferred_calls_tx,
        opened_streams: opened_streams_tx,
        writes: writes_tx,
        delayed_writes: delayed_writes_tx,
    });
    let server = Server::bind(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        ServerConfig {
            handshake_timeout: TIMEOUT,
            write_timeout: TIMEOUT,
            ..ServerConfig::default()
        },
        handler,
    )
    .expect("server should bind an ephemeral loopback port");
    TestServer {
        server,
        deferred_calls,
        opened_streams,
        writes,
        delayed_writes,
    }
}

pub fn structured_error() -> RpcError {
    RpcError::internal("deliberate failure").with_details(ironic_remote::object([
        ("kind", Value::from("test_failure")),
        ("reason", Value::from("expected")),
        ("retryable", Value::from(false)),
    ]))
}

pub fn recv<T>(receiver: &Receiver<T>) -> T {
    receiver
        .recv_timeout(TIMEOUT)
        .expect("timed out waiting for mock handler")
}

pub fn expect_rpc(error: Error, code: ErrorCode) {
    match error {
        Error::Rpc(error) => assert_eq!(error.code, code),
        other => panic!("expected RPC error {code}, got {other}"),
    }
}
