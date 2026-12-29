use crate::message::{
    self, Capabilities, ClientId, ErrorCode, Event, Message, Method, Request, RequestId, RpcError,
    ServerInfo, StreamClosed, StreamData, StreamId, StreamInfo, SubscriptionId, read_message,
    write_message,
};
use crate::{DEFAULT_MAX_FRAME_SIZE, DEFAULT_MAX_STREAM_WRITE, Error, Result, Value};
use std::collections::{HashMap, HashSet};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub max_frame_size: u32,
    pub max_stream_write: u32,
    pub max_pending_requests: usize,
    pub max_clients: usize,
    pub outbound_queue: usize,
    /// Maximum inactivity between reads before the handshake completes.
    pub handshake_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_stream_write: DEFAULT_MAX_STREAM_WRITE,
            max_pending_requests: 64,
            max_clients: 32,
            outbound_queue: 128,
            handshake_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StreamSettings {
    pub max_write: u32,
}

impl Default for StreamSettings {
    fn default() -> Self {
        Self {
            max_write: DEFAULT_MAX_STREAM_WRITE,
        }
    }
}

pub trait Handler: Send + Sync + 'static {
    /// Advertised methods, event topics, and stream kinds accepted by the server.
    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    fn call(&self, call: IncomingCall);

    fn open_stream(
        &self,
        _client: ClientId,
        _kind: &str,
    ) -> std::result::Result<StreamSettings, RpcError> {
        Err(RpcError::new(
            ErrorCode::MethodNotFound,
            "streams are not supported",
        ))
    }

    /// Called after the stream is registered and its open response is queued.
    /// It is safe to send data or close the stream from this callback.
    fn stream_opened(&self, _stream: ServerStream) {}

    fn write_stream(&self, _stream: ServerStream, _data: Vec<u8>, responder: WriteResponder) {
        responder.error(RpcError::new(
            ErrorCode::MethodNotFound,
            "stream writes are not supported",
        ));
    }

    fn close_stream(&self, _stream: ServerStream, _reason: &str) {}

    fn event_snapshots(&self, _client: ClientId, _topics: &[String]) -> Vec<(String, Value)> {
        Vec::new()
    }
}

pub struct IncomingCall {
    pub client: ClientId,
    pub method: String,
    pub params: Vec<Value>,
    pub responder: Responder,
}

pub struct Responder {
    server: Arc<ServerInner>,
    client: ClientId,
    id: RequestId,
    answered: bool,
}

impl Responder {
    pub fn respond(mut self, outcome: std::result::Result<Value, RpcError>) {
        self.answered = true;
        self.server.complete_call(self.client, self.id, outcome);
    }

    pub fn success(self, value: Value) {
        self.respond(Ok(value));
    }

    pub fn error(self, error: RpcError) {
        self.respond(Err(error));
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        if !self.answered {
            self.server.complete_call(
                self.client,
                self.id,
                Err(RpcError::internal("handler dropped the request responder")),
            );
        }
    }
}

pub struct WriteResponder {
    server: Arc<ServerInner>,
    client: ClientId,
    id: RequestId,
    stream: StreamId,
    accepted: usize,
    answered: bool,
}

impl WriteResponder {
    pub fn complete(mut self, outcome: std::result::Result<(), RpcError>) {
        self.answered = true;
        self.server
            .complete_write(self.client, self.id, self.stream, self.accepted, outcome);
    }

    pub fn success(self) {
        self.complete(Ok(()));
    }

    pub fn error(self, error: RpcError) {
        self.complete(Err(error));
    }
}

impl Drop for WriteResponder {
    fn drop(&mut self) {
        if !self.answered {
            self.server.complete_write(
                self.client,
                self.id,
                self.stream,
                self.accepted,
                Err(RpcError::internal("handler dropped the write responder")),
            );
        }
    }
}

#[derive(Clone)]
pub struct ServerHandle {
    inner: Arc<ServerInner>,
}

impl ServerHandle {
    pub fn publish(&self, topic: &str, data: Value) -> Result<()> {
        if !self
            .inner
            .capabilities
            .event_topics
            .iter()
            .any(|candidate| candidate == topic)
        {
            return Err(Error::InvalidInput(format!(
                "unknown event topic `{topic}`"
            )));
        }
        self.inner.publish(topic, data);
        Ok(())
    }

    pub fn close_subscription(&self, client: ClientId, subscription: SubscriptionId, reason: &str) {
        self.inner.close_subscription(client, subscription, reason);
    }
}

#[derive(Clone)]
pub struct ServerStream {
    handle: ServerHandle,
    client: ClientId,
    id: StreamId,
    kind: String,
}

impl ServerStream {
    pub fn client(&self) -> ClientId {
        self.client
    }

    pub fn id(&self) -> StreamId {
        self.id
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn send(&self, data: Vec<u8>) -> Result<()> {
        if data.len() > self.handle.inner.config.max_stream_write as usize {
            return Err(Error::InvalidInput(format!(
                "stream chunk exceeds {} bytes",
                self.handle.inner.config.max_stream_write
            )));
        }
        self.handle.inner.stream_data(self.client, self.id, data)
    }

    pub fn close(&self, reason: &str) {
        self.handle.inner.close_stream(self.client, self.id, reason);
    }
}

pub struct Server {
    inner: Arc<ServerInner>,
    listener: Mutex<Option<JoinHandle<()>>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Server {
    pub fn bind(
        address: SocketAddr,
        config: ServerConfig,
        handler: Arc<dyn Handler>,
    ) -> Result<Self> {
        if config.max_frame_size == 0
            || config.max_stream_write == 0
            || config.max_pending_requests == 0
            || config.max_clients == 0
            || config.outbound_queue == 0
            || config.handshake_timeout.is_zero()
            || config.write_timeout.is_zero()
        {
            return Err(Error::InvalidInput(
                "server limits and timeouts must be nonzero".into(),
            ));
        }
        let listener = TcpListener::bind(address)?;
        let local_addr = listener.local_addr()?;
        let capabilities = handler.capabilities();
        let inner = Arc::new(ServerInner {
            config,
            local_addr,
            capabilities,
            handler,
            registry: Mutex::new(Registry::default()),
            next_client: AtomicU64::new(1),
            shutting_down: AtomicBool::new(false),
        });
        let workers = Arc::new(Mutex::new(Vec::new()));
        let listener_inner = inner.clone();
        let listener_workers = workers.clone();
        let listener_thread = thread::Builder::new()
            .name("ironic-remote-listener".into())
            .spawn(move || accept_loop(listener, listener_inner, listener_workers))?;
        Ok(Self {
            inner,
            listener: Mutex::new(Some(listener_thread)),
            workers,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr
    }

    pub fn handle(&self) -> ServerHandle {
        ServerHandle {
            inner: self.inner.clone(),
        }
    }

    pub fn shutdown(&self) {
        self.inner.shutdown();
        let _ = TcpStream::connect(self.inner.local_addr);
        if let Some(listener) = self.listener.lock().unwrap().take() {
            let _ = listener.join();
        }
        let handles = std::mem::take(&mut *self.workers.lock().unwrap());
        for handle in handles {
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct ServerInner {
    config: ServerConfig,
    local_addr: SocketAddr,
    capabilities: Capabilities,
    handler: Arc<dyn Handler>,
    registry: Mutex<Registry>,
    next_client: AtomicU64,
    shutting_down: AtomicBool,
}

impl ServerInner {
    fn handle(self: &Arc<Self>) -> ServerHandle {
        ServerHandle {
            inner: self.clone(),
        }
    }

    fn server_info(&self) -> ServerInfo {
        ServerInfo {
            max_frame_size: self.config.max_frame_size,
            max_stream_write: self.config.max_stream_write,
            capabilities: self.capabilities.clone(),
        }
    }

    fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return;
        }
        let registry = self.registry.lock().unwrap();
        for connection in registry.clients.values() {
            let _ = connection.socket.shutdown(Shutdown::Both);
        }
    }

    fn process_request(self: &Arc<Self>, client: ClientId, request: Request) -> Result<()> {
        {
            let mut registry = self.registry.lock().unwrap();
            let connection = registry
                .clients
                .get_mut(&client)
                .ok_or(Error::Disconnected)?;
            if connection.closing {
                return Err(Error::Disconnected);
            }
            if connection.pending.contains(&request.id) {
                return Err(Error::Protocol("duplicate pending request ID".into()));
            }
            if connection.pending.len() >= self.config.max_pending_requests {
                let response = Message::response(
                    request.id,
                    Err(RpcError::new(
                        ErrorCode::Overloaded,
                        "too many pending requests",
                    )),
                );
                send_control(connection, response, false);
                return Ok(());
            }
            connection.pending.insert(request.id);
        }

        let Request { id, method, params } = request;
        let handshaken = self.is_handshaken(client);
        match method.parse::<Method>().ok() {
            Some(Method::Hello) => self.hello(client, id, &params),
            Some(Method::Ping) if handshaken => {
                self.complete_call(client, id, Ok(Value::Nil));
                Ok(())
            }
            Some(Method::Close) if handshaken => self.close_session(client, id),
            Some(Method::Subscribe) if handshaken => self.subscribe(client, id, &params),
            Some(Method::Unsubscribe) if handshaken => self.unsubscribe(client, id, &params),
            Some(Method::StreamOpen) if handshaken => self.open_stream(client, id, &params),
            Some(Method::StreamWrite) if handshaken => self.write_stream(client, id, &params),
            Some(Method::StreamClose) if handshaken => {
                self.client_close_stream(client, id, &params)
            }
            _ if !handshaken => {
                self.complete_call(
                    client,
                    id,
                    Err(RpcError::new(
                        ErrorCode::InvalidRequest,
                        "session.hello must be the first request",
                    )),
                );
                Ok(())
            }
            _ if !self.capabilities.methods.contains(&method) => {
                self.complete_call(
                    client,
                    id,
                    Err(RpcError::new(
                        ErrorCode::MethodNotFound,
                        format!("unknown method `{method}`"),
                    )),
                );
                Ok(())
            }
            _ => {
                self.handler.call(IncomingCall {
                    client,
                    method,
                    params,
                    responder: Responder {
                        server: self.clone(),
                        client,
                        id,
                        answered: false,
                    },
                });
                Ok(())
            }
        }
    }

    fn is_handshaken(&self, client: ClientId) -> bool {
        self.registry
            .lock()
            .unwrap()
            .clients
            .get(&client)
            .is_some_and(|connection| connection.handshaken)
    }

    fn hello(&self, client: ClientId, id: RequestId, params: &[Value]) -> Result<()> {
        if self.is_handshaken(client) {
            self.complete_call(
                client,
                id,
                Err(RpcError::new(
                    ErrorCode::InvalidRequest,
                    "session.hello was already completed",
                )),
            );
            return Ok(());
        }
        if let Err(error) = message::parse_hello(params) {
            self.complete_call(client, id, Err(invalid_params(error)));
            return Ok(());
        }
        {
            let mut registry = self.registry.lock().unwrap();
            let connection = registry
                .clients
                .get_mut(&client)
                .ok_or(Error::Disconnected)?;
            connection.handshaken = true;
        }
        self.complete_call(
            client,
            id,
            Ok(message::server_info_value(&self.server_info())),
        );
        Ok(())
    }

    fn complete_call(
        &self,
        client: ClientId,
        id: RequestId,
        outcome: std::result::Result<Value, RpcError>,
    ) {
        let mut registry = self.registry.lock().unwrap();
        if let Some(connection) = registry.clients.get_mut(&client)
            && !connection.closing
            && connection.pending.remove(&id)
        {
            send_control(connection, Message::response(id, outcome), false);
        }
    }

    fn close_session(self: &Arc<Self>, client: ClientId, id: RequestId) -> Result<()> {
        let streams = {
            let mut registry = self.registry.lock().unwrap();
            let Registry {
                clients,
                open_stream_kinds,
            } = &mut *registry;
            let connection = clients.get_mut(&client).ok_or(Error::Disconnected)?;
            connection.closing = true;
            connection.pending.clear();
            connection.subscriptions.clear();
            let streams = connection
                .streams
                .drain()
                .map(|(stream, state)| {
                    open_stream_kinds.remove(&state.kind);
                    ServerStream {
                        handle: self.handle(),
                        client,
                        id: stream,
                        kind: state.kind,
                    }
                })
                .collect::<Vec<_>>();
            send_control(connection, Message::response(id, Ok(Value::Nil)), true);
            streams
        };
        for stream in streams {
            self.handler.close_stream(stream, "client_closed");
        }
        Ok(())
    }

    fn complete_write(
        &self,
        client: ClientId,
        id: RequestId,
        stream: StreamId,
        accepted: usize,
        outcome: std::result::Result<(), RpcError>,
    ) {
        let mut registry = self.registry.lock().unwrap();
        let Some(connection) = registry.clients.get_mut(&client) else {
            return;
        };
        if connection.closing {
            return;
        }
        let Some(state) = connection.streams.get_mut(&stream) else {
            return;
        };
        if state.write_pending != Some(id) {
            return;
        }
        state.write_pending = None;
        connection.pending.remove(&id);
        let outcome = outcome.map(|()| message::stream_write_result(accepted));
        send_control(connection, Message::response(id, outcome), false);
    }

    fn subscribe(
        self: &Arc<Self>,
        client: ClientId,
        id: RequestId,
        params: &[Value],
    ) -> Result<()> {
        let topics = match message::parse_topics(params) {
            Ok(topics) => topics,
            Err(error) => {
                self.complete_call(client, id, Err(invalid_params(error)));
                return Ok(());
            }
        };
        if let Some(topic) = topics
            .iter()
            .find(|topic| !self.capabilities.event_topics.contains(topic))
        {
            self.complete_call(
                client,
                id,
                Err(RpcError::not_found(format!(
                    "unknown event topic `{topic}`"
                ))),
            );
            return Ok(());
        }
        let snapshots = self.handler.event_snapshots(client, &topics);
        let mut registry = self.registry.lock().unwrap();
        let connection = registry
            .clients
            .get_mut(&client)
            .ok_or(Error::Disconnected)?;
        let subscription = next_id(&mut connection.next_subscription, &connection.subscriptions);
        let mut state = SubscriptionState {
            topics: topics.into_iter().collect(),
            next_sequence: 0,
        };
        connection.pending.remove(&id);
        send_control(
            connection,
            Message::response(id, Ok(message::subscription_result(subscription))),
            false,
        );
        for (topic, data) in snapshots {
            if !state.topics.contains(&topic) {
                continue;
            }
            let event = Event {
                subscription,
                topic,
                sequence: take_sequence(&mut state),
                data,
            };
            send_control(connection, message::event_notification(&event), false);
        }
        connection.subscriptions.insert(subscription, state);
        Ok(())
    }

    fn unsubscribe(&self, client: ClientId, id: RequestId, params: &[Value]) -> Result<()> {
        let subscription = match message::parse_subscription(params) {
            Ok(id) => id,
            Err(error) => {
                self.complete_call(client, id, Err(invalid_params(error)));
                return Ok(());
            }
        };
        let mut registry = self.registry.lock().unwrap();
        let connection = registry
            .clients
            .get_mut(&client)
            .ok_or(Error::Disconnected)?;
        let outcome = if connection.subscriptions.remove(&subscription).is_some() {
            Ok(Value::Nil)
        } else {
            Err(RpcError::not_found("unknown subscription"))
        };
        connection.pending.remove(&id);
        send_control(connection, Message::response(id, outcome), false);
        Ok(())
    }

    fn close_subscription(&self, client: ClientId, subscription: SubscriptionId, reason: &str) {
        let mut registry = self.registry.lock().unwrap();
        if let Some(connection) = registry.clients.get_mut(&client)
            && connection.subscriptions.remove(&subscription).is_some()
        {
            send_control(
                connection,
                message::events_closed_notification(subscription, reason),
                false,
            );
        }
    }

    fn publish(&self, topic: &str, data: Value) {
        let mut registry = self.registry.lock().unwrap();
        for connection in registry.clients.values_mut() {
            if connection.closing {
                continue;
            }
            let mut messages = Vec::new();
            for (subscription, state) in connection.subscriptions.iter_mut() {
                if !state.topics.contains(topic) {
                    continue;
                }
                let event = Event {
                    subscription: *subscription,
                    topic: topic.to_owned(),
                    sequence: take_sequence(state),
                    data: data.clone(),
                };
                messages.push(message::event_notification(&event));
            }
            for message in messages {
                send_control(connection, message, false);
            }
        }
    }

    fn open_stream(
        self: &Arc<Self>,
        client: ClientId,
        id: RequestId,
        params: &[Value],
    ) -> Result<()> {
        let kind = match message::parse_stream_kind(params) {
            Ok(kind) => kind,
            Err(error) => {
                self.complete_call(client, id, Err(invalid_params(error)));
                return Ok(());
            }
        };
        if !self.capabilities.stream_kinds.contains(&kind) {
            self.complete_call(client, id, Err(RpcError::not_found("unknown stream kind")));
            return Ok(());
        }
        let stream = {
            let mut registry = self.registry.lock().unwrap();
            let Registry {
                clients,
                open_stream_kinds,
            } = &mut *registry;
            let connection = clients.get_mut(&client).ok_or(Error::Disconnected)?;
            if open_stream_kinds.contains(&kind) {
                connection.pending.remove(&id);
                send_control(
                    connection,
                    Message::response(id, Err(RpcError::busy("stream kind is already open"))),
                    false,
                );
                return Ok(());
            }
            let stream_id = next_id(&mut connection.next_stream, &connection.streams);
            open_stream_kinds.insert(kind.clone());
            ServerStream {
                handle: self.handle(),
                client,
                id: stream_id,
                kind,
            }
        };
        let settings = match self.handler.open_stream(client, &stream.kind) {
            Ok(settings)
                if settings.max_write > 0 && settings.max_write <= self.config.max_stream_write =>
            {
                settings
            }
            Ok(_) => {
                self.abort_open(
                    client,
                    id,
                    &stream,
                    RpcError::internal("invalid stream write limit"),
                );
                self.handler.close_stream(stream, "invalid_settings");
                return Ok(());
            }
            Err(error) => {
                self.abort_open(client, id, &stream, error);
                return Ok(());
            }
        };
        let mut registry = self.registry.lock().unwrap();
        let Some(connection) = registry.clients.get_mut(&client) else {
            registry.open_stream_kinds.remove(&stream.kind);
            drop(registry);
            self.handler.close_stream(stream, "disconnect");
            return Ok(());
        };
        connection.streams.insert(
            stream.id,
            StreamState {
                kind: stream.kind.clone(),
                max_write: settings.max_write,
                offset: 0,
                write_pending: None,
            },
        );
        connection.pending.remove(&id);
        send_control(
            connection,
            Message::response(
                id,
                Ok(message::stream_info_value(&StreamInfo {
                    stream: stream.id,
                    max_write: settings.max_write,
                })),
            ),
            false,
        );
        drop(registry);
        self.handler.stream_opened(stream);
        Ok(())
    }

    fn abort_open(&self, client: ClientId, id: RequestId, stream: &ServerStream, error: RpcError) {
        let mut registry = self.registry.lock().unwrap();
        registry.open_stream_kinds.remove(&stream.kind);
        if let Some(connection) = registry.clients.get_mut(&client) {
            connection.pending.remove(&id);
            send_control(connection, Message::response(id, Err(error)), false);
        }
    }

    fn write_stream(
        self: &Arc<Self>,
        client: ClientId,
        id: RequestId,
        params: &[Value],
    ) -> Result<()> {
        let (stream_id, data) = match message::parse_stream_write(params) {
            Ok(write) => write,
            Err(error) => {
                self.complete_call(client, id, Err(invalid_params(error)));
                return Ok(());
            }
        };
        let stream = {
            let mut registry = self.registry.lock().unwrap();
            let connection = registry
                .clients
                .get_mut(&client)
                .ok_or(Error::Disconnected)?;
            let Some(state) = connection.streams.get_mut(&stream_id) else {
                connection.pending.remove(&id);
                send_control(
                    connection,
                    Message::response(id, Err(RpcError::not_found("unknown stream"))),
                    false,
                );
                return Ok(());
            };
            if state.write_pending.is_some() {
                connection.pending.remove(&id);
                send_control(
                    connection,
                    Message::response(id, Err(RpcError::busy("a stream write is already pending"))),
                    false,
                );
                return Ok(());
            }
            if data.len() > state.max_write as usize {
                connection.pending.remove(&id);
                send_control(
                    connection,
                    Message::response(
                        id,
                        Err(RpcError::invalid_params("stream write is too large")),
                    ),
                    false,
                );
                return Ok(());
            }
            state.write_pending = Some(id);
            ServerStream {
                handle: self.handle(),
                client,
                id: stream_id,
                kind: state.kind.clone(),
            }
        };
        let accepted = data.len();
        self.handler.write_stream(
            stream,
            data,
            WriteResponder {
                server: self.clone(),
                client,
                id,
                stream: stream_id,
                accepted,
                answered: false,
            },
        );
        Ok(())
    }

    fn client_close_stream(
        self: &Arc<Self>,
        client: ClientId,
        id: RequestId,
        params: &[Value],
    ) -> Result<()> {
        let stream_id = match message::parse_stream(params) {
            Ok(id) => id,
            Err(error) => {
                self.complete_call(client, id, Err(invalid_params(error)));
                return Ok(());
            }
        };
        let Some(stream) = self.remove_stream(client, stream_id, None) else {
            self.complete_call(client, id, Err(RpcError::not_found("unknown stream")));
            return Ok(());
        };
        self.complete_call(client, id, Ok(Value::Nil));
        self.handler.close_stream(stream, "client_closed");
        Ok(())
    }

    fn close_stream(self: &Arc<Self>, client: ClientId, stream_id: StreamId, reason: &str) {
        let _ = self.remove_stream(client, stream_id, Some(reason));
    }

    fn remove_stream(
        self: &Arc<Self>,
        client: ClientId,
        stream_id: StreamId,
        close_reason: Option<&str>,
    ) -> Option<ServerStream> {
        let mut registry = self.registry.lock().unwrap();
        let Registry {
            clients,
            open_stream_kinds,
        } = &mut *registry;
        let connection = clients.get_mut(&client)?;
        let state = connection.streams.remove(&stream_id)?;
        open_stream_kinds.remove(&state.kind);
        if let Some(write_id) = state.write_pending {
            connection.pending.remove(&write_id);
            send_control(
                connection,
                Message::response(
                    write_id,
                    Err(RpcError::new(
                        ErrorCode::NotFound,
                        "stream closed during write",
                    )),
                ),
                false,
            );
        }
        if let Some(reason) = close_reason {
            send_control(
                connection,
                message::stream_closed_notification(&StreamClosed {
                    stream: stream_id,
                    final_offset: state.offset,
                    reason: reason.to_owned(),
                }),
                false,
            );
        }
        Some(ServerStream {
            handle: self.handle(),
            client,
            id: stream_id,
            kind: state.kind,
        })
    }

    fn stream_data(&self, client: ClientId, stream_id: StreamId, data: Vec<u8>) -> Result<()> {
        let mut registry = self.registry.lock().unwrap();
        let connection = registry
            .clients
            .get_mut(&client)
            .ok_or(Error::Disconnected)?;
        if connection.closing {
            return Err(Error::Disconnected);
        }
        let state = connection
            .streams
            .get_mut(&stream_id)
            .ok_or_else(|| Error::InvalidInput("unknown stream".into()))?;
        if data.is_empty() {
            return Ok(());
        }
        let offset = state.offset;
        state.offset = state.offset.wrapping_add(data.len() as u64);
        let notification = message::stream_data_notification(&StreamData {
            stream: stream_id,
            offset,
            data,
        });
        match connection.outbound.try_send(Outbound::Data(notification)) {
            // Streams are lossy under pressure; a later offset reveals the gap.
            Ok(()) | Err(TrySendError::Full(_)) => Ok(()),
            Err(TrySendError::Disconnected(_)) => Err(Error::Disconnected),
        }
    }

    fn remove_client(self: &Arc<Self>, client: ClientId) {
        let (connection, streams) = {
            let mut registry = self.registry.lock().unwrap();
            let Some(connection) = registry.clients.remove(&client) else {
                return;
            };
            let streams = connection
                .streams
                .iter()
                .map(|(id, state)| ServerStream {
                    handle: self.handle(),
                    client,
                    id: *id,
                    kind: state.kind.clone(),
                })
                .collect::<Vec<_>>();
            for stream in &streams {
                registry.open_stream_kinds.remove(&stream.kind);
            }
            (connection, streams)
        };
        let _ = connection.socket.shutdown(Shutdown::Both);
        for stream in streams {
            self.handler.close_stream(stream, "disconnect");
        }
    }
}

#[derive(Default)]
struct Registry {
    clients: HashMap<ClientId, Connection>,
    open_stream_kinds: HashSet<String>,
}

struct Connection {
    socket: TcpStream,
    outbound: SyncSender<Outbound>,
    handshaken: bool,
    closing: bool,
    pending: HashSet<RequestId>,
    next_subscription: SubscriptionId,
    subscriptions: HashMap<SubscriptionId, SubscriptionState>,
    next_stream: StreamId,
    streams: HashMap<StreamId, StreamState>,
}

struct SubscriptionState {
    topics: HashSet<String>,
    next_sequence: u64,
}

struct StreamState {
    kind: String,
    max_write: u32,
    offset: u64,
    write_pending: Option<RequestId>,
}

enum Outbound {
    Control(Message, bool),
    Data(Message),
}

fn accept_loop(
    listener: TcpListener,
    inner: Arc<ServerInner>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
) {
    for incoming in listener.incoming() {
        if inner.shutting_down.load(Ordering::SeqCst) {
            break;
        }
        let Ok(socket) = incoming else {
            continue;
        };
        let mut registry = inner.registry.lock().unwrap();
        if inner.shutting_down.load(Ordering::SeqCst) {
            let _ = socket.shutdown(Shutdown::Both);
            break;
        }
        if registry.clients.len() >= inner.config.max_clients {
            let _ = socket.shutdown(Shutdown::Both);
            continue;
        }
        let client = inner.next_client.fetch_add(1, Ordering::Relaxed);
        let (outbound, receiver) = sync_channel(inner.config.outbound_queue);
        let writer_socket = match socket.try_clone() {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        let connection_socket = match socket.try_clone() {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        let _ = socket.set_nodelay(true);
        if socket
            .set_read_timeout(Some(inner.config.handshake_timeout))
            .is_err()
            || writer_socket
                .set_write_timeout(Some(inner.config.write_timeout))
                .is_err()
        {
            let _ = socket.shutdown(Shutdown::Both);
            continue;
        }
        registry.clients.insert(
            client,
            Connection {
                socket: connection_socket,
                outbound,
                handshaken: false,
                closing: false,
                pending: HashSet::new(),
                next_subscription: 1,
                subscriptions: HashMap::new(),
                next_stream: 1,
                streams: HashMap::new(),
            },
        );
        drop(registry);

        let max_frame_size = inner.config.max_frame_size;
        let writer = thread::spawn(move || writer_loop(writer_socket, receiver, max_frame_size));
        let connection_inner = inner.clone();
        let manager = thread::spawn(move || {
            connection_loop(socket, client, connection_inner.clone());
            connection_inner.remove_client(client);
            let _ = writer.join();
        });
        let mut workers = workers.lock().unwrap();
        workers.retain(|worker| !worker.is_finished());
        workers.push(manager);
    }
}

fn connection_loop(mut socket: TcpStream, client: ClientId, inner: Arc<ServerInner>) {
    let mut handshaken = false;
    loop {
        let message = match read_message(&mut socket, inner.config.max_frame_size) {
            Ok(message) => message,
            Err(_) => break,
        };
        let Message::Request(request) = message else {
            break;
        };
        if inner.process_request(client, request).is_err() {
            break;
        }
        if !handshaken && inner.is_handshaken(client) {
            if socket.set_read_timeout(None).is_err() {
                break;
            }
            handshaken = true;
        }
    }
}

fn writer_loop(mut socket: TcpStream, receiver: Receiver<Outbound>, max_frame_size: u32) {
    while let Ok(outbound) = receiver.recv() {
        let (message, close_after) = match outbound {
            Outbound::Control(message, close_after) => (message, close_after),
            Outbound::Data(message) => (message, false),
        };
        if write_message(&mut socket, &message, max_frame_size).is_err() {
            break;
        }
        if close_after {
            break;
        }
    }
    let _ = socket.shutdown(Shutdown::Both);
}

fn send_control(connection: &Connection, message: Message, close_after: bool) {
    if connection
        .outbound
        .try_send(Outbound::Control(message, close_after))
        .is_err()
    {
        let _ = connection.socket.shutdown(Shutdown::Both);
    }
}

fn next_id<T>(next: &mut u32, used: &HashMap<u32, T>) -> u32 {
    loop {
        let id = *next;
        *next = next.wrapping_add(1);
        if !used.contains_key(&id) {
            return id;
        }
    }
}

fn take_sequence(subscription: &mut SubscriptionState) -> u64 {
    let sequence = subscription.next_sequence;
    subscription.next_sequence = subscription.next_sequence.wrapping_add(1);
    sequence
}

fn invalid_params(error: Error) -> RpcError {
    RpcError::invalid_params(error.to_string())
}
