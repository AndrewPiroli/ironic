use crate::message::{
    self, Message, Method, Notification, RequestId, Response, ServerInfo, StreamClosed, StreamData,
    StreamId, SubscriptionId, read_message, write_message,
};
use crate::{DEFAULT_MAX_FRAME_SIZE, Error, Result, Value};
use std::collections::HashMap;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError, channel, sync_channel,
};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub name: Option<String>,
    pub max_frame_size: u32,
    pub max_pending_requests: u32,
    /// Capacity of each individual subscription and stream receive queue.
    pub notification_queue: u32,
    /// Timeout for ordinary RPCs. Resource creation waits for completion or disconnect.
    pub request_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            name: None,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_pending_requests: 64,
            notification_queue: 128,
            request_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(10),
        }
    }
}

pub struct Client {
    state: Arc<ClientState>,
    reader: Mutex<Option<JoinHandle<()>>>,
    close_lock: Mutex<()>,
}

impl Client {
    pub fn connect(address: SocketAddr) -> Result<Self> {
        Self::connect_with_config(address, ClientConfig::default())
    }

    pub fn connect_with_config(address: SocketAddr, config: ClientConfig) -> Result<Self> {
        if config.max_frame_size == 0
            || config.max_pending_requests == 0
            || config.notification_queue == 0
            || config.request_timeout.is_zero()
            || config.write_timeout.is_zero()
        {
            return Err(Error::InvalidInput(
                "client limits and timeouts must be nonzero".into(),
            ));
        }
        let mut socket = TcpStream::connect(address)?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(config.request_timeout))?;
        socket.set_write_timeout(Some(config.write_timeout))?;
        write_message(
            &mut socket,
            &Message::request(
                0,
                Method::Hello,
                message::hello_request(config.name.as_deref()),
            ),
            config.max_frame_size,
        )?;
        let response = match read_message(&mut socket, config.max_frame_size)? {
            Message::Response(response) => response,
            _ => return Err(Error::Protocol("expected hello response".into())),
        };
        if response.id != 0 {
            return Err(Error::Protocol(
                "hello response has the wrong request ID".into(),
            ));
        }
        let info = message::parse_server_info(&response.outcome?)?;
        if info.max_frame_size == 0 || info.max_stream_write == 0 {
            return Err(Error::Protocol("server advertised a zero limit".into()));
        }
        socket.set_read_timeout(None)?;
        let writer = socket.try_clone()?;
        let shutdown_socket = socket.try_clone()?;
        let max_frame_size = config.max_frame_size.min(info.max_frame_size);
        let state = Arc::new(ClientState {
            socket: shutdown_socket,
            writer: Mutex::new(writer),
            max_frame_size,
            max_pending_requests: config.max_pending_requests,
            notification_queue: config.notification_queue,
            request_timeout: config.request_timeout,
            pending: Mutex::new(Pending::default()),
            routes: Mutex::new(Routes::default()),
            closed: AtomicBool::new(false),
            server_info: info,
        });
        let reader_state = state.clone();
        let reader = thread::Builder::new()
            .name("ironic-remote-client".into())
            .spawn(move || reader_loop(socket, reader_state))?;
        Ok(Self {
            state,
            reader: Mutex::new(Some(reader)),
            close_lock: Mutex::new(()),
        })
    }

    pub fn server_info(&self) -> &ServerInfo {
        &self.state.server_info
    }

    pub fn is_closed(&self) -> bool {
        self.state.closed.load(Ordering::SeqCst)
    }

    pub fn call(&self, method_name: impl Into<String>, params: Vec<Value>) -> Result<Value> {
        self.state
            .request(RequestKind::Call, method_name, params)?
            .wait_timeout(self.state.request_timeout)
    }

    pub fn call_async(
        &self,
        method_name: impl Into<String>,
        params: Vec<Value>,
    ) -> Result<PendingCall> {
        self.state.request(RequestKind::Call, method_name, params)
    }

    pub fn ping(&self) -> Result<()> {
        self.call(Method::Ping, message::empty_map_params())
            .map(|_| ())
    }

    pub fn subscribe(&self, topics: &[String]) -> Result<Subscription> {
        let result = self
            .state
            .request(
                RequestKind::Subscribe,
                Method::Subscribe,
                message::subscribe_request(topics),
            )?
            // Wait for completion or disconnect so a late success cannot leave
            // a remotely created subscription without a local owner.
            .wait()?;
        let id = message::parse_subscription_result(&result)?;
        let receiver = self.state.claim_subscription(id)?;
        Ok(Subscription {
            state: self.state.clone(),
            id,
            receiver,
        })
    }

    pub fn open_stream(&self, kind: &str) -> Result<ClientStream> {
        let result = self
            .state
            .request(
                RequestKind::OpenStream,
                Method::StreamOpen,
                message::stream_open_request(kind),
            )?
            // Wait for completion or disconnect so a late success cannot leave
            // a remotely opened stream without a local owner.
            .wait()?;
        let info = message::parse_stream_info(&result)?;
        let receiver = self.state.claim_stream(info.stream)?;
        Ok(ClientStream {
            state: self.state.clone(),
            id: info.stream,
            max_write: info.max_write,
            receiver,
            write_lock: Mutex::new(()),
        })
    }

    pub fn close(&self) -> Result<()> {
        let _guard = self.close_lock.lock().unwrap();
        if self.is_closed() {
            self.join_reader();
            return Ok(());
        }
        let result = self
            .state
            .request(
                RequestKind::Call,
                Method::Close,
                message::empty_map_params(),
            )
            .and_then(|pending| pending.wait_timeout(self.state.request_timeout));
        self.state.disconnect();
        self.join_reader();
        result.map(|_| ())
    }

    fn join_reader(&self) {
        if let Some(reader) = self.reader.lock().unwrap().take()
            && reader.thread().id() != thread::current().id()
        {
            let _ = reader.join();
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.state.disconnect();
        if let Some(reader) = self.reader.get_mut().unwrap().take()
            && reader.thread().id() != thread::current().id()
        {
            let _ = reader.join();
        }
    }
}

pub struct PendingCall {
    id: RequestId,
    receiver: Receiver<Result<Value>>,
    state: Arc<ClientState>,
}

impl PendingCall {
    pub fn wait(self) -> Result<Value> {
        self.receiver.recv().map_err(|_| Error::Disconnected)?
    }

    pub fn wait_timeout(self, timeout: Duration) -> Result<Value> {
        match self.receiver.recv_timeout(timeout) {
            Ok(result) => result,
            Err(RecvTimeoutError::Timeout) => Err(Error::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(Error::Disconnected),
        }
    }
}

impl Drop for PendingCall {
    fn drop(&mut self) {
        self.state.pending.lock().unwrap().calls.remove(&self.id);
    }
}

#[derive(Debug)]
pub enum SubscriptionEvent {
    Event(message::Event),
    Closed {
        subscription: SubscriptionId,
        reason: String,
    },
}

/// Dropping this handle removes only local routing. Use [`Subscription::unsubscribe`]
/// to end the server-side subscription without closing the connection.
pub struct Subscription {
    state: Arc<ClientState>,
    id: SubscriptionId,
    receiver: Receiver<SubscriptionEvent>,
}

impl Subscription {
    pub fn id(&self) -> SubscriptionId {
        self.id
    }

    pub fn recv(&self) -> Result<SubscriptionEvent> {
        self.receiver.recv().map_err(|_| Error::Disconnected)
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<SubscriptionEvent> {
        match self.receiver.recv_timeout(timeout) {
            Ok(event) => Ok(event),
            Err(RecvTimeoutError::Timeout) => Err(Error::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(Error::Disconnected),
        }
    }

    pub fn unsubscribe(self) -> Result<()> {
        self.state
            .request(
                RequestKind::Call,
                Method::Unsubscribe,
                message::subscription_request(self.id),
            )?
            .wait_timeout(self.state.request_timeout)?;
        Ok(())
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.state
            .routes
            .lock()
            .unwrap()
            .subscriptions
            .remove(&self.id);
    }
}

#[derive(Debug)]
pub enum StreamEvent {
    Data(StreamData),
    Closed(StreamClosed),
}

/// Dropping this handle removes only local routing. Exclusive server-side ownership
/// ends on [`ClientStream::close`] or connection disconnect, not on handle drop.
pub struct ClientStream {
    state: Arc<ClientState>,
    id: StreamId,
    max_write: u32,
    receiver: Receiver<StreamEvent>,
    write_lock: Mutex<()>,
}

impl ClientStream {
    pub fn id(&self) -> StreamId {
        self.id
    }

    pub fn max_write(&self) -> u32 {
        self.max_write
    }

    pub fn recv(&self) -> Result<StreamEvent> {
        self.receiver.recv().map_err(|_| Error::Disconnected)
    }

    pub fn recv_timeout(&self, timeout: Duration) -> Result<StreamEvent> {
        match self.receiver.recv_timeout(timeout) {
            Ok(event) => Ok(event),
            Err(RecvTimeoutError::Timeout) => Err(Error::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(Error::Disconnected),
        }
    }

    pub fn write(&self, data: Vec<u8>) -> Result<usize> {
        let _guard = self.write_lock.lock().unwrap();
        if data.len() > self.max_write as usize {
            return Err(Error::InvalidInput("stream write is too large".into()));
        }
        let result = self
            .state
            .request(
                RequestKind::Call,
                Method::StreamWrite,
                message::stream_write_request(self.id, data),
            )?
            .wait_timeout(self.state.request_timeout)?;
        message::parse_stream_write_result(&result)
    }

    pub fn close(self) -> Result<()> {
        self.state
            .request(
                RequestKind::Call,
                Method::StreamClose,
                message::stream_request(self.id),
            )?
            .wait_timeout(self.state.request_timeout)?;
        Ok(())
    }
}

impl Drop for ClientStream {
    fn drop(&mut self) {
        self.state.routes.lock().unwrap().streams.remove(&self.id);
    }
}

struct ClientState {
    socket: TcpStream,
    writer: Mutex<TcpStream>,
    max_frame_size: u32,
    max_pending_requests: u32,
    notification_queue: u32,
    request_timeout: Duration,
    pending: Mutex<Pending>,
    routes: Mutex<Routes>,
    closed: AtomicBool,
    server_info: ServerInfo,
}

impl ClientState {
    fn request(
        self: &Arc<Self>,
        kind: RequestKind,
        method_name: impl Into<String>,
        params: Vec<Value>,
    ) -> Result<PendingCall> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(Error::Disconnected);
        }
        let (id, receiver) = self.insert_pending(kind)?;
        let message = Message::request(id, method_name, params);
        let write_result = write_message(
            &mut *self.writer.lock().unwrap(),
            &message,
            self.max_frame_size,
        );
        if let Err(error) = write_result {
            self.pending.lock().unwrap().calls.remove(&id);
            self.disconnect();
            return Err(error);
        }
        Ok(PendingCall {
            id,
            receiver,
            state: self.clone(),
        })
    }

    fn insert_pending(&self, kind: RequestKind) -> Result<(RequestId, Receiver<Result<Value>>)> {
        let mut pending = self.pending.lock().unwrap();
        if pending.calls.len() >= self.max_pending_requests as usize {
            return Err(Error::InvalidInput(
                "client pending-request limit reached".into(),
            ));
        }
        let id = loop {
            let id = pending.next_id;
            pending.next_id = pending.next_id.wrapping_add(1);
            if !pending.calls.contains_key(&id) {
                break id;
            }
        };
        let (sender, receiver) = channel();
        pending.calls.insert(id, PendingResponse { kind, sender });
        Ok((id, receiver))
    }

    fn claim_subscription(&self, id: SubscriptionId) -> Result<Receiver<SubscriptionEvent>> {
        let mut routes = self.routes.lock().unwrap();
        let mut route = routes
            .subscriptions
            .remove(&id)
            .ok_or(Error::Disconnected)?;
        let receiver = route.receiver.take().ok_or(Error::Disconnected)?;
        if !route.closed {
            routes.subscriptions.insert(id, route);
        }
        Ok(receiver)
    }

    fn claim_stream(&self, id: StreamId) -> Result<Receiver<StreamEvent>> {
        let mut routes = self.routes.lock().unwrap();
        let mut route = routes.streams.remove(&id).ok_or(Error::Disconnected)?;
        let receiver = route.receiver.take().ok_or(Error::Disconnected)?;
        if !route.closed {
            routes.streams.insert(id, route);
        }
        Ok(receiver)
    }

    fn handle_response(&self, response: Response) {
        let pending = self.pending.lock().unwrap().calls.remove(&response.id);
        let Some(pending) = pending else {
            // Timed-out and abandoned calls are allowed to complete later.
            return;
        };
        let outcome = response.outcome.map_err(Error::Rpc);
        let result = match pending.kind {
            RequestKind::Call => outcome,
            RequestKind::Subscribe => outcome.and_then(|value| {
                let id = message::parse_subscription_result(&value)?;
                let (sender, receiver) = sync_channel(self.notification_queue as usize);
                let mut routes = self.routes.lock().unwrap();
                if routes.subscriptions.contains_key(&id) {
                    return Err(Error::Protocol("server reused a subscription ID".into()));
                }
                routes.subscriptions.insert(
                    id,
                    SubscriptionRoute {
                        sender,
                        receiver: Some(receiver),
                        closed: false,
                    },
                );
                Ok(value)
            }),
            RequestKind::OpenStream => outcome.and_then(|value| {
                let info = message::parse_stream_info(&value)?;
                let (sender, receiver) = sync_channel(self.notification_queue as usize);
                let mut routes = self.routes.lock().unwrap();
                if routes.streams.contains_key(&info.stream) {
                    return Err(Error::Protocol("server reused a stream ID".into()));
                }
                routes.streams.insert(
                    info.stream,
                    StreamRoute {
                        sender,
                        receiver: Some(receiver),
                        closed: false,
                    },
                );
                Ok(value)
            }),
        };
        let _ = pending.sender.send(result);
    }

    fn handle_notification(&self, notification: Notification) -> Result<()> {
        match notification.method.parse::<Method>().ok() {
            Some(Method::Event) => {
                let event = message::parse_event(&notification)?;
                let sender = self
                    .routes
                    .lock()
                    .unwrap()
                    .subscriptions
                    .get(&event.subscription)
                    .map(|route| route.sender.clone());
                if let Some(sender) = sender {
                    match sender.try_send(SubscriptionEvent::Event(event)) {
                        Ok(()) | Err(TrySendError::Disconnected(_)) => {}
                        Err(TrySendError::Full(_)) => {
                            return Err(Error::Protocol("event receiver is overloaded".into()));
                        }
                    }
                }
            }
            Some(Method::EventsClosed) => {
                let (subscription, reason) = message::parse_events_closed(&notification)?;
                let mut routes = self.routes.lock().unwrap();
                if let Some(route) = routes.subscriptions.get_mut(&subscription) {
                    match route.sender.try_send(SubscriptionEvent::Closed {
                        subscription,
                        reason,
                    }) {
                        Ok(()) | Err(TrySendError::Disconnected(_)) => {}
                        Err(TrySendError::Full(_)) => {
                            return Err(Error::Protocol("event receiver is overloaded".into()));
                        }
                    }
                    if route.receiver.is_none() {
                        routes.subscriptions.remove(&subscription);
                    } else {
                        route.closed = true;
                    }
                }
            }
            Some(Method::StreamData) => {
                let data = message::parse_stream_data(&notification)?;
                let sender = self
                    .routes
                    .lock()
                    .unwrap()
                    .streams
                    .get(&data.stream)
                    .map(|route| route.sender.clone());
                if let Some(sender) = sender {
                    // Stream data is lossy under pressure. Offsets reveal any gaps.
                    let _ = sender.try_send(StreamEvent::Data(data));
                }
            }
            Some(Method::StreamClosed) => {
                let closed = message::parse_stream_closed(&notification)?;
                let stream = closed.stream;
                let mut routes = self.routes.lock().unwrap();
                if let Some(route) = routes.streams.get_mut(&stream) {
                    match route.sender.try_send(StreamEvent::Closed(closed)) {
                        Ok(()) | Err(TrySendError::Disconnected(_)) => {}
                        Err(TrySendError::Full(_)) => {
                            return Err(Error::Protocol("stream receiver is overloaded".into()));
                        }
                    }
                    if route.receiver.is_none() {
                        routes.streams.remove(&stream);
                    } else {
                        route.closed = true;
                    }
                }
            }
            _ => return Err(Error::Protocol("unknown server notification".into())),
        }
        Ok(())
    }

    fn disconnect(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.socket.shutdown(Shutdown::Both);
        let pending = std::mem::take(&mut self.pending.lock().unwrap().calls);
        for (_, pending) in pending {
            let _ = pending.sender.send(Err(Error::Disconnected));
        }
        self.routes.lock().unwrap().clear();
    }
}

#[derive(Clone, Copy)]
enum RequestKind {
    Call,
    Subscribe,
    OpenStream,
}

struct PendingResponse {
    kind: RequestKind,
    sender: Sender<Result<Value>>,
}

struct Pending {
    next_id: RequestId,
    calls: HashMap<RequestId, PendingResponse>,
}

impl Default for Pending {
    fn default() -> Self {
        Self {
            next_id: 1,
            calls: HashMap::new(),
        }
    }
}

#[derive(Default)]
struct Routes {
    subscriptions: HashMap<SubscriptionId, SubscriptionRoute>,
    streams: HashMap<StreamId, StreamRoute>,
}

impl Routes {
    fn clear(&mut self) {
        self.subscriptions.clear();
        self.streams.clear();
    }
}

struct SubscriptionRoute {
    sender: SyncSender<SubscriptionEvent>,
    receiver: Option<Receiver<SubscriptionEvent>>,
    closed: bool,
}

struct StreamRoute {
    sender: SyncSender<StreamEvent>,
    receiver: Option<Receiver<StreamEvent>>,
    closed: bool,
}

fn reader_loop(mut socket: TcpStream, state: Arc<ClientState>) {
    loop {
        match read_message(&mut socket, state.max_frame_size) {
            Ok(Message::Response(response)) => state.handle_response(response),
            Ok(Message::Notification(notification)) => {
                if state.handle_notification(notification).is_err() {
                    break;
                }
            }
            Ok(Message::Request(_)) | Err(_) => break,
        }
    }
    state.disconnect();
}
