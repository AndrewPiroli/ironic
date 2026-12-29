use crate::{Error, Result};
use rmpv::Value;
use std::fmt;
use std::io::{Read, Write};
use std::str::FromStr;

pub type RequestId = u32;
pub type ClientId = u64;
pub type SubscriptionId = u32;
pub type StreamId = u32;

type Map = Vec<(Value, Value)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Hello,
    Ping,
    Close,
    Subscribe,
    Unsubscribe,
    Event,
    EventsClosed,
    StreamOpen,
    StreamWrite,
    StreamClose,
    StreamData,
    StreamClosed,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hello => "session.hello",
            Self::Ping => "session.ping",
            Self::Close => "session.close",
            Self::Subscribe => "events.subscribe",
            Self::Unsubscribe => "events.unsubscribe",
            Self::Event => "event",
            Self::EventsClosed => "events.closed",
            Self::StreamOpen => "stream.open",
            Self::StreamWrite => "stream.write",
            Self::StreamClose => "stream.close",
            Self::StreamData => "stream.data",
            Self::StreamClosed => "stream.closed",
        }
    }
}

impl FromStr for Method {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "session.hello" => Ok(Self::Hello),
            "session.ping" => Ok(Self::Ping),
            "session.close" => Ok(Self::Close),
            "events.subscribe" => Ok(Self::Subscribe),
            "events.unsubscribe" => Ok(Self::Unsubscribe),
            "event" => Ok(Self::Event),
            "events.closed" => Ok(Self::EventsClosed),
            "stream.open" => Ok(Self::StreamOpen),
            "stream.write" => Ok(Self::StreamWrite),
            "stream.close" => Ok(Self::StreamClose),
            "stream.data" => Ok(Self::StreamData),
            "stream.closed" => Ok(Self::StreamClosed),
            _ => Err(()),
        }
    }
}

impl From<Method> for String {
    fn from(value: Method) -> Self {
        value.as_str().to_owned()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidRequest,
    InvalidParams,
    MethodNotFound,
    ResourceBusy,
    NotFound,
    Overloaded,
    /// Also used for application-specific failures; use the message and details for context.
    InternalError,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidParams => "invalid_params",
            Self::MethodNotFound => "method_not_found",
            Self::ResourceBusy => "resource_busy",
            Self::NotFound => "not_found",
            Self::Overloaded => "overloaded",
            Self::InternalError => "internal_error",
        }
    }
}

impl FromStr for ErrorCode {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "invalid_request" => Ok(Self::InvalidRequest),
            "invalid_params" => Ok(Self::InvalidParams),
            "method_not_found" => Ok(Self::MethodNotFound),
            "resource_busy" => Ok(Self::ResourceBusy),
            "not_found" => Ok(Self::NotFound),
            "overloaded" => Ok(Self::Overloaded),
            "internal_error" => Ok(Self::InternalError),
            _ => Err(()),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
    pub details: Option<Value>,
}

impl RpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParams, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    pub fn busy(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::ResourceBusy, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalError, message)
    }

    fn to_value(&self) -> Value {
        let mut map = vec![
            (Value::from("code"), Value::from(self.code.as_str())),
            (Value::from("message"), Value::from(self.message.clone())),
        ];
        if let Some(details) = &self.details {
            map.push((Value::from("details"), details.clone()));
        }
        Value::Map(map)
    }

    fn from_value(value: &Value) -> Result<Self> {
        let map = as_map(value, "RPC error")?;
        Ok(Self {
            code: string_field(map, "code")?
                .parse()
                .map_err(|()| protocol("unknown RPC error code"))?,
            message: string_field(map, "message")?.to_owned(),
            details: optional_field(map, "details").cloned(),
        })
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub method: String,
    pub params: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Response {
    pub id: RequestId,
    pub outcome: std::result::Result<Value, RpcError>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Notification {
    pub method: String,
    pub params: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    Request(Request),
    Response(Response),
    Notification(Notification),
}

impl Message {
    pub fn request(id: RequestId, method: impl Into<String>, params: Vec<Value>) -> Self {
        Self::Request(Request {
            id,
            method: method.into(),
            params,
        })
    }

    pub fn response(id: RequestId, outcome: std::result::Result<Value, RpcError>) -> Self {
        Self::Response(Response { id, outcome })
    }

    pub fn notification(method: impl Into<String>, params: Vec<Value>) -> Self {
        Self::Notification(Notification {
            method: method.into(),
            params,
        })
    }

    pub fn to_value(&self) -> Value {
        match self {
            Self::Request(request) => Value::Array(vec![
                Value::from(0),
                Value::from(request.id),
                Value::from(request.method.clone()),
                Value::Array(request.params.clone()),
            ]),
            Self::Response(response) => {
                let (error, result) = match &response.outcome {
                    Ok(result) => (Value::Nil, result.clone()),
                    Err(error) => (error.to_value(), Value::Nil),
                };
                Value::Array(vec![
                    Value::from(1),
                    Value::from(response.id),
                    error,
                    result,
                ])
            }
            Self::Notification(notification) => Value::Array(vec![
                Value::from(2),
                Value::from(notification.method.clone()),
                Value::Array(notification.params.clone()),
            ]),
        }
    }

    pub fn from_value(value: Value) -> Result<Self> {
        let Value::Array(items) = value else {
            return Err(protocol("RPC message must be an array"));
        };
        let kind = items
            .first()
            .and_then(Value::as_u64)
            .ok_or_else(|| protocol("missing RPC message type"))?;
        match kind {
            0 => {
                if items.len() != 4 {
                    return Err(protocol("request must contain four elements"));
                }
                let id = id(&items[1])?;
                let method = items[2]
                    .as_str()
                    .ok_or_else(|| protocol("request method must be a string"))?
                    .to_owned();
                let Value::Array(params) = items[3].clone() else {
                    return Err(protocol("request params must be an array"));
                };
                Ok(Self::Request(Request { id, method, params }))
            }
            1 => {
                if items.len() != 4 {
                    return Err(protocol("response must contain four elements"));
                }
                let id = id(&items[1])?;
                let outcome = if items[2].is_nil() {
                    Ok(items[3].clone())
                } else {
                    if !items[3].is_nil() {
                        return Err(protocol("error response result must be nil"));
                    }
                    Err(RpcError::from_value(&items[2])?)
                };
                Ok(Self::Response(Response { id, outcome }))
            }
            2 => {
                if items.len() != 3 {
                    return Err(protocol("notification must contain three elements"));
                }
                let method = items[1]
                    .as_str()
                    .ok_or_else(|| protocol("notification method must be a string"))?
                    .to_owned();
                let Value::Array(params) = items[2].clone() else {
                    return Err(protocol("notification params must be an array"));
                };
                Ok(Self::Notification(Notification { method, params }))
            }
            _ => Err(protocol("unknown RPC message type")),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Capabilities {
    pub methods: Vec<String>,
    pub event_topics: Vec<String>,
    pub stream_kinds: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ServerInfo {
    pub max_frame_size: u32,
    pub max_stream_write: u32,
    pub capabilities: Capabilities,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub subscription: SubscriptionId,
    pub topic: String,
    pub sequence: u64,
    pub data: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StreamInfo {
    pub stream: StreamId,
    pub max_write: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StreamData {
    pub stream: StreamId,
    pub offset: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StreamClosed {
    pub stream: StreamId,
    /// Offset immediately after the final byte, including bytes dropped by transport.
    pub final_offset: u64,
    pub reason: String,
}

pub fn object<'a>(entries: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (Value::from(key), value))
            .collect(),
    )
}

pub(crate) fn params(value: Value) -> Vec<Value> {
    vec![value]
}

pub(crate) fn empty_map_params() -> Vec<Value> {
    params(object([]))
}

pub(crate) fn one_map(params: &[Value]) -> Result<&Map> {
    if params.len() != 1 {
        return Err(protocol("method expects one parameter map"));
    }
    as_map(&params[0], "method params")
}

pub(crate) fn hello_request(name: Option<&str>) -> Vec<Value> {
    let mut map = Vec::new();
    if let Some(name) = name {
        map.push((Value::from("name"), Value::from(name)));
    }
    params(Value::Map(map))
}

pub(crate) fn parse_hello(params: &[Value]) -> Result<Option<String>> {
    let map = one_map(params)?;
    let name = match optional_field(map, "name") {
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| protocol("hello name must be a string"))?
                .to_owned(),
        ),
        None => None,
    };
    Ok(name)
}

pub(crate) fn server_info_value(info: &ServerInfo) -> Value {
    object([
        ("max_frame_size", Value::from(info.max_frame_size)),
        ("max_stream_write", Value::from(info.max_stream_write)),
        ("methods", strings(&info.capabilities.methods)),
        ("event_topics", strings(&info.capabilities.event_topics)),
        ("stream_kinds", strings(&info.capabilities.stream_kinds)),
    ])
}

pub(crate) fn parse_server_info(value: &Value) -> Result<ServerInfo> {
    let map = as_map(value, "hello response")?;
    Ok(ServerInfo {
        max_frame_size: u32_field(map, "max_frame_size")?,
        max_stream_write: u32_field(map, "max_stream_write")?,
        capabilities: Capabilities {
            methods: string_array_field(map, "methods")?,
            event_topics: string_array_field(map, "event_topics")?,
            stream_kinds: string_array_field(map, "stream_kinds")?,
        },
    })
}

pub(crate) fn subscribe_request(topics: &[String]) -> Vec<Value> {
    params(object([("topics", strings(topics))]))
}

pub(crate) fn parse_topics(params: &[Value]) -> Result<Vec<String>> {
    let map = one_map(params)?;
    let topics = string_array_field(map, "topics")?;
    if topics.is_empty() {
        return Err(protocol("subscription topic list cannot be empty"));
    }
    Ok(topics)
}

pub(crate) fn subscription_result(id: SubscriptionId) -> Value {
    object([("subscription", Value::from(id))])
}

pub(crate) fn parse_subscription_result(value: &Value) -> Result<SubscriptionId> {
    u32_field(as_map(value, "subscription response")?, "subscription")
}

pub(crate) fn subscription_request(id: SubscriptionId) -> Vec<Value> {
    params(object([("subscription", Value::from(id))]))
}

pub(crate) fn parse_subscription(params: &[Value]) -> Result<SubscriptionId> {
    u32_field(one_map(params)?, "subscription")
}

pub(crate) fn event_notification(event: &Event) -> Message {
    Message::notification(
        Method::Event,
        params(object([
            ("subscription", Value::from(event.subscription)),
            ("topic", Value::from(event.topic.clone())),
            ("sequence", Value::from(event.sequence)),
            ("data", event.data.clone()),
        ])),
    )
}

pub(crate) fn parse_event(notification: &Notification) -> Result<Event> {
    let map = one_map(&notification.params)?;
    Ok(Event {
        subscription: u32_field(map, "subscription")?,
        topic: string_field(map, "topic")?.to_owned(),
        sequence: u64_field(map, "sequence")?,
        data: required_field(map, "data")?.clone(),
    })
}

pub(crate) fn events_closed_notification(id: SubscriptionId, reason: &str) -> Message {
    let mut map = vec![(Value::from("subscription"), Value::from(id))];
    map.push((Value::from("reason"), Value::from(reason)));
    Message::notification(Method::EventsClosed, params(Value::Map(map)))
}

pub(crate) fn parse_events_closed(notification: &Notification) -> Result<(SubscriptionId, String)> {
    let map = one_map(&notification.params)?;
    Ok((
        u32_field(map, "subscription")?,
        string_field(map, "reason")?.to_owned(),
    ))
}

pub(crate) fn stream_open_request(kind: &str) -> Vec<Value> {
    params(object([("kind", Value::from(kind))]))
}

pub(crate) fn parse_stream_kind(params: &[Value]) -> Result<String> {
    Ok(string_field(one_map(params)?, "kind")?.to_owned())
}

pub(crate) fn stream_info_value(info: &StreamInfo) -> Value {
    object([
        ("stream", Value::from(info.stream)),
        ("max_write", Value::from(info.max_write)),
    ])
}

pub(crate) fn parse_stream_info(value: &Value) -> Result<StreamInfo> {
    let map = as_map(value, "stream open response")?;
    Ok(StreamInfo {
        stream: u32_field(map, "stream")?,
        max_write: u32_field(map, "max_write")?,
    })
}

pub(crate) fn stream_write_request(id: StreamId, data: Vec<u8>) -> Vec<Value> {
    params(object([
        ("stream", Value::from(id)),
        ("data", Value::Binary(data)),
    ]))
}

pub(crate) fn parse_stream_write(params: &[Value]) -> Result<(StreamId, Vec<u8>)> {
    let map = one_map(params)?;
    let data = match required_field(map, "data")? {
        Value::Binary(data) => data.clone(),
        _ => return Err(protocol("stream write data must be binary")),
    };
    Ok((u32_field(map, "stream")?, data))
}

pub(crate) fn stream_write_result(accepted: usize) -> Value {
    object([("accepted", Value::from(accepted))])
}

pub(crate) fn parse_stream_write_result(value: &Value) -> Result<usize> {
    let accepted = u64_field(as_map(value, "stream write response")?, "accepted")?;
    usize::try_from(accepted).map_err(|_| protocol("accepted byte count does not fit usize"))
}

pub(crate) fn stream_request(id: StreamId) -> Vec<Value> {
    params(object([("stream", Value::from(id))]))
}

pub(crate) fn parse_stream(params: &[Value]) -> Result<StreamId> {
    u32_field(one_map(params)?, "stream")
}

pub(crate) fn stream_data_notification(data: &StreamData) -> Message {
    Message::notification(
        Method::StreamData,
        params(object([
            ("stream", Value::from(data.stream)),
            ("offset", Value::from(data.offset)),
            ("data", Value::Binary(data.data.clone())),
        ])),
    )
}

pub(crate) fn parse_stream_data(notification: &Notification) -> Result<StreamData> {
    let map = one_map(&notification.params)?;
    let data = match required_field(map, "data")? {
        Value::Binary(data) => data.clone(),
        _ => return Err(protocol("stream data must be binary")),
    };
    Ok(StreamData {
        stream: u32_field(map, "stream")?,
        offset: u64_field(map, "offset")?,
        data,
    })
}

pub(crate) fn stream_closed_notification(closed: &StreamClosed) -> Message {
    Message::notification(
        Method::StreamClosed,
        params(object([
            ("stream", Value::from(closed.stream)),
            ("final_offset", Value::from(closed.final_offset)),
            ("reason", Value::from(closed.reason.clone())),
        ])),
    )
}

pub(crate) fn parse_stream_closed(notification: &Notification) -> Result<StreamClosed> {
    let map = one_map(&notification.params)?;
    Ok(StreamClosed {
        stream: u32_field(map, "stream")?,
        final_offset: u64_field(map, "final_offset")?,
        reason: string_field(map, "reason")?.to_owned(),
    })
}

fn strings(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::from).collect())
}

fn id(value: &Value) -> Result<RequestId> {
    let id = value
        .as_u64()
        .ok_or_else(|| protocol("request ID must be an unsigned integer"))?;
    u32::try_from(id).map_err(|_| protocol("request ID exceeds u32"))
}

fn protocol(message: impl Into<String>) -> Error {
    Error::Protocol(message.into())
}

fn as_map<'a>(value: &'a Value, context: &str) -> Result<&'a Map> {
    match value {
        Value::Map(map) => Ok(map),
        _ => Err(protocol(format!("{context} must be a map"))),
    }
}

fn required_field<'a>(map: &'a Map, key: &str) -> Result<&'a Value> {
    optional_field(map, key).ok_or_else(|| protocol(format!("missing field `{key}`")))
}

fn optional_field<'a>(map: &'a Map, key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(name, _)| name.as_str() == Some(key))
        .map(|(_, value)| value)
}

fn string_field<'a>(map: &'a Map, key: &str) -> Result<&'a str> {
    required_field(map, key)?
        .as_str()
        .ok_or_else(|| protocol(format!("field `{key}` must be a string")))
}

fn u32_field(map: &Map, key: &str) -> Result<u32> {
    let value = required_field(map, key)?
        .as_u64()
        .ok_or_else(|| protocol(format!("field `{key}` must be an unsigned integer")))?;
    u32::try_from(value).map_err(|_| protocol(format!("field `{key}` exceeds u32")))
}

fn u64_field(map: &Map, key: &str) -> Result<u64> {
    required_field(map, key)?
        .as_u64()
        .ok_or_else(|| protocol(format!("field `{key}` must be an unsigned integer")))
}

fn string_array_field(map: &Map, key: &str) -> Result<Vec<String>> {
    let Value::Array(values) = required_field(map, key)? else {
        return Err(protocol(format!("field `{key}` must be an array")));
    };
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| protocol(format!("field `{key}` must contain only strings")))
        })
        .collect()
}

pub(crate) fn write_message<W: Write>(
    writer: &mut W,
    message: &Message,
    max_frame_size: u32,
) -> Result<()> {
    let mut payload = Vec::new();
    rmpv::encode::write_value(&mut payload, &message.to_value())
        .map_err(|error| Error::Codec(error.to_string()))?;
    if payload.is_empty() || payload.len() > max_frame_size as usize {
        return Err(Error::Protocol(
            "outbound frame exceeds the configured limit".into(),
        ));
    }
    writer.write_all(&(payload.len() as u32).to_be_bytes())?;
    writer.write_all(&payload)?;
    Ok(())
}

pub(crate) fn read_message<R: Read>(reader: &mut R, max_frame_size: u32) -> Result<Message> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > max_frame_size as usize {
        return Err(Error::Protocol(format!("invalid frame length {length}")));
    }
    let mut payload = vec![0; length];
    reader.read_exact(&mut payload)?;

    let mut cursor = std::io::Cursor::new(payload.as_slice());
    let value =
        rmpv::decode::read_value(&mut cursor).map_err(|error| Error::Codec(error.to_string()))?;
    if cursor.position() != payload.len() as u64 {
        return Err(Error::Protocol("frame contains trailing data".into()));
    }
    Message::from_value(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_rpc_frames_have_the_expected_wire_format() {
        let request = frame(&Message::request(1, "x", Vec::new()));
        assert_eq!(
            request,
            [&[0, 0, 0, 6][..], &[0x94, 0, 1, 0xa1, b'x', 0x90][..],].concat()
        );

        let response = frame(&Message::response(1, Ok(Value::from(5))));
        assert_eq!(
            response,
            [&[0, 0, 0, 5][..], &[0x94, 1, 1, 0xc0, 5][..],].concat()
        );

        let notification = frame(&Message::notification("e", Vec::new()));
        assert_eq!(
            notification,
            [&[0, 0, 0, 5][..], &[0x93, 2, 0xa1, b'e', 0x90][..],].concat()
        );
    }

    #[test]
    fn reads_fragmented_and_consecutive_frames() {
        let first = Message::notification("event", vec![Value::from(1)]);
        let second = Message::response(9, Ok(Value::Binary(vec![0, 1, 0, 255])));
        let mut bytes = frame(&first);
        bytes.extend(frame(&second));

        let mut reader = OneByte {
            bytes: &bytes,
            position: 0,
        };
        assert_eq!(read_message(&mut reader, 1024).unwrap(), first);
        assert_eq!(read_message(&mut reader, 1024).unwrap(), second);
    }

    #[test]
    fn rejects_invalid_frames() {
        assert!(read_message(&mut &[0; 4][..], 1024).is_err()); // Zero length.
        assert!(read_message(&mut &[0, 0, 0, 5][..], 4).is_err()); // Over limit.
        assert!(read_message(&mut &[0, 0, 0, 1][..], 1024).is_err()); // Truncated.
        assert!(read_message(&mut &[0, 0, 0, 1, 0xc1][..], 1024).is_err()); // Malformed.
        assert!(
            read_message(&mut &[0, 0, 0, 2, 0x90, 0x90][..], 1024).is_err() // Two values and trailing data in one frame.
        );
    }

    #[test]
    fn rejects_invalid_rpc_envelopes() {
        assert!(
            Message::from_value(Value::Array(vec![
                Value::from(0),
                Value::from(u64::from(u32::MAX) + 1),
                Value::from("x"),
                Value::Array(Vec::new()),
            ]))
            .is_err()
        );
        assert!(
            Message::from_value(Value::Array(vec![
                Value::from(0),
                Value::from(1),
                Value::from("x"),
                Value::Nil,
            ]))
            .is_err()
        );
        assert!(
            Message::from_value(Value::Array(vec![
                Value::from(1),
                Value::from(1),
                object([
                    ("code", Value::from("failure")),
                    ("message", Value::from("failed")),
                ]),
                Value::from("result must be nil"),
            ]))
            .is_err()
        );
        assert!(
            Message::from_value(Value::Array(vec![
                Value::from(1),
                Value::from(1),
                object([
                    ("code", Value::from("unsupported_error")),
                    ("message", Value::from("failed")),
                ]),
                Value::Nil,
            ]))
            .is_err()
        );
    }

    fn frame(message: &Message) -> Vec<u8> {
        let mut bytes = Vec::new();
        write_message(&mut bytes, message, 1024).unwrap();
        bytes
    }

    struct OneByte<'a> {
        bytes: &'a [u8],
        position: usize,
    }

    impl Read for OneByte<'_> {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            if self.position == self.bytes.len() || output.is_empty() {
                return Ok(0);
            }
            output[0] = self.bytes[self.position];
            self.position += 1;
            Ok(1)
        }
    }
}
