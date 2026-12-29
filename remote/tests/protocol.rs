mod support;

use ironic_remote::{Error, ErrorCode, Value, object};
use std::time::Duration;
use support::{recv, start_server, structured_error};

#[test]
fn hello_ping_echo_structured_error_and_close() {
    let server = start_server();
    let client = server.connect();

    let info = client.server_info();
    assert_eq!(info.capabilities.event_topics, [support::EVENT_TOPIC]);
    assert_eq!(info.capabilities.stream_kinds, [support::STREAM_KIND]);
    assert_eq!(info.capabilities.methods, ["echo", "defer", "fail"]);
    client.ping().expect("ping should succeed");

    let echoed = object([
        ("message", Value::from("hello")),
        ("binary", Value::Binary(vec![0, 1, 0, 255])),
    ]);
    assert_eq!(client.call("echo", vec![echoed.clone()]).unwrap(), echoed);

    let error = client.call("fail", Vec::new()).unwrap_err();
    match error {
        Error::Rpc(error) => assert_eq!(error, structured_error()),
        other => panic!("expected structured RPC error, got {other}"),
    }
    match client.call("missing", Vec::new()).unwrap_err() {
        Error::Rpc(error) => assert_eq!(error.code, ErrorCode::MethodNotFound),
        other => panic!("expected unknown-method RPC error, got {other}"),
    }

    client.close().expect("session close should succeed");
    assert!(client.is_closed());
    assert!(matches!(client.ping(), Err(Error::Disconnected)));
}

#[test]
fn deferred_response_is_out_of_order_without_blocking_other_calls() {
    let server = start_server();
    let client = server.connect();

    let deferred = client
        .call_async("defer", vec![Value::from("slow")])
        .unwrap();
    let call = recv(&server.deferred_calls);
    assert_eq!(call.params, [Value::from("slow")]);

    assert_eq!(
        client.call("echo", vec![Value::from("fast")]).unwrap(),
        Value::from("fast")
    );

    call.responder.success(Value::from("slow result"));
    assert_eq!(
        deferred.wait_timeout(support::TIMEOUT).unwrap(),
        Value::from("slow result")
    );
    client.close().unwrap();
}

#[test]
fn late_response_to_a_timed_out_call_does_not_affect_the_next_call() {
    let server = start_server();
    let client = server.connect();
    let pending = client.call_async("defer", Vec::new()).unwrap();
    let call = recv(&server.deferred_calls);

    assert!(matches!(
        pending.wait_timeout(Duration::from_millis(10)),
        Err(Error::Timeout)
    ));
    call.responder.success(Value::from("late"));

    assert_eq!(
        client.call("echo", vec![Value::from("current")]).unwrap(),
        Value::from("current")
    );
    client.close().unwrap();
}

#[test]
fn dropping_a_handler_responder_fails_the_pending_call() {
    let server = start_server();
    let client = server.connect();
    let pending = client.call_async("defer", Vec::new()).unwrap();
    let call = recv(&server.deferred_calls);

    drop(call);

    let error = pending.wait_timeout(support::TIMEOUT).unwrap_err();
    match error {
        Error::Rpc(error) => assert_eq!(error.code, ErrorCode::InternalError),
        other => panic!("expected dropped-responder RPC error, got {other}"),
    }
    client.close().unwrap();
}
