mod support;

use ironic_remote::{Error, SubscriptionEvent, Value};
use support::{EVENT_TOPIC, TIMEOUT, recv, start_server};

#[test]
fn matching_request_ids_on_different_clients_do_not_cross_responses() {
    let server = start_server();
    let first = server.connect();
    let second = server.connect();

    // Each client's first post-hello request naturally uses request ID 1.
    let first_pending = first
        .call_async("defer", vec![Value::from("first request")])
        .unwrap();
    let first_call = recv(&server.deferred_calls);
    let second_pending = second
        .call_async("defer", vec![Value::from("second request")])
        .unwrap();
    let second_call = recv(&server.deferred_calls);
    assert_ne!(first_call.client, second_call.client);

    second_call
        .responder
        .success(Value::from("second response"));
    assert_eq!(
        second_pending.wait_timeout(TIMEOUT).unwrap(),
        Value::from("second response")
    );
    first_call.responder.success(Value::from("first response"));
    assert_eq!(
        first_pending.wait_timeout(TIMEOUT).unwrap(),
        Value::from("first response")
    );

    first.close().unwrap();
    second.close().unwrap();
}

#[test]
fn server_shutdown_resolves_all_clients_and_pending_calls() {
    let server = start_server();
    let first = server.connect();
    let second = server.connect();
    let subscription = first.subscribe(&[EVENT_TOPIC.to_owned()]).unwrap();
    match subscription.recv_timeout(TIMEOUT).unwrap() {
        SubscriptionEvent::Event(_) => {}
        other => panic!("expected initial snapshot, got {other:?}"),
    }

    let first_pending = first.call_async("defer", Vec::new()).unwrap();
    let first_call = recv(&server.deferred_calls);
    let second_pending = second.call_async("defer", Vec::new()).unwrap();
    let second_call = recv(&server.deferred_calls);

    server.server.shutdown();

    assert!(matches!(
        first_pending.wait_timeout(TIMEOUT),
        Err(Error::Disconnected)
    ));
    assert!(matches!(
        second_pending.wait_timeout(TIMEOUT),
        Err(Error::Disconnected)
    ));
    assert!(matches!(
        subscription.recv_timeout(TIMEOUT),
        Err(Error::Disconnected)
    ));
    assert!(first.is_closed());
    assert!(second.is_closed());
    assert!(matches!(first.ping(), Err(Error::Disconnected)));
    assert!(matches!(second.ping(), Err(Error::Disconnected)));

    drop(first_call);
    drop(second_call);
    first.close().unwrap();
    second.close().unwrap();
}
