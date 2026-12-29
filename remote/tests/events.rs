mod support;

use ironic_remote::{Event, Subscription, SubscriptionEvent, Value, object};
use support::{EVENT_TOPIC, TIMEOUT, start_server};

fn next_event(subscription: &Subscription) -> Event {
    match subscription.recv_timeout(TIMEOUT).unwrap() {
        SubscriptionEvent::Event(event) => event,
        other => panic!("expected event, got {other:?}"),
    }
}

fn assert_published(subscription: &Subscription, sequence: u64, data: Value) {
    let event = next_event(subscription);
    assert_eq!(event.subscription, subscription.id());
    assert_eq!(event.topic, EVENT_TOPIC);
    assert_eq!(event.sequence, sequence);
    assert_eq!(event.data, data);
}

#[test]
fn unsubscribing_one_client_leaves_the_other_subscription_active() {
    let server = start_server();
    let first = server.connect();
    let second = server.connect();
    let topics = [EVENT_TOPIC.to_owned()];

    let first_subscription = first.subscribe(&topics).unwrap();
    let first_snapshot = next_event(&first_subscription);
    assert_eq!(first_snapshot.sequence, 0);
    assert_eq!(first_snapshot.subscription, first_subscription.id());
    assert_eq!(first_snapshot.topic, EVENT_TOPIC);

    let second_subscription = second.subscribe(&topics).unwrap();
    let second_snapshot = next_event(&second_subscription);
    assert_eq!(second_snapshot.sequence, 0);
    assert_eq!(second_snapshot.subscription, second_subscription.id());
    assert_eq!(second_snapshot.topic, EVENT_TOPIC);
    assert_ne!(first_snapshot.data, second_snapshot.data);

    let publisher = server.server.handle();
    let initial = object([("value", Value::from(1))]);
    publisher.publish(EVENT_TOPIC, initial.clone()).unwrap();
    assert_published(&first_subscription, 1, initial.clone());
    assert_published(&second_subscription, 1, initial);

    first_subscription.unsubscribe().unwrap();
    let after_unsubscribe = object([("value", Value::from(2))]);
    publisher
        .publish(EVENT_TOPIC, after_unsubscribe.clone())
        .unwrap();
    assert_published(&second_subscription, 2, after_unsubscribe);

    first.close().unwrap();
    second.close().unwrap();
}

#[test]
fn server_close_notification_reaches_the_subscriber_without_closing_the_connection() {
    let server = start_server();
    let client = server.connect();
    let subscription = client.subscribe(&[EVENT_TOPIC.to_owned()]).unwrap();
    let snapshot = next_event(&subscription);
    let client_id = snapshot.data.as_u64().unwrap();

    server
        .server
        .handle()
        .close_subscription(client_id, subscription.id(), "finished");

    match subscription.recv_timeout(TIMEOUT).unwrap() {
        SubscriptionEvent::Closed {
            subscription: id,
            reason,
        } => {
            assert_eq!(id, subscription.id());
            assert_eq!(reason, "finished");
        }
        other => panic!("expected close notification, got {other:?}"),
    }
    client.ping().unwrap();
    client.close().unwrap();
}
