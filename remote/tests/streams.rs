mod support;

use ironic_remote::{ClientStream, ErrorCode, StreamClosed, StreamData, StreamEvent, Value};
use support::{DELAYED_WRITE, STREAM_KIND, TIMEOUT, expect_rpc, recv, start_server};

fn next_data(stream: &ClientStream) -> StreamData {
    match stream.recv_timeout(TIMEOUT).unwrap() {
        StreamEvent::Data(data) => data,
        other => panic!("expected stream data, got {other:?}"),
    }
}

fn next_closed(stream: &ClientStream) -> StreamClosed {
    match stream.recv_timeout(TIMEOUT).unwrap() {
        StreamEvent::Closed(closed) => closed,
        other => panic!("expected stream close, got {other:?}"),
    }
}

#[test]
fn binary_stream_io_offsets_exclusion_and_ownership_release() {
    let server = start_server();
    let owner = server.connect();
    let contender = server.connect();
    let stream = owner.open_stream(STREAM_KIND).unwrap();
    assert_eq!(stream.max_write(), 1024);
    let server_stream = recv(&server.opened_streams);
    assert_eq!(server_stream.id(), stream.id());

    assert!(matches!(
        stream.write(vec![0; 1025]),
        Err(ironic_remote::Error::InvalidInput(_))
    ));
    let written = vec![0, 1, 0, 2, 255];
    assert_eq!(stream.write(written.clone()).unwrap(), written.len());
    assert_eq!(recv(&server.writes), written);

    let error = contender
        .open_stream(STREAM_KIND)
        .err()
        .expect("exclusive stream should be busy");
    expect_rpc(error, ErrorCode::ResourceBusy);

    let first_chunk = vec![0, 127, 0];
    let second_chunk = vec![255, 0];
    server_stream.send(first_chunk.clone()).unwrap();
    let first_data = next_data(&stream);
    assert_eq!(first_data.stream, stream.id());
    assert_eq!(first_data.offset, 0);
    assert_eq!(first_data.data, first_chunk);

    server_stream.send(second_chunk.clone()).unwrap();
    let second_data = next_data(&stream);
    assert_eq!(second_data.offset, 3);
    assert_eq!(second_data.data, second_chunk);

    server_stream.close("finished");
    let closed = next_closed(&stream);
    assert_eq!(closed.stream, stream.id());
    assert_eq!(closed.final_offset, 5);
    assert_eq!(closed.reason, "finished");

    let reopened = contender.open_stream(STREAM_KIND).unwrap();
    let reopened_server = recv(&server.opened_streams);
    assert_ne!(reopened_server.client(), server_stream.client());
    reopened.close().unwrap();

    let reopened_again = owner.open_stream(STREAM_KIND).unwrap();
    recv(&server.opened_streams);
    reopened_again.close().unwrap();
    owner.close().unwrap();
    contender.close().unwrap();
}

#[test]
fn delayed_stream_write_does_not_block_other_calls() {
    let server = start_server();
    let client = server.connect();
    let stream = client.open_stream(STREAM_KIND).unwrap();
    recv(&server.opened_streams);

    let writer = std::thread::spawn(move || {
        let result = stream.write(DELAYED_WRITE.to_vec());
        (stream, result)
    });
    let delayed = recv(&server.delayed_writes);
    assert_eq!(delayed.data, DELAYED_WRITE);

    assert_eq!(
        client
            .call("echo", vec![Value::from("responsive")])
            .unwrap(),
        Value::from("responsive")
    );

    delayed.responder.success();
    let (stream, result) = writer.join().unwrap();
    assert_eq!(result.unwrap(), DELAYED_WRITE.len());
    stream.close().unwrap();
    client.close().unwrap();
}
