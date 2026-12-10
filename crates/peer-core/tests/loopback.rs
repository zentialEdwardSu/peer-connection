//! Test-only plaintext loopback for the V5 codec and core.

#![forbid(unsafe_code)]

use std::{
    error::Error,
    io::{Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    thread,
    time::Duration,
};

use peer_core::{Action, Core, Event};
use peer_proto::{Decoder, Frame, MessageType};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

#[test]
fn ping_pong_over_loopback_tcp_with_clean_eof() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect_timeout(&listener.local_addr()?, IO_TIMEOUT)?;
    let (server, _) = listener.accept()?;
    drop(listener);

    for stream in [&client, &server] {
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
    }

    thread::scope(|scope| {
        let server = scope.spawn(move || serve(server));
        let client_result = round_trip(client);
        server.join().expect("join loopback server")?;
        client_result
    })
}

fn serve(mut stream: TcpStream) -> TestResult {
    let mut decoder = Decoder::new();
    let mut core = Core::default();
    let mut buffer = [0; 8];

    loop {
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            decoder.finish()?;
            stream.shutdown(Shutdown::Write)?;
            return Ok(());
        }
        let mut input = &buffer[..count];
        while let Some(frame) = decoder.decode(&mut input)? {
            for action in core.handle(Event::FrameReceived(frame), Duration::ZERO)? {
                let Action::SendFrame(reply) = action else {
                    panic!("unexpected application event during ping: {action:?}");
                };
                stream.write_all(&reply.encode())?;
            }
        }
    }
}

fn round_trip(mut stream: TcpStream) -> TestResult {
    let request_id = 0x0102_0304_0506_0708;
    let payload = [0xCA, 0xFE, 0x42];
    let request_bytes = Frame::new(MessageType::Ping, request_id, payload.to_vec())?.encode();
    stream.write_all(&request_bytes)?;
    stream.shutdown(Shutdown::Write)?;

    let mut reply = vec![0; request_bytes.len()];
    stream.read_exact(&mut reply)?;
    let mut decoder = Decoder::new();
    let mut input = reply.as_slice();
    let pong = Frame::new(MessageType::Pong, request_id, payload.to_vec())?;
    assert_eq!(decoder.decode(&mut input)?, Some(pong));
    assert_eq!(input, []);
    assert_eq!(stream.read(&mut [0])?, 0, "server must send EOF");
    decoder.finish()?;
    Ok(())
}
