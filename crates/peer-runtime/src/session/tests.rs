use super::frames::write_frames;
use peer_proto::Decoder;
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::AsyncReadExt;

use peer_proto::MessageType;
use tokio::{
    io::{DuplexStream, duplex},
    time::timeout,
};

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

fn tcp_reader(pipe: &PipeReader) -> &TcpReader {
    match &pipe.0 {
        Reader::Tcp(reader) => reader,
        #[cfg(feature = "quic")]
        Reader::Quic(..) => panic!("expected loopback TCP pipe"),
    }
}

fn buffered_state(pipe: &Pipe) -> (usize, bool) {
    let state = tcp_reader(&pipe.reader).buffer.inner.lock().unwrap();
    (state.bytes.len(), matches!(state.end, ReceiveEnd::Fin))
}

fn loopback() -> (ConnectedPeer, ConnectedPeer) {
    let (first, second) = duplex(4096);
    let (_, first_revoked) = watch::channel(false);
    let (_, second_revoked) = watch::channel(false);
    (
        spawn([1; 32], Role::Client, first, first_revoked),
        spawn([2; 32], Role::Server, second, second_revoked),
    )
}

#[tokio::test]
async fn promotion_ignores_dial_caches_but_excludes_other_consumers() {
    let (peer, _remote) = loopback();
    let incoming = peer.clone().into_dial_cache();
    let result = peer.into_dial_cache();
    let delivered = result.clone().publish().unwrap();
    let other = incoming.clone().publish().unwrap();
    assert!(!delivered.claim_for_promotion());
    drop(other);
    let clone = delivered.clone();
    assert!(!delivered.claim_for_promotion());
    drop(clone);
    assert!(delivered.claim_for_promotion());
    assert!(!delivered.claim_for_promotion());
    assert!(incoming.publish().is_err());
    assert!(result.publish().is_err());
}

async fn read_frame(remote: &mut DuplexStream) -> Frame {
    let length = remote.read_u32().await.unwrap();
    let mut encoded = length.to_be_bytes().to_vec();
    encoded.resize(4 + usize::try_from(length).unwrap(), 0);
    remote.read_exact(&mut encoded[4..]).await.unwrap();
    Decoder::new()
        .decode(&mut encoded.as_slice())
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn half_close_drains_every_pong_through_a_short_writer() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(23);
        let (_, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Server, stream, revoked);
        for id in 1..=8 {
            remote
                .write_all(&Frame::new(MessageType::Ping, id, vec![7]).unwrap().encode())
                .await
                .unwrap();
        }
        remote.shutdown().await.unwrap();
        for id in 1..=8 {
            let pong = read_frame(&mut remote).await;
            assert_eq!(
                (pong.message_type(), pong.request_id()),
                (MessageType::Pong, id)
            );
        }
        assert!(local.next_event().await.is_none());
        assert!(matches!(
            local.close_reason(),
            Some(CloseReason::EndOfStream)
        ));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn full_events_preserve_calls_and_offers() {
    timeout(TEST_TIMEOUT, async {
        for kind in [MessageType::Call, MessageType::PipeOpen] {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            let notify = Frame::new(MessageType::Notify, 0, vec![1])
                .unwrap()
                .encode();
            remote
                .write_all(&notify.repeat(APPLICATION_QUEUE))
                .await
                .unwrap();
            remote
                .write_all(&Frame::new(kind, 1, b"x".to_vec()).unwrap().encode())
                .await
                .unwrap();
            while local.events.receiver.lock().await.len() < APPLICATION_QUEUE {
                tokio::task::yield_now().await;
            }
            tokio::task::yield_now().await;
            for _ in 0..APPLICATION_QUEUE {
                assert!(matches!(
                    local.next_event().await,
                    Some(Event::Notification(_))
                ));
            }
            assert!(matches!(
                (kind, local.next_event().await),
                (MessageType::Call, Some(Event::Call(_)))
                    | (MessageType::PipeOpen, Some(Event::Pipe(_)))
            ));
        }
    })
    .await
    .unwrap();
}

async fn accept_tcp_pipe(remote: &mut DuplexStream, local: &ConnectedPeer) -> Pipe {
    let open = Frame::new(MessageType::PipeOpen, 1, b"test".to_vec()).unwrap();
    remote.write_all(&open.encode()).await.unwrap();
    let Some(Event::Pipe(offer)) = local.next_event().await else {
        panic!("expected TCP offer");
    };
    let pipe = offer.accept().await.unwrap();
    assert_eq!(
        read_frame(remote).await.message_type(),
        MessageType::PipeAccept
    );
    pipe
}

#[tokio::test]
async fn tcp_credit_returns_at_32_kib_or_on_drain() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(4096);
        let (_, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Server, stream, revoked);
        let mut pipe = accept_tcp_pipe(&mut remote, &local).await;
        let data = Frame::new(MessageType::PipeData, 1, vec![7; 32 * 1024 + 3]).unwrap();
        remote.write_all(&data.encode()).await.unwrap();

        let mut output = vec![0; 32 * 1024 - 1];
        assert_eq!(pipe.read_into(&mut output).await.unwrap(), output.len());
        let ping = Frame::new(MessageType::Ping, 2, Vec::new()).unwrap();
        remote.write_all(&ping.encode()).await.unwrap();
        assert_eq!(
            read_frame(&mut remote).await.message_type(),
            MessageType::Pong
        );

        assert_eq!(pipe.read_into(&mut output[..1]).await.unwrap(), 1);
        assert_eq!(read_frame(&mut remote).await.pipe_credit(), Some(32 * 1024));
        assert_eq!(pipe.read_into(&mut output).await.unwrap(), 3);
        assert_eq!(read_frame(&mut remote).await.pipe_credit(), Some(3));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn drained_tcp_credit_retries_after_the_control_queue_fills() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(4096);
        let (_, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Server, stream, revoked);
        let mut pipe = accept_tcp_pipe(&mut remote, &local).await;

        let mut queued = 0;
        loop {
            match local.notify(vec![0; 8192]).await {
                Ok(()) => queued += 1,
                Err(Error::Session(SessionError::QuotaExceeded)) => break,
                Err(error) => panic!("unexpected notification error: {error}"),
            }
        }
        assert!(queued >= peer_core::MAX_QUEUED_CONTROLS);
        let data = Frame::new(MessageType::PipeData, 1, vec![7]).unwrap();
        remote.write_all(&data.encode()).await.unwrap();
        assert_eq!(pipe.read_chunk().await.unwrap().unwrap(), [7]);
        for _ in 0..queued {
            assert_eq!(
                read_frame(&mut remote).await.message_type(),
                MessageType::Notify
            );
        }
        assert_eq!(read_frame(&mut remote).await.pipe_credit(), Some(1));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn partial_tcp_credit_preserves_bytes_through_tiny_grants_and_fin() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(4096);
        let (_, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Server, stream, revoked);
        let mut pipe = accept_tcp_pipe(&mut remote, &local).await;
        let payload = (0..251_u8)
            .cycle()
            .take(512 * 1024 + 19)
            .collect::<Vec<_>>();
        let ((), ()) = tokio::join!(
            async {
                pipe.write_all(&payload).await.unwrap();
                pipe.finish().await.unwrap();
            },
            async {
                let mut offset = 0;
                while offset < 512 * 1024 {
                    let frame = read_frame(&mut remote).await;
                    assert_eq!(frame.message_type(), MessageType::PipeData);
                    let end = offset + frame.payload().len();
                    assert_eq!(frame.payload(), &payload[offset..end]);
                    offset = end;
                }
                assert_eq!(offset, 512 * 1024);
                for count in [1_u32, 2, 1, 3, 12] {
                    let credit =
                        Frame::new(MessageType::PipeCredit, 1, count.to_be_bytes().to_vec())
                            .unwrap();
                    remote.write_all(&credit.encode()).await.unwrap();
                    let frame = read_frame(&mut remote).await;
                    assert_eq!(frame.message_type(), MessageType::PipeData);
                    let end = offset + count as usize;
                    assert_eq!(frame.payload(), &payload[offset..end]);
                    offset = end;
                }
                assert_eq!(offset, payload.len());
                assert_eq!(
                    read_frame(&mut remote).await.message_type(),
                    MessageType::PipeFin
                );
            },
        );
    })
    .await
    .unwrap();
}

#[derive(Default)]
struct FlushRecorder {
    pending: Vec<u8>,
    flushed: Vec<Vec<u8>>,
}

impl AsyncWrite for FlushRecorder {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.pending.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let bytes = std::mem::take(&mut self.pending);
        self.flushed.push(bytes);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn tcp_writer_flushes_at_batch_limit_and_after_each_non_data_frame() {
    let data = Frame::new(MessageType::PipeData, 1, vec![5; MAX_PAYLOAD_LEN]).unwrap();
    let small = Frame::new(MessageType::PipeData, 1, vec![6]).unwrap();
    let credit = Frame::new(MessageType::PipeCredit, 1, 1_u32.to_be_bytes().to_vec()).unwrap();
    let fin = Frame::new(MessageType::PipeFin, 1, Vec::new()).unwrap();
    let ping = Frame::new(MessageType::Ping, 2, Vec::new()).unwrap();
    let other_data = Frame::new(MessageType::PipeData, 3, vec![7]).unwrap();
    let groups = [
        vec![&small, &data],
        vec![&data, &data],
        vec![&small, &credit],
        vec![&small, &fin],
        vec![&ping],
        vec![&other_data],
    ];
    let (outgoing, queued) = mpsc::channel(16);
    for frame in groups.iter().flatten() {
        outgoing.try_send((*frame).clone()).unwrap();
    }
    drop(outgoing);
    let mut stream = FlushRecorder::default();
    write_frames(&mut stream, queued).await.unwrap();
    let expected = groups.map(|frames| {
        frames
            .into_iter()
            .flat_map(Frame::encode)
            .collect::<Vec<_>>()
    });
    assert_eq!(stream.flushed, expected);
    assert_eq!(stream.flushed[1].len(), 128 * 1024);
    assert_eq!(stream.pending, []);
}

#[tokio::test]
async fn canceled_tcp_open_resets_a_silent_peer_and_reclaims_the_slot() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(4096);
        let (_, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Client, stream, revoked);
        for _ in 0..MAX_PIPES * 2 {
            let mut opening = Box::pin(local.open_pipe("abandoned"));
            let open = tokio::select! {
                _ = &mut opening => panic!("silent peer cannot resolve PipeOpen"),
                frame = read_frame(&mut remote) => frame,
            };
            assert_eq!(open.message_type(), MessageType::PipeOpen);
            drop(opening);

            // Only the cancellation wakes the actor. The peer hasn't sent a frame.
            let reset = read_frame(&mut remote).await;
            assert_eq!(reset.message_type(), MessageType::PipeReset);
            assert_eq!(reset.request_id(), open.request_id());
            assert_eq!(reset.status().unwrap().0, ABANDONED);

            // An acceptance already in flight can arrive after the matching reset.
            let late = Frame::new(MessageType::PipeAccept, open.request_id(), vec![]).unwrap();
            remote.write_all(&late.encode()).await.unwrap();
        }
        let mut opening = Box::pin(local.open_pipe("live"));
        let open = tokio::select! {
            _ = &mut opening => panic!("unexpected completion before PipeAccept"),
            frame = read_frame(&mut remote) => frame,
        };
        assert_eq!(open.message_type(), MessageType::PipeOpen);
        let accept = Frame::new(MessageType::PipeAccept, open.request_id(), vec![]).unwrap();
        remote.write_all(&accept.encode()).await.unwrap();
        assert_eq!(opening.await.unwrap().carrier(), Carrier::Tcp);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn canceled_tcp_open_retries_reset_after_the_control_queue_drains() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(4096);
        let (_, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Client, stream, revoked);
        let mut opening = Box::pin(local.open_pipe("blocked"));
        let open = tokio::select! {
            _ = &mut opening => panic!("silent peer cannot resolve PipeOpen"),
            frame = read_frame(&mut remote) => frame,
        };
        assert_eq!(open.message_type(), MessageType::PipeOpen);

        // Stop reading until the writer, outbound channel and Core control queue fill.
        let mut queued = 0;
        loop {
            match local.notify(vec![42; 8192]).await {
                Ok(()) => queued += 1,
                Err(Error::Session(SessionError::QuotaExceeded)) => break,
                Err(error) => panic!("unexpected notification error: {error}"),
            }
        }
        assert!(queued >= peer_core::MAX_QUEUED_CONTROLS);
        drop(opening);

        // The late acceptance must not lose the reset while the control queue is full.
        let mut frames = Frame::new(MessageType::PipeAccept, open.request_id(), vec![])
            .unwrap()
            .encode();
        Frame::new(MessageType::Notify, 0, vec![1])
            .unwrap()
            .encode_into(&mut frames);
        remote.write_all(&frames).await.unwrap();
        assert!(
            matches!(local.next_event().await, Some(Event::Notification(bytes)) if bytes == [1])
        );

        for _ in 0..queued {
            assert_eq!(
                read_frame(&mut remote).await.message_type(),
                MessageType::Notify
            );
        }
        let reset = read_frame(&mut remote).await;
        assert_eq!(reset.message_type(), MessageType::PipeReset);
        assert_eq!(reset.request_id(), open.request_id());
        assert_eq!(reset.status().unwrap().0, ABANDONED);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn close_reasons_survive_all_peer_clones() {
    timeout(TEST_TIMEOUT, async {
        for truncated in [false, true] {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            if truncated {
                remote.write_all(&[0, 0]).await.unwrap();
            }
            remote.shutdown().await.unwrap();
            local.wait_closed().await;
            match local.clone().close_reason().unwrap() {
                CloseReason::Failed(error) if truncated => {
                    assert!(matches!(**error, Error::Frame(_)));
                }
                CloseReason::EndOfStream if !truncated => (),
                other => panic!("unexpected close reason: {other:?}"),
            }
        }
        let (local, _remote) = loopback();
        local.close();
        local.wait_closed().await;
        assert!(matches!(local.close_reason(), Some(CloseReason::Local)));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn sends_pong_and_drains_a_final_frame_on_eof() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(4096);
        let (_, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Server, stream, revoked);
        let ping = Frame::new(MessageType::Ping, 42, vec![2, 3])
            .unwrap()
            .encode();
        remote.write_all(&ping).await.unwrap();
        let expected = Frame::new(MessageType::Pong, 42, vec![2, 3])
            .unwrap()
            .encode();
        let mut output = vec![0; expected.len()];
        remote.read_exact(&mut output).await.unwrap();
        assert_eq!(output, expected);

        let last = Frame::new(MessageType::Notify, 0, vec![4])
            .unwrap()
            .encode();
        remote.write_all(&last).await.unwrap();
        remote.shutdown().await.unwrap();
        let Some(Event::Notification(event)) = local.next_event().await else {
            panic!("the session dropped its final message");
        };
        assert_eq!(event, vec![4]);
        assert!(local.next_event().await.is_none());
        local.wait_closed().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reclaims_pipe_slots_after_fin_has_arrived_before_read() {
    timeout(TEST_TIMEOUT, async {
        let (client, server) = loopback();
        for _ in 0..(peer_core::MAX_PIPES * 2) {
            let (client, server) = tokio::join!(client.open_pipe("sequential"), async {
                let Some(Event::Pipe(offer)) = server.next_event().await else {
                    panic!("expected a pipe offer");
                };
                offer.accept().await
            });
            let mut client = client.unwrap();
            let mut server = server.unwrap();
            client.write_all(b"request").await.unwrap();
            client.finish().await.unwrap();
            server.write_all(b"response").await.unwrap();
            server.finish().await.unwrap();
            while !buffered_state(&client).1 || !buffered_state(&server).1 {
                tokio::task::yield_now().await;
            }
            assert_eq!(client.read_chunk().await.unwrap().unwrap(), b"response");
            assert!(client.read_chunk().await.unwrap().is_none());
            assert_eq!(server.read_chunk().await.unwrap().unwrap(), b"request");
            assert!(server.read_chunk().await.unwrap().is_none());
        }
    })
    .await
    .unwrap();
}

async fn open_pair(client: &ConnectedPeer, server: &ConnectedPeer) -> (Pipe, Pipe) {
    let (open, accepted) = tokio::join!(client.open_pipe("test"), async {
        let Some(Event::Pipe(offer)) = server.next_event().await else {
            panic!("expected a pipe offer");
        };
        offer.accept().await
    });
    (open.unwrap(), accepted.unwrap())
}

#[tokio::test]
async fn reset_reclaims_backlog_while_stale_readers_live() {
    timeout(TEST_TIMEOUT, async {
        let (client, server) = loopback();
        let mut retired = Vec::new();
        for _ in 0..MAX_PIPES * 2 {
            let (mut sender, receiver) = open_pair(&client, &server).await;
            sender.write_all(&vec![42; PIPE_WINDOW]).await.unwrap();
            while buffered_state(&receiver).0 < PIPE_WINDOW {
                tokio::task::yield_now().await;
            }
            drop(sender);
            let reader = tcp_reader(&receiver.reader);
            loop {
                {
                    let state = reader.buffer.inner.lock().unwrap();
                    if matches!(state.end, ReceiveEnd::Reset(..)) {
                        assert_eq!(state.bytes.capacity(), 0);
                        break;
                    }
                }
                tokio::task::yield_now().await;
            }
            retired.push(receiver);
        }
        for reader in &mut retired {
            assert!(matches!(
                reader.read_chunk().await,
                Err(Error::Rejected {
                    code: ABANDONED,
                    ..
                })
            ));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unread_fin_counts_towards_quota_and_partial_reads_return_credit() {
    timeout(TEST_TIMEOUT, async {
        let (client, server) = loopback();
        let mut undrained = Vec::new();
        for _ in 0..MAX_PIPES {
            let (mut sender, mut receiver) = open_pair(&client, &server).await;
            sender.write_all(b"tail").await.unwrap();
            sender.finish().await.unwrap();
            receiver.finish().await.unwrap();
            while !buffered_state(&receiver).1 || !buffered_state(&sender).1 {
                tokio::task::yield_now().await;
            }
            undrained.push((sender, receiver));
        }
        assert!(matches!(
            server.open_pipe("extra").await,
            Err(Error::Session(SessionError::QuotaExceeded))
        ));
        for (_, receiver) in &mut undrained {
            let mut bytes = [0; 4];
            assert_eq!(receiver.read_into(&mut bytes[..2]).await.unwrap(), 2);
            assert_eq!(receiver.read_into(&mut bytes[2..]).await.unwrap(), 2);
            assert_eq!(&bytes, b"tail");
            assert_eq!(receiver.read_into(&mut bytes).await.unwrap(), 0);
        }
        let (mut sender, mut receiver) = open_pair(&client, &server).await;
        let payload = vec![0x5a; PIPE_WINDOW * 4 + 3];
        let ((), ()) = tokio::join!(
            async {
                sender.write_all(&payload).await.unwrap();
                sender.finish().await.unwrap();
            },
            async {
                let mut bytes = [0; 511];
                let mut total = 0;
                loop {
                    let count = receiver.read_into(&mut bytes).await.unwrap();
                    if count == 0 {
                        break;
                    }
                    assert_eq!(&bytes[..count], &payload[total..total + count]);
                    total += count;
                }
                assert_eq!(total, payload.len());
            }
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn abandoned_reader_discards_without_holding_the_finished_pipe_slot() {
    timeout(TEST_TIMEOUT, async {
        let (client, server) = loopback();
        let mut writers = Vec::new();
        for _ in 0..MAX_PIPES * 2 {
            let (mut sender, receiver) = open_pair(&client, &server).await;
            sender.write_all(&vec![42; PIPE_WINDOW]).await.unwrap();
            while buffered_state(&receiver).0 != PIPE_WINDOW {
                tokio::task::yield_now().await;
            }
            let (reader, mut writer) = receiver.split();
            let buffer = tcp_reader(&reader).buffer.clone();
            drop(reader);
            assert_eq!(buffer.inner.lock().unwrap().bytes.capacity(), 0);
            sender.finish().await.unwrap();
            writer.finish().await.unwrap();
            assert!(sender.read_chunk().await.unwrap().is_none());
            writers.push(writer);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn blocked_write_does_not_starve_rpc_and_cancel_leaves_only_its_admitted_prefix() {
    timeout(TEST_TIMEOUT, async {
        let (client, server) = loopback();
        let (mut sender, mut receiver) = open_pair(&client, &server).await;
        let payload = vec![42; PIPE_WINDOW * 2];
        {
            let writing = sender.write_all(&payload);
            tokio::pin!(writing);
            tokio::select! {
                result = &mut writing => panic!("write completed without credit: {result:?}"),
                () = async {
                    while buffered_state(&receiver).0 < PIPE_WINDOW {
                        tokio::task::yield_now().await;
                    }
                    let (reply, ()) = tokio::join!(client.call(b"rpc".to_vec()), async {
                        let Some(Event::Call(call)) = server.next_event().await else {
                            panic!("expected the call while the pipe is blocked");
                        };
                        assert_eq!(call.payload(), b"rpc");
                        call.reply(b"reply".to_vec()).await.unwrap();
                    });
                    assert_eq!(reply.unwrap(), b"reply");
                } => {}
            }
        }
        let ((), ()) = tokio::join!(
            async {
                sender.write_all(b"replacement").await.unwrap();
                sender.finish().await.unwrap();
            },
            async {
                let mut actual = Vec::new();
                while let Some(bytes) = receiver.read_chunk().await.unwrap() {
                    actual.extend_from_slice(&bytes);
                }
                assert_eq!(&actual[..PIPE_WINDOW], &payload[..PIPE_WINDOW]);
                assert_eq!(&actual[PIPE_WINDOW..], b"replacement");
            }
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fin_can_drain_after_connection_eof_and_reset_can_discard_it() {
    timeout(TEST_TIMEOUT, async {
        for reset in [false, true] {
            let (stream, mut remote) = duplex(4096);
            let (_, revoked) = watch::channel(false);
            let local = spawn([1; 32], Role::Server, stream, revoked);
            let open = Frame::new(MessageType::PipeOpen, 1, b"test".to_vec()).unwrap();
            remote.write_all(&open.encode()).await.unwrap();
            let Some(Event::Pipe(offer)) = local.next_event().await else {
                panic!("expected TCP offer");
            };
            let mut pipe = offer.accept().await.unwrap();
            let mut accept = [0; 16];
            remote.read_exact(&mut accept).await.unwrap();
            let data = Frame::new(MessageType::PipeData, 1, b"tail".to_vec()).unwrap();
            let fin = Frame::new(MessageType::PipeFin, 1, Vec::new()).unwrap();
            let mut encoded = data.encode();
            fin.encode_into(&mut encoded);
            if reset {
                Frame::new(MessageType::PipeReset, 1, ABANDONED.to_be_bytes().to_vec())
                    .unwrap()
                    .encode_into(&mut encoded);
            }
            remote.write_all(&encoded).await.unwrap();
            remote.shutdown().await.unwrap();
            local.wait_closed().await;
            if reset {
                assert!(matches!(
                    pipe.read_chunk().await,
                    Err(Error::Rejected {
                        code: ABANDONED,
                        ..
                    })
                ));
                assert_eq!(buffered_state(&pipe).0, 0);
            } else {
                assert_eq!(pipe.read_chunk().await.unwrap().unwrap(), b"tail");
                assert!(pipe.read_chunk().await.unwrap().is_none());
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_revocation_suppresses_already_buffered_events() {
    timeout(TEST_TIMEOUT, async {
        let (stream, mut remote) = duplex(4096);
        let (cancel, revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Server, stream, revoked);
        let message = Frame::new(MessageType::Notify, 0, vec![4])
            .unwrap()
            .encode();
        remote.write_all(&message).await.unwrap();
        let ping = Frame::new(MessageType::Ping, 7, vec![]).unwrap().encode();
        remote.write_all(&ping).await.unwrap();
        let mut response = [0; 16];
        remote.read_exact(&mut response).await.unwrap();
        cancel.send_replace(true);
        assert!(local.next_event().await.is_none());
        local.wait_closed().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn local_revocation_suppresses_already_buffered_pipe_data() {
    timeout(TEST_TIMEOUT, async {
        let (local_stream, remote_stream) = duplex(4096);
        let (cancel, revoked) = watch::channel(false);
        let (_, remote_revoked) = watch::channel(false);
        let local = spawn([1; 32], Role::Server, local_stream, revoked);
        let remote = spawn([2; 32], Role::Client, remote_stream, remote_revoked);
        let (remote, local) = tokio::join!(remote.open_pipe("revocation"), async {
            let Some(Event::Pipe(offer)) = local.next_event().await else {
                panic!("expected a pipe offer");
            };
            offer.accept().await
        });
        let mut local = local.unwrap();
        let mut remote = remote.unwrap();
        remote.write_all(b"queued bytes").await.unwrap();
        while buffered_state(&local).0 == 0 {
            tokio::task::yield_now().await;
        }
        cancel.send_replace(true);
        assert!(matches!(local.read_chunk().await, Err(Error::Disconnected)));
    })
    .await
    .unwrap();
}
