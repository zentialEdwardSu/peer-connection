//! Direct QUIC keeps independent traffic moving while two readers are stalled.
#![cfg(feature = "quic")]

use std::time::Duration;

use peer_runtime::{Carrier, ConnectedPeer, Event, PeerRuntime, Pipe};
use tokio::{
    sync::oneshot,
    time::{sleep, timeout},
};

const HEALTHY_BYTES: usize = 640 * 1024;

async fn open_pair(client: &ConnectedPeer, server: &ConnectedPeer, name: &str) -> (Pipe, Pipe) {
    let (outgoing, incoming) = tokio::join!(client.open_pipe(name), async {
        let Some(Event::Pipe(offer)) = server.next_event().await else {
            panic!("expected {name} offer");
        };
        assert_eq!(offer.name(), name);
        offer.accept().await.unwrap()
    });
    let outgoing = outgoing.unwrap();
    assert_eq!(outgoing.carrier(), Carrier::Quic);
    (outgoing, incoming)
}

async fn traffic(client: &ConnectedPeer, server: &ConnectedPeer) {
    let (accepted, incoming) = oneshot::channel();
    tokio::join!(
        async {
            let mut sender = client.open_pipe("healthy").await.unwrap();
            sender.write_all(&vec![27; HEALTHY_BYTES]).await.unwrap();
            sender.finish().await.unwrap();
        },
        async {
            for value in 0..16 {
                assert_eq!(client.call(vec![value]).await.unwrap(), [value]);
            }
        },
        async {
            let mut accepted = Some(accepted);
            let mut calls = 0;
            while calls < 16 || accepted.is_some() {
                match server.next_event().await {
                    Some(Event::Call(call)) => {
                        assert_eq!(call.payload(), [calls]);
                        call.reply(vec![calls]).await.unwrap();
                        calls += 1;
                    }
                    Some(Event::Pipe(offer)) => {
                        assert_eq!(offer.name(), "healthy");
                        assert!(
                            accepted
                                .take()
                                .unwrap()
                                .send(offer.accept().await.unwrap())
                                .is_ok()
                        );
                    }
                    _ => panic!("expected an RPC or the healthy pipe offer"),
                }
            }
        },
        async {
            let mut receiver = incoming.await.unwrap();
            let mut count = 0;
            while let Some(chunk) = receiver.read_chunk().await.unwrap() {
                count += chunk.len();
                assert!(chunk.iter().all(|&byte| byte == 27));
            }
            assert_eq!(count, HEALTHY_BYTES);
        }
    );
}

#[tokio::test]
async fn compact_quic_keeps_rpc_and_a_healthy_pipe_moving() {
    two_stalled_quic_pipes(true).await;
}

#[tokio::test]
async fn standard_quic_keeps_rpc_and_a_healthy_pipe_moving() {
    two_stalled_quic_pipes(false).await;
}

async fn two_stalled_quic_pipes(compact: bool) {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir().unwrap();
        let config = peer_quic::Config::local(compact);
        assert_eq!(config.stream_window, 1024 * 1024);
        assert_eq!(config.connection_receive_window(), 2 * 1024 * 1024);
        let host = PeerRuntime::open(dir.path().join("host")).unwrap().with_quic_config(config);
        let client = PeerRuntime::open(dir.path().join("client")).unwrap().with_quic_config(config);
        let mut listener = host.host_quic("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let invitation = listener.open_invitation().unwrap();
        let paired = client.client().pair(listener.local_addr(), invitation.code()).await.unwrap();
        listener.accept().await.unwrap().close();
        paired.close();
        let client = client.client().connect_quic(listener.quic_addr().unwrap(), host.peer_id()).await.unwrap();
        let server = listener.accept().await.unwrap();
        assert_eq!(client.control_route().carrier, Carrier::Quic);

        let (mut first, held_first) = open_pair(&client, &server, "stalled-1").await;
        let (mut second, held_second) = open_pair(&client, &server, "stalled-2").await;
        let prefix = vec![42; 256 * 1024];
        let (first_prefix, second_prefix) = tokio::join!(first.write_all(&prefix), second.write_all(&prefix));
        first_prefix.unwrap();
        second_prefix.unwrap();
        let bulk = vec![42; 8 * 1024 * 1024];
        let first_write = first.write_all(&bulk);
        let second_write = second.write_all(&bulk);
        tokio::pin!(first_write, second_write);
        tokio::select! {
            result = &mut first_write => panic!("first stalled write unexpectedly completed: {result:?}"),
            result = &mut second_write => panic!("second stalled write unexpectedly completed: {result:?}"),
            () = sleep(Duration::from_millis(500)) => (),
        }
        let ongoing = traffic(&client, &server);
        tokio::pin!(ongoing);
        let responsive = tokio::select! {
            result = &mut first_write => panic!("first stalled write unexpectedly completed: {result:?}"),
            result = &mut second_write => panic!("second stalled write unexpectedly completed: {result:?}"),
            result = timeout(Duration::from_secs(2), &mut ongoing) => result.is_ok(),
        };

        // Dropping the receivers stops both streams and returns their flow-control credit.
        drop((held_first, held_second));
        assert!(first_write.await.is_err());
        assert!(second_write.await.is_err());
        if !responsive {
            ongoing.await;
        }
        traffic(&client, &server).await;
        assert!(responsive, "RPC and healthy Pipe timed out while both business pipes were stalled; both recovered after dropping stalled receivers");
    })
    .await
    .unwrap();
}
