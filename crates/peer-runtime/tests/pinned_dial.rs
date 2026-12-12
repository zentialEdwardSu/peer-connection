//! Exercises pinned dial policy, coalescing and simultaneous admission.

use std::{net::SocketAddr, time::Duration};

use peer_runtime::{Carrier, ConnectedPeer, Event, Host, PeerRuntime, TransportPolicy};
use tokio::time::timeout;

async fn paired_hosts() -> (tempfile::TempDir, PeerRuntime, PeerRuntime, Host, Host) {
    let dir = tempfile::tempdir().unwrap();
    let a = PeerRuntime::open(dir.path().join("a")).unwrap();
    let b = PeerRuntime::open(dir.path().join("b")).unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], 0));
    #[cfg(feature = "quic")]
    let (mut a_host, b_host) = (
        a.host_quic(address).await.unwrap(),
        b.host_quic(address).await.unwrap(),
    );
    #[cfg(not(feature = "quic"))]
    let (mut a_host, b_host) = (
        a.host(address).await.unwrap(),
        b.host(address).await.unwrap(),
    );
    let code = a_host.open_invitation().unwrap();
    let paired = b
        .client()
        .pair(a_host.local_addr(), code.code())
        .await
        .unwrap();
    let admitted = a_host.accept().await.unwrap();
    assert_eq!(paired.control_route().carrier, Carrier::Tcp);
    paired.close();
    admitted.close();
    (dir, a, b, a_host, b_host)
}

async fn call_and_reply(client: &ConnectedPeer, server: &ConnectedPeer) {
    let (response, ()) = tokio::join!(client.call(vec![42]), async {
        let Some(Event::Call(call)) = server.next_event().await else {
            panic!("missing call on admitted session");
        };
        assert_eq!(call.payload(), [42]);
        call.reply(vec![43]).await.unwrap();
    });
    assert_eq!(response.unwrap(), [43]);
}

async fn coalescing_and_tie(policy: TransportPolicy, carrier: Carrier) {
    let (_dir, a, b, mut a_host, mut b_host) = paired_hosts().await;
    let a_client = a.client();
    let b_client = b.client();
    let a_addr = a_host.local_addr();
    let b_addr = b_host.local_addr();
    let (first, duplicate) = tokio::join!(
        a_client.connect_with_policy(b_addr, b.peer_id(), policy),
        a_client.connect_with_policy(b_addr, b.peer_id(), policy),
    );
    let first = first.unwrap();
    let duplicate = duplicate.unwrap();
    let admitted = b_host.accept().await.unwrap();
    assert!(first.same_session(&duplicate));
    assert_eq!(first.control_route().carrier, carrier);
    call_and_reply(&first, &admitted).await;
    assert!(
        timeout(Duration::from_millis(30), b_host.accept())
            .await
            .is_err()
    );
    first.close();
    admitted.close();
    let (outgoing_a, outgoing_b) = tokio::join!(
        a_client.connect_with_policy(b_addr, b.peer_id(), policy),
        b_client.connect_with_policy(a_addr, a.peer_id(), policy),
    );
    let outgoing_a = outgoing_a.unwrap();
    let outgoing_b = outgoing_b.unwrap();
    assert_eq!(outgoing_a.control_route().carrier, carrier);
    assert_eq!(outgoing_b.control_route().carrier, carrier);
    call_and_reply(&outgoing_a, &outgoing_b).await;
    call_and_reply(&outgoing_b, &outgoing_a).await;
    let (admitted, winner) = if a.peer_id() < b.peer_id() {
        assert!(
            timeout(Duration::from_millis(30), a_host.accept())
                .await
                .is_err()
        );
        (b_host.accept().await.unwrap(), outgoing_b)
    } else {
        assert!(
            timeout(Duration::from_millis(30), b_host.accept())
                .await
                .is_err()
        );
        (a_host.accept().await.unwrap(), outgoing_a)
    };
    assert!(admitted.same_session(&winner));
}

#[tokio::test]
async fn concurrent_tcp_dials_coalesce_and_resolve_by_peer_id() {
    timeout(
        Duration::from_secs(15),
        coalescing_and_tie(TransportPolicy::TcpOnly, Carrier::Tcp),
    )
    .await
    .unwrap();
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn concurrent_auto_dials_coalesce_and_resolve_by_peer_id() {
    timeout(
        Duration::from_secs(15),
        coalescing_and_tie(TransportPolicy::Auto, Carrier::Quic),
    )
    .await
    .unwrap();
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn authentication_failure_does_not_fall_back_to_tcp() {
    timeout(Duration::from_secs(15), async {
        use peer_quic::{Endpoint, ServerTls};
        use peer_security::{Identity, PinStore};

        let (dir, a, b, _, _) = paired_hosts().await;
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut tcp = a.host(address).await.unwrap();
        let other_dir = dir.path().join("other");
        let other = PeerRuntime::open(&other_dir).unwrap();
        let mut other_host = other.host(address).await.unwrap();
        let code = other_host.open_invitation().unwrap();
        let pairing = b
            .client()
            .pair(other_host.local_addr(), code.code())
            .await
            .unwrap();
        let accepted = other_host.accept().await.unwrap();
        pairing.close();
        accepted.close();

        let socket = std::net::UdpSocket::bind(tcp.local_addr()).unwrap();
        let identity = Identity::load_or_generate(&other_dir.join("identity")).unwrap();
        std::fs::copy(other_dir.join("pins"), other_dir.join("quic-pins")).unwrap();
        let pins = PinStore::open(&other_dir.join("quic-pins")).unwrap();
        let udp = Endpoint::local(
            socket,
            Some(ServerTls::new(&identity, &pins).unwrap()),
            false,
        )
        .unwrap();
        let server = tokio::spawn(async move { udp.accept().await });
        let result = b.client().connect(tcp.local_addr(), a.peer_id()).await;
        assert!(
            matches!(result, Err(peer_runtime::Error::Quic(error)) if !error.allows_tcp_fallback())
        );
        assert!(
            timeout(Duration::from_millis(50), tcp.accept())
                .await
                .is_err()
        );
        server.abort();
    })
    .await
    .unwrap();
}

#[cfg(feature = "quic")]
#[tokio::test]
async fn authenticated_quic_admission_can_use_the_remaining_dial_budget() {
    timeout(Duration::from_secs(15), async {
        use peer_quic::{Endpoint, ServerTls};
        use peer_security::{Identity, PinStore};

        let (dir, a, b, _, _) = paired_hosts().await;
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        let mut tcp = a.host(address).await.unwrap();
        let socket = std::net::UdpSocket::bind(tcp.local_addr()).unwrap();
        let identity = Identity::load_or_generate(&dir.path().join("a/identity")).unwrap();
        let config_dir = dir.path().join("a");
        std::fs::copy(config_dir.join("pins"), config_dir.join("quic-pins")).unwrap();
        let pins = PinStore::open(&config_dir.join("quic-pins")).unwrap();
        let udp = Endpoint::local(
            socket,
            Some(ServerTls::new(&identity, &pins).unwrap()),
            false,
        )
        .unwrap();
        let server = tokio::spawn(async move {
            let pending = udp.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            let admitted = pending.accept().await.unwrap();
            (udp, admitted)
        });
        let connected = b
            .client()
            .connect(tcp.local_addr(), a.peer_id())
            .await
            .unwrap();
        assert_eq!(connected.control_route().carrier, Carrier::Quic);
        assert!(
            timeout(Duration::from_millis(50), tcp.accept())
                .await
                .is_err()
        );
        let (_endpoint, _session) = server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn simultaneous_dial_arbitration_stays_within_a_transport_profile() {
    timeout(Duration::from_secs(15), async {
        use peer_runtime::{SuiteOrder, TlsPolicy};

        let (_dir, a, b, mut a_host, mut b_host) = paired_hosts().await;
        let profile = TlsPolicy {
            order: SuiteOrder::Baseline,
            prefer_server: true,
        };
        let a_client = a.with_tls_policy(profile).unwrap().client();
        let b_client = b.with_tls_policy(profile).unwrap().client();
        let (a_out, b_out) = tokio::join!(
            a_client.connect_with_policy(
                b_host.local_addr(),
                b.peer_id(),
                TransportPolicy::TcpOnly
            ),
            b_client.connect_with_policy(
                a_host.local_addr(),
                a.peer_id(),
                TransportPolicy::TcpOnly
            ),
        );
        let a_out = a_out.unwrap();
        let b_out = b_out.unwrap();
        let a_in = a_host.accept().await.unwrap();
        let b_in = b_host.accept().await.unwrap();
        assert!(!a_out.same_session(&a_in));
        assert!(!b_out.same_session(&b_in));
        call_and_reply(&a_out, &b_in).await;
        call_and_reply(&b_out, &a_in).await;
    })
    .await
    .unwrap();
}

#[cfg(feature = "quic")]
#[test]
fn endpoint_cache_recovers_after_executor_shutdown() {
    fn executor() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    let (_dir, a, b) = executor().block_on(async {
        timeout(Duration::from_secs(15), async {
            let (dir, a, b, mut a_host, _) = paired_hosts().await;
            let outbound = b
                .client()
                .connect_quic(a_host.local_addr(), a.peer_id())
                .await
                .unwrap();
            let inbound = a_host.accept().await.unwrap();
            call_and_reply(&outbound, &inbound).await;
            (dir, a, b)
        })
        .await
        .unwrap()
    });

    executor().block_on(async {
        timeout(Duration::from_secs(15), async {
            let mut host = a
                .host_quic(SocketAddr::from(([127, 0, 0, 1], 0)))
                .await
                .unwrap();
            let outbound = b
                .client()
                .connect_quic(host.local_addr(), a.peer_id())
                .await
                .unwrap();
            let inbound = host.accept().await.unwrap();
            call_and_reply(&outbound, &inbound).await;
        })
        .await
        .unwrap();
    });
}
