use super::*;

#[test]
fn accept_errors_distinguish_transient_failures_from_a_closed_listener() {
    for kind in [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::Interrupted,
        io::ErrorKind::WouldBlock,
    ] {
        assert!(!terminal_accept(&kind.into()));
    }
    assert!(terminal_accept(&io::ErrorKind::NotConnected.into()));
}

#[tokio::test]
async fn transient_accept_and_bad_proof_leave_listener_armed() {
    let calls = std::cell::Cell::new(0);
    let winner = first_authenticated(
        || {
            let current = calls.replace(calls.get() + 1);
            std::future::ready(if current == 0 {
                Err(io::ErrorKind::ConnectionAborted.into())
            } else {
                Ok(current)
            })
        },
        Duration::from_secs(1),
        |value| async move { Ok(value) },
        |&value| value == 2,
    )
    .await
    .unwrap();
    assert_eq!(winner, 2);
}

#[test]
fn cleanup_observer_tracks_only_the_original_store_until_its_last_owner() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = PeerRuntime::open(directory.path()).unwrap();
    let pending = runtime.store_cleanup_pending();
    assert!(pending());
    assert!(!runtime.temporary_scope().unwrap().store_cleanup_pending()());
    let in_flight = runtime.0.pins.clone();
    drop(runtime);
    assert!(pending());
    let locked = PeerRuntime::open(directory.path()).err().unwrap();
    assert!(locked.is_store_in_use());
    assert!(!Error::Disconnected.is_store_in_use());
    drop(in_flight);
    assert!(!pending());
    let reopened = PeerRuntime::open(directory.path()).unwrap();
    assert!(reopened.store_cleanup_pending()());
    assert!(!pending());
}

#[test]
fn picker_token_reuse_is_limited_to_active_rounds_and_recent_refreshes() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = PeerRuntime::open(directory.path()).unwrap();
    let first = runtime.nearby_picker_id().unwrap();
    let shared = runtime.nearby_picker_id().unwrap();
    assert_eq!(first.id, shared.id);
    assert_eq!(first.expires, shared.expires);
    let expires = first.expires;
    drop(first);
    drop(shared);
    drop(runtime);
    let runtime = PeerRuntime::open(directory.path()).unwrap();
    let refreshed = runtime.nearby_picker_id().unwrap();
    assert_eq!(refreshed.expires, expires);
    drop(refreshed);
    lock(picker_tokens())
        .get_mut(&runtime.peer_id())
        .unwrap()
        .last_active = std::time::Instant::now()
        .checked_sub(crate::nearby::PICKER_PATH_TTL)
        .unwrap();
    let next = runtime.nearby_picker_id().unwrap();
    assert!(next.expires > expires);
}
use tokio::time::timeout;

#[test]
fn nearby_pairing_checks_both_discovery_fields_against_the_authenticated_identity() {
    let peer = [11; 32];
    let round = nearby_token(peer, [1; 4]);
    let tag = discovery::nearby_peer_hint(peer, round);
    check_nearby(Some(NearbyTarget(round, tag)), peer).unwrap();
    let wrong = nearby_token([22; 32], [1; 4]);
    let target = NearbyTarget(wrong, discovery::nearby_peer_hint(peer, wrong));
    assert!(matches!(
        check_nearby(Some(target), peer),
        Err(Error::UntrustedPeer)
    ));
    assert!(matches!(
        check_nearby(Some(NearbyTarget(round, [0; 16])), peer),
        Err(Error::UntrustedPeer)
    ));
}

fn runtime(parent: &Path, name: &str) -> PeerRuntime {
    PeerRuntime::open(parent.join(name)).unwrap()
}

#[tokio::test]
async fn temporary_trust_is_private_and_respects_local_tls_settings() {
    let directory = tempfile::tempdir().unwrap();
    let policy = TlsPolicy {
        prefer_server: !TlsPolicy::default().prefer_server,
        ..TlsPolicy::default()
    };
    let original = runtime(directory.path(), "original")
        .with_tls_policy(policy)
        .unwrap();
    let other = runtime(directory.path(), "other");
    let mut host = other.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let invite = host.open_invitation().unwrap();
    let client = original.client();
    let (local, remote) =
        tokio::join!(client.pair(host.local_addr(), invite.code()), host.accept());
    local.unwrap().close();
    remote.unwrap().close();
    let pins = directory.path().join("original").join("pins");
    let before = std::fs::read(&pins).unwrap();
    let isolated = original.temporary_scope().unwrap();
    assert!(isolated.is_temporary());
    assert_eq!(isolated.2.tls_policy, policy);
    assert_eq!(isolated.peer_id(), original.peer_id());
    assert_eq!(isolated.paired_peers(), Vec::new());
    assert!(!isolated.revoke(other.peer_id()).await.unwrap());
    assert!(original.is_pinned(other.peer_id()));
    assert_eq!(std::fs::read(pins).unwrap(), before);
}

#[tokio::test]
async fn pairing_requires_an_open_invitation_and_one_guess_consumes_it() {
    timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let server = runtime(directory.path(), "server");
        let local = runtime(directory.path(), "local");
        let host = server.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let endpoint = host.local_addr();
        let client = local.client();
        assert!(client.pair(endpoint, "123456").await.is_err());
        assert!(!server.is_pinned(local.peer_id()));
        assert!(!local.is_pinned(server.peer_id()));

        let invitation = host.open_invitation().unwrap();
        let mut probe = TcpStream::connect(endpoint).await.unwrap();
        probe.write_all(PAIR).await.unwrap();
        probe.shutdown().await.unwrap();
        let mut reply = Vec::new();
        probe.read_to_end(&mut reply).await.unwrap();
        assert!(!lock(&host.pairing).offer.as_ref().unwrap().taken);
        let wrong_code = if invitation.code() == "123456" {
            "123457"
        } else {
            "123456"
        };
        assert!(client.pair(endpoint, wrong_code).await.is_err());
        assert!(client.pair(endpoint, invitation.code()).await.is_err());
        assert!(!server.is_pinned(local.peer_id()));
        assert!(!local.is_pinned(server.peer_id()));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn closing_an_invitation_before_tls_commit_keeps_both_stores_empty() {
    timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let server = runtime(directory.path(), "server");
        let local = runtime(directory.path(), "local");
        let host = server.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let invite = host.open_invitation().unwrap();

        let mut socket = TcpStream::connect(host.local_addr()).await.unwrap();
        socket.write_all(PAIR).await.unwrap();
        let pairing = Pairing::start(
            peer_security::Role::Initiator,
            invite.code(),
            local.peer_id(),
        )
        .unwrap();
        let pending = pair_client(pairing, &mut socket).await.unwrap();
        let config = peer_security::pending_client_config(&local.0.identity, &pending).unwrap();
        let mut tls = TlsConnector::from(config)
            .connect(server_name(), socket)
            .await
            .unwrap();
        host.close_invitation();
        send_pair(&mut tls, 7, &[]).await.unwrap();
        assert!(receive_pair::<0>(&mut tls, 8).await.is_err());
        assert!(!server.is_pinned(local.peer_id()));
        assert!(!local.is_pinned(server.peer_id()));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn revocation_closes_an_in_progress_pairing_before_it_can_pin() {
    timeout(Duration::from_secs(5), async {
        let directory = tempfile::tempdir().unwrap();
        let server = runtime(directory.path(), "server");
        let local = runtime(directory.path(), "local");
        let host = server.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let invite = host.open_invitation().unwrap();

        let mut socket = TcpStream::connect(host.local_addr()).await.unwrap();
        socket.write_all(PAIR).await.unwrap();
        let pairing = Pairing::start(
            peer_security::Role::Initiator,
            invite.code(),
            local.peer_id(),
        )
        .unwrap();
        let _pending = pair_client(pairing, &mut socket).await.unwrap();
        assert!(!server.revoke(local.peer_id()).await.unwrap());
        assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        assert!(!server.is_pinned(local.peer_id()));
        assert!(!local.is_pinned(server.peer_id()));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rollback_cannot_remove_preexisting_or_replaced_trust() {
    let dir = tempfile::tempdir().unwrap();
    let local = PeerRuntime::open(dir.path().join("local")).unwrap();
    let remote = PeerRuntime::open(dir.path().join("remote")).unwrap();
    let pair = || async {
        let mut host = remote.host("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let invite = host.open_invitation().unwrap();
        let client = local.client();
        let (peer, inbound) =
            tokio::join!(client.pair(host.local_addr(), invite.code()), host.accept());
        (peer.unwrap(), inbound.unwrap())
    };
    let (original, _first) = pair().await;
    let (existing, _second) = pair().await;
    assert!(!local.rollback_pairing(&existing).await.unwrap());
    assert!(local.is_pinned(remote.peer_id()));
    assert!(local.revoke(remote.peer_id()).await.unwrap());
    let (_new, _third) = pair().await;
    assert!(!local.rollback_pairing(&original).await.unwrap());
    assert!(local.is_pinned(remote.peer_id()));
}
