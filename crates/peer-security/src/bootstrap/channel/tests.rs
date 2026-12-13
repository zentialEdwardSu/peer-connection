use std::io::Cursor;

use rustls::{ClientConnection, ServerConnection, pki_types::ServerName};

use super::*;

const A: PeerId = [31; 32];
const B: PeerId = [71; 32];
const A_EPOCH: u64 = 9;
const B_EPOCH: u64 = 13;
const HANDOFF: [u8; 16] = [7; 16];

fn channels(a: PeerId, b: PeerId) -> (BootstrapChannel, BootstrapChannel) {
    let channel = |role, local, epoch| {
        BootstrapChannel::from_spake(
            role,
            local,
            (7, 7),
            epoch,
            [23; 32],
            &[29; 16],
            Purpose::Production,
        )
        .unwrap()
    };
    (
        channel(BootstrapRole::Initiator, a, A_EPOCH),
        channel(BootstrapRole::Responder, b, B_EPOCH),
    )
}

fn request(a: PeerId) -> [u8; 36] {
    let mut bytes = [0; 36];
    bytes[..4].copy_from_slice(&[0, 2, 2, 1]);
    bytes[4..].copy_from_slice(&a);
    bytes
}

fn offer(b: PeerId) -> [u8; 76] {
    let mut bytes = [0; 76];
    bytes[..16].copy_from_slice(&HANDOFF);
    bytes[16..32].copy_from_slice(&[0, 10, 2, 2, 1, 0, 1, 192, 168, 6, 1, 10, 1, 4, 8, 1]);
    bytes[32..44].copy_from_slice(b"ssidpassword");
    bytes[44..].copy_from_slice(&b);
    bytes
}

fn accept() -> [u8; 17] {
    let mut bytes = [7; 17];
    bytes[16] = 1;
    bytes
}

fn transfer(
    sender: &mut BootstrapChannel,
    receiver: &mut BootstrapChannel,
    kind: BootstrapKind,
    sequence: u16,
    plaintext: &[u8],
) {
    let ciphertext = sender.seal(kind, sequence, plaintext).unwrap();
    assert_eq!(ciphertext.len(), HEADER_LEN + TAG_LEN + plaintext.len());
    assert_eq!(
        receiver
            .open(kind, sequence, &ciphertext)
            .unwrap()
            .as_slice(),
        plaintext
    );
}

fn offered(a: PeerId, b: PeerId) -> (BootstrapChannel, BootstrapChannel) {
    let (mut channel_a, mut channel_b) = channels(a, b);
    transfer(
        &mut channel_a,
        &mut channel_b,
        BootstrapKind::Request,
        4,
        &request(a),
    );
    transfer(
        &mut channel_b,
        &mut channel_a,
        BootstrapKind::Offer,
        4,
        &offer(b),
    );
    (channel_a, channel_b)
}

fn pending(a: PeerId, b: PeerId) -> (PendingBootstrap, PendingBootstrap) {
    let (mut channel_a, mut channel_b) = offered(a, b);
    transfer(
        &mut channel_a,
        &mut channel_b,
        BootstrapKind::Accept,
        5,
        &accept(),
    );
    (
        channel_a.into_pending().unwrap(),
        channel_b.into_pending().unwrap(),
    )
}

#[test]
fn enforces_direction_sequence_replay_and_cancellation() {
    let (mut a, mut b) = channels(A, B);
    let ciphertext = a.seal(BootstrapKind::Request, 4, &request(A)).unwrap();
    b.open(BootstrapKind::Request, 4, &ciphertext).unwrap();
    assert!(matches!(
        b.open(BootstrapKind::Request, 4, &ciphertext),
        Err(BootstrapError::State)
    ));
    assert!(matches!(
        b.seal(BootstrapKind::Offer, 4, &offer(B)),
        Err(BootstrapError::State)
    ));

    let (mut a, mut b) = channels(A, B);
    assert!(matches!(
        a.seal(BootstrapKind::Request, 5, &request(A)),
        Err(BootstrapError::State)
    ));
    assert!(matches!(
        b.seal(BootstrapKind::Request, 4, &request(B)),
        Err(BootstrapError::State)
    ));
    assert!(matches!(a.into_pending(), Err(BootstrapError::State)));

    let (mut a, mut b) = channels(A, B);
    let abort = a.seal(BootstrapKind::Abort, 4, &[2]).unwrap();
    assert_eq!(
        b.open(BootstrapKind::Abort, 4, &abort).unwrap().as_slice(),
        [2]
    );
    assert!(matches!(a.into_pending(), Err(BootstrapError::State)));
    assert!(matches!(b.into_pending(), Err(BootstrapError::State)));

    let (mut a, _) = channels(A, B);
    a.cancel();
    assert!(matches!(
        a.seal(BootstrapKind::Request, 4, &request(A)),
        Err(BootstrapError::State)
    ));
}

#[test]
fn rejects_reflected_direction_changed_header_and_tamper() {
    let (mut a, mut b) = channels(A, B);
    let mut ciphertext = a.seal(BootstrapKind::Request, 4, &request(A)).unwrap();
    ciphertext[6] ^= 1;
    assert!(matches!(
        b.open(BootstrapKind::Request, 4, &ciphertext),
        Err(BootstrapError::Authentication)
    ));

    let (mut a, _) = channels(A, B);
    let (mut other_a, _) = channels(A, B);
    let reflected = other_a.seal(BootstrapKind::Abort, 4, &[2]).unwrap();
    assert!(matches!(
        a.open(BootstrapKind::Abort, 4, &reflected),
        Err(BootstrapError::Authentication)
    ));

    let (mut a, mut b) = channels(A, B);
    let offered = a.seal(BootstrapKind::Request, 4, &request(A)).unwrap();
    assert!(matches!(
        b.open(BootstrapKind::Offer, 4, &offered),
        Err(BootstrapError::State)
    ));
}

#[test]
fn enforces_handoff_identity_ttl_and_exact_acceptance() {
    let (mut a, _) = channels(A, B);
    assert!(matches!(
        a.seal(BootstrapKind::Request, 4, &request(B)),
        Err(BootstrapError::Authentication)
    ));

    let (mut a, mut b) = channels(A, A);
    let ciphertext = a.seal(BootstrapKind::Request, 4, &request(A)).unwrap();
    assert!(matches!(
        b.open(BootstrapKind::Request, 4, &ciphertext),
        Err(BootstrapError::Authentication)
    ));

    let (mut a, mut b) = channels(A, B);
    transfer(&mut a, &mut b, BootstrapKind::Request, 4, &request(A));
    let mut too_long = offer(B);
    too_long[17] = 121;
    assert!(matches!(
        b.seal(BootstrapKind::Offer, 4, &too_long),
        Err(BootstrapError::Malformed)
    ));

    let (mut a, _) = offered(A, B);
    let mut wrong = accept();
    wrong[0] ^= 1;
    assert!(matches!(
        a.seal(BootstrapKind::Accept, 5, &wrong),
        Err(BootstrapError::Malformed)
    ));

    let (mut a, _) = offered(A, B);
    if let Phase::Accept(offer) = &mut a.0.as_mut().unwrap().phase {
        offer.deadline = Instant::now();
    }
    assert!(matches!(
        a.seal(BootstrapKind::Accept, 5, &accept()),
        Err(BootstrapError::Expired)
    ));

    let (mut a, mut b) = offered(A, B);
    transfer(&mut a, &mut b, BootstrapKind::Accept, 5, &accept());
    if let Phase::Complete(offer) = &mut b.0.as_mut().unwrap().phase {
        offer.deadline = Instant::now();
    }
    assert!(matches!(b.into_pending(), Err(BootstrapError::Expired)));
}

fn identities() -> (tempfile::TempDir, Identity, Identity) {
    let dir = tempfile::tempdir().unwrap();
    let client = Identity::load_or_generate(&dir.path().join("a")).unwrap();
    let server = Identity::load_or_generate(&dir.path().join("b")).unwrap();
    (dir, client, server)
}

fn new_connection(
    a: &PendingBootstrap,
    b: &PendingBootstrap,
    id_a: &Identity,
    id_b: &Identity,
) -> (Connection, Connection) {
    let (client, server) = (
        a.client_config(id_a, A_EPOCH).unwrap(),
        b.server_config(id_b, B_EPOCH).unwrap(),
    );
    (
        Connection::Client(
            ClientConnection::new(client, ServerName::try_from("peer").unwrap()).unwrap(),
        ),
        Connection::Server(ServerConnection::new(server).unwrap()),
    )
}

fn handshake(a: &mut Connection, b: &mut Connection) {
    fn step(from: &mut Connection, to: &mut Connection) {
        let mut bytes = Vec::new();
        from.write_tls(&mut bytes).unwrap();
        if !bytes.is_empty() {
            to.read_tls(&mut Cursor::new(bytes)).unwrap();
            to.process_new_packets().unwrap();
        }
    }
    for _ in 0..32 {
        step(a, b);
        step(b, a);
        if !a.is_handshaking() && !b.is_handshaking() {
            return;
        }
    }
    panic!("TLS handshake did not complete");
}

#[test]
fn accepted_handoff_proves_the_exact_tls_exporter_and_peers() {
    let (dir, id_a, id_b) = identities();
    let pins_a = crate::PinStore::open(&dir.path().join("pins-a")).unwrap();
    let pins_b = crate::PinStore::open(&dir.path().join("pins-b")).unwrap();
    let (a, b) = pending(id_a.peer_id(), id_b.peer_id());
    assert_eq!(a.peer_id(), id_b.peer_id());
    assert_eq!(b.peer_id(), id_a.peer_id());
    assert_eq!(a.handoff_id(), HANDOFF);
    assert_eq!(a.transcript(), b.transcript());
    assert_eq!(a.plan_digest(), b.plan_digest());
    assert!(matches!(
        a.client_config(&id_b, A_EPOCH),
        Err(BootstrapError::Authentication)
    ));
    let (mut ca, mut cb) = new_connection(&a, &b, &id_a, &id_b);
    handshake(&mut ca, &mut cb);
    let a = a.into_tls_proof(A_EPOCH, &ca).unwrap();
    let b = b.into_tls_proof(B_EPOCH, &cb).unwrap();
    let (tag_a, tag_b) = (a.tag(A_EPOCH).unwrap(), b.tag(B_EPOCH).unwrap());
    assert_ne!(tag_a, tag_b);
    assert!(!pins_a.contains(id_b.peer_id()));
    assert!(!pins_b.contains(id_a.peer_id()));
    let server_pin = a.verify_peer(A_EPOCH, &tag_b).unwrap().unwrap();
    let client_pin = b.verify_peer(B_EPOCH, &tag_a).unwrap().unwrap();
    assert_eq!(server_pin.peer_id(), id_b.peer_id());
    assert_eq!(client_pin.peer_id(), id_a.peer_id());
    assert!(!pins_a.contains(id_b.peer_id()));
    assert!(!pins_b.contains(id_a.peer_id()));
    pins_a.commit(server_pin).unwrap();
    pins_b.commit(client_pin).unwrap();
    assert!(pins_a.contains(id_b.peer_id()));
    assert!(pins_b.contains(id_a.peer_id()));
}

#[test]
fn diagnostic_handoff_disallows_every_tls_promotion() {
    let (_dir, id_a, id_b) = identities();
    let (mut a, mut b) = pending(id_a.peer_id(), id_b.peer_id());
    let (mut ca, mut cb) = new_connection(&a, &b, &id_a, &id_b);
    handshake(&mut ca, &mut cb);

    // Use otherwise valid TLS inputs so each rejection is specifically due to the purpose.
    a.purpose = Purpose::Diagnostic;
    b.purpose = Purpose::Diagnostic;
    assert!(a.validate(A_EPOCH).is_ok());
    assert!(matches!(
        a.validate_pair(A_EPOCH),
        Err(BootstrapError::Authentication)
    ));
    assert!(b.validate(B_EPOCH).is_ok());
    assert!(matches!(
        a.validate_resume(A_EPOCH),
        Err(BootstrapError::Authentication)
    ));
    assert!(matches!(
        a.client_config(&id_a, A_EPOCH),
        Err(BootstrapError::Authentication)
    ));
    assert!(matches!(
        b.server_config(&id_b, B_EPOCH),
        Err(BootstrapError::Authentication)
    ));
    assert!(matches!(
        a.into_tls_proof(A_EPOCH, &ca),
        Err(BootstrapError::Authentication)
    ));
    assert!(matches!(
        b.into_tls_proof(B_EPOCH, &cb),
        Err(BootstrapError::Authentication)
    ));
}

#[test]
fn typed_pair_proofs_reject_inverted_roles_and_divergent_plans() {
    let (_dir, id_a, id_b) = identities();
    let (a, b) = pending(id_a.peer_id(), id_b.peer_id());
    let (mut ca, mut cb) = new_connection(&a, &b, &id_a, &id_b);
    handshake(&mut ca, &mut cb);
    let (Connection::Client(ca), Connection::Server(cb)) = (&ca, &cb) else {
        unreachable!()
    };
    let (other_a, other_b) = pending(id_a.peer_id(), id_b.peer_id());
    assert!(matches!(
        other_a.into_server_tls_proof(A_EPOCH, cb),
        Err(BootstrapError::Authentication)
    ));
    assert!(matches!(
        other_b.into_client_tls_proof(B_EPOCH, ca),
        Err(BootstrapError::Authentication)
    ));

    let (mut other_a, mut other_b) = channels(id_a.peer_id(), id_b.peer_id());
    transfer(
        &mut other_a,
        &mut other_b,
        BootstrapKind::Request,
        4,
        &request(id_a.peer_id()),
    );
    let mut changed_offer = offer(id_b.peer_id());
    changed_offer[28] ^= 1;
    transfer(
        &mut other_b,
        &mut other_a,
        BootstrapKind::Offer,
        4,
        &changed_offer,
    );
    transfer(
        &mut other_a,
        &mut other_b,
        BootstrapKind::Accept,
        5,
        &accept(),
    );
    let other_b = other_b.into_pending().unwrap();
    assert_eq!(other_b.handoff_id(), b.handoff_id());
    assert_eq!(other_b.transcript(), b.transcript());
    assert_ne!(other_b.plan_digest(), b.plan_digest());

    let proof = a.into_client_tls_proof(A_EPOCH, ca).unwrap();
    let tag = proof.tag(A_EPOCH).unwrap();
    b.check_client_tag(B_EPOCH, cb, &tag).unwrap();
    assert!(matches!(
        other_b.check_client_tag(B_EPOCH, cb, &tag),
        Err(BootstrapError::Authentication)
    ));
}

#[test]
fn pending_proof_rejects_expiry_epoch_changes_reflection_and_other_connections() {
    let (_dir, id_a, id_b) = identities();
    let (a, b) = pending(id_a.peer_id(), id_b.peer_id());
    let (ca, _) = new_connection(&a, &b, &id_a, &id_b);
    assert!(matches!(
        a.into_tls_proof(A_EPOCH, &ca),
        Err(BootstrapError::Authentication)
    ));

    let (a, b) = pending(id_a.peer_id(), id_b.peer_id());
    let (mut ca, mut cb) = new_connection(&a, &b, &id_a, &id_b);
    let (mut other_a, mut other_b) = new_connection(&a, &b, &id_a, &id_b);
    handshake(&mut ca, &mut cb);
    handshake(&mut other_a, &mut other_b);
    let pa = a.into_tls_proof(A_EPOCH, &ca).unwrap();
    let pb = b.into_tls_proof(B_EPOCH, &other_b).unwrap();
    assert!(matches!(
        pa.verify_peer(A_EPOCH, &pb.tag(B_EPOCH).unwrap()),
        Err(BootstrapError::Authentication)
    ));

    let (a, b) = pending(id_a.peer_id(), id_b.peer_id());
    assert!(matches!(
        a.into_tls_proof(A_EPOCH + 1, &ca),
        Err(BootstrapError::Revoked)
    ));
    let mut pb = b.into_tls_proof(B_EPOCH, &cb).unwrap();
    assert!(matches!(pb.tag(B_EPOCH + 1), Err(BootstrapError::Revoked)));
    let tag_b = pb.tag(B_EPOCH).unwrap();
    pb.pending.deadline = Instant::now();
    assert!(matches!(
        pb.verify_peer(B_EPOCH, &tag_b),
        Err(BootstrapError::Expired)
    ));

    let (a, mut b) = pending(id_a.peer_id(), id_b.peer_id());
    b.deadline = Instant::now();
    assert!(matches!(
        b.into_tls_proof(B_EPOCH, &cb),
        Err(BootstrapError::Expired)
    ));
    let pa = a.into_tls_proof(A_EPOCH, &ca).unwrap();
    let tag_a = pa.tag(A_EPOCH).unwrap();
    assert!(matches!(
        pa.verify_peer(A_EPOCH, &tag_a),
        Err(BootstrapError::Authentication)
    ));

    let (a, b) = pending(id_a.peer_id(), id_b.peer_id());
    let pa = a.into_tls_proof(A_EPOCH, &ca).unwrap();
    let pb = b.into_tls_proof(B_EPOCH, &cb).unwrap();
    let tag_b = pb.tag(B_EPOCH).unwrap();
    assert!(matches!(
        pa.verify_peer(A_EPOCH + 1, &tag_b),
        Err(BootstrapError::Revoked)
    ));

    let (a, b) = pending(id_a.peer_id(), id_b.peer_id());
    let pa = a.into_tls_proof(A_EPOCH, &ca).unwrap();
    let pb = b.into_tls_proof(B_EPOCH, &cb).unwrap();
    let mut forged = pb.tag(B_EPOCH).unwrap();
    forged[0] ^= 1;
    assert!(matches!(
        pa.verify_peer(A_EPOCH, &forged),
        Err(BootstrapError::Authentication)
    ));
}
