use std::{fs, io::Cursor};

use rustls::{ClientConnection, Connection, ServerConnection, pki_types::ServerName};

use super::*;
use crate::{AuthenticatedPin, client_config, server_config};

#[test]
fn resume_rejects_an_unrelated_prologue() {
    let psk = [0xB4; 32];
    let mut foreign = SymmetricState::new(b"other protocol", &psk).unwrap();
    let init = send_init(&mut foreign, &generate_ephemeral().unwrap(), &[]).unwrap();
    let mut state = SymmetricState::new(&prologue([1; 32], [2; 32]), &psk).unwrap();
    let (remote, payload) = handshake_parts(&init).unwrap();
    assert!(matches!(
        receive_init(&mut state, remote, payload),
        Err(NoiseError::Authentication)
    ));
}

#[test]
#[allow(deprecated)] // ring's fixed entropy is only used with published, disposable keys.
fn cacophony_nnpsk0_25519_chachapoly_sha256() {
    // https://github.com/centromere/cacophony/blob/master/vectors/cacophony.txt
    // Matching protocol_name entry; Split keys independently derived from the same inputs.
    use ring::test::rand::FixedSliceRandom;
    let psk = b"This is my Austrian perspective!";
    let mut a = SymmetricState::new(b"John Galt", psk).unwrap();
    let mut b = SymmetricState::new(b"John Galt", psk).unwrap();
    let entropy_a =
        hex::decode("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a").unwrap();
    let entropy_b =
        hex::decode("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b").unwrap();
    let e_a = agreement::EphemeralPrivateKey::generate(
        &agreement::X25519,
        &FixedSliceRandom { bytes: &entropy_a },
    )
    .unwrap();
    let e_b = agreement::EphemeralPrivateKey::generate(
        &agreement::X25519,
        &FixedSliceRandom { bytes: &entropy_b },
    )
    .unwrap();
    let first = send_init(&mut a, &e_a, b"Ludwig von Mises").unwrap();
    assert_eq!(
        hex::encode(&first),
        concat!(
            "ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c794479",
            "b962b8aff8485742ac32f905ba45369e2465fb59e138a93d67a0d1266b6a54",
        )
    );
    let (public_a, ciphertext) = first.split_at(PUBLIC_LEN);
    assert_eq!(
        &**receive_init(&mut b, public_a, ciphertext).unwrap(),
        b"Ludwig von Mises"
    );
    let second = send_reply(&mut b, e_b, public_a, b"Murray Rothbard").unwrap();
    assert_eq!(
        hex::encode(&second),
        concat!(
            "95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843d",
            "6062704d5a9c422a8e834423f8c1feada7e8d0d910a1a2cd030fb584221e3",
        )
    );
    let (public_b, ciphertext) = second.split_at(PUBLIC_LEN);
    assert_eq!(
        &**receive_reply(&mut a, e_a, public_b, ciphertext).unwrap(),
        b"Murray Rothbard"
    );
    assert_eq!(
        hex::encode(a.transcript()),
        "f4d03dc34495c95729ea6de9e1b59004b59733102488b3e24bc441e0be208eaf"
    );
    assert_eq!(a.transcript(), b.transcript());
    assert_eq!(&*a.binding(), &*b.binding());

    let (mut a_send, mut a_recv) = a.split().unwrap();
    let (mut b_recv, mut b_send) = b.split().unwrap();
    assert_eq!(
        hex::encode(a_send.key_bytes()),
        "dd4b57b8fe1794ec39cacb41d56fc81d94af4420dae3734e13c6dbf5de55adb9"
    );
    assert_eq!(
        hex::encode(b_send.key_bytes()),
        "4d4781664f3a2365281b413ca2b5d0c5ef96e4c1ca680f44d544e2e94302dc65"
    );
    let a_msg = a_send.encrypt(b"", b"F. A. Hayek").unwrap();
    let b_msg = b_send.encrypt(b"", b"Carl Menger").unwrap();
    assert_eq!(
        hex::encode(&a_msg),
        "e632c3763d7669067383433197a3baddf146e9e70ad4b4e9e59e0f"
    );
    assert_eq!(
        hex::encode(&b_msg),
        "64c6bee32ea91c8474bb4c21d7a700109ad45af77b29764ba5eb1e"
    );
    assert_eq!(&**b_recv.decrypt(b"", &a_msg).unwrap(), b"F. A. Hayek");
    assert_eq!(&**a_recv.decrypt(b"", &b_msg).unwrap(), b"Carl Menger");
    assert!(a_recv.decrypt(b"", &b_msg).is_err());

    let a_payload = b"Jean-Baptiste Say";
    let b_payload = hex::decode("457567656e2042f6686d20766f6e2042617765726b").unwrap();
    let a_msg = a_send.encrypt(b"", a_payload).unwrap();
    let b_msg = b_send.encrypt(b"", &b_payload).unwrap();
    assert_eq!(
        hex::encode(&a_msg),
        "e2fa0bed0603b62d3ccac2ecabbf3fe33f3e86514909b323361626266cb2471cc8"
    );
    assert_eq!(
        hex::encode(&b_msg),
        "0c01dc9cec1fe4ddd692e8dd32188aa351088dc91183639a53b57aa4692b5ebdef8b8ca111"
    );
    assert_eq!(b_recv.decrypt(b"", &a_msg).unwrap().as_slice(), a_payload);
    assert_eq!(a_recv.decrypt(b"", &b_msg).unwrap().as_slice(), b_payload);
}

struct Pair {
    a: Identity,
    b: Identity,
    a_pins: PinStore,
    b_pins: PinStore,
    dir: tempfile::TempDir,
}

impl Pair {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let a = Identity::load_or_generate(&dir.path().join("a")).unwrap();
        let b = Identity::load_or_generate(&dir.path().join("b")).unwrap();
        let a_pins = PinStore::open(&dir.path().join("a-pins")).unwrap();
        let b_pins = PinStore::open(&dir.path().join("b-pins")).unwrap();
        a_pins.commit(AuthenticatedPin(b.peer_id())).unwrap();
        b_pins.commit(AuthenticatedPin(a.peer_id())).unwrap();
        Self {
            a,
            b,
            a_pins,
            b_pins,
            dir,
        }
    }

    fn client(&self) -> ClientConnection {
        ClientConnection::new(
            client_config(&self.a, &self.a_pins, self.b.peer_id()).unwrap(),
            ServerName::try_from("peer-connection.invalid").unwrap(),
        )
        .unwrap()
    }

    fn tls(&self) -> (ClientConnection, ServerConnection) {
        let mut client = Connection::Client(self.client());
        let mut server = Connection::Server(
            ServerConnection::new(server_config(&self.b, &self.b_pins).unwrap()).unwrap(),
        );
        loop {
            pump(&mut client, &mut server);
            pump(&mut server, &mut client);
            if !client.is_handshaking() && !server.is_handshaking() {
                let (Connection::Client(client), Connection::Server(server)) = (client, server)
                else {
                    unreachable!("fixed TLS connection roles")
                };
                return (client, server);
            }
        }
    }

    fn provision(&self) {
        let a_epoch = self.a_pins.noise_epoch(self.b.peer_id()).unwrap();
        let b_epoch = self.b_pins.noise_epoch(self.a.peer_id()).unwrap();
        let (client, server) = self.tls();
        self.a_pins
            .install_noise_psk_as_client(&self.a, self.b.peer_id(), a_epoch, &client)
            .unwrap();
        self.b_pins
            .install_noise_psk_as_server(&self.b, self.a.peer_id(), b_epoch, &server)
            .unwrap();
    }

    fn start(&self) -> (NoiseInitiator, [u8; HANDSHAKE_LEN]) {
        NoiseInitiator::start(&self.a, &self.a_pins, self.b.peer_id()).unwrap()
    }

    fn reply(&self, init: &[u8]) -> Result<(NoiseResponder, [u8; HANDSHAKE_LEN]), NoiseError> {
        NoiseResponder::reply(&self.b, &self.b_pins, None, init)
    }
}

fn pump(src: &mut Connection, dst: &mut Connection) {
    while src.wants_write() {
        let mut bytes = Vec::new();
        src.write_tls(&mut bytes).unwrap();
        let length = bytes.len() as u64;
        let mut incoming = Cursor::new(bytes);
        while incoming.position() < length {
            dst.read_tls(&mut incoming).unwrap();
            dst.process_new_packets().unwrap();
        }
    }
}

const REQUEST: &[u8] = &[0, 1, 1, 0];

#[test]
fn d1_matches_both_directions_and_invalidates_revoked_material() {
    let pair = Pair::new();
    let a = pair.a.peer_id();
    let b = pair.b.peer_id();
    assert_eq!(pair.a_pins.paired_peers(), vec![(b, false)]);
    pair.provision();
    assert_eq!(pair.a_pins.paired_peers(), vec![(b, true)]);
    let normal = pair
        .a_pins
        .discovery_hint(&pair.a, 0x1e, [0; 4], 0, None)
        .unwrap();
    assert_eq!(
        pair.b_pins.discovery_matches(&pair.b, normal).unwrap(),
        vec![a]
    );
    let directed = pair
        .b_pins
        .discovery_hint(&pair.b, 0x1f, [1; 4], 0, Some((0x1234, Some(a))))
        .unwrap();
    assert_eq!(directed.bytes()[1], 0x3f);
    assert_eq!(directed.bytes()[6..8], [0x12, 0x34]);
    assert_eq!(
        pair.a_pins.discovery_matches(&pair.a, directed).unwrap(),
        vec![b]
    );
    pair.a_pins.revoke_noise_psk(b).unwrap();
    assert_eq!(
        pair.a_pins.discovery_matches(&pair.a, directed).unwrap(),
        Vec::<[u8; 32]>::new()
    );
    assert!(
        pair.a_pins
            .discovery_hint(&pair.a, 0x1e, [2; 4], 0, Some((1, Some(b))))
            .is_err()
    );
    pair.a_pins.revoke(b).unwrap();
    assert_eq!(pair.a_pins.paired_peers(), Vec::<([u8; 32], bool)>::new());
}

#[test]
fn directed_resume_survives_anonymous_exhaustion_and_replay_after_reopen() {
    let pair = Pair::new();
    pair.provision();
    for _ in 0..32 {
        assert!(pair.reply(&[0; HANDSHAKE_LEN]).is_err());
    }
    let (client, init) = pair.start();
    assert!(matches!(pair.reply(&init), Err(NoiseError::RateLimited)));
    let (server, reply) =
        NoiseResponder::reply(&pair.b, &pair.b_pins, Some(pair.a.peer_id()), &init).unwrap();
    let request = client
        .finish(&reply)
        .unwrap()
        .seal(BootstrapKind::Request, 2, REQUEST)
        .unwrap();
    drop(server.confirm(2, &request).unwrap());
    drop(pair.b_pins);
    let reopened = PinStore::open(&pair.dir.path().join("b-pins")).unwrap();
    assert!(matches!(
        NoiseResponder::reply(&pair.b, &reopened, None, &init),
        Err(NoiseError::Replay)
    ));
}

#[test]
fn authenticates_request_once_and_never_reuses_reply_keys() {
    let pair = Pair::new();
    assert!(matches!(
        NoiseInitiator::start(&pair.a, &pair.a_pins, pair.b.peer_id()),
        Err(NoiseError::NoPsk)
    ));
    pair.provision();
    let before = fs::read(pair.dir.path().join("b-pins")).unwrap();
    let (a, init) = pair.start();
    let (b, reply) = pair.reply(&init).unwrap();
    let (b_other, other_reply) = pair.reply(&init).unwrap();
    assert_ne!(reply, other_reply);
    assert_eq!(before, fs::read(pair.dir.path().join("b-pins")).unwrap());
    let mut a = a.finish(&reply).unwrap();
    let request = a.seal(BootstrapKind::Request, 2, REQUEST).unwrap();
    assert!(b_other.confirm(2, &request).is_err());
    let (channel, plaintext, peer) = b.confirm_with_peer(2, &request).unwrap();
    assert_eq!(peer, pair.a.peer_id());
    assert_eq!(&**plaintext, REQUEST);
    assert!(matches!(pair.reply(&init), Err(NoiseError::Replay)));
    let epoch = pair.b_pins.noise_epoch(peer).unwrap();
    channel.validate_resume_epoch(epoch).unwrap();
    assert!(matches!(
        channel.validate_resume_epoch(epoch.wrapping_add(1)),
        Err(BootstrapError::Revoked)
    ));
    pair.provision();
    assert!(matches!(
        channel.validate_resume_epoch(epoch),
        Err(BootstrapError::Revoked)
    ));
}

#[test]
fn rejects_tampering_wrong_roles_and_low_order_ephemerals() {
    let pair = Pair::new();
    pair.provision();
    let (a, init) = pair.start();
    assert!(pair.reply(&init[..47]).is_err());
    let mut corrupted = init;
    corrupted[47] ^= 1;
    assert!(pair.reply(&corrupted).is_err());
    assert!(NoiseResponder::reply(&pair.a, &pair.a_pins, None, &init).is_err());

    let (_, mut reply) = pair.reply(&init).unwrap();
    reply[47] ^= 1;
    assert!(a.finish(&reply).is_err());
    let (a, init) = pair.start();
    let (b, reply) = pair.reply(&init).unwrap();
    let mut a = a.finish(&reply).unwrap();
    let mut ciphertext = a.seal(BootstrapKind::Request, 2, REQUEST).unwrap();
    ciphertext[0] ^= 1;
    assert!(b.confirm(2, &ciphertext).is_err());
    assert!(pair.reply(&init).is_ok());

    let (_, key) = pair
        .a_pins
        .noise_candidates(&pair.a, Some(pair.b.peer_id()))
        .unwrap()
        .pop()
        .unwrap();
    let mut state =
        SymmetricState::new(&prologue(pair.a.peer_id(), pair.b.peer_id()), &key).unwrap();
    let mut low_order = vec![0; PUBLIC_LEN];
    state.mix_ephemeral(&low_order).unwrap();
    low_order.extend(state.encrypt_payload(&[]).unwrap());
    assert!(matches!(
        pair.reply(&low_order),
        Err(NoiseError::Authentication)
    ));
}

#[test]
fn m_tls_psk_rotation_rejects_stale_epoch_wrong_peer_and_wrong_psk() {
    let pair = Pair::new();
    let peer_a = pair.a.peer_id();
    let peer_b = pair.b.peer_id();
    let epoch_a = pair.a_pins.noise_epoch(peer_b).unwrap();
    let epoch_b = pair.b_pins.noise_epoch(peer_a).unwrap();
    assert!(matches!(
        pair.a_pins
            .install_noise_psk_as_client(&pair.a, peer_b, epoch_a, &pair.client()),
        Err(NoiseError::Security(Error::Authentication))
    ));
    pair.provision();
    let (client, server) = pair.tls();
    assert!(matches!(
        pair.a_pins
            .install_noise_psk_as_client(&pair.a, [42; 32], epoch_a, &client),
        Err(NoiseError::Security(Error::Authentication))
    ));
    assert!(matches!(
        pair.b_pins
            .install_noise_psk_as_server(&pair.b, peer_a, epoch_b, &server),
        Err(NoiseError::StalePin)
    ));
    let (_, old_init) = pair.start();
    let current_b = pair.b_pins.noise_epoch(peer_a).unwrap();
    pair.b_pins
        .install_noise_psk_as_server(&pair.b, peer_a, current_b, &server)
        .unwrap();
    assert!(matches!(
        pair.reply(&old_init),
        Err(NoiseError::Authentication)
    ));
    let current_a = pair.a_pins.noise_epoch(peer_b).unwrap();
    pair.a_pins
        .install_noise_psk_as_client(&pair.a, peer_b, current_a, &client)
        .unwrap();
    let rotated_a = pair.a_pins.noise_epoch(peer_b).unwrap();
    assert!(matches!(
        pair.a_pins
            .install_noise_psk_as_client(&pair.a, peer_b, rotated_a, &client),
        Err(NoiseError::ReusedPsk)
    ));
    let (_, new_init) = pair.start();
    assert!(pair.reply(&new_init).is_ok());
}

#[test]
fn revocation_invalidates_pending_and_active_channels() {
    let pair = Pair::new();
    pair.provision();
    let (a, init) = pair.start();
    let (b, reply) = pair.reply(&init).unwrap();
    let mut a = a.finish(&reply).unwrap();
    let request = a.seal(BootstrapKind::Request, 2, REQUEST).unwrap();
    assert!(pair.b_pins.revoke_noise_psk(pair.a.peer_id()).unwrap());
    assert!(pair.b_pins.contains(pair.a.peer_id()));
    assert!(matches!(b.confirm(2, &request), Err(NoiseError::StalePin)));
    assert!(pair.reply(&init).is_err());
    drop(pair.tls());

    pair.provision();
    let (a, init) = pair.start();
    let (_, reply) = pair.reply(&init).unwrap();
    let mut a = a.finish(&reply).unwrap();
    assert!(pair.a_pins.revoke(pair.b.peer_id()).unwrap());
    assert!(matches!(
        a.seal(BootstrapKind::Request, 2, REQUEST),
        Err(BootstrapError::Revoked)
    ));
}

#[test]
fn accepted_noise_handoff_proves_tls_and_rechecks_revocation() {
    let pair = Pair::new();
    pair.provision();
    let (a, init) = pair.start();
    let (b, reply) = pair.reply(&init).unwrap();
    let mut a = a.finish(&reply).unwrap();
    let request = a.seal(BootstrapKind::Request, 2, REQUEST).unwrap();
    let (mut b, _) = b.confirm(2, &request).unwrap();

    let handoff = [7; 16];
    let mut offer = [0; 32];
    offer[..16].copy_from_slice(&handoff);
    offer[16..].copy_from_slice(&[0, 10, 1, 1, 0, 0, 0, 192, 168, 6, 1, 10, 1, 0, 0, 0]);
    let offer = b.seal(BootstrapKind::Offer, 2, &offer).unwrap();
    a.open(BootstrapKind::Offer, 2, &offer).unwrap();
    let mut accept = [1; 17];
    accept[..16].copy_from_slice(&handoff);
    let accept = a.seal(BootstrapKind::Accept, 3, &accept).unwrap();
    b.open(BootstrapKind::Accept, 3, &accept).unwrap();

    let a = a.into_pending().unwrap();
    let b = b.into_pending().unwrap();
    assert_eq!(a.peer_id(), pair.b.peer_id());
    assert_eq!(b.peer_id(), pair.a.peer_id());
    assert_eq!(a.transcript(), b.transcript());
    assert_eq!(a.plan_digest(), b.plan_digest());
    let (a_epoch, b_epoch) = (a.revocation_epoch(), b.revocation_epoch());
    let (ca, cb) = pair.tls();
    let a = a.into_tls_proof(a_epoch, &Connection::Client(ca)).unwrap();
    let b = b.into_tls_proof(b_epoch, &Connection::Server(cb)).unwrap();
    let (a_tag, b_tag) = (a.tag(a_epoch).unwrap(), b.tag(b_epoch).unwrap());
    assert!(a.verify_peer(a_epoch, &b_tag).unwrap().is_none());
    pair.b_pins.revoke_noise_psk(pair.a.peer_id()).unwrap();
    assert!(matches!(
        b.verify_peer(b_epoch, &a_tag),
        Err(BootstrapError::Revoked)
    ));
}

#[test]
fn reopens_wrapped_psk_and_rejects_a_different_local_identity() {
    let Pair {
        a,
        b,
        a_pins,
        b_pins,
        dir,
    } = {
        let pair = Pair::new();
        pair.provision();
        pair
    };
    let path = dir.path().join("b-pins");
    let epoch = b_pins.noise_epoch(a.peer_id()).unwrap();
    let (_, psk) = b_pins
        .noise_candidates(&b, Some(a.peer_id()))
        .unwrap()
        .pop()
        .unwrap();
    assert!(
        !fs::read(&path)
            .unwrap()
            .windows(32)
            .any(|window| window == psk.as_slice())
    );
    drop(b_pins);
    let b = Identity::load_or_generate(&dir.path().join("b")).unwrap();
    let b_pins = PinStore::open(&path).unwrap();
    assert_eq!(b_pins.noise_epoch(a.peer_id()), Some(epoch));
    let (_, init) = NoiseInitiator::start(&a, &a_pins, b.peer_id()).unwrap();
    assert!(NoiseResponder::reply(&b, &b_pins, None, &init).is_ok());

    let wrong = Identity::load_or_generate(&dir.path().join("wrong")).unwrap();
    assert!(NoiseResponder::reply(&wrong, &b_pins, None, &init).is_err());
    assert!(b_pins.contains(a.peer_id()));
}
