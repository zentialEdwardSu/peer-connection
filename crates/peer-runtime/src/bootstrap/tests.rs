use std::{
    fs,
    net::Ipv4Addr,
    path::Path,
    time::{Duration, Instant},
};

use peer_proto::bootstrap::{
    BootstrapAccept, BootstrapCapabilities, BootstrapMode, BootstrapOffer, BootstrapRequest,
    BootstrapRole, Reassembler, WifiBand,
};
use peer_security::{
    Identity, PeerId, PinStore,
    bootstrap::{
        BootstrapHello, BootstrapRole as HandshakeRole, SpakeConfirmation, SpakeExchange,
        SpakeInvitation,
    },
    client_config,
    noise::NoiseInitiator,
    server_config,
};
use rustls::{ClientConnection, Connection, ServerConnection, pki_types::ServerName};

use super::*;

const A_PEER: [u8; 32] = [0xa; 32];
const B_PEER: [u8; 32] = [0xb; 32];
const TIMEOUT: Duration = Duration::from_secs(10);

struct Link {
    mtu: u16,
    at: Instant,
    a_rx: Reassembler,
    b_rx: Reassembler,
}

impl Link {
    fn new(mtu: u16) -> Self {
        Self {
            mtu,
            at: Instant::now(),
            a_rx: Reassembler::new_secure(TIMEOUT),
            b_rx: Reassembler::new_secure(TIMEOUT),
        }
    }

    fn carry(&mut self, sender: HandshakeRole, record: &Record) -> Record {
        let receiver = match sender {
            HandshakeRole::Initiator => &mut self.b_rx,
            HandshakeRole::Responder => &mut self.a_rx,
        };
        let fragments = bootstrap::encode(record, self.mtu).unwrap();
        let (last, earlier) = fragments.split_last().unwrap();
        for fragment in earlier {
            assert_eq!(receiver.push(self.at, self.mtu, fragment), Ok(None));
        }
        receiver.push(self.at, self.mtu, last).unwrap().unwrap()
    }

    fn flight(&mut self, sender: HandshakeRole, kind: RecordKind, payload: &[u8]) -> Record {
        self.carry(sender, &encode_handshake(kind, payload).unwrap())
    }
}

fn pair(link: &mut Link) -> (SecureBootstrap, SecureBootstrap) {
    use HandshakeRole::{Initiator, Responder};
    use RecordKind::{ConfirmA, ConfirmB, PairHelloA, PairHelloB, SpakePointA, SpakePointB};

    let capabilities = BootstrapCapabilities::WIFI_DIRECT.bits();
    let hello_a = BootstrapHello::generate(capabilities).unwrap();
    let hello_b = BootstrapHello::generate(capabilities).unwrap();
    let inbound_b = link.flight(Initiator, PairHelloA, &hello_a.encode());
    let inbound_a = link.flight(Responder, PairHelloB, &hello_b.encode());
    let remote_a =
        BootstrapHello::decode(decode_handshake(PairHelloB, &inbound_a).unwrap()).unwrap();
    let remote_b =
        BootstrapHello::decode(decode_handshake(PairHelloA, &inbound_b).unwrap()).unwrap();

    let invitation_a = SpakeInvitation::new("123456", TIMEOUT).unwrap();
    let invitation_b = SpakeInvitation::new("123456", TIMEOUT).unwrap();
    let exchange_a =
        SpakeExchange::start(Initiator, hello_a, remote_a, invitation_a, A_PEER, 0).unwrap();
    let exchange_b =
        SpakeExchange::start(Responder, hello_b, remote_b, invitation_b, B_PEER, 0).unwrap();
    let inbound_b = link.flight(Initiator, SpakePointA, exchange_a.point().unwrap());
    let inbound_a = link.flight(Responder, SpakePointB, exchange_b.point().unwrap());
    let a = exchange_a
        .receive(decode_handshake(SpakePointB, &inbound_a).unwrap())
        .unwrap();
    let b = exchange_b
        .receive(decode_handshake(SpakePointA, &inbound_b).unwrap())
        .unwrap();
    let (SpakeConfirmation::Initiator(a), SpakeConfirmation::Responder(b)) = (a, b) else {
        panic!("unexpected confirmation roles");
    };

    let (tag_a, a) = a.send().unwrap();
    let inbound_b = link.flight(Initiator, ConfirmA, &tag_a);
    let (tag_b, b) = b
        .receive(decode_handshake(ConfirmA, &inbound_b).unwrap())
        .unwrap();
    let inbound_a = link.flight(Responder, ConfirmB, &tag_b);
    let a = a
        .receive(decode_handshake(ConfirmB, &inbound_a).unwrap())
        .unwrap();
    (SecureBootstrap::new(a), SecureBootstrap::new(b))
}

fn request() -> BootstrapRequest {
    BootstrapRequest {
        capabilities: BootstrapCapabilities::WIFI_DIRECT,
        mode: BootstrapMode::P2p,
        peer_id: Some(A_PEER),
    }
}

#[test]
fn spake_and_typed_handoff_round_trip_over_gatt() {
    for mtu in [23, 247, 517] {
        let mut link = Link::new(mtu);
        let (mut a, mut b) = pair(&mut link);

        let request = BootstrapMessage::Request(request());
        let outbound = a.seal(4, &request).unwrap();
        let received = link.carry(HandshakeRole::Initiator, &outbound);
        b.open(&received, |message| assert_eq!(message, request))
            .unwrap();

        let handoff_id = new_handoff_id().unwrap();
        let offer = BootstrapMessage::Offer(BootstrapOffer {
            handoff_id,
            ttl_seconds: 120,
            role: BootstrapRole::GroupOwner,
            mode: BootstrapMode::P2p,
            band: WifiBand::Ghz5,
            channel: 149,
            address: Ipv4Addr::new(192, 168, 49, 1),
            port: 7405,
            ssid: b"group\xff",
            passphrase: b"test-key",
            peer_id: Some(B_PEER),
        });
        let outbound = b.seal(4, &offer).unwrap();
        let received = link.carry(HandshakeRole::Responder, &outbound);
        let accept = a
            .open(&received, |message| {
                assert_eq!(message, offer);
                let BootstrapMessage::Offer(offer) = message else {
                    panic!("expected offer")
                };
                BootstrapAccept {
                    handoff_id: offer.handoff_id,
                }
            })
            .unwrap();

        let accept = BootstrapMessage::Accept(accept);
        let outbound = a.seal(5, &accept).unwrap();
        let received = link.carry(HandshakeRole::Initiator, &outbound);
        b.open(&received, |message| assert_eq!(message, accept))
            .unwrap();

        let a = a.into_pending().unwrap();
        let b = b.into_pending().unwrap();
        assert_eq!(a.peer_id(), B_PEER);
        assert_eq!(b.peer_id(), A_PEER);
        assert_eq!(&a.handoff_id(), handoff_id.as_bytes());
        assert_eq!(a.handoff_id(), b.handoff_id());
        assert_eq!(a.transcript(), b.transcript());
        assert_eq!(a.plan_digest(), b.plan_digest());
    }
}

#[test]
fn rejects_replaced_handshake_kind_sequence_and_length() {
    for (expected, replacement, size) in [
        (RecordKind::PairHelloA, RecordKind::PairHelloB, 36),
        (RecordKind::SpakePointB, RecordKind::SpakePointA, 65),
        (RecordKind::ConfirmA, RecordKind::ConfirmB, 32),
        (RecordKind::ResumeReply, RecordKind::ResumeInit, 48),
    ] {
        let bad_kind = encode_handshake(replacement, &vec![0xf2; size]).unwrap();
        assert!(matches!(
            decode_handshake(expected, &bad_kind),
            Err(Error::Security(BootstrapError::State))
        ));
        let record = encode_handshake(expected, &bad_kind.payload).unwrap();
        let bad_sequence = Record {
            sequence: record.sequence + 1,
            ..record.clone()
        };
        assert!(matches!(
            decode_handshake(expected, &bad_sequence),
            Err(Error::Security(BootstrapError::State))
        ));
        let mut bad_length = record;
        bad_length.payload.pop();
        assert!(matches!(
            decode_handshake(expected, &bad_length),
            Err(Error::Wire(bootstrap::Error::Malformed))
        ));
    }
    assert!(matches!(
        encode_handshake(RecordKind::EncryptedRequest, &[]),
        Err(Error::Wire(bootstrap::Error::WrongMode))
    ));
}

#[test]
fn malformed_ciphertext_never_reaches_the_typed_callback() {
    let mut link = Link::new(23);
    let (mut a, mut b) = pair(&mut link);
    let record = a.seal(4, &BootstrapMessage::Request(request())).unwrap();
    let mut forged = link.carry(HandshakeRole::Initiator, &record);
    forged.payload[0] ^= 0x80;
    assert!(matches!(
        b.open::<()>(&forged, |_| panic!("invalid ciphertext decoded")),
        Err(Error::Security(BootstrapError::Authentication))
    ));
    assert!(matches!(
        b.open::<()>(&record, |_| panic!("invalid channel reopened")),
        Err(Error::Security(BootstrapError::State))
    ));
}

fn legacy_pin(path: &Path, peer: PeerId) -> PinStore {
    fs::write(path, [b"PC-PINS\x01", peer.as_slice()].concat()).unwrap();
    PinStore::open(path).unwrap()
}

fn transfer_tls(from: &mut Connection, to: &mut Connection) {
    let mut output = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut output).unwrap();
    }
    let mut input = output.as_slice();
    while !input.is_empty() {
        to.read_tls(&mut input).unwrap();
        to.process_new_packets().unwrap();
    }
}

pub(super) fn noise_tls(
    a: &Identity,
    b: &Identity,
    a_pins: &PinStore,
    b_pins: &PinStore,
) -> (ClientConnection, ServerConnection) {
    let mut client = Connection::Client(
        ClientConnection::new(
            client_config(a, a_pins, b.peer_id()).unwrap(),
            ServerName::try_from("peer-connection.invalid").unwrap(),
        )
        .unwrap(),
    );
    let mut server =
        Connection::Server(ServerConnection::new(server_config(b, b_pins).unwrap()).unwrap());
    for _ in 0..8 {
        transfer_tls(&mut client, &mut server);
        transfer_tls(&mut server, &mut client);
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    let (Connection::Client(client), Connection::Server(server)) = (client, server) else {
        panic!("unexpected TLS roles")
    };
    (client, server)
}

fn provision_noise(a: &Identity, b: &Identity, a_pins: &PinStore, b_pins: &PinStore) {
    let (client, server) = noise_tls(a, b, a_pins, b_pins);
    let a_epoch = a_pins.noise_epoch(b.peer_id()).unwrap();
    let b_epoch = b_pins.noise_epoch(a.peer_id()).unwrap();
    a_pins
        .install_noise_psk_as_client(a, b.peer_id(), a_epoch, &client)
        .unwrap();
    b_pins
        .install_noise_psk_as_server(b, a.peer_id(), b_epoch, &server)
        .unwrap();
}

#[test]
fn noise_responder_releases_only_an_authenticated_typed_request() {
    use HandshakeRole::{Initiator, Responder};
    use RecordKind::{ResumeInit, ResumeReply};

    let directory = tempfile::tempdir().unwrap();
    let a_id = Identity::load_or_generate(&directory.path().join("a")).unwrap();
    let b_id = Identity::load_or_generate(&directory.path().join("b")).unwrap();
    let a_pins = legacy_pin(&directory.path().join("a-pins"), b_id.peer_id());
    let b_pins = legacy_pin(&directory.path().join("b-pins"), a_id.peer_id());
    provision_noise(&a_id, &b_id, &a_pins, &b_pins);

    for mtu in [23, 247, 517] {
        let mut link = Link::new(mtu);
        let (a, init) = NoiseInitiator::start(&a_id, &a_pins, b_id.peer_id()).unwrap();
        let inbound = link.flight(Initiator, ResumeInit, &init);
        let init = decode_handshake(ResumeInit, &inbound).unwrap();
        let reply = || NoiseResponder::reply(&b_id, &b_pins, Some(a_id.peer_id()), init);
        let (b, reply_bytes) = reply().unwrap();
        let inbound = link.flight(Responder, ResumeReply, &reply_bytes);
        let mut a = SecureBootstrap::new(
            a.finish(decode_handshake(ResumeReply, &inbound).unwrap())
                .unwrap(),
        );
        let expected = BootstrapRequest {
            peer_id: None,
            ..request()
        };
        let encrypted = a
            .seal(
                RESUME_REQUEST_SEQUENCE,
                &BootstrapMessage::Request(expected),
            )
            .unwrap();
        let inbound = link.carry(Initiator, &encrypted);
        for (kind, sequence) in [
            (RecordKind::EncryptedOffer, inbound.sequence),
            (inbound.kind, inbound.sequence + 1),
        ] {
            let (provisional, _) = reply().unwrap();
            let invalid = Record {
                kind,
                sequence,
                ..inbound.clone()
            };
            assert!(matches!(
                SecureBootstrap::confirm_resume(provisional, &invalid),
                Err(Error::Security(BootstrapError::State)),
            ));
        }
        let (_, authenticated_request) = SecureBootstrap::confirm_resume(b, &inbound).unwrap();
        assert_eq!(authenticated_request, expected);
        assert!(matches!(reply(), Err(NoiseError::Replay)));
    }
}
