use std::{
    fmt,
    sync::{Arc, OnceLock},
};

use ring::digest;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, verify_tls13_signature_with_raw_key},
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::{
        ClientHello, NoServerSessionStorage, ResolvesServerCert,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::CertifiedKey,
    version::TLS13,
};

use crate::{Error, Identity, PeerId, PendingPin, PinStore, storage::ED25519_SPKI_PREFIX};

/// The sole permitted V5 application-layer protocol negotiation identifier.
pub const ALPN: &[u8] = b"peer-connection/5";

/// Validate canonical Ed25519 DER `SubjectPublicKeyInfo` framing and hash it.
///
/// # Errors
///
/// Returns an error for a noncanonical encoding or other public key algorithm.
pub fn peer_id_from_spki(spki: &[u8]) -> Result<PeerId, Error> {
    if spki.len() != ED25519_SPKI_PREFIX.len() + 32 || !spki.starts_with(ED25519_SPKI_PREFIX) {
        return Err(Error::InvalidSpki);
    }
    digest::digest(&digest::SHA256, spki)
        .as_ref()
        .try_into()
        .map_err(|_| Error::InvalidSpki)
}

/// Order of TLS 1.3 cipher suites offered by the ring provider.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SuiteOrder {
    /// AES-256-GCM, AES-128-GCM, then ChaCha20-Poly1305.
    Baseline,
    /// Prefer ChaCha20-Poly1305 on ARM32 and AES-128-GCM on `x86_64` and `AArch64`.
    #[default]
    Architecture,
}

/// TLS suite ordering and server negotiation policy for controlled comparisons.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsPolicy {
    /// Local cipher suite order.
    pub order: SuiteOrder,
    /// When enabled, the server selects the first mutually supported suite in its own order.
    pub prefer_server: bool,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            order: SuiteOrder::Architecture,
            prefer_server: cfg!(target_arch = "arm"),
        }
    }
}

#[allow(deprecated)] // V5 uses the ring provider.
fn provider(order: SuiteOrder) -> Arc<CryptoProvider> {
    use rustls::CipherSuite::{TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256};
    static BASELINE: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    static ARCHITECTURE: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    match order {
        SuiteOrder::Baseline => {
            BASELINE.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        }
        SuiteOrder::Architecture => ARCHITECTURE.get_or_init(|| {
            let mut config = (*provider(SuiteOrder::Baseline)).clone();
            let preferred = if cfg!(target_arch = "arm") {
                [TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_128_GCM_SHA256]
            } else if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
                [TLS13_AES_128_GCM_SHA256, TLS13_CHACHA20_POLY1305_SHA256]
            } else {
                return provider(SuiteOrder::Baseline);
            };
            config.cipher_suites.sort_by_key(|suite| {
                preferred
                    .iter()
                    .position(|&id| id == suite.suite())
                    .unwrap_or(preferred.len())
            });
            Arc::new(config)
        }),
    }
    .clone()
}

enum Trust {
    Pending(PeerId),
    Persistent {
        pins: PinStore,
        expected: Option<PeerId>,
    },
}

struct Verifier {
    local_peer: PeerId,
    trust: Trust,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PinnedEd25519Verifier")
            .finish_non_exhaustive()
    }
}

impl Verifier {
    fn new(local_peer: PeerId, trust: Trust, order: SuiteOrder) -> Arc<Self> {
        Arc::new(Self {
            local_peer,
            trust,
            provider: provider(order),
        })
    }

    fn check(
        &self,
        key: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), rustls::Error> {
        if !intermediates.is_empty() {
            return Err(CertificateError::BadEncoding.into());
        }
        let peer = peer_id_from_spki(key.as_ref()).map_err(|_| CertificateError::BadEncoding)?;
        let trusted = match &self.trust {
            Trust::Pending(expected) => peer == *expected,
            Trust::Persistent { pins, expected } => {
                expected.is_none_or(|expected| peer == expected) && pins.contains(peer)
            }
        };
        if peer == self.local_peer || !trusted {
            return Err(CertificateError::UnknownIssuer.into());
        }
        Ok(())
    }

    fn verify_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if signature.scheme != SignatureScheme::ED25519 {
            return Err(CertificateError::BadSignature.into());
        }
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(key.as_ref()),
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(CertificateError::BadSignature.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, key, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Verifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity, intermediates)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(CertificateError::BadSignature.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_signature(message, key, sig)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct ServerKey(Arc<CertifiedKey>);

impl ResolvesServerCert for ServerKey {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        hello
            .alpn()?
            .any(|protocol| protocol == ALPN)
            .then(|| Arc::clone(&self.0))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

/// Build a mutual TLS client restricted to the requested persisted peer.
///
/// Verify the negotiated ALPN after each handshake before sending or accepting application data.
///
/// # Errors
///
/// Returns an error for an unknown peer or failed TLS configuration.
pub fn client_config(
    identity: &Identity,
    store: &PinStore,
    expected: PeerId,
) -> Result<Arc<ClientConfig>, Error> {
    client_config_with_policy(identity, store, expected, TlsPolicy::default())
}

/// Builds a pinned client configuration with a selected cipher suite order.
///
/// # Errors
///
/// Returns an error for an unknown peer or failed TLS configuration.
pub fn client_config_with_policy(
    identity: &Identity,
    store: &PinStore,
    expected: PeerId,
    policy: TlsPolicy,
) -> Result<Arc<ClientConfig>, Error> {
    if !store.contains(expected) {
        return Err(Error::UnknownPeer);
    }
    client(
        identity,
        Trust::Persistent {
            pins: store.clone(),
            expected: Some(expected),
        },
        policy,
    )
}

/// Build a mutual TLS server that authenticates against the live persisted pins.
///
/// # Errors
///
/// Returns an error if TLS configuration fails.
pub fn server_config(identity: &Identity, store: &PinStore) -> Result<Arc<ServerConfig>, Error> {
    server_config_with_policy(identity, store, TlsPolicy::default())
}

/// Builds a pinned server configuration with the selected cipher suite policy.
///
/// # Errors
///
/// Returns an error if TLS configuration fails.
pub fn server_config_with_policy(
    identity: &Identity,
    store: &PinStore,
    policy: TlsPolicy,
) -> Result<Arc<ServerConfig>, Error> {
    server(
        identity,
        Trust::Persistent {
            pins: store.clone(),
            expected: None,
        },
        policy,
    )
}

/// Build an outbound one-time proof configuration from a PAKE-confirmed pin.
///
/// Consume the pending pin with [`PendingPin::authenticate`] after the handshake.
///
/// # Errors
///
/// Returns an error if TLS configuration fails.
pub fn pending_client_config(
    identity: &Identity,
    pending: &PendingPin,
) -> Result<Arc<ClientConfig>, Error> {
    client(
        identity,
        Trust::Pending(pending.peer_id()),
        TlsPolicy::default(),
    )
}

/// Build an inbound one-time proof configuration from a PAKE-confirmed pin.
///
/// Consume the pending pin with [`PendingPin::authenticate`] after the handshake.
///
/// # Errors
///
/// Returns an error if TLS configuration fails.
pub fn pending_server_config(
    identity: &Identity,
    pending: &PendingPin,
) -> Result<Arc<ServerConfig>, Error> {
    server(
        identity,
        Trust::Pending(pending.peer_id()),
        TlsPolicy::default(),
    )
}

fn client(
    identity: &Identity,
    trust: Trust,
    policy: TlsPolicy,
) -> Result<Arc<ClientConfig>, Error> {
    let verifier = Verifier::new(identity.peer_id(), trust, policy.order);
    let mut config = ClientConfig::builder_with_provider(Arc::clone(&verifier.provider))
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            Arc::clone(&identity.certified_key),
        )));
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

fn server(
    identity: &Identity,
    trust: Trust,
    policy: TlsPolicy,
) -> Result<Arc<ServerConfig>, Error> {
    let verifier = Verifier::new(identity.peer_id(), trust, policy.order);
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&verifier.provider))
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(ServerKey(Arc::clone(&identity.certified_key))));
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.ignore_client_order = policy.prefer_server;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.send_half_rtt_data = false;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use rustls::{ClientConnection, Connection, HandshakeKind, ServerConnection, quic};
    use tempfile::TempDir;

    use super::*;
    use crate::{AuthenticatedPin, Pairing, Role};

    fn setup() -> (TempDir, Identity, Identity, Identity) {
        let directory = tempfile::tempdir().unwrap();
        let a = Identity::load_or_generate(&directory.path().join("a")).unwrap();
        let b = Identity::load_or_generate(&directory.path().join("b")).unwrap();
        let c = Identity::load_or_generate(&directory.path().join("c")).unwrap();
        (directory, a, b, c)
    }

    fn name() -> ServerName<'static> {
        ServerName::try_from("peer-connection.invalid").unwrap()
    }

    fn pump(src: &mut Connection, dst: &mut Connection) -> Result<(), rustls::Error> {
        while src.wants_write() {
            let mut bytes = Vec::new();
            src.write_tls(&mut bytes).unwrap();
            let mut input = Cursor::new(bytes);
            while input.position() < input.get_ref().len() as u64 {
                dst.read_tls(&mut input).unwrap();
                dst.process_new_packets()?;
            }
        }
        Ok(())
    }

    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> Result<(Connection, Connection), rustls::Error> {
        let mut client = Connection::Client(ClientConnection::new(client, name())?);
        let mut server = Connection::Server(ServerConnection::new(server)?);
        for _ in 0..32 {
            pump(&mut client, &mut server)?;
            pump(&mut server, &mut client)?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok((client, server));
            }
        }
        panic!("handshake did not finish");
    }

    #[test]
    fn local_key_is_rejected_even_when_pinned() {
        let (_dir, a, _, _) = setup();
        let pins = PinStore::temporary();
        pins.commit(AuthenticatedPin(a.peer_id())).unwrap();
        for trust in [
            Trust::Pending(a.peer_id()),
            Trust::Persistent {
                pins,
                expected: None,
            },
        ] {
            let verifier = Verifier::new(a.peer_id(), trust, SuiteOrder::default());
            assert!(verifier.check(&a.certified_key.cert[0], &[]).is_err());
        }
    }

    #[test]
    fn confirmed_pairing_becomes_persistent_after_proof() {
        let (dir, a, b, _) = setup();
        let pins_a = PinStore::open(&dir.path().join("pins-a")).unwrap();
        let pins_b = PinStore::open(&dir.path().join("pins-b")).unwrap();
        let sa = Pairing::start(Role::Initiator, "123456", a.peer_id()).unwrap();
        let sb = Pairing::start(Role::Responder, "123456", b.peer_id()).unwrap();
        let (ha, hb) = (sa.hello(), sb.hello());
        let sa = sa.receive_hello(&hb).unwrap();
        let sb = sb.receive_hello(&ha).unwrap();
        let (pa, pb) = (sa.point(), sb.point());
        let sa = sa.receive(&pb).unwrap();
        let sb = sb.receive(&pa).unwrap();
        let (ca, cb) = (sa.tag(), sb.tag());
        let pa = sa.verify(&cb).unwrap();
        let pb = sb.verify(&ca).unwrap();
        assert!(!pins_a.contains(b.peer_id()));
        assert!(!pins_b.contains(a.peer_id()));
        let cfg_a = pending_client_config(&a, &pa).unwrap();
        let cfg_b = pending_server_config(&b, &pb).unwrap();
        let (ca, cb) = handshake(cfg_a, cfg_b).unwrap();
        pins_a.commit(pa.authenticate(&ca).unwrap()).unwrap();
        pins_b.commit(pb.authenticate(&cb).unwrap()).unwrap();
        let cfg_a = client_config(&a, &pins_a, b.peer_id()).unwrap();
        let cfg_b = server_config(&b, &pins_b).unwrap();
        for _ in 0..2 {
            let (ca, cb) = handshake(cfg_a.clone(), cfg_b.clone()).unwrap();
            assert_eq!(ca.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(cb.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(ca.alpn_protocol(), Some(ALPN));
            assert_eq!(cb.alpn_protocol(), Some(ALPN));
        }
        pins_b.revoke(a.peer_id()).unwrap();
        assert!(matches!(
            handshake(cfg_a, cfg_b),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ));
    }

    #[test]
    fn rejects_correct_public_key_with_wrong_signer_in_both_directions() {
        let (_, a, b, wrong) = setup();
        let trust_a = PendingPin(a.peer_id());
        let trust_b = PendingPin(b.peer_id());
        let wrong_signer = |identity: &Identity| {
            let mut identity = identity.clone();
            identity.certified_key = Arc::new(CertifiedKey::new(
                identity.certified_key.cert.clone(),
                Arc::clone(&wrong.certified_key.key),
            ));
            identity
        };
        let wrong_a = wrong_signer(&a);
        let wrong_b = wrong_signer(&b);
        for (client, server) in [(&wrong_a, &b), (&a, &wrong_b)] {
            assert!(matches!(
                handshake(
                    pending_client_config(client, &trust_b).unwrap(),
                    pending_server_config(server, &trust_a).unwrap()
                ),
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::BadSignature
                ))
            ));
        }
    }

    #[test]
    fn rejects_unrelated_paired_peer_and_absent_alpn() {
        let (dir, a, b, c) = setup();
        let pins = PinStore::open(&dir.path().join("pins")).unwrap();
        pins.commit(AuthenticatedPin(b.peer_id())).unwrap();
        pins.commit(AuthenticatedPin(c.peer_id())).unwrap();
        let client = client_config(&a, &pins, b.peer_id()).unwrap();
        let other_server = pending_server_config(&c, &PendingPin(a.peer_id())).unwrap();
        assert!(matches!(
            handshake(client.clone(), other_server),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer
            ))
        ));
        let good_server = pending_server_config(&b, &PendingPin(a.peer_id())).unwrap();
        let mut client = client;
        Arc::make_mut(&mut client).alpn_protocols.clear();
        assert!(handshake(client, good_server).is_err());
    }

    #[allow(deprecated)] // read_hs is also available on earlier rustls 0.23 releases.
    fn quic_handshake(
        client_config: Arc<ClientConfig>,
        server_config: Arc<ServerConfig>,
    ) -> (quic::ClientConnection, quic::ServerConnection) {
        let mut client =
            quic::ClientConnection::new(client_config, quic::Version::V1, name(), vec![]).unwrap();
        let mut server =
            quic::ServerConnection::new(server_config, quic::Version::V1, vec![]).unwrap();
        for _ in 0..8 {
            let mut bytes = Vec::new();
            client.write_hs(&mut bytes);
            if !bytes.is_empty() {
                server.read_hs(&bytes).unwrap();
            }
            let mut bytes = Vec::new();
            server.write_hs(&mut bytes);
            if !bytes.is_empty() {
                client.read_hs(&bytes).unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return (client, server);
            }
        }
        panic!("QUIC TLS handshake did not finish");
    }

    #[test]
    fn tls_and_quic_use_the_selected_cipher_order_and_role_preference() {
        use SuiteOrder::{Architecture, Baseline};
        use rustls::CipherSuite::{
            TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
        };

        let (dir, a, b, _) = setup();
        let pins_a = PinStore::open(&dir.path().join("pins-a")).unwrap();
        pins_a.commit(AuthenticatedPin(b.peer_id())).unwrap();
        let pins_b = PinStore::open(&dir.path().join("pins-b")).unwrap();
        pins_b.commit(AuthenticatedPin(a.peer_id())).unwrap();
        let baseline = TLS13_AES_256_GCM_SHA384;
        let architecture = if cfg!(target_arch = "arm") {
            TLS13_CHACHA20_POLY1305_SHA256
        } else if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
            TLS13_AES_128_GCM_SHA256
        } else {
            baseline
        };
        for (client_order, server_order, prefer_server, expected) in [
            (Baseline, Baseline, false, baseline),
            (Architecture, Baseline, false, architecture),
            (Baseline, Architecture, false, baseline),
            (Baseline, Architecture, true, architecture),
            (Architecture, Baseline, true, baseline),
        ] {
            let client = client_config_with_policy(
                &a,
                &pins_a,
                b.peer_id(),
                TlsPolicy {
                    order: client_order,
                    prefer_server: false,
                },
            )
            .unwrap();
            let server = server_config_with_policy(
                &b,
                &pins_b,
                TlsPolicy {
                    order: server_order,
                    prefer_server,
                },
            )
            .unwrap();
            let (ca, cb) = handshake(client.clone(), server.clone()).unwrap();
            assert_eq!(ca.negotiated_cipher_suite().unwrap().suite(), expected);
            assert_eq!(cb.negotiated_cipher_suite().unwrap().suite(), expected);
            let (ca, cb) = quic_handshake(client, server);
            assert_eq!(ca.negotiated_cipher_suite().unwrap().suite(), expected);
            assert_eq!(cb.negotiated_cipher_suite().unwrap().suite(), expected);
        }
    }

    #[test]
    fn same_configs_authenticate_quic_tls() {
        let (_, a, b, _) = setup();
        let trust_a = PendingPin(a.peer_id());
        let trust_b = PendingPin(b.peer_id());
        let (client, server) = quic_handshake(
            pending_client_config(&a, &trust_b).unwrap(),
            pending_server_config(&b, &trust_a).unwrap(),
        );
        assert_eq!(
            trust_a.authenticate(&server).unwrap().peer_id(),
            a.peer_id()
        );
        assert_eq!(
            trust_b.authenticate(&client).unwrap().peer_id(),
            b.peer_id()
        );
        assert_eq!(client.tls13_tickets_received(), 0);
    }
}
