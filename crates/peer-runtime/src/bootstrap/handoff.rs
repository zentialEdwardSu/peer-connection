//! One-shot LAN handoff from a stopped BLE activity to a pinned V5 session.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant},
};

use peer_core::{TransferId, TransferVerifier};
use peer_security::bootstrap::PendingBootstrap;
use tokio::time::timeout_at;

use crate::{
    Carrier, ConnectedPeer, Error, Event, Host, PeerId, PeerRuntime, Pipe, TransportPolicy,
};

const SERVICE: &[u8] = b"peer-connection/ble-lan/v1\0";
const PIPE: &str = "ble-handoff/v1";
const ACK: &[u8] = b"ble-lan-accepted";
const REVERSE: &[u8] = b"ble-lan-reverse";
const COMPLETE: &[u8] = b"ble-lan-complete";

/// An explicitly selected LAN source and its authorized IPv4 subnet.
pub struct LanScope {
    runtime: PeerRuntime,
    source: Ipv4Addr,
    mask: u32,
}

impl LanScope {
    /// Requires a runtime scoped to an existing LAN interface, with a usable IPv4 source.
    ///
    /// # Errors
    /// Rejects an invalid prefix, source or route.
    pub fn new(runtime: PeerRuntime, prefix: u8) -> Result<Self, Error> {
        let Some(IpAddr::V4(source)) = runtime.lan_source() else {
            return Err(Error::Protocol("select an existing IPv4 LAN interface"));
        };
        if !(1..=32).contains(&prefix) || !usable(source) {
            return Err(Error::Protocol("invalid LAN subnet"));
        }
        runtime.check_route()?;
        Ok(Self {
            runtime,
            source,
            mask: u32::MAX << (32 - prefix),
        })
    }

    /// The same route-scoped runtime to use for the listener, warm session and dial.
    #[must_use]
    pub const fn runtime(&self) -> &PeerRuntime {
        &self.runtime
    }

    /// The concrete IPv4 source of the selected lease.
    #[must_use]
    pub const fn source(&self) -> Ipv4Addr {
        self.source
    }

    #[cfg(test)]
    pub(super) const fn simulated_neighbor(&mut self, source: Ipv4Addr) {
        self.source = source;
    }

    /// Restricts BLE offers and diagnostic dials to the explicitly authorized local subnet.
    ///
    /// # Errors
    /// Rejects off-link, self, broadcast and invalid endpoints, or a lost lease.
    pub fn check_destination(&self, endpoint: SocketAddrV4) -> Result<(), Error> {
        self.runtime.check_route()?;
        let destination = u32::from(*endpoint.ip());
        let source = u32::from(self.source);
        let host = destination & !self.mask;
        if !usable(*endpoint.ip())
            || endpoint.port() == 0
            || destination == source
            || (destination & self.mask) != (source & self.mask)
            || (!self.mask).count_ones() > 1 && (host == 0 || host == !self.mask)
        {
            return Err(Error::Protocol(
                "endpoint is outside the authorized LAN subnet",
            ));
        }
        Ok(())
    }
}

fn usable(ip: Ipv4Addr) -> bool {
    ip.octets()[0] != 0
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && ip.octets()[0] < 240
}

#[derive(Clone, Copy)]
pub(super) struct TrustSnapshot {
    runtime_epoch: u64,
    peer_epoch: u64,
}

impl TrustSnapshot {
    pub(super) fn capture(runtime: &PeerRuntime, peer: PeerId) -> Result<Self, Error> {
        let snapshot = Self {
            runtime_epoch: runtime.trust_epoch(),
            peer_epoch: runtime
                .bootstrap_identity()
                .1
                .noise_epoch(peer)
                .ok_or(Error::UntrustedPeer)?,
        };
        snapshot.check(runtime, peer)?;
        Ok(snapshot)
    }

    pub(super) fn check(self, runtime: &PeerRuntime, peer: PeerId) -> Result<(), Error> {
        runtime.check_route()?;
        if runtime.trust_epoch() != self.runtime_epoch
            || runtime.bootstrap_identity().1.noise_epoch(peer) != Some(self.peer_epoch)
        {
            return Err(Error::UntrustedPeer);
        }
        Ok(())
    }
}

/// A successful production Resume, issued only after its BLE generation stopped.
pub struct AcceptedHandoff {
    runtime: PeerRuntime,
    pending: PendingBootstrap,
    endpoint: SocketAddrV4,
    trust: TrustSnapshot,
    cold: Duration,
    handshake: Duration,
    handoff: Duration,
}

pub(super) struct VerificationSession(pub ConnectedPeer);

impl Drop for VerificationSession {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl AcceptedHandoff {
    pub(super) fn new(
        lan: &LanScope,
        pending: PendingBootstrap,
        endpoint: SocketAddrV4,
        trust: TrustSnapshot,
        cold: Duration,
        handshake: Duration,
        handoff: Duration,
    ) -> Result<Self, Error> {
        let runtime = lan.runtime.clone();
        let accepted = Self {
            runtime,
            pending,
            endpoint,
            trust,
            cold,
            handshake,
            handoff,
        };
        accepted.check()?;
        Ok(accepted)
    }

    fn check(&self) -> Result<(), Error> {
        self.trust.check(&self.runtime, self.pending.peer_id())?;
        if Instant::now() >= self.pending.deadline() {
            return Err(Error::Timeout);
        }
        self.pending
            .validate_resume(self.trust.peer_epoch)
            .map_err(|_| Error::UntrustedPeer)
    }

    fn matches(&self, peer: &ConnectedPeer, policy: TransportPolicy) -> bool {
        self.runtime.can_reuse(peer, self.pending.peer_id(), policy)
    }

    fn request(&self) -> Vec<u8> {
        [
            SERVICE,
            &self.pending.handoff_id(),
            &self.pending.plan_digest(),
        ]
        .concat()
    }

    /// Selects a compliant live session or dials the authenticated endpoint with Auto.
    /// Consumes the handoff, confirms it with the remote V5 session and runs the transfer.
    ///
    /// # Errors
    /// Rejects expired or revoked handoffs, wrong routes, connection and verification failures.
    pub async fn dial(self, warm: Option<ConnectedPeer>, bytes: u64) -> Result<Report, Error> {
        validate_bytes(bytes)?;
        self.check()?;
        let start = Instant::now();
        let deadline = self.pending.deadline().into();
        let reused = warm
            .as_ref()
            .is_some_and(|peer| self.matches(peer, TransportPolicy::Auto));
        let peer = if let Some(peer) = warm.filter(|_| reused) {
            peer
        } else {
            timeout_at(
                deadline,
                self.runtime.client().connect_with_policy(
                    self.endpoint.into(),
                    self.pending.peer_id(),
                    TransportPolicy::Auto,
                ),
            )
            .await
            .map_err(|_| Error::Timeout)??
        };
        let session = VerificationSession(peer);
        let peer = &session.0;
        let connect = start.elapsed();
        let rpc_start = Instant::now();
        let probe = timeout_at(deadline, async {
            self.runtime
                .with_bootstrap_admission(|| self.check())
                .await?;
            let ack = peer.call(self.request()).await?;
            self.runtime
                .with_bootstrap_admission(|| self.check())
                .await?;
            if ack != ACK {
                return Err(Error::Protocol("LAN handoff acknowledgement mismatch"));
            }
            let Some(Event::Call(reverse)) = peer.next_event().await else {
                return Err(Error::Protocol("expected reverse verification RPC"));
            };
            if reverse.payload() != REVERSE {
                return Err(Error::Protocol("unexpected verification RPC"));
            }
            reverse.reply(REVERSE.to_vec()).await
        })
        .await
        .map_err(|_| Error::Timeout)?;
        probe?;
        self.transfer(peer, true, reused, bytes, connect, rpc_start.elapsed())
            .await
    }

    /// Confirms the one-shot handoff RPC on the responder's authenticated listener.
    ///
    /// # Errors
    /// Rejects a mismatched, expired or revoked handoff and failed transfer validation.
    pub async fn accept(
        self,
        host: &mut Host,
        warm: Option<ConnectedPeer>,
        bytes: u64,
    ) -> Result<Report, Error> {
        validate_bytes(bytes)?;
        self.check()?;
        if !host.matches_runtime(&self.runtime) || host.local_addr() != self.endpoint.into() {
            return Err(Error::Protocol("listener changed after BLE offer"));
        }
        let start = Instant::now();
        let reused = warm
            .as_ref()
            .is_some_and(|peer| self.matches(peer, TransportPolicy::Auto));
        let deadline = self.pending.deadline().into();
        let (peer, connect, rpc) = timeout_at(deadline, async {
            let peer = if let Some(peer) = warm.filter(|_| reused) {
                peer
            } else {
                loop {
                    let peer = host.accept().await.ok_or(Error::Disconnected)?;
                    if self.matches(&peer, TransportPolicy::Auto) {
                        break peer;
                    }
                    peer.close();
                }
            };
            let session = VerificationSession(peer);
            let peer = &session.0;
            let connect = start.elapsed();
            let rpc_start = Instant::now();
            let Some(Event::Call(call)) = peer.next_event().await else {
                return Err(Error::Protocol("missing V5 handoff RPC"));
            };
            self.runtime
                .with_bootstrap_admission(|| {
                    self.check()?;
                    if call.payload() != self.request()
                        || !self.matches(&peer, TransportPolicy::Auto)
                    {
                        return Err(Error::Protocol("V5 handoff association rejected"));
                    }
                    Ok(())
                })
                .await?;
            // This operation owns the pending value and handles exactly one association.
            call.reply(ACK.to_vec()).await?;
            if peer.call(REVERSE.to_vec()).await? != REVERSE {
                return Err(Error::Protocol("reverse verification RPC mismatch"));
            }
            Ok((session, connect, rpc_start.elapsed()))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        self.transfer(&peer.0, false, reused, bytes, connect, rpc)
            .await
    }

    async fn transfer(
        self,
        peer: &ConnectedPeer,
        initiator: bool,
        reused: bool,
        bytes: u64,
        connect: Duration,
        rpc: Duration,
    ) -> Result<Report, Error> {
        let start = Instant::now();
        let (carrier, ()) = tokio::time::timeout(Duration::from_secs(300), async {
            let pipe = if initiator {
                peer.open_pipe(PIPE).await?
            } else {
                let Some(Event::Pipe(offer)) = peer.next_event().await else {
                    return Err(Error::Protocol("missing handoff verification pipe"));
                };
                if offer.name() != PIPE {
                    return Err(Error::Protocol("unexpected handoff pipe"));
                }
                offer.accept().await?
            };
            let carrier = pipe.carrier();
            verify_pipe(pipe, self.pending.handoff_id(), initiator, bytes).await?;
            // Each side confirms that it reached FIN and verified the full digest.
            if initiator {
                if peer.call(COMPLETE.to_vec()).await? != COMPLETE {
                    return Err(Error::Protocol("handoff transfer confirmation mismatch"));
                }
            } else {
                let Some(Event::Call(call)) = peer.next_event().await else {
                    return Err(Error::Protocol("missing handoff transfer confirmation"));
                };
                if call.payload() != COMPLETE {
                    return Err(Error::Protocol("unexpected transfer confirmation"));
                }
                call.reply(COMPLETE.to_vec()).await?;
                // TCP/QUIC writers enqueue replies. Let the initiator receive it before shutdown.
                peer.wait_closed().await;
            }
            Ok((carrier, ()))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(Report {
            reused,
            carrier,
            cold: self.cold,
            handshake: self.handshake,
            handoff: self.handoff,
            connect,
            rpc,
            bytes,
            pipe: start.elapsed(),
            id: self.pending.handoff_id(),
            transcript: self.pending.transcript(),
            endpoint: self.endpoint,
        })
    }
}

/// Fixed-size, redacted telemetry for a successful C3 verification.
pub struct Report {
    reused: bool,
    carrier: Carrier,
    cold: Duration,
    handshake: Duration,
    handoff: Duration,
    connect: Duration,
    rpc: Duration,
    bytes: u64,
    pipe: Duration,
    id: [u8; 16],
    transcript: [u8; 32],
    endpoint: SocketAddrV4,
}

impl Report {
    /// Verified listener endpoint from this exchange.
    #[must_use]
    pub const fn endpoint(&self) -> SocketAddrV4 {
        self.endpoint
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = |data: &[u8]| {
            data[..4]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        write!(
            f,
            "result=pass ble_authenticated=true ble_stopped=true route=lan session_reused={} carrier={:?} cold_start_ms={} handshake_ms={} handoff_ms={} v5_connect_ms={} rpc_ms={} rpc_bidi_verified=true pipe_bytes={} pipe_ms={} sha256_verified=true fin_verified=true handoff_id_prefix={} transcript_prefix={}",
            self.reused,
            self.carrier,
            self.cold.as_millis(),
            self.handshake.as_millis(),
            self.handoff.as_millis(),
            self.connect.as_millis(),
            self.rpc.as_millis(),
            self.bytes,
            self.pipe.as_millis(),
            prefix(&self.id),
            prefix(&self.transcript)
        )
    }
}

fn validate_bytes(bytes: u64) -> Result<(), Error> {
    if !(1..=100 * 1024 * 1024).contains(&bytes) {
        return Err(Error::Protocol(
            "handoff verification size outside supported range",
        ));
    }
    Ok(())
}

async fn verify_pipe(pipe: Pipe, seed: [u8; 16], initiator: bool, bytes: u64) -> Result<(), Error> {
    let (mut reader, mut writer) = pipe.split();
    let send = pattern(seed, initiator);
    let expected = pattern(seed, !initiator);
    let writer = async {
        let mut left = bytes;
        while left != 0 {
            let count = usize::try_from(left.min(send.len() as u64)).unwrap_or(send.len());
            writer.write_all(&send[..count]).await?;
            left -= count as u64;
        }
        writer.finish().await
    };
    let reader = async {
        let expected = tokio::task::spawn_blocking(move || digest(seed, &expected, bytes))
            .await
            .map_err(|_| Error::Protocol("handoff digest worker failed"))??;
        let mut verifier = TransferVerifier::new(TransferId(seed));
        let mut storage = vec![0; 64 * 1024];
        let mut offset = 0;
        loop {
            let n = reader.read_into(&mut storage).await?;
            if n == 0 {
                break;
            }
            if offset + n as u64 > bytes {
                return Err(Error::Protocol("handoff pipe exceeded expected length"));
            }
            verifier
                .append(offset, &storage[..n])
                .map_err(|_| Error::Protocol("handoff digest update failed"))?;
            offset += n as u64;
        }
        verifier
            .verify_complete(bytes, expected)
            .map_err(|_| Error::Protocol("handoff pipe digest or FIN length mismatch"))
    };
    tokio::try_join!(writer, reader)?;
    Ok(())
}

fn pattern(seed: [u8; 16], initiator: bool) -> Vec<u8> {
    let mut state = u64::from_be_bytes(seed[..8].try_into().expect("fixed seed"))
        ^ if initiator {
            0x916a_2ce1_c7d8_44b3
        } else {
            0x6eff_ea32_4069_15ad
        };
    (0..64 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn digest(seed: [u8; 16], pattern: &[u8], bytes: u64) -> Result<[u8; 32], Error> {
    let mut verifier = TransferVerifier::new(TransferId(seed));
    let mut offset = 0;
    while offset < bytes {
        let count =
            usize::try_from((bytes - offset).min(pattern.len() as u64)).unwrap_or(pattern.len());
        verifier
            .append(offset, &pattern[..count])
            .map_err(|_| Error::Protocol("handoff digest preparation failed"))?;
        offset += count as u64;
    }
    Ok(verifier.checkpoint().digest())
}
