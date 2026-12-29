//! One-shot LAN handoff from a stopped BLE activity to a pinned V5 session.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::Instant,
};

use peer_security::bootstrap::PendingBootstrap;
use tokio::time::timeout_at;
#[cfg(test)]
mod tests;
use crate::{ConnectedPeer, Error, Event, Host, PeerId, PeerRuntime};
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
pub(super) use tests::{Report, validate_bytes};

const SERVICE: &[u8] = b"peer-connection/ble-lan/v1\0";
const ACK: &[u8] = b"ble-lan-accepted";
const REVERSE: &[u8] = b"ble-lan-reverse";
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

    /// Restricts BLE offers and outbound connections to the explicitly authorized local subnet.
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
    pub(super) fn check_pending(
        self,
        runtime: &PeerRuntime,
        pending: &PendingBootstrap,
    ) -> Result<(), Error> {
        self.check(runtime, pending.peer_id())?;
        pending
            .validate_resume(self.peer_epoch)
            .map_err(|_| Error::UntrustedPeer)
    }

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

    pub(super) fn capture_at(
        runtime: &PeerRuntime,
        peer: PeerId,
        runtime_epoch: u64,
    ) -> Result<Self, Error> {
        let snapshot = Self::capture(runtime, peer)?;
        if snapshot.runtime_epoch != runtime_epoch {
            return Err(Error::UntrustedPeer);
        }
        Ok(snapshot)
    }

    pub(super) fn check_channel(self, channel: &super::SecureBootstrap) -> Result<(), Error> {
        channel
            .0
            .validate_resume_epoch(self.peer_epoch)
            .map_err(|_| Error::UntrustedPeer)
    }
}

/// A successful production Resume, issued only after its BLE generation stopped.
pub(super) struct AcceptedHandoff {
    runtime: PeerRuntime,
    pending: PendingBootstrap,
    trust: TrustSnapshot,
    evidence: VerificationEvidence,
}

pub(super) struct VerificationSession(Option<ConnectedPeer>);

impl VerificationSession {
    pub(super) const fn new(peer: ConnectedPeer) -> Self {
        Self(Some(peer))
    }

    pub(super) const fn peer(&self) -> &ConnectedPeer {
        self.0.as_ref().expect("verification session owns its peer")
    }

    pub(super) fn into_peer(mut self) -> ConnectedPeer {
        self.0.take().expect("verification session owns its peer")
    }
}

impl Drop for VerificationSession {
    fn drop(&mut self) {
        if let Some(peer) = &self.0 {
            peer.close();
        }
    }
}

impl AcceptedHandoff {
    pub(super) fn new(
        runtime: &PeerRuntime,
        pending: PendingBootstrap,
        trust: TrustSnapshot,
        evidence: VerificationEvidence,
    ) -> Result<Self, Error> {
        let runtime = runtime.clone();
        let accepted = Self {
            runtime,
            pending,
            trust,
            evidence,
        };
        accepted.check()?;
        Ok(accepted)
    }

    fn check(&self) -> Result<(), Error> {
        self.trust.check(&self.runtime, self.pending.peer_id())?;
        if Instant::now() >= self.evidence.deadline {
            return Err(Error::Timeout);
        }
        self.pending
            .validate_resume(self.trust.peer_epoch)
            .map_err(|_| Error::UntrustedPeer)
    }

    fn matches(&self, peer: &ConnectedPeer) -> bool {
        self.runtime
            .can_reuse(peer, self.pending.peer_id(), self.runtime.initial_policy())
    }

    pub(super) async fn associate(
        self,
        host: Option<&mut Host>,
        warm: Option<ConnectedPeer>,
    ) -> Result<AssociatedHandoff, Error> {
        self.check()?;
        if let Some(host) = &host
            && (!host.matches_runtime(&self.runtime)
                || host.local_addr() != self.evidence.endpoint.into())
        {
            return Err(Error::Protocol("listener changed after BLE offer"));
        }
        #[cfg(test)]
        let start = Instant::now();
        let initiator = host.is_none();
        let warm = warm.filter(|peer| self.matches(peer));
        #[cfg(test)]
        let reused = warm.is_some();
        let session = timeout_at(self.evidence.deadline.into(), async {
            let peer = match (warm, host) {
                (Some(peer), _) => peer,
                (None, Some(host)) => loop {
                    let peer = host.accept().await.ok_or(Error::Disconnected)?;
                    if self.matches(&peer) {
                        break peer;
                    }
                    peer.close();
                },
                (None, None) => {
                    self.runtime
                        .client()
                        .connect_with_policy(
                            self.evidence.endpoint.into(),
                            self.pending.peer_id(),
                            self.runtime.initial_policy(),
                        )
                        .await?
                }
            };
            self.evidence.confirm(peer, initiator, Some(&self)).await
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(AssociatedHandoff {
            session,
            evidence: self.evidence,
            #[cfg(test)]
            initiator,
            #[cfg(test)]
            reused,
            #[cfg(test)]
            connect: start.elapsed(),
        })
    }
}

pub(super) struct AssociatedHandoff {
    pub(super) session: VerificationSession,
    evidence: VerificationEvidence,
    #[cfg(test)]
    initiator: bool,
    #[cfg(test)]
    reused: bool,
    #[cfg(test)]
    connect: Duration,
}

impl AssociatedHandoff {
    pub(super) fn endpoint(&self) -> SocketAddrV4 {
        self.evidence.endpoint
    }

    pub(super) fn binding(&self) -> [u8; 16] {
        self.evidence.id
    }

    pub(super) fn frequency_mhz(&self) -> Option<u32> {
        self.evidence.frequency.map(|(mhz, _, _)| mhz)
    }
}

pub(super) struct VerificationEvidence {
    pub(super) endpoint: SocketAddrV4,
    #[cfg(test)]
    peer: PeerId,
    id: [u8; 16],
    plan: [u8; 32],
    deadline: Instant,
    frequency: Option<(u32, peer_proto::bootstrap::WifiBand, u16)>,
}

impl VerificationEvidence {
    pub(super) fn new(
        pending: &PendingBootstrap,
        endpoint: SocketAddrV4,
        deadline: Instant,
    ) -> Self {
        Self {
            endpoint,
            #[cfg(test)]
            peer: pending.peer_id(),
            id: pending.handoff_id(),
            plan: pending.plan_digest(),
            deadline: deadline.min(pending.deadline()),
            frequency: None,
        }
    }

    pub(super) fn set_frequency(
        &mut self,
        mhz: u32,
        band: peer_proto::bootstrap::WifiBand,
        channel: u16,
    ) {
        self.frequency = Some((mhz, band, channel));
    }

    fn request(&self) -> Vec<u8> {
        [SERVICE, &self.id, &self.plan].concat()
    }

    // Pair and resume confirm the same handoff ID and plan in both directions.
    // Resumption also rechecks the pin under the runtime admission lock.
    async fn confirm(
        &self,
        peer: ConnectedPeer,
        initiator: bool,
        resume: Option<&AcceptedHandoff>,
    ) -> Result<VerificationSession, Error> {
        let session = VerificationSession::new(peer);
        let peer = session.peer();
        let admit = || async {
            if let Some(resume) = resume {
                resume
                    .runtime
                    .with_bootstrap_admission(|| {
                        resume.check()?;
                        if !resume.matches(peer) {
                            return Err(Error::UntrustedPeer);
                        }
                        Ok(())
                    })
                    .await?;
            }
            Ok::<_, Error>(())
        };
        Self::confirm_messages(peer, initiator, self.request(), admit).await?;
        Ok(session)
    }

    pub(super) async fn confirm_messages<F: Future<Output = Result<(), Error>>>(
        peer: &ConnectedPeer,
        initiator: bool,
        request: Vec<u8>,
        admit: impl Fn() -> F,
    ) -> Result<(), Error> {
        if initiator {
            admit().await?;
            let ack = peer.call(request.clone()).await?;
            admit().await?;
            if ack != ACK {
                return Err(Error::Protocol("handoff acknowledgement mismatch"));
            }
        }
        let Some(Event::Call(call)) = peer.next_event().await else {
            return Err(Error::Protocol("missing handoff RPC"));
        };
        if initiator {
            if call.payload() != REVERSE {
                return Err(Error::Protocol("invalid reverse handoff RPC"));
            }
            call.reply(REVERSE.to_vec()).await?;
        } else {
            if call.payload() != request {
                return Err(Error::Protocol("handoff association rejected"));
            }
            admit().await?;
            call.reply(ACK.to_vec()).await?;
            if peer.call(REVERSE.to_vec()).await? != REVERSE {
                return Err(Error::Protocol("reverse handoff acknowledgement mismatch"));
            }
        }
        Ok(())
    }

    pub(super) async fn associate_first(
        self,
        peer: ConnectedPeer,
        initiator: bool,
    ) -> Result<AssociatedHandoff, Error> {
        #[cfg(test)]
        let start = Instant::now();
        let session = timeout_at(self.deadline.into(), self.confirm(peer, initiator, None))
            .await
            .map_err(|_| Error::Timeout)??;
        Ok(AssociatedHandoff {
            session,
            evidence: self,
            #[cfg(test)]
            initiator,
            #[cfg(test)]
            reused: false,
            #[cfg(test)]
            connect: start.elapsed(),
        })
    }
}
