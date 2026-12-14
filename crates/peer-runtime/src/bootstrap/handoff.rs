//! One-shot LAN handoff from a stopped BLE activity to a pinned V5 session.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::Instant,
};

use peer_security::bootstrap::PendingBootstrap;
use tokio::time::timeout_at;
#[cfg(test)]
mod tests;
use crate::{ConnectedPeer, Error, Event, Host, PeerId, PeerRuntime, TransportPolicy};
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

pub(super) struct VerificationSession(pub ConnectedPeer);

impl Drop for VerificationSession {
    fn drop(&mut self) {
        self.0.close();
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
            .can_reuse(peer, self.pending.peer_id(), TransportPolicy::Auto)
    }

    pub(super) async fn associate_dial(
        self,
        warm: Option<ConnectedPeer>,
    ) -> Result<AssociatedHandoff, Error> {
        self.check()?;
        #[cfg(test)]
        let start = Instant::now();
        let deadline = self.evidence.deadline.into();
        let reused = warm.as_ref().is_some_and(|peer| self.matches(peer));
        let peer = if let Some(peer) = warm.filter(|_| reused) {
            peer
        } else {
            timeout_at(
                deadline,
                self.runtime.client().connect_with_policy(
                    self.evidence.endpoint.into(),
                    self.pending.peer_id(),
                    TransportPolicy::Auto,
                ),
            )
            .await
            .map_err(|_| Error::Timeout)??
        };
        let session = VerificationSession(peer);
        let peer = &session.0;
        let probe = timeout_at(deadline, async {
            self.runtime
                .with_bootstrap_admission(|| self.check())
                .await?;
            let ack = peer.call(self.evidence.request()).await?;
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
        Ok(AssociatedHandoff {
            session,
            evidence: self.evidence,
            #[cfg(test)]
            initiator: true,
            #[cfg(test)]
            reused,
            #[cfg(test)]
            connect: start.elapsed(),
        })
    }

    pub(super) async fn associate_accept(
        self,
        host: &mut Host,
        warm: Option<ConnectedPeer>,
    ) -> Result<AssociatedHandoff, Error> {
        self.check()?;
        if !host.matches_runtime(&self.runtime)
            || host.local_addr() != self.evidence.endpoint.into()
        {
            return Err(Error::Protocol("listener changed after BLE offer"));
        }
        #[cfg(test)]
        let start = Instant::now();
        let reused = warm.as_ref().is_some_and(|peer| self.matches(peer));
        let deadline = self.evidence.deadline.into();
        let peer = timeout_at(deadline, async {
            let peer = if let Some(peer) = warm.filter(|_| reused) {
                peer
            } else {
                loop {
                    let peer = host.accept().await.ok_or(Error::Disconnected)?;
                    if self.matches(&peer) {
                        break peer;
                    }
                    peer.close();
                }
            };
            let session = VerificationSession(peer);
            let peer = &session.0;
            let Some(Event::Call(call)) = peer.next_event().await else {
                return Err(Error::Protocol("missing V5 handoff RPC"));
            };
            self.runtime
                .with_bootstrap_admission(|| {
                    self.check()?;
                    if call.payload() != self.evidence.request() || !self.matches(peer) {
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
            Ok(session)
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(AssociatedHandoff {
            session: peer,
            evidence: self.evidence,
            #[cfg(test)]
            initiator: false,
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

    pub(super) async fn associate_first(
        self,
        peer: ConnectedPeer,
        initiator: bool,
    ) -> Result<AssociatedHandoff, Error> {
        #[cfg(test)]
        let start = Instant::now();
        let session = VerificationSession(peer);
        let peer = &session.0;
        timeout_at(self.deadline.into(), async {
            if initiator {
                if peer.call(self.request()).await? != ACK {
                    return Err(Error::Protocol("first pairing acknowledgement mismatch"));
                }
                let Some(Event::Call(call)) = peer.next_event().await else {
                    return Err(Error::Protocol("missing first pairing reverse RPC"));
                };
                if call.payload() != REVERSE {
                    return Err(Error::Protocol("invalid first pairing reverse RPC"));
                }
                call.reply(REVERSE.to_vec()).await?;
            } else {
                let Some(Event::Call(call)) = peer.next_event().await else {
                    return Err(Error::Protocol("missing first pairing RPC"));
                };
                if call.payload() != self.request() {
                    return Err(Error::Protocol("first pairing association rejected"));
                }
                call.reply(ACK.to_vec()).await?;
                if peer.call(REVERSE.to_vec()).await? != REVERSE {
                    return Err(Error::Protocol(
                        "first pairing reverse acknowledgement mismatch",
                    ));
                }
            }
            Ok(())
        })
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
