//! Authenticated BLE to supervised Wi-Fi Direct handoff.

use std::{
    cell::RefCell,
    io,
    net::{IpAddr, SocketAddr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::Instant,
};

use peer_platform::{
    ConnectionPolicy, LeaseLoss, PathKind, WifiCapabilities, WifiRole, WirelessAttempt,
    WirelessDriver, WirelessLease, WirelessPlan,
};

use peer_proto::bootstrap::{
    BootstrapAccept, BootstrapCapabilities, BootstrapMessage, BootstrapMode, BootstrapOffer,
    BootstrapRequest, BootstrapRole, WifiBand,
};
use peer_security::bootstrap::PendingBootstrap;

use crate::{Error, PeerRuntime, transport::first_pair::FirstPair};

use super::{
    super::{
        ble::RecordLink,
        handoff::{Report, TrustSnapshot, VerificationEvidence, validate_bytes},
    },
    AssociatedTransport, BleAttempt, BleExchange, BleSetup, HandoffStage, Listener,
    PAIR_REQUEST_SEQUENCE, Pair, Promotion, Resume, SecureBootstrap, associate_transport, auth,
    cancellable, invalid,
    live::{Authenticated, Handshake},
    new_handoff_id, noise, spake,
};

const P2P_REQUEST: BootstrapRequest = BootstrapRequest {
    capabilities: BootstrapCapabilities::WIFI_DIRECT,
    mode: BootstrapMode::P2p,
    peer_id: None,
};

/// An explicitly selected client operation for authenticated P2P handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pClientMode {
    /// Use a native Wi-Fi Direct group client. This cannot fall back to a station join.
    NativeGc,
    /// Join the advertised group as a legacy station through a verified platform driver.
    LegacySta {
        /// Consent to interrupt an active uplink, independently of the driver's capabilities.
        allow_uplink_change: bool,
    },
}

/// Wireless configuration selected by the operator before exchanging any credentials.
pub struct P2p {
    /// Platform driver performing the explicitly authorized radio operation.
    pub driver: Arc<dyn WirelessDriver>,
    /// Listener port for the GO (zero for automatic selection), or None for a client.
    pub port: Option<u16>,
    /// Client role override. None uses the existing platform role selection.
    pub client_mode: Option<P2pClientMode>,
    /// Optional GO frequency preference. The offer always uses the observed frequency.
    pub preferred_frequency_mhz: Option<u32>,
    /// Run the responder's Resume listener with TCP only.
    pub udp_unavailable: bool,
    /// Exercise join rejection by corrupting the credential locally after BLE stops.
    pub wrong_credentials: bool,
}

impl Listener {
    fn endpoint(&self) -> io::Result<SocketAddrV4> {
        match self.local_addr()? {
            SocketAddr::V4(address) if address.ip().is_private() && address.port() != 0 => {
                Ok(address)
            }
            _ => Err(invalid(
                "Wi-Fi Direct listener requires a private IPv4 endpoint",
            )),
        }
    }
}

struct Frequency {
    mhz: u32,
    band: WifiBand,
    channel: u16,
}

impl Frequency {
    fn observed(lease: &dyn WirelessLease) -> io::Result<Self> {
        let mhz = lease.operating_frequency_mhz().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "Wi-Fi Direct operating frequency unavailable",
            )
        })?;
        let (band, channel) = WifiBand::from_frequency_mhz(mhz)
            .ok_or_else(|| invalid("invalid Wi-Fi Direct operating frequency"))?;
        Ok(Self { mhz, band, channel })
    }

    fn offered(offer: &BootstrapOffer<'_>) -> io::Result<Self> {
        let band = offer.band;
        let channel = offer.channel;
        let mhz = band
            .frequency_mhz(channel)
            .ok_or_else(|| invalid("invalid offered frequency"))?;
        Ok(Self { mhz, band, channel })
    }
}

struct Group {
    runtime: PeerRuntime,
    listener: Option<Listener>,
    endpoint: SocketAddrV4,
    frequency: Frequency,
}

enum Network {
    Owner(Group),
    Client(WirelessPlan, Frequency),
}

struct Handoff<'a> {
    executor: super::Executor<'a>,
    runtime: &'a PeerRuntime,
    attempt: &'a BleAttempt<'a>,
    p2p: &'a P2p,
    live: bool,
}

struct NetworkPromotion {
    promotion: Promotion,
    pending: PendingBootstrap,
    evidence: VerificationEvidence,
    listener: Option<Listener>,
    frequency: Frequency,
}

pub(super) fn establish(
    executor: super::Executor<'_>,
    runtime: &PeerRuntime,
    p2p: &P2p,
    attempt: &BleAttempt<'_>,
    selected: bool,
    handshake: Handshake<'_>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<(PeerRuntime, AssociatedTransport), Error> {
    let handoff = Handoff {
        executor,
        runtime,
        attempt,
        p2p,
        live: true,
    };
    let owner = RefCell::new(None::<PeerRuntime>);
    let mut prepared_listener = None;
    let cancelled = || {
        (attempt.cancelled)()
            || owner
                .borrow()
                .as_ref()
                .is_some_and(|runtime| runtime.check_route().is_err())
    };
    let ble = BleAttempt {
        cancelled: &cancelled,
        ..*attempt
    };
    let exchange = ble.exchange(
        BleSetup {
            responder: p2p.port.is_some(),
            mode: "live",
            network: "p2p",
            selected,
        },
        &mut |_| on_stage(HandoffStage::AdvertisingReady),
        |link, deadline| {
            let start = Instant::now();
            let Authenticated {
                promotion,
                channel,
                request,
                deadline,
            } = handshake.run(link, P2P_REQUEST, deadline)?;
            let handshake = start.elapsed();
            let start = Instant::now();
            promotion.check_channel(runtime, &channel).map_err(auth)?;
            let (pending, endpoint, network) = exchange(
                link,
                channel,
                request,
                promotion.sequence(),
                deadline,
                || {
                    let port = p2p.port.ok_or_else(|| invalid("missing GO port"))?;
                    let mut group = handoff.open_group_listener(&promotion, port, |runtime| {
                        *owner.borrow_mut() = Some(runtime.clone());
                        Ok(())
                    })?;
                    prepared_listener = group.listener.take();
                    Ok(group)
                },
                p2p,
            )?;
            Ok(BleExchange {
                pending,
                endpoint,
                state: (promotion, network),
                deadline,
                handshake,
                handoff: start.elapsed(),
            })
        },
    );
    let result = (|| {
        let (pending, evidence, (promotion, mut network)) = exchange?;
        on_stage(HandoffStage::BleStopped)?;
        if let Network::Owner(group) = &mut network {
            group.listener = prepared_listener.take();
        }
        let deadline = attempt.deadline.min(pending.deadline());
        let (runtime, listener, frequency) = handoff.prepare_network(network, deadline)?;
        let associated = handoff.on_network(
            &runtime,
            NetworkPromotion {
                promotion,
                pending,
                evidence,
                listener,
                frequency,
            },
            &mut |_| on_stage(HandoffStage::WirelessReady),
            async |transport| Ok(transport),
        );
        if associated.is_err() {
            runtime.close_owned_wireless()?;
        }
        Ok((runtime, associated?))
    })();
    if result.is_err() {
        let listener = Listener::close(executor, prepared_listener);
        let lease = owner
            .into_inner()
            .map_or(Ok(()), |owner| owner.close_owned_wireless());
        listener.and(lease)?;
    }
    result
}

/// Performs first pairing over the supervised Wi-Fi Direct lease.
///
/// # Errors
/// Returns an error if authorization, confirmed BLE stop, setup, promotion, or verification fails.
pub fn verify_p2p_pair(
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    pair: Pair<'_>,
    p2p: &P2p,
    bytes: u64,
    report: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Report, Error> {
    let first = FirstPair::begin(runtime, pair.deadline, pair.cancelled.clone())?;
    let epoch = first.epoch();
    let cancelled = || {
        (pair.cancelled)()
            || runtime.trust_epoch() != epoch
            || runtime.check_route().is_err()
            || Instant::now() >= pair.deadline
    };
    let attempt = BleAttempt {
        ble: pair.ble,
        generation: pair.generation,
        mtu: pair.mtu,
        deadline: pair.deadline,
        cancelled: &cancelled,
    };
    Handoff {
        executor: super::Executor::OwnedByCaller(executor),
        runtime,
        attempt: &attempt,
        p2p,
        live: false,
    }
    .run(
        Promotion::Pair(first),
        bytes,
        report,
        |link, responder, deadline| {
            spake(
                link,
                runtime.peer_id(),
                epoch,
                pair.invitation,
                P2P_REQUEST,
                responder,
                deadline,
            )
        },
    )
}

/// Resumes a pinned Wi-Fi Direct handoff, using QUIC with bounded TCP fallback.
///
/// # Errors
/// Returns an error if trust, authorization, confirmed BLE stop, setup, or verification fails.
pub fn verify_p2p_resume(
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    resume: &Resume<'_>,
    p2p: &P2p,
    bytes: u64,
    report: &mut dyn FnMut(&str) -> io::Result<()>,
) -> Result<Report, Error> {
    let trust = TrustSnapshot::capture(runtime, resume.peer)?;
    let cancelled = || (resume.cancelled)() || trust.check(runtime, resume.peer).is_err();
    let attempt = BleAttempt {
        ble: resume.ble,
        generation: resume.generation,
        mtu: resume.mtu,
        deadline: resume.deadline,
        cancelled: &cancelled,
    };
    Handoff {
        executor: super::Executor::OwnedByCaller(executor),
        runtime,
        attempt: &attempt,
        p2p,
        live: false,
    }
    .run(
        Promotion::Resume(trust, resume.peer),
        bytes,
        report,
        |link, responder, deadline| {
            noise(link, runtime, resume.peer, P2P_REQUEST, responder, deadline)
        },
    )
}

impl Handoff<'_> {
    fn run(
        &self,
        promotion: Promotion,
        bytes: u64,
        report: &mut dyn FnMut(&str) -> io::Result<()>,
        handshake: impl FnOnce(
            &mut RecordLink<'_, '_>,
            bool,
            Instant,
        ) -> io::Result<(SecureBootstrap, BootstrapRequest)>,
    ) -> Result<Report, Error> {
        let Self { attempt, p2p, .. } = *self;
        validate_bytes(bytes)?;
        let responder = p2p.port.is_some();
        if responder && (p2p.wrong_credentials || p2p.client_mode.is_some()) {
            return Err(Error::Protocol("client options require BLE central"));
        }
        let mode = match promotion {
            Promotion::Pair(_) => "pair",
            Promotion::Resume(..) => "resume",
        };
        let sequence = promotion.sequence();
        let owner_loss = Mutex::new(None::<LeaseLoss>);
        let cancelled = || {
            (attempt.cancelled)()
                || owner_loss
                    .lock()
                    .expect("owner loss")
                    .as_ref()
                    .is_some_and(LeaseLoss::is_lost)
        };
        let ble = BleAttempt {
            cancelled: &cancelled,
            ..*attempt
        };
        let (pending, evidence, network) = ble.run(
            responder,
            mode,
            "p2p",
            report,
            handshake,
            |link, channel, request, deadline| {
                exchange(
                    link,
                    channel,
                    request,
                    sequence,
                    deadline,
                    || {
                        let port = p2p.port.ok_or_else(|| invalid("missing GO port"))?;
                        self.open_group_listener(&promotion, port, |runtime| {
                            let lease = runtime
                                .wireless_lease()
                                .ok_or(io::ErrorKind::NotConnected)?;
                            *owner_loss.lock().expect("owner loss") = Some(lease.loss().clone());
                            Ok(())
                        })
                    },
                    p2p,
                )
            },
        )?;
        report(&format!("stage=ble_stopped mode={mode} route=p2p"))?;
        self.finish(promotion, pending, evidence, network, bytes, report)
    }

    fn finish(
        &self,
        promotion: Promotion,
        pending: PendingBootstrap,
        evidence: VerificationEvidence,
        network: Network,
        bytes: u64,
        report: &mut dyn FnMut(&str) -> io::Result<()>,
    ) -> Result<Report, Error> {
        let legacy_sta = matches!(self.p2p.client_mode, Some(P2pClientMode::LegacySta { .. }));
        let pair = matches!(promotion, Promotion::Pair(_));
        let deadline = self.attempt.deadline.min(pending.deadline());
        let (runtime, listener, frequency) = self.prepare_network(network, deadline)?;
        let result = self.on_network(
            &runtime,
            NetworkPromotion {
                promotion,
                pending,
                evidence,
                listener,
                frequency,
            },
            report,
            async move |transport| transport.handoff.verify(bytes).await,
        );
        let cleanup = runtime.close_owned_wireless();
        if cleanup.is_err() && legacy_sta {
            report("stage=wireless_cleanup_failed route=p2p")?;
        }
        if result.is_err() && pair {
            report("pair=incomplete inspect_both_stores=true")?;
        }
        let verified = result?;
        cleanup?;
        if legacy_sta && (self.attempt.cancelled)() {
            return Err(Error::Disconnected);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        Ok(verified)
    }

    fn prepare_network(
        &self,
        network: Network,
        deadline: Instant,
    ) -> Result<(PeerRuntime, Option<Listener>, Frequency), Error> {
        Ok(match network {
            Network::Owner(group) => (
                group.runtime,
                Some(
                    group
                        .listener
                        .ok_or(Error::Protocol("missing Wi-Fi Direct listener"))?,
                ),
                group.frequency,
            ),
            Network::Client(plan, offered) => (self.prepare_client(plan, deadline)?, None, offered),
        })
    }

    fn on_network<T>(
        &self,
        runtime: &PeerRuntime,
        handoff: NetworkPromotion,
        ready: &mut dyn FnMut(&str) -> io::Result<()>,
        complete: impl AsyncFnOnce(AssociatedTransport) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let NetworkPromotion {
            promotion,
            pending,
            mut evidence,
            mut listener,
            frequency,
        } = handoff;
        let result = (|| {
            let lease = runtime.wireless_lease().ok_or(Error::Disconnected)?;
            let frequency = if listener.is_some() {
                frequency
            } else {
                validate_client_lease(lease, frequency.mhz, (*evidence.endpoint.ip()).into())?
            };
            if self.p2p.wrong_credentials {
                return Err(Error::Protocol(
                    "invalid wireless credential unexpectedly joined",
                ));
            }
            ready(match (lease.role(), self.p2p.client_mode) {
                (WifiRole::P2pClient, _) => "stage=wireless_ready route=p2p client=native_gc",
                (WifiRole::LegacySta, Some(P2pClientMode::LegacySta { .. })) => {
                    "stage=wireless_ready route=p2p client=legacy_sta"
                }
                _ => "stage=wireless_ready route=p2p",
            })?;
            evidence.set_frequency(frequency.mhz, frequency.band, frequency.channel);
            let deadline = self.attempt.deadline.min(pending.deadline());
            let mut loss = lease.loss().subscribe();
            cancellable(self.executor, self.attempt.cancelled, async {
                let network = async {
                    tokio::time::timeout_at(deadline.into(), async {
                        let handoff = associate_transport(
                            runtime,
                            promotion,
                            pending,
                            evidence,
                            &mut listener,
                        )
                        .await?;
                        complete(AssociatedTransport::new(handoff, listener.take())).await
                    })
                    .await
                    .map_err(|_| Error::Timeout)?
                };
                tokio::select! {
                    biased;
                    _ = loss.wait_for(|lost| *lost) => Err(Error::Disconnected),
                    result = network => result,
                }
            })
        })();
        if result.is_err() {
            Listener::close(self.executor, listener)?;
        }
        result
    }

    fn prepare_client(
        &self,
        mut plan: WirelessPlan,
        deadline: Instant,
    ) -> Result<PeerRuntime, Error> {
        let Self {
            executor,
            runtime,
            attempt,
            p2p,
            ..
        } = *self;
        if p2p.wrong_credentials {
            let passphrase = plan
                .passphrase
                .as_mut()
                .ok_or(Error::Protocol("missing Wi-Fi Direct credentials"))?;
            // Use another valid WPA2 character so the platform exercises authentication.
            passphrase[0] = if passphrase[0] == b'a' { b'b' } else { b'a' };
        }
        let attempt_id = attempt.generation.0;
        let radio = WirelessAttempt::new(attempt_id, attempt_id, deadline);
        if let Some(P2pClientMode::LegacySta {
            allow_uplink_change,
        }) = p2p.client_mode
        {
            let policy = ConnectionPolicy {
                allowed_roles: vec![WifiRole::LegacySta],
                allow_uplink_change,
            };
            executor.block_on(runtime.prepare_wireless_drained(
                p2p.driver.clone(),
                plan,
                policy,
                radio,
                attempt.cancelled,
            ))
        } else {
            self.prepare_preserving_uplink(plan, radio)
        }
    }

    fn prepare_preserving_uplink(
        &self,
        plan: WirelessPlan,
        radio: WirelessAttempt,
    ) -> Result<PeerRuntime, Error> {
        let route = prepare_route(
            self.runtime,
            self.p2p.driver.clone(),
            radio,
            plan,
            self.live.then_some(self.attempt.cancelled),
        );
        if self.live {
            self.executor.block_on(route)
        } else {
            cancellable(self.executor, self.attempt.cancelled, route)
        }
    }

    fn open_group_listener(
        &self,
        promotion: &Promotion,
        port: u16,
        on_owned: impl FnOnce(&PeerRuntime) -> io::Result<()>,
    ) -> io::Result<Group> {
        let attempt = self.attempt;
        promotion.check(self.runtime).map_err(wireless_error)?;
        let mut plan = WirelessPlan::new(WifiRole::P2pGo);
        plan.frequency_mhz = self.p2p.preferred_frequency_mhz;
        let radio =
            WirelessAttempt::new(attempt.generation.0, attempt.generation.0, attempt.deadline);
        let runtime = self
            .prepare_preserving_uplink(plan, radio)
            .map_err(wireless_error)?;
        on_owned(&runtime)?;
        cancellable(self.executor, attempt.cancelled, async {
            tokio::time::timeout_at(attempt.deadline.into(), async {
                let lease = runtime.wireless_lease().ok_or(Error::Disconnected)?;
                let frequency = Frequency::observed(lease)?;
                let IpAddr::V4(address) = lease.local_addr() else {
                    return Err(Error::Protocol("Wi-Fi Direct GO requires IPv4"));
                };
                let bind = SocketAddrV4::new(address, port).into();
                let listener =
                    Listener::open(promotion, &runtime, bind, !self.p2p.udp_unavailable).await?;
                let endpoint = listener.endpoint()?;
                Ok(Group {
                    runtime,
                    listener: Some(listener),
                    endpoint,
                    frequency,
                })
            })
            .await
            .map_err(|_| Error::Timeout)?
        })
        .map_err(wireless_error)
    }
}

fn validate_client_lease(
    lease: &dyn WirelessLease,
    mhz: u32,
    remote: IpAddr,
) -> Result<Frequency, Error> {
    if lease.path_kind() != PathKind::DirectWifi {
        return Err(Error::Protocol("expected a Wi-Fi Direct lease"));
    }
    let observed = Frequency::observed(lease)?;
    if observed.mhz != mhz || lease.remote_addr() != Some(remote) {
        return Err(Error::Protocol(
            "joined Wi-Fi Direct lease differs from authenticated offer",
        ));
    }
    Ok(observed)
}

async fn prepare_route(
    runtime: &PeerRuntime,
    driver: Arc<dyn WirelessDriver>,
    attempt: WirelessAttempt,
    plan: WirelessPlan,
    cancelled: Option<&dyn Fn() -> bool>,
) -> Result<PeerRuntime, Error> {
    let role = plan.role;
    if !driver.capabilities().can_keep_uplink {
        return Err(Error::Protocol(
            "wireless driver cannot preserve the current uplink",
        ));
    }
    let policy = ConnectionPolicy {
        allowed_roles: vec![role],
        allow_uplink_change: false,
    };
    let runtime = if let Some(cancelled) = cancelled {
        runtime
            .prepare_wireless_drained(driver, plan, policy, attempt, cancelled)
            .await?
    } else {
        runtime
            .prepare_wireless(driver, vec![plan], policy, attempt)
            .await?
    };
    if runtime
        .wireless_lease()
        .is_none_or(|lease| lease.path_kind() != PathKind::DirectWifi)
    {
        if cancelled.is_some() {
            tokio::task::spawn_blocking(move || runtime.close_owned_wireless())
                .await
                .map_err(io::Error::other)??;
        }
        return Err(Error::Protocol("expected a Wi-Fi Direct lease"));
    }
    Ok(runtime)
}

/// Acquires a supervised, uplink-preserving GO. The returned runtime owns the lease.
/// The caller may read credentials from the lease for an authenticated in-memory offer.
///
/// # Errors
/// Returns an error if the driver cannot preserve the uplink or cannot prepare a GO.
pub async fn prepare_group_owner(
    runtime: &PeerRuntime,
    driver: Arc<dyn WirelessDriver>,
    attempt: WirelessAttempt,
    preferred_frequency_mhz: Option<u32>,
) -> Result<PeerRuntime, Error> {
    let mut plan = WirelessPlan::new(WifiRole::P2pGo);
    plan.frequency_mhz = preferred_frequency_mhz;
    prepare_route(runtime, driver, attempt, plan, None).await
}

fn exchange(
    link: &mut RecordLink<'_, '_>,
    mut channel: SecureBootstrap,
    request: BootstrapRequest,
    sequence: u16,
    deadline: Instant,
    prepare_owner: impl FnOnce() -> io::Result<Group>,
    p2p: &P2p,
) -> io::Result<(PendingBootstrap, SocketAddrV4, Network)> {
    let pair = sequence == PAIR_REQUEST_SEQUENCE;
    if request.capabilities != P2P_REQUEST.capabilities
        || request.mode != P2P_REQUEST.mode
        || request.peer_id.is_some() != pair
    {
        return Err(auth("Wi-Fi Direct request rejected"));
    }
    let (endpoint, network) = if p2p.port.is_none() {
        let record = link.receive(deadline)?;
        let (handoff_id, endpoint, plan, frequency) = channel
            .open(&record, |message| {
                let BootstrapMessage::Offer(offer) = message else {
                    return Err(invalid("expected Wi-Fi Direct offer"));
                };
                validate_offer(&offer, &request, pair)?;
                let frequency = Frequency::offered(&offer)?;
                let mut plan =
                    WirelessPlan::new(client_role(&p2p.driver.capabilities(), p2p.client_mode)?);
                plan.remote = Some(offer.address.into());
                plan.frequency_mhz = Some(frequency.mhz);
                plan.ssid = Some(offer.ssid.to_vec());
                plan.passphrase = Some(offer.passphrase.to_vec());
                Ok((
                    offer.handoff_id,
                    SocketAddrV4::new(offer.address, offer.port),
                    plan,
                    frequency,
                ))
            })
            .map_err(auth)??;
        let record = channel
            .seal(
                sequence + 1,
                &BootstrapMessage::Accept(BootstrapAccept { handoff_id }),
            )
            .map_err(auth)?;
        link.send(&record, deadline)?;
        (endpoint, Network::Client(plan, frequency))
    } else {
        let group = prepare_owner()?;
        let lease = group
            .runtime
            .wireless_lease()
            .ok_or(io::ErrorKind::NotConnected)?;
        let endpoint = group.endpoint;
        let credentials = lease
            .credentials()
            .ok_or_else(|| invalid("missing Wi-Fi Direct credentials"))?;
        let handoff_id = new_handoff_id().map_err(auth)?;
        let ttl = deadline.saturating_duration_since(Instant::now()).as_secs();
        if ttl == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let offer = BootstrapOffer {
            handoff_id,
            ttl_seconds: u16::try_from(ttl.min(120)).expect("bounded handoff TTL"),
            role: BootstrapRole::GroupOwner,
            mode: BootstrapMode::P2p,
            band: group.frequency.band,
            channel: group.frequency.channel,
            address: *endpoint.ip(),
            port: endpoint.port(),
            ssid: &credentials.ssid,
            passphrase: &credentials.passphrase,
            peer_id: pair.then(|| group.runtime.peer_id()),
        };
        validate_offer(&offer, &request, pair)?;
        let record = channel
            .seal(sequence, &BootstrapMessage::Offer(offer))
            .map_err(auth)?;
        drop(credentials);
        link.send(&record, deadline)?;
        let record = link.receive(deadline)?;
        channel
            .open(&record, |message| {
                if message != BootstrapMessage::Accept(BootstrapAccept { handoff_id }) {
                    return Err(invalid("unexpected Wi-Fi Direct acceptance"));
                }
                group.runtime.check_route()
            })
            .map_err(auth)??;
        (endpoint, Network::Owner(group))
    };
    Ok((channel.into_pending().map_err(auth)?, endpoint, network))
}

fn validate_offer(
    offer: &BootstrapOffer<'_>,
    request: &BootstrapRequest,
    pair: bool,
) -> io::Result<()> {
    offer.validate_against(request).map_err(auth)?;
    if offer.role != BootstrapRole::GroupOwner
        || !offer.address.is_private()
        || offer.peer_id.is_some() != pair
        || !offer.ssid.starts_with(b"DIRECT-")
        || !offer
            .ssid
            .iter()
            .chain(offer.passphrase)
            .all(|byte| (32..=126).contains(byte))
    {
        return Err(auth("Wi-Fi Direct offer rejected"));
    }
    Ok(())
}

pub(super) fn wireless_error(error: Error) -> io::Error {
    match error {
        Error::Io(error) => error,
        Error::Timeout => io::ErrorKind::TimedOut.into(),
        Error::Disconnected => io::ErrorKind::NotConnected.into(),
        _ => auth("Wi-Fi Direct preparation failed"),
    }
}

fn client_role(
    capabilities: &WifiCapabilities,
    mode: Option<P2pClientMode>,
) -> io::Result<WifiRole> {
    let roles = match mode {
        Some(P2pClientMode::LegacySta { .. }) => &[WifiRole::LegacySta][..],
        Some(P2pClientMode::NativeGc) => &[WifiRole::P2pClient][..],
        None => &[WifiRole::P2pClient, WifiRole::LegacySta][..],
    };
    let station = matches!(mode, Some(P2pClientMode::LegacySta { .. }));
    roles
        .iter()
        .copied()
        .find(|role| (station || capabilities.can_keep_uplink) && capabilities.roles.contains(role))
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "P2P client role unavailable"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use peer_platform::WirelessImpact;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn capabilities(roles: Vec<WifiRole>, can_keep_uplink: bool) -> WifiCapabilities {
        WifiCapabilities {
            roles,
            can_keep_uplink,
            ..WifiCapabilities::default()
        }
    }

    #[test]
    fn selects_native_gc_first_and_requires_an_uplink_preserving_client() {
        assert_eq!(
            client_role(
                &capabilities(vec![WifiRole::LegacySta, WifiRole::P2pClient], true),
                None,
            )
            .unwrap(),
            WifiRole::P2pClient
        );
        assert_eq!(
            client_role(&capabilities(vec![WifiRole::LegacySta], true), None).unwrap(),
            WifiRole::LegacySta
        );
        assert!(client_role(&capabilities(vec![WifiRole::P2pClient], false), None).is_err());
        assert!(client_role(&capabilities(vec![WifiRole::P2pGo], true), None).is_err());
    }

    #[test]
    fn explicit_clients_require_the_requested_role_and_station_uses_live_impact() {
        let station = Some(P2pClientMode::LegacySta {
            allow_uplink_change: false,
        });
        let gc = Some(P2pClientMode::NativeGc);
        let both = capabilities(vec![WifiRole::P2pClient, WifiRole::LegacySta], false);
        assert_eq!(client_role(&both, station).unwrap(), WifiRole::LegacySta);
        assert!(client_role(&both, gc).is_err());
        assert!(client_role(&capabilities(vec![WifiRole::LegacySta], true), gc).is_err());
        assert!(client_role(&capabilities(vec![WifiRole::P2pClient], true), station).is_err());
    }

    #[tokio::test]
    async fn submitted_native_gc_failure_cannot_retry_as_a_station() {
        struct RefusingDriver(Mutex<Vec<WifiRole>>);

        impl WirelessDriver for RefusingDriver {
            fn capabilities(&self) -> WifiCapabilities {
                capabilities(vec![WifiRole::LegacySta, WifiRole::P2pClient], true)
            }

            fn preflight(&self, _: &WirelessPlan) -> io::Result<WirelessImpact> {
                Ok(WirelessImpact {
                    may_interrupt_uplink: false,
                    credentials_ready: true,
                    authorized: true,
                })
            }

            fn prepare(
                &self,
                attempt: &WirelessAttempt,
                plan: &WirelessPlan,
            ) -> io::Result<Arc<dyn WirelessLease>> {
                attempt.authorize_side_effect()?;
                self.0.lock().unwrap().push(plan.role);
                Err(io::ErrorKind::ConnectionRefused.into())
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let runtime = PeerRuntime::open(directory.path().join("runtime")).unwrap();
        let driver = Arc::new(RefusingDriver(Mutex::default()));
        let role = client_role(&driver.capabilities(), Some(P2pClientMode::NativeGc)).unwrap();
        let plan = WirelessPlan::new(role);
        let attempt =
            WirelessAttempt::new(1, 1, Instant::now() + std::time::Duration::from_secs(3));
        let result = runtime
            .prepare_wireless_drained(
                driver.clone(),
                plan,
                ConnectionPolicy {
                    allowed_roles: vec![role],
                    allow_uplink_change: false,
                },
                attempt.clone(),
                &|| false,
            )
            .await;
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::ConnectionRefused)
        );
        assert!(attempt.was_authorized());
        assert_eq!(&*driver.0.lock().unwrap(), &[WifiRole::P2pClient]);
    }

    #[tokio::test]
    async fn station_preparation_cancellation_waits_for_driver_cleanup() {
        #[derive(Default)]
        struct CancellingDriver {
            started: AtomicBool,
            cleaned: AtomicBool,
        }

        impl WirelessDriver for CancellingDriver {
            fn capabilities(&self) -> WifiCapabilities {
                capabilities(vec![WifiRole::LegacySta], false)
            }

            fn preflight(&self, _: &WirelessPlan) -> io::Result<WirelessImpact> {
                Ok(WirelessImpact {
                    may_interrupt_uplink: false,
                    credentials_ready: true,
                    authorized: true,
                })
            }

            fn prepare(
                &self,
                attempt: &WirelessAttempt,
                _: &WirelessPlan,
            ) -> io::Result<Arc<dyn WirelessLease>> {
                attempt.authorize_side_effect()?;
                self.started.store(true, Ordering::Release);
                while attempt.check().is_ok() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                std::thread::sleep(Duration::from_millis(50));
                self.cleaned.store(true, Ordering::Release);
                Err(io::ErrorKind::Interrupted.into())
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let runtime = PeerRuntime::open(directory.path().join("runtime")).unwrap();
        let driver = Arc::new(CancellingDriver::default());
        let attempt = WirelessAttempt::new(1, 1, Instant::now() + Duration::from_secs(3));
        let result = runtime
            .prepare_wireless_drained(
                driver.clone(),
                WirelessPlan::new(WifiRole::LegacySta),
                ConnectionPolicy::default(),
                attempt.clone(),
                &|| driver.started.load(Ordering::Acquire),
            )
            .await;
        assert!(matches!(result, Err(Error::Disconnected)));
        assert!(attempt.was_authorized() && attempt.is_cancelled());
        assert!(driver.cleaned.load(Ordering::Acquire));
    }
}
