//! GATT exchanges the authenticated Classic endpoint. The application
//! connection, including the first TLS proof, runs entirely over RFCOMM.
use super::{
    BleAttempt, BleExchange, Executor, HandoffSession, HandoffStage, Promotion,
    VerificationEvidence, auth, cancellable, invalid,
    live::{Authenticated, Handshake, check_ble_selection},
    new_handoff_id, p2p,
};
use crate::{BluetoothHost, Carrier, Error, PeerRuntime, bootstrap::handoff::VerificationSession};
use peer_platform::bluetooth::{BluetoothAddress, RfcommEndpoint, RfcommProvider};
use peer_proto::bootstrap::{
    BootstrapAccept, BootstrapCapabilities, BootstrapMessage, BootstrapMode, BootstrapRequest,
    RfcommOffer,
};
use std::{
    io,
    time::{Duration, Instant},
};

const REQUEST: BootstrapRequest = BootstrapRequest {
    capabilities: BootstrapCapabilities::RFCOMM,
    mode: BootstrapMode::Rfcomm,
    peer_id: None,
};

pub(super) fn establish(
    executor: Executor<'_>,
    runtime: &PeerRuntime,
    attempt: &BleAttempt<'_>,
    handshake: Handshake<'_>,
    on_stage: &mut dyn FnMut(HandoffStage) -> io::Result<()>,
) -> Result<HandoffSession, Error> {
    let (provider, service) = runtime.rfcomm_settings().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "Classic Bluetooth provider unavailable",
        )
    })?;
    provider.pairing_mode().validate_service(service)?;
    let incoming = handshake.incoming();
    let selected_round = handshake.selected_round;
    let mut listener = None;
    let exchange = attempt.exchange_endpoint(
        attempt.activity(),
        incoming,
        incoming,
        REQUEST.mode,
        |link, until| {
            let Authenticated {
                promotion,
                mut channel,
                request,
                deadline,
            } = handshake.run(link, REQUEST, until)?;
            let pair = matches!(promotion, Promotion::Pair(_));
            if request.mode != REQUEST.mode
                || request.capabilities != REQUEST.capabilities
                || request.peer_id.is_some() != pair
            {
                return Err(invalid("expected a Classic-only request"));
            }
            promotion.check_channel(runtime, &channel).map_err(auth)?;
            let sequence = promotion.sequence();
            let endpoint = if incoming {
                let host = cancellable(executor, attempt.cancelled, async {
                    tokio::time::timeout_at(
                        deadline.into(),
                        runtime.host_bluetooth(&*provider, service),
                    )
                    .await
                    .map_err(|_| Error::Timeout)?
                })
                .map_err(p2p::wireless_error)?;
                let endpoint = host
                    .endpoint()
                    .filter(|e| e.service == service)
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "Classic listener address unavailable for GATT handoff",
                        )
                    })?;
                // Keep SDP alive through OS pairing and session promotion.
                listener = Some(host);
                send_offer(
                    runtime,
                    link,
                    &mut channel,
                    deadline,
                    sequence,
                    pair,
                    endpoint,
                )?;
                endpoint
            } else {
                receive_offer(
                    runtime,
                    link,
                    &mut channel,
                    deadline,
                    sequence,
                    pair,
                    service,
                )?
            };
            promotion.check(runtime).map_err(auth)?;
            Ok(BleExchange {
                pending: channel.into_pending().map_err(auth)?,
                endpoint,
                state: promotion,
                deadline,
            })
        },
    )?;
    check_ble_selection(selected_round, exchange.pending.peer_id())?;
    on_stage(HandoffStage::BleStopped)?;
    let deadline = attempt.deadline.min(exchange.pending.deadline());
    cancellable(executor, attempt.cancelled, async {
        tokio::time::timeout_at(
            deadline.into(),
            associate(runtime, &*provider, listener, exchange, deadline),
        )
        .await
        .map_err(|_| Error::Timeout)?
    })
}

fn send_offer(
    runtime: &PeerRuntime,
    link: &mut super::RecordLink<'_, '_>,
    channel: &mut super::SecureBootstrap,
    deadline: Instant,
    sequence: u16,
    pair: bool,
    endpoint: RfcommEndpoint,
) -> io::Result<()> {
    let handoff_id = new_handoff_id().map_err(auth)?;
    let offer = RfcommOffer {
        handoff_id,
        ttl_seconds: peer_proto::bootstrap::MAX_HANDOFF_TTL_SECONDS,
        address: endpoint.address.bytes(),
        service: endpoint.service,
        peer_id: pair.then(|| runtime.peer_id()),
    };
    let record = channel
        .seal(sequence, &BootstrapMessage::RfcommOffer(offer))
        .map_err(auth)?;
    link.send(&record, deadline)?;
    let record = link.receive(deadline)?;
    channel
        .open(&record, |message| {
            if message != BootstrapMessage::Accept(BootstrapAccept { handoff_id }) {
                return Err(invalid("unexpected Classic handoff acceptance"));
            }
            Ok(())
        })
        .map_err(auth)??;
    Ok(())
}

fn receive_offer(
    runtime: &PeerRuntime,
    link: &mut super::RecordLink<'_, '_>,
    channel: &mut super::SecureBootstrap,
    deadline: Instant,
    sequence: u16,
    pair: bool,
    service: peer_platform::bluetooth::RfcommService,
) -> io::Result<RfcommEndpoint> {
    let record = link.receive(deadline)?;
    let offer = channel
        .open(&record, |message| match message {
            BootstrapMessage::RfcommOffer(offer)
                if offer.service == service && offer.peer_id.is_some() == pair =>
            {
                Ok(offer)
            }
            _ => Err(invalid("unexpected Classic service offer")),
        })
        .map_err(auth)??;
    let endpoint = RfcommEndpoint {
        address: BluetoothAddress::new(offer.address)?,
        service,
    };
    if runtime
        .approved_rfcomm_endpoint()
        .is_some_and(|approved| approved != endpoint)
    {
        return Err(auth("unauthorized Classic endpoint"));
    }
    let accept = BootstrapAccept {
        handoff_id: offer.handoff_id,
    };
    let record = channel
        .seal(sequence + 1, &BootstrapMessage::Accept(accept))
        .map_err(auth)?;
    link.send(&record, deadline)?;
    Ok(endpoint)
}

async fn associate(
    runtime: &PeerRuntime,
    provider: &dyn RfcommProvider,
    mut listener: Option<BluetoothHost>,
    exchange: BleExchange<Promotion, RfcommEndpoint>,
    deadline: Instant,
) -> Result<HandoffSession, Error> {
    let BleExchange {
        pending,
        endpoint,
        state,
        ..
    } = exchange;
    let expected = pending.peer_id();
    let request = [
        b"peer-connection/ble-rfcomm/v1\0".as_slice(),
        &pending.handoff_id(),
        &pending.plan_digest(),
    ]
    .concat();
    let initiator = listener.is_none();
    let (peer, resume) = match state {
        Promotion::Pair(first) => {
            let first = first.on_route(runtime)?;
            let peer = if let Some(host) = &listener {
                first
                    .accept_stream(
                        || host.accept_bootstrap_stream(),
                        pending,
                        Duration::from_secs(10),
                    )
                    .await?
            } else {
                first.dial_stream(provider.dial(endpoint), pending).await?
            };
            (
                peer.authenticated_rfcomm(endpoint.service, initiator.then_some(endpoint)),
                None,
            )
        }
        Promotion::Resume(trust, id) => {
            trust.check_pending(runtime, &pending)?;
            let peer = if let Some(host) = &mut listener {
                host.accept_until(deadline.into(), Some(expected)).await?
            } else {
                runtime
                    .client()
                    .connect_bluetooth_until(provider, endpoint, id, deadline.into())
                    .await?
            };
            (peer, Some((trust, pending)))
        }
    };
    let session = VerificationSession::new(peer);
    let admit = || async {
        runtime
            .with_bootstrap_admission(|| {
                let peer = session.peer();
                if peer.peer_id() != expected
                    || !peer.is_live()
                    || !runtime.is_pinned(expected)
                    || peer.control_route().carrier != Carrier::Rfcomm
                {
                    return Err(Error::UntrustedPeer);
                }
                if let Some((trust, pending)) = &resume {
                    trust.check_pending(runtime, pending)?;
                }
                Ok(())
            })
            .await
    };
    admit().await?;
    VerificationEvidence::confirm_messages(session.peer(), initiator, request, admit).await?;
    admit().await?;
    if initiator {
        runtime
            .with_rfcomm_endpoint(endpoint)
            .start_session(session.into_peer(), None)
            .await
    } else {
        runtime
            .accept_session(session.into_peer(), None, listener)
            .await
    }
}
