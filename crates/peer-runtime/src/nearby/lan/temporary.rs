//! A selected invitation uses the existing discovery sockets for numeric
//! comparison. The one-shot pairing listener belongs to an isolated runtime.

use super::{
    Active, Arc, AtomicBool, BleRole, Connection, Duration, Error, Instant, NonZeroU16, Offer,
    Ordering, Packet, Path, Request, RoundId, SocketAddr, binding, invitation_code,
    receive_datagram, time, worker,
};
use crate::{
    bootstrap::SpakeInvitation,
    nearby::Cancel,
    temporary::{Comparison, Confirm, Exchange, commitment},
};

fn context(client: RoundId, server: RoundId, port: NonZeroU16) -> Vec<u8> {
    let mut transcript = b"UDP".to_vec();
    transcript.extend_from_slice(&binding(client, server));
    transcript.extend_from_slice(&port.get().to_be_bytes());
    transcript
}

async fn confirm(
    comparison: Comparison,
    callback: Arc<Confirm>,
    role: BleRole,
    deadline: Instant,
) -> Result<SpakeInvitation, Error> {
    let cancel = Cancel::default();
    let flag = cancel.0.clone();
    worker(move || {
        Ok(comparison.confirm(&*callback, role, deadline, &|| flag.load(Ordering::Acquire))?)
    })
    .await
}

impl Active {
    pub(in crate::nearby) async fn connect_temporary(
        mut self,
        path: Path,
        fallback: bool,
        committed: &AtomicBool,
        callback: Arc<Confirm>,
        deadline: Instant,
    ) -> Result<Connection, Error> {
        if !self.temporary || path.paired() {
            return Err(Error::UntrustedPeer);
        }
        self.runtime = self.runtime.temporary_scope()?;
        match path {
            Path::Lan(offer) => {
                self.invite(offer, fallback, committed, callback, deadline)
                    .await
            }
            Path::IncomingLan(request) => self.accept_temporary(request, callback, deadline).await,
            _ => Err(Error::Protocol("expected a LAN invitation")),
        }
    }

    async fn invite(
        mut self,
        offer: Offer,
        fallback: bool,
        committed: &AtomicBool,
        callback: Arc<Confirm>,
        deadline: Instant,
    ) -> Result<Connection, Error> {
        let client = self.id;
        let server = offer.id;
        let exchange = Exchange::new()?;
        let invite = Packet::TemporaryInvite {
            client,
            server,
            peer_hint: self.peer_hint,
            commitment: commitment(&exchange.public),
        }
        .encode();
        let mut retry = time::interval(Duration::from_millis(350));
        retry.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let acknowledge_until = time::Instant::now() + Duration::from_millis(2500);
        let (public, port) = loop {
            tokio::select! {
                () = self.runtime.route_lost() => return Err(Error::Disconnected),
                () = time::sleep_until(acknowledge_until), if fallback && !committed.load(Ordering::Acquire) => return Err(Error::Timeout),
                _ = retry.tick() => { self.seeker.socket.send_to(&invite, offer.responder).await?; }
                received = self.seeker.recv() => {
                    let Some((bytes, source)) = receive_datagram(received)? else { continue; };
                    if source != offer.responder { continue; }
                    match Packet::decode(bytes) {
                        Ok(Packet::Pending { client: a, server: b }) if (a,b) == (client,server) => committed.store(true, Ordering::Release),
                        Ok(Packet::TemporaryResponse { client: a, server: b, public, port }) if (a,b) == (client,server) => {
                            committed.store(true, Ordering::Release);
                            break (public, port);
                        }
                        _ => {}
                    }
                }
            }
        };
        let reveal = Packet::TemporaryReveal {
            client,
            server,
            public: exchange.public,
        }
        .encode();
        let comparison = exchange.compare(true, public, &context(client, server, port))?;
        self.seeker.socket.send_to(&reveal, offer.responder).await?;
        let approval = confirm(comparison, callback, BleRole::Central, deadline);
        tokio::pin!(approval);
        let mut invitation = None;
        let mut ready = false;
        while !ready || invitation.is_none() {
            tokio::select! {
                () = self.runtime.route_lost() => return Err(Error::Disconnected),
                result = &mut approval, if invitation.is_none() => invitation = Some(result?),
                _ = retry.tick(), if !ready => { self.seeker.socket.send_to(&reveal, offer.responder).await?; }
                received = self.seeker.recv(), if !ready => {
                    let Some((bytes, source)) = receive_datagram(received)? else { continue; };
                    ready = source == offer.responder && Packet::decode(bytes) == Ok(Packet::Ready { client, server });
                }
            }
        }
        let endpoint = SocketAddr::new(offer.endpoint.ip(), port.get());
        let invitation = invitation.ok_or(Error::InvitationUnavailable)?;
        let connection = self
            .runtime
            .client()
            .pair_nearby(
                endpoint,
                invitation_code(&invitation)?,
                server,
                offer.peer_hint,
            )
            .await?;
        self.runtime
            .promote_nearby(
                connection,
                None,
                BleRole::Central,
                &binding(client, server),
                Some(endpoint),
            )
            .await
    }

    async fn accept_temporary(
        mut self,
        request: Request,
        callback: Arc<Confirm>,
        deadline: Instant,
    ) -> Result<Connection, Error> {
        let expected = request.commitment.ok_or(Error::UntrustedPeer)?;
        let client = request.client;
        let server = self.id;
        self.host = self
            .runtime
            .host(SocketAddr::new(self.network.local.into(), 0))
            .await?;
        let port = NonZeroU16::new(self.host.local_addr().port()).ok_or(Error::Disconnected)?;
        let exchange = Exchange::new()?;
        let response = Packet::TemporaryResponse {
            client,
            server,
            public: exchange.public,
            port,
        }
        .encode();
        let mut retry = time::interval(Duration::from_millis(350));
        retry.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let public = loop {
            tokio::select! {
                () = self.runtime.route_lost() => return Err(Error::Disconnected),
                _ = retry.tick() => { self.listen.send_to(&response, request.source).await?; }
                received = self.listen.recv_from(&mut self.packet) => {
                    let Some((len, source)) = receive_datagram(received)? else { continue; };
                    if source == request.source &&
                        let Ok(Packet::TemporaryReveal { client: a, server: b, public }) = Packet::decode(&self.packet[..len]) &&
                        (a,b) == (client,server) && commitment(&public) == expected {
                        break public;
                    }
                }
            }
        };
        let comparison = exchange.compare(false, public, &context(client, server, port))?;
        let invitation = tokio::select! {
            () = self.runtime.route_lost() => return Err(Error::Disconnected),
            result = confirm(comparison, callback, BleRole::Peripheral, deadline) => result?,
        };
        self.host.set_nearby_invitation(
            invitation_code(&invitation)?,
            deadline,
            client,
            request.peer_hint,
        )?;
        self.accept_ready(
            request,
            Packet::TemporaryReveal {
                client,
                server,
                public,
            },
        )
        .await
    }
}
