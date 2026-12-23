//! Invitation-based V5 pairing over a byte stream.
use peer_core::Role;
use peer_security::{Pairing, PendingPin};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};
use tokio_rustls::TlsAcceptor;

#[cfg(feature = "quic")]
use super::multipath;
use super::{InvitationClaim, Invitations, PeerRuntime, blocking, check_nearby, resume_pin_error};
use crate::{ConnectedPeer, Error, lock, session};

pub(super) async fn accept_pairing(
    runtime: &PeerRuntime,
    epoch: u64,
    mut socket: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    invites: Arc<Mutex<Invitations>>,
    deadline: Instant,
) -> Result<ConnectedPeer, Error> {
    // A preamble alone is not a pairing attempt. Never consume a newer invitation
    // that replaced the one in effect when this connection arrived.
    let expiry = lock(&invites)
        .offer
        .as_ref()
        .filter(|o| !o.taken)
        .ok_or(Error::InvitationUnavailable)?
        .invitation
        .expires;
    let deadline = deadline.min(expiry);
    timeout_at(deadline, async move {
        let hello = receive_pair::<64>(&mut socket, 1).await?;
        let invite = {
            let mut offers = lock(&invites);
            if offers
                .offer
                .as_ref()
                .is_none_or(|o| o.invitation.expires != expiry)
            {
                return Err(Error::InvitationUnavailable);
            }
            offers.take()?
        };
        let local = runtime.peer_id();
        let expires = invite.expires;
        let target = invite.nearby;
        let snapshot = target
            .map(|_| runtime.0.pins.first_pin_snapshot())
            .transpose()?;
        let pairing = blocking(move || {
            Ok(Pairing::start(
                peer_security::Role::Responder,
                invite.code(),
                local,
            )?)
        })
        .await?;
        let pending = pair_server(pairing, &mut socket, hello).await?;
        let peer = pending.peer_id();
        check_nearby(target, peer)?;
        let config = peer_security::pending_server_config(&runtime.0.identity, &pending)?;
        let mut tls = TlsAcceptor::from(config).accept(socket).await?;
        receive_pair::<0>(&mut tls, 7).await?;
        let claim = InvitationClaim { invites, expires };
        let (mut tls, cancellation) = runtime
            .commit(
                epoch,
                pending.authenticate(tls.get_ref().1)?,
                deadline,
                Some(claim),
                move |rt, pin| {
                    if let Some(snapshot) = snapshot {
                        rt.0.pins
                            .commit_first_as_server(&snapshot, pin, &rt.0.identity, tls.get_ref().1)
                            .map_err(resume_pin_error)?;
                    } else {
                        rt.0.pins.commit(pin)?;
                    }
                    Ok(tls)
                },
            )
            .await?;
        send_pair(&mut tls, 8, &[]).await?;
        let binding = path_binding!(tls);
        Ok(session::spawn_with(
            peer,
            Role::Server,
            tls,
            cancellation,
            &runtime.1,
            runtime.0.compact,
            #[cfg(feature = "quic")]
            multipath::PathSetup::TcpOnly,
        )
        .bound(binding, runtime.owner()))
    })
    .await
    .map_err(|_| Error::Timeout)?
}

pub(super) async fn pair_client(
    pairing: Pairing,
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
) -> Result<PendingPin, Error> {
    send_pair(socket, 1, &pairing.hello()).await?;
    let hello = receive_pair(socket, 2).await?;
    let exchange = blocking(move || Ok(pairing.receive_hello(&hello)?)).await?;
    send_pair(socket, 3, &exchange.point()).await?;
    let point = receive_pair(socket, 4).await?;
    let confirm = blocking(move || Ok(exchange.receive(&point)?)).await?;
    send_pair(socket, 5, &confirm.tag()).await?;
    Ok(confirm.verify(&receive_pair(socket, 6).await?)?)
}

async fn pair_server(
    pairing: Pairing,
    socket: &mut (impl AsyncRead + AsyncWrite + Unpin),
    hello: [u8; 64],
) -> Result<PendingPin, Error> {
    send_pair(socket, 2, &pairing.hello()).await?;
    let exchange = blocking(move || Ok(pairing.receive_hello(&hello)?)).await?;
    let point = receive_pair(socket, 3).await?;
    send_pair(socket, 4, &exchange.point()).await?;
    let confirm = blocking(move || Ok(exchange.receive(&point)?)).await?;
    let tag = receive_pair(socket, 5).await?;
    let local_tag = confirm.tag();
    let pending = confirm.verify(&tag)?;
    send_pair(socket, 6, &local_tag).await?;
    Ok(pending)
}

pub(super) async fn send_pair(
    stream: &mut (impl AsyncWrite + Unpin),
    opcode: u8,
    body: &[u8],
) -> Result<(), Error> {
    let mut payload = Vec::with_capacity(1 + body.len());
    payload.push(opcode);
    payload.extend_from_slice(body);
    let frame = peer_proto::Frame::new(peer_proto::MessageType::Pair, 0, payload)?;
    stream.write_all(&frame.encode()).await?;
    stream.flush().await?;
    Ok(())
}

pub(super) async fn receive_pair<const N: usize>(
    stream: &mut (impl AsyncRead + Unpin),
    opcode: u8,
) -> Result<[u8; N], Error> {
    let mut wire_header = [0; 17];
    stream.read_exact(&mut wire_header).await?;
    let frame = peer_proto::Frame::new(peer_proto::MessageType::Pair, 0, vec![opcode; N + 1])?;
    if wire_header != frame.encode()[..17] {
        return Err(Error::Protocol("unexpected pairing frame"));
    }
    let mut payload = [0; N];
    stream.read_exact(&mut payload).await?;
    Ok(payload)
}
