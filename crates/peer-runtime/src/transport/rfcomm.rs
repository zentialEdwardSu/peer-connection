//! The same pairing and pin checks as IP, over secure platform RFCOMM sockets.
use super::{
    Client, ConnectedPeer, Error, HANDSHAKE_TIMEOUT, Invitation, InvitationIssuer, Invitations,
    NORMAL, PAIR, PeerId, PeerRuntime, PinnedDial, SocketRoute, accept_pairing, accept_pinned,
    lock,
};
use peer_platform::bluetooth::{RfcommEndpoint, RfcommListener, RfcommProvider, RfcommService};
use std::sync::{Arc, Mutex};
use tokio::{
    io::AsyncReadExt,
    sync::watch,
    time::{Instant, timeout_at},
};

/// An OS-authenticated Bluetooth listener with a separate SDK identity check.
pub struct BluetoothHost {
    pub(super) listener: Box<dyn RfcommListener>,
    pub(super) runtime: PeerRuntime,
    invitations: Arc<Mutex<Invitations>>,
    stop: watch::Sender<bool>,
}

impl PeerRuntime {
    /// Register a secure Bluetooth service. The caller authorizes system pairing separately.
    ///
    /// # Errors
    /// Returns a platform error if the service cannot be published.
    pub async fn host_bluetooth(
        &self,
        provider: &dyn RfcommProvider,
        service: RfcommService,
    ) -> Result<BluetoothHost, Error> {
        let listener = provider.listen(service).await?;
        Ok(BluetoothHost {
            runtime: self.scoped(SocketRoute::default()),
            listener,
            invitations: Arc::default(),
            stop: watch::channel(false).0,
        })
    }
}

impl BluetoothHost {
    /// Invalidate any unconsumed invitation.
    pub fn close_invitation(&self) {
        lock(&self.invitations).offer = None;
    }

    /// Endpoint to share through authenticated configuration when the OS discloses it.
    #[must_use]
    pub fn endpoint(&self) -> Option<RfcommEndpoint> {
        self.listener.endpoint()
    }

    /// Enable one application-level first pairing attempt.
    ///
    /// # Errors
    /// Returns an error on rate limiting or insufficient system randomness.
    pub fn open_invitation(&self) -> Result<Invitation, Error> {
        InvitationIssuer {
            pairing: self.invitations.clone(),
            shutdown: self.stop.subscribe(),
        }
        .open_invitation()
    }

    /// Accept one incoming channel. No trust is inferred from a system Bluetooth bond.
    ///
    /// # Errors
    /// Returns a transport, handshake or identity error.
    pub async fn accept(&mut self) -> Result<ConnectedPeer, Error> {
        let mut socket = self.listener.accept().await?;
        let epoch = self.runtime.trust_epoch();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        timeout_at(deadline, async {
            let mut preface = [0; 5];
            socket.read_exact(&mut preface).await?;
            let peer = match &preface {
                NORMAL => accept_pinned(&self.runtime, epoch, socket, None).await?,
                PAIR => {
                    accept_pairing(
                        &self.runtime,
                        epoch,
                        socket,
                        self.invitations.clone(),
                        deadline,
                    )
                    .await?
                }
                _ => return Err(Error::Protocol("invalid RFCOMM handshake")),
            };
            Ok(peer.bluetooth())
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

impl Client {
    /// Open a pinned V5 session on a previously authorized Bluetooth endpoint.
    ///
    /// # Errors
    /// Fails on missing trust, OS refusal, timeout or authentication failure.
    pub async fn connect_bluetooth(
        &self,
        provider: &dyn RfcommProvider,
        endpoint: RfcommEndpoint,
        peer: PeerId,
    ) -> Result<ConnectedPeer, Error> {
        let rt = self.runtime.scoped(SocketRoute::default());
        let epoch = rt.trust_epoch();
        if !rt.is_pinned(peer) {
            return Err(Error::UntrustedPeer);
        }
        let config = rt.client_tls(peer)?;
        #[cfg(feature = "quic")]
        let config = config.tcp_config();
        timeout_at(Instant::now() + HANDSHAKE_TIMEOUT, async {
            let stream = provider.dial(endpoint).await?;
            match rt
                .client()
                .authenticate_pinned(stream, config, peer, epoch)
                .await?
            {
                PinnedDial::Connected(peer) => Ok(peer.bluetooth()),
                PinnedDial::Yield => Err(Error::Disconnected),
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Pair over an RFCOMM channel using the host's private invitation code.
    ///
    /// # Errors
    /// Fails if OS pairing, SPAKE2, mutual TLS or trust storage fails.
    pub async fn pair_bluetooth(
        &self,
        provider: &dyn RfcommProvider,
        endpoint: RfcommEndpoint,
        code: &str,
    ) -> Result<ConnectedPeer, Error> {
        let rt = self.runtime.scoped(SocketRoute::default());
        let epoch = rt.trust_epoch();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let connected = timeout_at(
            deadline,
            rt.client()
                .connect_pairing(provider.dial(endpoint), code, epoch, deadline, None),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(connected.bluetooth())
    }
}
