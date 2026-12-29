//! The same pairing and pin checks as IP, over platform RFCOMM sockets.
use super::{
    Client, ConnectedPeer, Error, HANDSHAKE_TIMEOUT, Invitation, InvitationIssuer, Invitations,
    NORMAL, PAIR, PeerId, PeerRuntime, PinnedDial, SocketRoute, accept_pairing, accept_pinned,
    lock,
};
use peer_platform::bluetooth::{
    APPLICATION_SERVICE, BoxBluetoothStream, RfcommEndpoint, RfcommFuture, RfcommListener,
    RfcommProvider, RfcommService,
};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    time::{Instant, timeout_at},
};

#[derive(Clone, Copy)]
pub(super) struct AuthenticatedRadio {
    pub(super) service: RfcommService,
    pub(super) remote: Option<RfcommEndpoint>,
}

impl ConnectedPeer {
    // Called only after pairing and TLS or a successful pinned TLS handshake.
    pub(crate) fn authenticated_rfcomm(
        mut self,
        service: RfcommService,
        remote: Option<RfcommEndpoint>,
    ) -> Self {
        if let Some((binding, owner)) = &mut self.binding {
            Arc::make_mut(&mut owner.0).radio = Some(AuthenticatedRadio { service, remote });
            if service == APPLICATION_SERVICE {
                // Bind the application-only service to the TLS exporter used by
                // session confirmation and every replacement join.
                let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, binding.as_ref());
                Arc::make_mut(binding).copy_from_slice(ring::hmac::sign(&key, &service).as_ref());
            }
        }
        self.bluetooth()
    }

    pub(super) fn authenticated_radio(&self) -> Option<AuthenticatedRadio> {
        self.binding.as_ref()?.1.0.radio
    }
}

// Distinguish fresh application sockets from V5 System sockets even when a
// platform routes a stale SDP channel to the wrong listener. This preface
// never grants trust. Authentication still follows on the socket.
async fn dial(
    provider: &dyn RfcommProvider,
    endpoint: RfcommEndpoint,
) -> std::io::Result<BoxBluetoothStream> {
    provider.pairing_mode().validate_service(endpoint.service)?;
    let mut socket = provider.dial(endpoint).await?;
    if endpoint.service == APPLICATION_SERVICE {
        socket.write_all(&APPLICATION_SERVICE).await?;
        socket.flush().await?;
    }
    Ok(socket)
}

type PendingAccept = tokio::sync::Mutex<Option<RfcommFuture<'static, BoxBluetoothStream>>>;

/// A Bluetooth listener that always authenticates the application's peer identity.
pub struct BluetoothHost {
    pub(super) listener: Arc<dyn RfcommListener>,
    accepting: Box<PendingAccept>,
    pub(super) runtime: PeerRuntime,
    invitations: Arc<Mutex<Invitations>>,
    stop: watch::Sender<bool>,
}

impl PeerRuntime {
    /// Register the service for the provider's selected pairing mode.
    ///
    /// # Errors
    /// Returns a platform error if the service cannot be published.
    pub async fn host_bluetooth(
        &self,
        provider: &dyn RfcommProvider,
        service: RfcommService,
    ) -> Result<BluetoothHost, Error> {
        provider.pairing_mode().validate_service(service)?;
        self.2.mobile.check_radio_request(service, None)?;
        let listener = provider.listen(service).await?;
        if listener.service() != service {
            return Err(Error::Protocol("unexpected RFCOMM listener service"));
        }
        Ok(BluetoothHost {
            runtime: self.scoped(SocketRoute::default()),
            listener: Arc::from(listener),
            accepting: Box::default(),
            invitations: Arc::default(),
            stop: watch::channel(false).0,
        })
    }
}

impl BluetoothHost {
    pub(crate) fn belongs_to(&self, runtime: &PeerRuntime) -> bool {
        self.runtime.owner().matches(runtime)
            && self
                .runtime
                .rfcomm_settings()
                .zip(runtime.rfcomm_settings())
                .is_some_and(|((original, service), (current, expected))| {
                    service == expected
                        && service == self.listener.service()
                        && Arc::ptr_eq(&original, &current)
                })
    }

    pub(crate) async fn accept_bootstrap_stream(&self) -> std::io::Result<BoxBluetoothStream> {
        // Cancelling a platform accept may close its SDP registration. Retain the
        // same future when a competing handshake completes or a waiter goes away.
        let mut pending = self.accepting.lock().await;
        let next = pending.get_or_insert_with(|| {
            let listener = self.listener.clone();
            Box::pin(async move { listener.accept().await })
        });
        let result = next.await;
        *pending = None;
        result
    }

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

    pub(crate) async fn accept_until(
        &mut self,
        deadline: Instant,
        expected: Option<PeerId>,
    ) -> Result<ConnectedPeer, Error> {
        timeout_at(
            deadline,
            super::first_authenticated(
                || self.accept_bootstrap_stream(),
                HANDSHAKE_TIMEOUT,
                |socket| self.authenticate(socket, expected),
                |_| true,
            ),
        )
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Accept one incoming channel. No trust is inferred from a system Bluetooth bond.
    ///
    /// # Errors
    /// Returns a transport, handshake or identity error.
    pub async fn accept(&mut self) -> Result<ConnectedPeer, Error> {
        let socket = self.accept_bootstrap_stream().await?;
        tokio::time::timeout(HANDSHAKE_TIMEOUT, self.authenticate(socket, None))
            .await
            .map_err(|_| Error::Timeout)?
    }

    fn authenticate(
        &self,
        mut socket: BoxBluetoothStream,
        expected: Option<PeerId>,
    ) -> impl Future<Output = Result<ConnectedPeer, Error>> + use<> {
        let runtime = self.runtime.clone();
        let epoch = runtime.trust_epoch();
        let invitations = self.invitations.clone();
        let service = self.listener.service();
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        async move {
            if service == APPLICATION_SERVICE {
                let mut marker = [0; 16];
                socket.read_exact(&mut marker).await?;
                if marker != APPLICATION_SERVICE {
                    return Err(Error::Protocol("unexpected RFCOMM pairing mode"));
                }
            }
            let mut preface = [0; 5];
            socket.read_exact(&mut preface).await?;
            let peer = match &preface {
                NORMAL => accept_pinned(&runtime, epoch, socket, expected).await?,
                PAIR if expected.is_none() => {
                    accept_pairing(&runtime, epoch, socket, invitations, deadline).await?
                }
                _ => return Err(Error::Protocol("invalid RFCOMM handshake")),
            };
            Ok(peer.authenticated_rfcomm(service, None))
        }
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
        self.connect_bluetooth_until(provider, endpoint, peer, Instant::now() + HANDSHAKE_TIMEOUT)
            .await
    }

    pub(crate) async fn connect_bluetooth_until(
        &self,
        provider: &dyn RfcommProvider,
        endpoint: RfcommEndpoint,
        peer: PeerId,
        deadline: Instant,
    ) -> Result<ConnectedPeer, Error> {
        self.runtime
            .2
            .mobile
            .check_radio_request(endpoint.service, Some(endpoint))?;
        let rt = self.runtime.scoped(SocketRoute::default());
        let epoch = rt.trust_epoch();
        if !rt.is_pinned(peer) {
            return Err(Error::UntrustedPeer);
        }
        let config = rt.client_tls(peer)?;
        #[cfg(feature = "quic")]
        let config = config.tcp_config();
        timeout_at(deadline, async {
            let stream = dial(provider, endpoint).await?;
            match rt
                .client()
                .authenticate_pinned(stream, config, peer, epoch)
                .await?
            {
                PinnedDial::Connected(peer) => {
                    Ok(peer.authenticated_rfcomm(endpoint.service, Some(endpoint)))
                }
                PinnedDial::Yield => Err(Error::Disconnected),
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Pair over an RFCOMM channel using the host's private invitation code.
    ///
    /// # Errors
    /// Fails on platform refusal, SPAKE2, mutual TLS or trust storage errors.
    pub async fn pair_bluetooth(
        &self,
        provider: &dyn RfcommProvider,
        endpoint: RfcommEndpoint,
        code: &str,
    ) -> Result<ConnectedPeer, Error> {
        self.pair_bluetooth_until(provider, endpoint, code, Instant::now() + HANDSHAKE_TIMEOUT)
            .await
    }

    pub(crate) async fn pair_bluetooth_until(
        &self,
        provider: &dyn RfcommProvider,
        endpoint: RfcommEndpoint,
        code: &str,
        deadline: Instant,
    ) -> Result<ConnectedPeer, Error> {
        self.runtime
            .2
            .mobile
            .check_radio_request(endpoint.service, Some(endpoint))?;
        let rt = self.runtime.scoped(SocketRoute::default());
        let epoch = rt.trust_epoch();
        let connected = timeout_at(
            deadline,
            rt.client()
                .connect_pairing(dial(provider, endpoint), code, epoch, deadline, None),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(connected.authenticated_rfcomm(endpoint.service, Some(endpoint)))
    }
}
