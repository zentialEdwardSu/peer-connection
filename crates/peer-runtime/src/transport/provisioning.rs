//! Explicit, one-shot BLE PSK provisioning over pinned TCP mTLS.

use std::{io, net::SocketAddr, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    time::{Instant, timeout_at},
};
use tokio_rustls::TlsConnector;

use super::{Client, HANDSHAKE_TIMEOUT, PeerRuntime, authenticated_peer, blocking, server_name};
use crate::{Error, PeerId};

const PROVISION: &[u8; 5] = b"PCV5\x03";
const READY: u8 = 1;
const STORED: u8 = 2;

/// An explicitly armed listener for exactly one pinned peer.
pub struct BleProvisioner {
    runtime: PeerRuntime,
    listener: TcpListener,
    peer: PeerId,
    snapshot: (u64, u64),
    expires: Instant,
}

impl PeerRuntime {
    /// Arms a dedicated pinned TCP listener. The ordinary V5 listener never provisions a PSK.
    ///
    /// # Errors
    /// Returns an error for an unpinned peer, lost lease, or unavailable socket.
    pub async fn arm_ble_provisioning(
        &self,
        address: SocketAddr,
        peer: PeerId,
    ) -> Result<BleProvisioner, Error> {
        let snapshot = self.provisioning_snapshot(peer)?;
        let listener = self.1.listen(address).await?;
        Ok(BleProvisioner {
            runtime: self.clone(),
            listener,
            peer,
            snapshot,
            expires: Instant::now() + Duration::from_secs(90),
        })
    }

    fn provisioning_snapshot(&self, peer: PeerId) -> Result<(u64, u64), Error> {
        self.1.check()?;
        let pin = self.0.pins.noise_epoch(peer).ok_or(Error::UntrustedPeer)?;
        Ok((self.trust_epoch(), pin))
    }
}

impl BleProvisioner {
    /// The dedicated listener address.
    ///
    /// # Errors
    /// Returns an error if the socket address cannot be read.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts and provisions the configured peer. Both ends must confirm their local write.
    ///
    /// # Errors
    /// A failure after either write means provisioning may be incomplete. Repeat this
    /// explicitly on both peers using a new authenticated connection.
    pub async fn provision(self) -> Result<(), Error> {
        let runtime = self.runtime;
        let exchange = async {
            let expected = self.peer;
            let mut tls = super::first_authenticated(
                || async { self.listener.accept().await.map(|(socket, _)| socket) },
                HANDSHAKE_TIMEOUT,
                |mut socket| {
                    let acceptor = runtime.2.tcp_server.clone();
                    async move {
                        let mut preface = [0; PROVISION.len()];
                        socket.read_exact(&mut preface).await?;
                        if preface != *PROVISION {
                            return Err(Error::Protocol("unexpected BLE provisioning preamble"));
                        }
                        let tls = acceptor.accept(socket).await?;
                        if authenticated_peer(tls.get_ref().1)? != expected {
                            return Err(Error::UntrustedPeer);
                        }
                        Ok(tls)
                    }
                },
                |_| true,
            )
            .await?;
            if runtime.provisioning_snapshot(self.peer)? != self.snapshot {
                return Err(Error::UntrustedPeer);
            }
            let deadline = self.expires.min(Instant::now() + HANDSHAKE_TIMEOUT);
            timeout_at(deadline, async {
                write_status(&mut tls, READY).await?;
                read_status(&mut tls, STORED).await?;
                let mut tls = persist(
                    &runtime,
                    self.peer,
                    self.snapshot,
                    deadline,
                    tls,
                    |rt, peer, pin, tls| {
                        rt.0.pins.install_noise_psk_as_server(
                            &rt.0.identity,
                            peer,
                            pin,
                            tls.get_ref().1,
                        )
                    },
                )
                .await?;
                write_status(&mut tls, STORED).await
            })
            .await
            .map_err(|_| Error::Timeout)?
        };
        guarded(&runtime, self.expires, exchange).await
    }
}

impl Client {
    /// Explicitly provisions or rotates the PSK with an armed, pinned V5 peer.
    ///
    /// # Errors
    /// A failure may leave provisioning incomplete. Arm both peers again and retry.
    pub async fn provision_ble_psk(&self, endpoint: SocketAddr, peer: PeerId) -> Result<(), Error> {
        let runtime = &self.runtime;
        let snapshot = runtime.provisioning_snapshot(peer)?;
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let exchange = async {
            let config = runtime.client_tls(peer)?;
            #[cfg(feature = "quic")]
            let config = config.tcp_config();
            let mut socket = runtime.1.connect(endpoint).await?;
            socket.write_all(PROVISION).await?;
            let mut tls = TlsConnector::from(config)
                .connect(server_name(), socket)
                .await?;
            if authenticated_peer(tls.get_ref().1)? != peer {
                return Err(Error::UntrustedPeer);
            }
            read_status(&mut tls, READY).await?;
            let mut tls = persist(
                runtime,
                peer,
                snapshot,
                deadline,
                tls,
                |rt, peer, pin, tls| {
                    rt.0.pins.install_noise_psk_as_client(
                        &rt.0.identity,
                        peer,
                        pin,
                        tls.get_ref().1,
                    )
                },
            )
            .await?;
            write_status(&mut tls, STORED).await?;
            read_status(&mut tls, STORED).await
        };
        guarded(runtime, deadline, exchange).await
    }
}

async fn persist<T: Send + 'static>(
    runtime: &PeerRuntime,
    peer: PeerId,
    (epoch, pin): (u64, u64),
    deadline: Instant,
    tls: T,
    store: impl FnOnce(&PeerRuntime, PeerId, u64, &T) -> Result<u64, peer_security::noise::NoiseError>
    + Send
    + 'static,
) -> Result<T, Error> {
    let runtime = runtime.clone();
    blocking(move || {
        let _writer = crate::lock(&runtime.0.trust_writes);
        runtime.1.check()?;
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        if runtime.trust_epoch() != epoch {
            return Err(Error::UntrustedPeer);
        }
        store(&runtime, peer, pin, &tls).map_err(|error| match error {
            peer_security::noise::NoiseError::Security(error) => Error::Security(error),
            _ => Error::UntrustedPeer,
        })?;
        let _admission = runtime.0.admissions.blocking_lock();
        runtime.1.check()?;
        if runtime.trust_epoch() != epoch {
            return Err(Error::UntrustedPeer);
        }
        Ok(tls)
    })
    .await
}

async fn guarded<T>(
    runtime: &PeerRuntime,
    deadline: Instant,
    exchange: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let mut epoch = runtime.0.epoch.subscribe();
    tokio::select! {
        biased;
        () = runtime.1.lost() => Err(Error::Disconnected),
        _ = epoch.changed() => Err(Error::UntrustedPeer),
        result = timeout_at(deadline, exchange) => result.map_err(|_| Error::Timeout)?,
    }
}

async fn read_status(stream: &mut (impl AsyncRead + Unpin), expected: u8) -> Result<(), Error> {
    if stream.read_u8().await? != expected {
        return Err(Error::Protocol(
            "BLE PSK provisioning acknowledgement rejected",
        ));
    }
    Ok(())
}

async fn write_status(stream: &mut (impl AsyncWrite + Unpin), status: u8) -> Result<(), Error> {
    stream.write_u8(status).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn provisioning_serializes_trust_writes_without_blocking_admissions() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = PeerRuntime::open(dir.path()).unwrap();
    persist(
        &runtime,
        [1; 32],
        (runtime.trust_epoch(), 0),
        Instant::now() + HANDSHAKE_TIMEOUT,
        (),
        |rt, _, _, ()| {
            assert!(rt.0.trust_writes.try_lock().is_err());
            assert!(rt.0.admissions.try_lock().is_ok());
            Ok(1)
        },
    )
    .await
    .unwrap();
}
