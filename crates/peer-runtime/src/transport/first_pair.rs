//! Dedicated TCP or RFCOMM promotion for a single production SPAKE2 handoff.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use peer_core::Role;
use peer_security::{
    AuthenticatedPin, FirstPinSnapshot,
    bootstrap::{BootstrapError, BootstrapProof, PendingBootstrap},
    noise::NoiseError,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[cfg(feature = "quic")]
use super::multipath;
use super::{PeerRuntime, blocking, server_name};
use crate::{ConnectedPeer, Error, session};

#[cfg(test)]
mod tests;

const FIRST_PAIR: &[u8; 5] = b"PCV5\x02";
const STORED: u8 = 1;
const ATTEMPT_BUDGET: Duration = Duration::from_secs(2);

pub(crate) struct FirstPair {
    runtime: PeerRuntime,
    epoch: u64,
    snapshot: FirstPinSnapshot,
    deadline: Instant,
    cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
}

pub(crate) struct FirstPairListener(TcpListener);

impl FirstPairListener {
    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

impl FirstPair {
    pub(crate) fn begin(
        runtime: &PeerRuntime,
        deadline: std::time::Instant,
        cancelled: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<Self, Error> {
        runtime.check_route()?;
        Ok(Self {
            runtime: runtime.clone(),
            epoch: runtime.trust_epoch(),
            snapshot: runtime.0.pins.first_pin_snapshot()?,
            deadline: deadline.into(),
            cancelled,
        })
    }

    // The authenticated operation retains its original pin snapshot across the radio change.
    pub(crate) fn on_route(&self, runtime: &PeerRuntime) -> Result<Self, Error> {
        if !Arc::ptr_eq(&self.runtime.0, &runtime.0) {
            return Err(Error::UntrustedPeer);
        }
        self.check()?;
        runtime.check_route()?;
        Ok(Self {
            runtime: runtime.clone(),
            epoch: self.epoch,
            snapshot: self.snapshot.clone(),
            deadline: self.deadline,
            cancelled: self.cancelled.clone(),
        })
    }

    pub(crate) const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        self.runtime.check_route()?;
        if (self.cancelled)() {
            return Err(Error::Disconnected);
        }
        if self.epoch != self.runtime.trust_epoch() {
            return Err(Error::UntrustedPeer);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Timeout);
        }
        Ok(())
    }

    pub(crate) async fn listen(&self, endpoint: SocketAddr) -> Result<FirstPairListener, Error> {
        self.check()?;
        Ok(FirstPairListener(self.runtime.1.listen(endpoint).await?))
    }

    pub(crate) async fn dial(
        self,
        endpoint: SocketAddr,
        pending: PendingBootstrap,
    ) -> Result<ConnectedPeer, Error> {
        let runtime = self.runtime.clone();
        self.dial_stream(runtime.1.connect(endpoint), pending).await
    }

    pub(crate) async fn dial_stream<S>(
        self,
        socket: impl Future<Output = io::Result<S>>,
        pending: PendingBootstrap,
    ) -> Result<ConnectedPeer, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        pending.validate_pair(self.epoch).map_err(proof_error)?;
        let peer = pending.peer_id();
        self.runtime.0.pins.check_first_pin(&self.snapshot, peer)?;
        let deadline = self.deadline.min(pending.deadline().into());
        let runtime = self.runtime.clone();
        let epoch = self.epoch;
        let exchange = async {
            let config = pending
                .client_config(&runtime.0.identity, epoch)
                .map_err(proof_error)?;
            let mut socket = socket.await?;
            socket.write_all(FIRST_PAIR).await?;
            socket.write_all(&pending.handoff_id()).await?;
            let mut tls = TlsConnector::from(config)
                .connect(server_name(), socket)
                .await?;
            let proof = pending
                .into_client_tls_proof(epoch, tls.get_ref().1)
                .map_err(proof_error)?;
            tls.write_all(&proof.tag(epoch).map_err(proof_error)?)
                .await?;
            tls.flush().await?;
            let tag = read_tag(&mut tls).await?;
            let (mut tls, cancellation) = self
                .persist(deadline, proof, tag, tls, |rt, snapshot, pin, tls| {
                    rt.0.pins
                        .commit_first_as_client(snapshot, pin, &rt.0.identity, tls.get_ref().1)
                })
                .await?;
            write_stored(&mut tls).await?;
            read_stored(&mut tls).await?;
            if *cancellation.borrow() {
                return Err(Error::Disconnected);
            }
            let binding = path_binding!(tls);
            Ok(session::spawn_with(
                peer,
                Role::Client,
                tls,
                cancellation,
                &runtime.1,
                runtime.0.compact,
                #[cfg(feature = "quic")]
                multipath::PathSetup::TcpOnly,
            )
            .bound(binding, runtime.owner()))
        };
        guarded(&runtime, epoch, deadline, exchange).await
    }

    pub(crate) async fn accept(
        self,
        listener: FirstPairListener,
        pending: PendingBootstrap,
    ) -> Result<ConnectedPeer, Error> {
        self.accept_stream(
            || async { listener.0.accept().await.map(|(stream, _)| stream) },
            pending,
            ATTEMPT_BUDGET,
        )
        .await
    }

    pub(crate) async fn accept_stream<S, F>(
        self,
        accept: impl Fn() -> F,
        pending: PendingBootstrap,
        attempt_budget: Duration,
    ) -> Result<ConnectedPeer, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = io::Result<S>>,
    {
        pending.validate_pair(self.epoch).map_err(proof_error)?;
        let peer = pending.peer_id();
        self.runtime.0.pins.check_first_pin(&self.snapshot, peer)?;
        let deadline = self.deadline.min(pending.deadline().into());
        let runtime = self.runtime.clone();
        let epoch = self.epoch;
        let exchange = async {
            let config = pending
                .server_config(&runtime.0.identity, epoch)
                .map_err(proof_error)?;
            let acceptor = TlsAcceptor::from(config);
            let expected = pending.handoff_id();
            let (mut tls, tag) = super::first_authenticated(
                accept,
                attempt_budget,
                |mut socket| {
                    let acceptor = acceptor.clone();
                    async move {
                        let mut preface = [0; FIRST_PAIR.len()];
                        socket.read_exact(&mut preface).await?;
                        if preface != *FIRST_PAIR {
                            return Err(Error::Protocol("unexpected first BLE pairing preface"));
                        }
                        let mut handoff = [0; 16];
                        socket.read_exact(&mut handoff).await?;
                        if handoff != expected {
                            return Err(Error::Protocol("unexpected first BLE pairing handoff"));
                        }
                        let mut tls = acceptor.accept(socket).await?;
                        let tag = read_tag(&mut tls).await?;
                        Ok((tls, tag))
                    }
                },
                |(tls, tag)| {
                    pending
                        .check_client_tag(epoch, tls.get_ref().1, tag)
                        .is_ok()
                },
            )
            .await?;
            let proof = pending
                .into_server_tls_proof(epoch, tls.get_ref().1)
                .map_err(proof_error)?;
            tls.write_all(&proof.tag(epoch).map_err(proof_error)?)
                .await?;
            tls.flush().await?;
            read_stored(&mut tls).await?;
            let (mut tls, cancellation) = self
                .persist(deadline, proof, tag, tls, |rt, snapshot, pin, tls| {
                    rt.0.pins
                        .commit_first_as_server(snapshot, pin, &rt.0.identity, tls.get_ref().1)
                })
                .await?;
            write_stored(&mut tls).await?;
            if *cancellation.borrow() {
                return Err(Error::Disconnected);
            }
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
        };
        guarded(&runtime, epoch, deadline, exchange).await
    }

    async fn persist<T: Send + 'static>(
        self,
        deadline: Instant,
        proof: BootstrapProof,
        tag: [u8; 32],
        tls: T,
        store: impl FnOnce(
            &PeerRuntime,
            &FirstPinSnapshot,
            AuthenticatedPin,
            &T,
        ) -> Result<(), NoiseError>
        + Send
        + 'static,
    ) -> Result<(T, watch::Receiver<bool>), Error> {
        struct CancelOnDrop(Arc<AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let guard = CancelOnDrop(Arc::new(AtomicBool::new(false)));
        let cancelled = guard.0.clone();
        blocking(move || {
            let _write = crate::lock(&self.runtime.0.trust_writes);
            let check = || {
                self.check()?;
                if cancelled.load(Ordering::Acquire) {
                    return Err(Error::Disconnected);
                }
                if Instant::now() >= deadline {
                    return Err(Error::Timeout);
                }
                Ok(())
            };
            check()?;
            let pin = proof
                .verify_peer(self.runtime.trust_epoch(), &tag)
                .map_err(proof_error)?
                .ok_or(Error::UntrustedPeer)?;
            let peer = pin.peer_id();
            check()?;
            store(&self.runtime, &self.snapshot, pin, &tls).map_err(|error| match error {
                NoiseError::Security(e) => Error::Security(e),
                _ => Error::UntrustedPeer,
            })?;
            check()?;
            let mut admissions = self.runtime.0.admissions.blocking_lock();
            let cancellation = self.runtime.register(self.epoch, peer, &mut admissions)?;
            Ok((tls, cancellation))
        })
        .await
    }
}

async fn guarded<T>(
    runtime: &PeerRuntime,
    expected: u64,
    deadline: Instant,
    exchange: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    let mut epoch = runtime.0.epoch.subscribe();
    if *epoch.borrow_and_update() != expected {
        return Err(Error::UntrustedPeer);
    }
    tokio::select! {
        biased;
        () = runtime.1.lost() => Err(Error::Disconnected),
        _ = epoch.changed() => Err(Error::UntrustedPeer),
        result = timeout_at(deadline, exchange) => result.map_err(|_| Error::Timeout)?,
    }
}

fn proof_error(error: BootstrapError) -> Error {
    match error {
        BootstrapError::Expired => Error::Timeout,
        _ => Error::UntrustedPeer,
    }
}

async fn read_tag(stream: &mut (impl AsyncRead + Unpin)) -> Result<[u8; 32], Error> {
    let mut tag = [0; 32];
    stream.read_exact(&mut tag).await?;
    Ok(tag)
}

async fn read_stored(stream: &mut (impl AsyncRead + Unpin)) -> Result<(), Error> {
    if stream.read_u8().await? == STORED {
        Ok(())
    } else {
        Err(Error::Protocol(
            "first BLE pairing storage acknowledgement rejected",
        ))
    }
}

async fn write_stored(stream: &mut (impl AsyncWrite + Unpin)) -> Result<(), Error> {
    stream.write_u8(STORED).await?;
    stream.flush().await?;
    Ok(())
}
