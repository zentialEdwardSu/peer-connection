use std::{sync::Arc, time::Duration};

use peer_connectiond::{PIPE_LIMIT, PIPE_SERVICE, PeerId};
use peer_runtime::{Carrier, ConnectedPeer, Event, IncomingPipe, PeerRuntime, Pipe};
use tokio::time::timeout;

use crate::{
    Failure,
    state::{App, EndpointAnnouncement, Operation, Outcome, Session},
};

const ENDPOINT_SERVICE: &[u8] = b"peer-connectiond/endpoint/v1\0";
const PIPE_TIMEOUT: Duration = Duration::from_secs(10);

impl App {
    pub(crate) fn start_session(
        self: &Arc<Self>,
        peer: ConnectedPeer,
        outbound: bool,
        runtime: &PeerRuntime,
        dial_endpoint: Option<std::net::SocketAddr>,
        listener: Option<std::net::SocketAddr>,
    ) -> Result<Session, Failure> {
        let (session, fresh) = self.install(peer, outbound, runtime, dial_endpoint)?;
        if fresh {
            tokio::spawn(Arc::clone(self).serve_session(session.clone()));
        }
        if let Some(endpoint) = listener.filter(|address| crate::state::valid_endpoint(*address)) {
            self.schedule_announcement(&session, endpoint);
        }
        Ok(session)
    }

    fn schedule_announcement(self: &Arc<Self>, session: &Session, endpoint: std::net::SocketAddr) {
        let Some(generation) = self.begin_announcement(session, endpoint) else {
            return;
        };
        let owner = Arc::clone(self);
        let session = session.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = session.peer.wait_closed() => {},
                () = owner.announce(&session, endpoint, generation) => {},
            }
        });
    }

    async fn announce(
        &self,
        session: &Session,
        endpoint: std::net::SocketAddr,
        mut generation: tokio::sync::watch::Receiver<()>,
    ) {
        let mut message = ENDPOINT_SERVICE.to_vec();
        if serde_json::to_writer(&mut message, &EndpointAnnouncement { endpoint }).is_err() {
            self.finish_announcement(session, &generation, false);
            return;
        }
        let mut backoff = Duration::from_millis(250);
        loop {
            let slot = tokio::select! {
                biased;
                _ = generation.changed() => return,
                slot = session.announcement_slot.lock() => slot,
            };
            // An admitted call keeps its RPC ID until the remote replies or
            // the session closes. Keep the slot through a late reply, even
            // when a newer endpoint generation is waiting to use it.
            let result = session.peer.call(message.clone()).await;
            drop(slot);
            match result {
                Ok(_) => {
                    self.finish_announcement(session, &generation, true);
                    return;
                }
                Err(peer_runtime::Error::Rejected { code: 1, .. }) => {
                    self.finish_announcement(session, &generation, false);
                    return;
                }
                Err(_) => {}
            }
            tokio::select! {
                biased;
                _ = generation.changed() => return,
                () = tokio::time::sleep(backoff) => {},
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    async fn serve_session(self: Arc<Self>, session: Session) {
        while let Some(event) = session.peer.next_event().await {
            match event {
                Event::Call(call) => {
                    if let Some(bytes) = call.payload().strip_prefix(ENDPOINT_SERVICE) {
                        let result = if bytes.len() <= 128 {
                            match serde_json::from_slice::<EndpointAnnouncement>(bytes) {
                                Ok(data) => {
                                    self.remember(
                                        PeerId(session.peer.peer_id()),
                                        data.endpoint,
                                        Some(session.peer.clone()),
                                    )
                                    .await
                                }
                                Err(_) => Err(Failure::InvalidRequest),
                            }
                        } else {
                            Err(Failure::InvalidRequest)
                        };
                        self.note(Operation::RememberEndpoint, crate::outcome(&result));
                        if result.is_ok() {
                            let _ = call.reply(Vec::new()).await;
                        } else {
                            let code =
                                if matches!(result, Err(Failure::Storage | Failure::Capacity)) {
                                    2
                                } else {
                                    1
                                };
                            let _ = call.fail(code, "endpoint rejected".into()).await;
                        }
                    } else {
                        let _ = call.fail(1, "unknown service".into()).await;
                    }
                }
                Event::Pipe(offer) => self.serve_pipe(offer),
                Event::Notification(_) => {}
            }
        }
        self.remove_session(&session);
    }

    fn serve_pipe(self: &Arc<Self>, offer: IncomingPipe) {
        let permit = Arc::clone(&self.pipes).try_acquire_owned();
        if let Ok(permit) = permit {
            let app = Arc::clone(self);
            tokio::spawn(async move {
                let _permit = permit;
                let result = timeout(PIPE_TIMEOUT, echo(offer, &app.platform))
                    .await
                    .unwrap_or(Err(Failure::Timeout));
                app.note(Operation::Pipe, crate::outcome(&result));
            });
        } else {
            // Dropping an offer makes the runtime reject it.
            self.note(Operation::Pipe, Outcome::Error(Failure::Capacity));
        }
    }

    pub(crate) async fn transact(&self, body: &[u8]) -> Result<Vec<u8>, Failure> {
        let (id, rest) = body.split_at_checked(32).ok_or(Failure::InvalidRequest)?;
        let (&name_len, rest) = rest.split_first().ok_or(Failure::InvalidRequest)?;
        let (name, data) = rest
            .split_at_checked(usize::from(name_len))
            .ok_or(Failure::InvalidRequest)?;
        if name != PIPE_SERVICE.as_bytes() {
            return Err(Failure::Unsupported);
        }
        if data.len() > PIPE_LIMIT {
            return Err(Failure::Capacity);
        }
        let id = PeerId(id.try_into().map_err(|_| Failure::InvalidRequest)?);
        let _permit = self.pipes.try_acquire().map_err(|_| Failure::Capacity)?;
        let session = self.session(id).ok_or(Failure::Disconnected)?;
        timeout(PIPE_TIMEOUT, async {
            let pipe = session.peer.open_pipe(PIPE_SERVICE).await?;
            let carrier = pipe.carrier();
            let _power = self.platform.transfer(!data.is_empty(), PIPE_TIMEOUT).await;
            let result = exchange(pipe, data).await;
            let operation = match carrier {
                Carrier::Tcp => Operation::PipeTcp,
                Carrier::Quic => Operation::PipeQuic,
                Carrier::Gatt => Operation::Pipe,
            };
            self.note(operation, crate::outcome(&result));
            result
        })
        .await
        .map_err(|_| Failure::Timeout)?
    }
}

async fn echo(offer: IncomingPipe, platform: &crate::platform::Platform) -> Result<(), Failure> {
    if offer.name() != PIPE_SERVICE {
        offer.reject(1, "pipe name is not allowed".into()).await?;
        return Err(Failure::Unsupported);
    }
    let mut pipe = offer.accept().await?;
    let mut _power = None;
    let mut count = 0;
    let mut buffer = vec![0; 32 * 1024];
    loop {
        let n = pipe.read_into(&mut buffer).await?;
        if n == 0 {
            break;
        }
        if count == 0 {
            _power = platform.transfer(true, PIPE_TIMEOUT).await;
        }
        count += n;
        if count > PIPE_LIMIT {
            return Err(Failure::Capacity);
        }
        pipe.write_all(&buffer[..n]).await?;
    }
    pipe.finish().await?;
    Ok(())
}

async fn exchange(pipe: Pipe, data: &[u8]) -> Result<Vec<u8>, Failure> {
    let (mut read, mut write) = pipe.split();
    let send = async {
        write.write_all(data).await?;
        write.finish().await?;
        Ok(())
    };
    let receive = async {
        let mut output = Vec::with_capacity(data.len());
        let mut buffer = vec![0; 32 * 1024];
        loop {
            let n = read.read_into(&mut buffer).await?;
            if n == 0 {
                break;
            }
            if output.len() + n > PIPE_LIMIT {
                return Err(Failure::Capacity);
            }
            output.extend_from_slice(&buffer[..n]);
        }
        Ok(output)
    };
    let ((), output) = tokio::try_join!(send, receive)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::paired_app;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn announcement_holds_one_rpc_until_a_late_reply() {
        let directory = tempfile::tempdir().unwrap();
        let (app, outgoing, incoming, first) = paired_app(directory.path()).await;
        let session = app
            .start_session(outgoing, true, &app.runtime, None, Some(first))
            .unwrap_or_else(|error| panic!("{}", error.code()));
        let Some(Event::Call(held)) = timeout(Duration::from_secs(2), incoming.next_event())
            .await
            .unwrap()
        else {
            panic!("missing initial announcement");
        };
        app.schedule_announcement(&session, first);
        assert!(
            timeout(Duration::from_millis(2400), incoming.next_event())
                .await
                .is_err()
        );

        let mut changed = first;
        for port in 1..=40 {
            changed = SocketAddr::new(first.ip(), port);
            app.schedule_announcement(&session, changed);
            tokio::task::yield_now().await;
        }
        assert!(
            timeout(Duration::from_millis(100), incoming.next_event())
                .await
                .is_err()
        );
        held.reply(Vec::new()).await.unwrap();
        let Some(Event::Call(latest)) = timeout(Duration::from_secs(2), incoming.next_event())
            .await
            .unwrap()
        else {
            panic!("missing latest announcement");
        };
        let data: EndpointAnnouncement =
            serde_json::from_slice(latest.payload().strip_prefix(ENDPOINT_SERVICE).unwrap())
                .unwrap();
        assert_eq!(data.endpoint, changed);
        latest.reply(Vec::new()).await.unwrap();
        app.schedule_announcement(&session, changed);

        let (reply, ()) = tokio::join!(session.peer.call(b"next call".to_vec()), async {
            let Some(Event::Call(call)) = incoming.next_event().await else {
                panic!("missing unrelated call");
            };
            assert_eq!(call.payload(), b"next call");
            call.reply(b"correlated".to_vec()).await.unwrap();
        });
        assert_eq!(reply.unwrap(), b"correlated");
    }
}
