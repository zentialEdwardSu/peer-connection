use std::{sync::Arc, time::Duration};

use peer_connectiond::{PIPE_LIMIT, PIPE_SERVICE, PeerId};
use peer_runtime::{Carrier, ConnectedPeer, Event, IncomingPipe, Pipe};
use tokio::time::timeout;

use crate::{
    Failure,
    state::{App, EndpointAnnouncement, Operation, Outcome, Session},
    wifi,
};

const ENDPOINT_SERVICE: &[u8] = b"peer-connectiond/endpoint/v1\0";
const PIPE_TIMEOUT: Duration = Duration::from_secs(10);

impl App {
    pub(crate) fn register(
        self: &Arc<Self>,
        peer: ConnectedPeer,
        outbound: bool,
    ) -> Result<(), Failure> {
        self.start_session(peer, outbound, true)?;
        Ok(())
    }

    pub(crate) fn start_session(
        self: &Arc<Self>,
        peer: ConnectedPeer,
        outbound: bool,
        exclusive: bool,
    ) -> Result<Session, Failure> {
        let session = self.install(peer, outbound, exclusive)?;
        // Erase the recursive future type at the task boundary. A wireless RPC
        // can install its newly authenticated connection while processing events.
        let task: std::pin::Pin<Box<dyn Future<Output = ()> + Send>> =
            Box::pin(Arc::clone(self).serve_session(session.clone()));
        tokio::spawn(task);
        Ok(session)
    }

    pub(crate) async fn announce(&self, peer: &ConnectedPeer) {
        let mut message = ENDPOINT_SERVICE.to_vec();
        if serde_json::to_writer(&mut message, &EndpointAnnouncement { endpoint: self.tcp }).is_ok()
        {
            let _ = timeout(Duration::from_secs(2), peer.call(message)).await;
        }
    }

    async fn serve_session(self: Arc<Self>, session: Session) {
        while let Some(event) = session.peer.next_event().await {
            match event {
                Event::Call(call) => {
                    if let Some(bytes) = call.payload().strip_prefix(ENDPOINT_SERVICE) {
                        let result = if bytes.len() <= 128 {
                            serde_json::from_slice::<EndpointAnnouncement>(bytes)
                                .map_err(|_| Failure::InvalidRequest)
                                .and_then(|data| {
                                    self.remember(PeerId(session.peer.peer_id()), data.endpoint)
                                })
                        } else {
                            Err(Failure::InvalidRequest)
                        };
                        self.note(Operation::RememberEndpoint, crate::outcome(&result));
                        if result.is_ok() {
                            let _ = call.reply(Vec::new()).await;
                        } else {
                            let _ = call.fail(1, "endpoint rejected".into()).await;
                        }
                    } else {
                        // Wireless setup may install a new session and retire this one.
                        wifi::call(&self, &session.peer, call).await;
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
    while let Some(chunk) = pipe.read_chunk().await? {
        if count == 0 && !chunk.is_empty() {
            _power = platform.transfer(true, PIPE_TIMEOUT).await;
        }
        count += chunk.len();
        if count > PIPE_LIMIT {
            return Err(Failure::Capacity);
        }
        pipe.write_all(&chunk).await?;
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
        let mut output = Vec::new();
        while let Some(chunk) = read.read_chunk().await? {
            if output.len() + chunk.len() > PIPE_LIMIT {
                return Err(Failure::Capacity);
            }
            output.extend_from_slice(&chunk);
        }
        Ok(output)
    };
    let ((), output) = tokio::try_join!(send, receive)?;
    Ok(output)
}
