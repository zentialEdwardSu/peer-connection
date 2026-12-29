use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::timeout,
};

use super::{BoxPath, Shared, WINDOW, protocol_error};

const READY: &[u8; 4] = b"PCS1";
const SYNC: u8 = 0;
const ACK: u8 = 1;
const DATA: u8 = 2;
const FIN: u8 = 3;
const CLOSE: u8 = 4;
const ACK_LEN: usize = 18;
const DATA_HEADER: usize = 11;
const CHUNK: usize = 8 * 1024;
const BATCH: usize = 4;
const ACK_THRESHOLD: u64 = 32 * 1024;
const ACK_DELAY: Duration = Duration::from_millis(8);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Ack {
    pub received: u64,
    pub consumed: u64,
    pub fin: bool,
}

impl Ack {
    fn encode(self, kind: u8) -> [u8; ACK_LEN] {
        let mut wire = [0; ACK_LEN];
        wire[0] = kind;
        wire[1..9].copy_from_slice(&self.received.to_be_bytes());
        wire[9..17].copy_from_slice(&self.consumed.to_be_bytes());
        wire[17] = u8::from(self.fin);
        wire
    }

    async fn read(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let received = stream.read_u64().await?;
        let consumed = stream.read_u64().await?;
        let fin = match stream.read_u8().await? {
            0 => false,
            1 => true,
            _ => {
                return Err(protocol_error(
                    "invalid continuity FIN acknowledgement flag",
                ));
            }
        };
        Ok(Self {
            received,
            consumed,
            fin,
        })
    }
}

pub(super) async fn probe(mut path: BoxPath, generation: u64) -> io::Result<BoxPath> {
    let mut ready = [0; 12];
    ready[..4].copy_from_slice(READY);
    ready[4..].copy_from_slice(&generation.to_be_bytes());
    {
        let (mut read, mut write) = tokio::io::split(&mut path);
        let read_ready = async {
            let mut remote = [0; 12];
            read.read_exact(&mut remote).await?;
            if remote == ready {
                Ok(())
            } else {
                Err(protocol_error("continuity path generation does not match"))
            }
        };
        tokio::try_join!(read_ready, send(&mut write, &ready))?;
    }
    Ok(path)
}

pub(super) struct WirePath {
    path: BoxPath,
    local: Ack,
    remote: Ack,
}

pub(super) async fn synchronize(mut path: BoxPath, local: Ack) -> io::Result<WirePath> {
    let remote = {
        let (mut read, mut write) = tokio::io::split(&mut path);
        let read_sync = async {
            if read.read_u8().await? != SYNC {
                return Err(protocol_error(
                    "missing continuity resynchronization record",
                ));
            }
            Ack::read(&mut read).await
        };
        let record = local.encode(SYNC);
        let (remote, ()) = tokio::try_join!(read_sync, send(&mut write, &record))?;
        remote
    };
    Ok(WirePath {
        path,
        local,
        remote,
    })
}

impl WirePath {
    pub(super) fn remote_ack(&self) -> Ack {
        self.remote
    }

    pub(super) async fn run(self, shared: Arc<Shared>) -> io::Result<()> {
        let (read, write) = tokio::io::split(self.path);
        let reader = read_records(read, &shared);
        tokio::pin!(reader);
        tokio::select! {
            result = &mut reader => result,
            result = write_records(write, &shared, self.local, self.remote) => {
                result?;
                // A successful writer return means a local CLOSE was queued.
                // Keep the tunnel alive until the peer closes or drive's
                // bounded close grace elapses. A pipe flush may finish before
                // the physical socket has drained the queued record.
                let _ = reader.await;
                Ok(())
            }
        }
    }
}

async fn read_records(mut read: impl AsyncRead + Unpin, shared: &Shared) -> io::Result<()> {
    let mut data = vec![0; CHUNK];
    while timeout(
        shared.timing.stall,
        read_record(&mut read, shared, &mut data),
    )
    .await??
    {
        tokio::task::consume_budget().await;
    }
    Ok(())
}

async fn read_record(
    read: &mut (impl AsyncRead + Unpin),
    shared: &Shared,
    data: &mut [u8],
) -> io::Result<bool> {
    match read.read_u8().await? {
        ACK => shared.accept_ack(Ack::read(read).await?)?,
        DATA => {
            let offset = read.read_u64().await?;
            let len = usize::from(read.read_u16().await?);
            if len == 0 || len > data.len() {
                return Err(protocol_error("invalid continuity data record length"));
            }
            read.read_exact(&mut data[..len]).await?;
            shared.accept_data(offset, &data[..len])?;
        }
        FIN => shared.accept_fin(read.read_u64().await?)?,
        CLOSE => return Ok(false),
        _ => return Err(protocol_error("unknown continuity record type")),
    }
    Ok(true)
}

async fn write_records(
    mut write: impl AsyncWrite + Unpin,
    shared: &Shared,
    mut local: Ack,
    remote: Ack,
) -> io::Result<()> {
    use tokio::time::Instant;
    let mut sent = remote.received;
    let mut fin_sent = remote.fin;
    let mut record = Vec::with_capacity((DATA_HEADER + CHUNK) * BATCH + ACK_LEN);
    let mut ack_due = None;
    let mut heartbeat_due = Instant::now() + shared.timing.heartbeat;
    loop {
        record.clear();
        let closing = {
            let mut state = shared.lock();
            if state.end.is_some() {
                record.push(CLOSE);
                true
            } else {
                let ack = state.ack();
                if local != ack {
                    let now = Instant::now();
                    let due = *ack_due.get_or_insert(now + ACK_DELAY);
                    if ack.fin != local.fin
                        || ack.consumed - local.consumed >= ACK_THRESHOLD
                        || ack.received - local.received >= ACK_THRESHOLD
                        || now >= due
                    {
                        record.extend_from_slice(&ack.encode(ACK));
                        local = ack;
                        ack_due = None;
                    }
                }
                sent = sent.max(state.peer_ack.received);
                let credit = state.peer_ack.consumed.saturating_add(WINDOW as u64);
                // Keep the PCS1 record limit. Batch multiple records per physical flush.
                for _ in 0..BATCH {
                    let until = state
                        .written()
                        .min(credit)
                        .min(sent.saturating_add(CHUNK as u64));
                    if sent < until {
                        let start = usize::try_from(sent - state.peer_ack.received)
                            .expect("unacknowledged data fits the continuity window");
                        let len = usize::try_from(until - sent)
                            .expect("record data fits the continuity chunk");
                        record.push(DATA);
                        record.extend_from_slice(&sent.to_be_bytes());
                        record.extend_from_slice(
                            &u16::try_from(len).expect("chunk fits in u16").to_be_bytes(),
                        );
                        record.extend(state.outgoing.range(start..start + len));
                        state.exposed = state.exposed.max(until);
                        sent = until;
                    } else if sent == state.written() && state.local_fin && !fin_sent {
                        record.push(FIN);
                        record.extend_from_slice(&sent.to_be_bytes());
                        state.exposed_fin = true;
                        fin_sent = true;
                        break;
                    } else {
                        break;
                    }
                }
                false
            }
        };
        if record.is_empty() {
            tokio::select! {
                () = shared.changed.notified() => (),
                () = tokio::time::sleep_until(ack_due.unwrap_or_else(Instant::now)), if ack_due.is_some() => (),
                () = tokio::time::sleep_until(heartbeat_due) => {
                    heartbeat_due = Instant::now() + shared.timing.heartbeat;
                    timeout(shared.timing.stall, send(&mut write, &local.encode(ACK))).await??;
                }
            }
        } else {
            timeout(shared.timing.stall, send(&mut write, &record)).await??;
            heartbeat_due = Instant::now() + shared.timing.heartbeat;
            let writer = {
                let mut state = shared.lock();
                if sent > state.flushed {
                    state.flushed = sent;
                    state.writer.take()
                } else {
                    None
                }
            };
            super::wake(writer);
        }
        if closing {
            return Ok(());
        }
        tokio::task::consume_budget().await;
    }
}

async fn send(write: &mut (impl AsyncWrite + Unpin), record: &[u8]) -> io::Result<()> {
    write.write_all(record).await?;
    write.flush().await
}
