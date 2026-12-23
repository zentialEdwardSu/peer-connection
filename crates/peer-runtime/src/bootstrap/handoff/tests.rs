use super::*;
use {
    crate::{Carrier, Pipe},
    peer_core::{TransferId, TransferVerifier},
    std::time::Duration,
};

const PIPE: &str = "ble-handoff/v1";
const COMPLETE: &[u8] = b"ble-lan-complete";

impl AcceptedHandoff {
    pub(in crate::bootstrap) async fn dial(
        self,
        warm: Option<ConnectedPeer>,
        bytes: u64,
    ) -> Result<Report, Error> {
        validate_bytes(bytes)?;
        self.associate(None, warm).await?.verify(bytes).await
    }

    pub(in crate::bootstrap) async fn accept(
        self,
        host: &mut Host,
        warm: Option<ConnectedPeer>,
        bytes: u64,
    ) -> Result<Report, Error> {
        validate_bytes(bytes)?;
        self.associate(Some(host), warm).await?.verify(bytes).await
    }
}
impl AssociatedHandoff {
    pub(in crate::bootstrap) async fn verify(self, bytes: u64) -> Result<Report, Error> {
        self.evidence
            .transfer(
                self.session.peer(),
                self.initiator,
                self.reused,
                bytes,
                self.connect,
            )
            .await
    }
}
impl VerificationEvidence {
    async fn transfer(
        self,
        peer: &ConnectedPeer,
        initiator: bool,
        reused: bool,
        bytes: u64,
        connect: Duration,
    ) -> Result<Report, Error> {
        let carrier = timeout_at(self.deadline.into(), async {
            let pipe = if initiator {
                peer.open_pipe(PIPE).await?
            } else {
                let Some(Event::Pipe(offer)) = peer.next_event().await else {
                    return Err(Error::Protocol("missing handoff verification pipe"));
                };
                if offer.name() != PIPE {
                    return Err(Error::Protocol("unexpected handoff pipe"));
                }
                offer.accept().await?
            };
            let carrier = pipe.carrier();
            verify_pipe(pipe, self.id, initiator, bytes).await?;
            // Each side confirms that it reached FIN and verified the full digest.
            if initiator {
                if peer.call(COMPLETE.to_vec()).await? != COMPLETE {
                    return Err(Error::Protocol("handoff transfer confirmation mismatch"));
                }
            } else {
                let Some(Event::Call(call)) = peer.next_event().await else {
                    return Err(Error::Protocol("missing handoff transfer confirmation"));
                };
                if call.payload() != COMPLETE {
                    return Err(Error::Protocol("unexpected transfer confirmation"));
                }
                call.reply(COMPLETE.to_vec()).await?;
                // TCP/QUIC writers enqueue replies. Let the initiator receive it before shutdown.
                peer.wait_closed().await;
            }
            Ok(carrier)
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(Report {
            reused,
            carrier,
            frequency: self.frequency,
            connect,
            bytes,
            peer: self.peer,
        })
    }
}

pub(in crate::bootstrap) struct Report {
    pub(in crate::bootstrap) peer: PeerId,
    pub(in crate::bootstrap) reused: bool,
    pub(in crate::bootstrap) carrier: Carrier,
    pub(in crate::bootstrap) bytes: u64,
    pub(in crate::bootstrap) frequency: Option<(u32, peer_proto::bootstrap::WifiBand, u16)>,
    pub(in crate::bootstrap) connect: Duration,
}

pub(in crate::bootstrap) fn validate_bytes(bytes: u64) -> Result<(), Error> {
    if !(1..=100 * 1024 * 1024).contains(&bytes) {
        return Err(Error::Protocol(
            "handoff verification size outside supported range",
        ));
    }
    Ok(())
}

async fn verify_pipe(pipe: Pipe, seed: [u8; 16], initiator: bool, bytes: u64) -> Result<(), Error> {
    let (mut reader, mut writer) = pipe.split();
    let payload = pattern(seed, initiator);
    let expected = pattern(seed, !initiator);
    let writer = async {
        let mut left = bytes;
        while left != 0 {
            let count = usize::try_from(left.min(payload.len() as u64)).unwrap_or(payload.len());
            writer.write_all(&payload[..count]).await?;
            left -= count as u64;
        }
        writer.finish().await
    };
    let reader = async {
        let expected = tokio::task::spawn_blocking(move || digest(seed, &expected, bytes))
            .await
            .map_err(|_| Error::Protocol("handoff digest worker failed"))??;
        let mut verifier = TransferVerifier::new(TransferId(seed));
        let mut storage = vec![0; 64 * 1024];
        let mut offset = 0;
        loop {
            let n = reader.read_into(&mut storage).await?;
            if n == 0 {
                break;
            }
            if offset + n as u64 > bytes {
                return Err(Error::Protocol("handoff pipe exceeded expected length"));
            }
            verifier
                .append(offset, &storage[..n])
                .map_err(|_| Error::Protocol("handoff digest update failed"))?;
            offset += n as u64;
        }
        verifier
            .verify_complete(bytes, expected)
            .map_err(|_| Error::Protocol("handoff pipe digest or FIN length mismatch"))
    };
    tokio::try_join!(writer, reader)?;
    Ok(())
}

fn pattern(seed: [u8; 16], initiator: bool) -> Vec<u8> {
    let mut state = u64::from_be_bytes(seed[..8].try_into().expect("fixed seed"))
        ^ if initiator {
            0x916a_2ce1_c7d8_44b3
        } else {
            0x6eff_ea32_4069_15ad
        };
    (0..64 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn digest(seed: [u8; 16], pattern: &[u8], bytes: u64) -> Result<[u8; 32], Error> {
    let mut verifier = TransferVerifier::new(TransferId(seed));
    let mut offset = 0;
    while offset < bytes {
        let count =
            usize::try_from((bytes - offset).min(pattern.len() as u64)).unwrap_or(pattern.len());
        verifier
            .append(offset, &pattern[..count])
            .map_err(|_| Error::Protocol("handoff digest preparation failed"))?;
        offset += count as u64;
    }
    Ok(verifier.checkpoint().digest())
}
