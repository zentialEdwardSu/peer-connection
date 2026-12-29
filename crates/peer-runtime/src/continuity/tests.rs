use std::{future::poll_fn, task::Poll};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex, split},
    time::timeout,
};

use super::*;

const WAIT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Link {
    remaining: Option<usize>,
    cut: bool,
    waiters: [Option<Waker>; 4],
}

struct MockPath {
    stream: DuplexStream,
    link: Arc<Mutex<Link>>,
    side: usize,
}

fn wire_pair(budget: Option<usize>) -> (MockPath, MockPath, Arc<Mutex<Link>>) {
    // A short link buffer makes every large record span multiple I/O operations.
    let (left, right) = duplex(187);
    let link = Arc::new(Mutex::new(Link {
        remaining: budget,
        ..Link::default()
    }));
    (
        MockPath {
            stream: left,
            link: link.clone(),
            side: 0,
        },
        MockPath {
            stream: right,
            link: link.clone(),
            side: 1,
        },
        link,
    )
}

fn cut(link: &Mutex<Link>) {
    let waiters = {
        let mut link = link.lock().unwrap();
        link.cut = true;
        std::mem::take(&mut link.waiters)
    };
    for waiter in waiters {
        wake(waiter);
    }
}

impl AsyncRead for MockPath {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        {
            let mut link = self.link.lock().unwrap();
            if link.cut {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            link.waiters[2 * self.side] = Some(cx.waker().clone());
        }
        Pin::new(&mut self.stream).poll_read(cx, dst)
    }
}

impl AsyncWrite for MockPath {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let link = self.link.clone();
        let mut guard = link.lock().unwrap();
        if guard.cut {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        guard.waiters[2 * self.side + 1] = Some(cx.waker().clone());
        let max = guard.remaining.unwrap_or(src.len()).min(src.len());
        let result = Pin::new(&mut self.stream).poll_write(cx, &src[..max]);
        if let Poll::Ready(Ok(written)) = result
            && let Some(remaining) = &mut guard.remaining
        {
            *remaining -= written;
            if *remaining == 0 {
                drop(guard);
                cut(&link);
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn recovering(controller: &Controller, generation: u64) {
    controller
        .subscribe()
        .wait_for(|state| *state == PathState::Recovering(generation))
        .await
        .unwrap();
}

fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

async fn seeded_transfer(seed: u64) {
    let mut state = seed;
    let left_data: Vec<u8> = (0..40_001)
        .map(|_| random(&mut state).to_le_bytes()[0])
        .collect();
    let right_data: Vec<u8> = (0..32_713)
        .map(|_| random(&mut state).to_le_bytes()[0])
        .collect();
    let cuts = 2 + random(&mut state) % 4;
    let budget = |state: &mut u64| Some(401 + usize::try_from(random(state) % 3000).unwrap());
    let (p, q, _) = wire_pair(budget(&mut state));
    let (left, lc) = start(p, 0, WAIT);
    let (right, rc) = start(q, 0, WAIT);

    let transfers = async move {
        let (mut left_read, mut left_write) = split(left);
        let (mut right_read, mut right_write) = split(right);
        let mut from_left = Vec::new();
        let mut from_right = Vec::new();
        tokio::try_join!(
            async {
                left_write.write_all(&left_data).await?;
                left_write.shutdown().await
            },
            async {
                right_write.write_all(&right_data).await?;
                right_write.shutdown().await
            },
            left_read.read_to_end(&mut from_right),
            right_read.read_to_end(&mut from_left),
        )
        .unwrap();
        assert_eq!(from_left, left_data, "seed {seed}");
        assert_eq!(from_right, right_data, "seed {seed}");
        // Keep the logical streams live through the last attachment acknowledgement.
        (
            left_read.unsplit(left_write),
            right_read.unsplit(right_write),
        )
    };
    let switch = async {
        for generation in 1..=cuts {
            tokio::join!(
                recovering(&lc, generation - 1),
                recovering(&rc, generation - 1)
            );
            let remaining = if generation == cuts {
                None
            } else {
                budget(&mut state)
            };
            let (p, q, _) = wire_pair(remaining);
            tokio::try_join!(lc.attach(generation, p), rc.attach(generation, q)).unwrap();
        }
    };
    let (streams, ()) = tokio::join!(transfers, switch);
    drop(streams);
    tokio::join!(lc.wait_closed(), rc.wait_closed());
}

#[tokio::test]
async fn bidirectional_bytes_and_fin_survive_one_hundred_seeded_fault_sequences() {
    timeout(Duration::from_secs(35), async {
        for seed in 1..=100 {
            timeout(WAIT, seeded_transfer(seed))
                .await
                .unwrap_or_else(|_| panic!("seed {seed} timed out"));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_probe_retains_old_path_and_stale_generation_cannot_replace_active_path() {
    timeout(WAIT, async {
        let (p, q, old) = wire_pair(None);
        let (mut left, lc) = start(p, 0, WAIT);
        let (mut right, rc) = start(q, 0, WAIT);
        left.write_all(b"before").await.unwrap();
        let mut before = [0; 6];
        right.read_exact(&mut before).await.unwrap();
        assert_eq!(&before, b"before");

        let (p, q, _) = wire_pair(None);
        let (left_error, right_error) = tokio::join!(lc.attach(1, p), rc.attach(2, q));
        assert!(left_error.is_err());
        assert!(right_error.is_err());
        assert_eq!(*lc.subscribe().borrow(), PathState::Active(0));
        assert_eq!(*rc.subscribe().borrow(), PathState::Active(0));

        // Complete PCS1 and close only after receiving the SYNC record.
        let (candidate, mut remote) = duplex(64);
        let (result, ()) = tokio::join!(lc.attach(1, candidate), async move {
            let mut probe = [0; 12];
            remote.read_exact(&mut probe).await.unwrap();
            remote.write_all(&probe).await.unwrap();
            remote.read_exact(&mut [0; 18]).await.unwrap();
        });
        assert!(result.is_err());
        assert_eq!(*lc.subscribe().borrow(), PathState::Active(0));
        right.write_all(b"still up").await.unwrap();
        let mut original = [0; 8];
        left.read_exact(&mut original).await.unwrap();
        assert_eq!(&original, b"still up");

        let (p, q, _) = wire_pair(None);
        tokio::try_join!(lc.attach(1, p), rc.attach(1, q)).unwrap();
        let (stale, _) = duplex(128);
        assert_eq!(
            lc.attach(1, stale).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        cut(&old);
        left.write_all(b"after").await.unwrap();
        let mut after = [0; 5];
        right.read_exact(&mut after).await.unwrap();
        assert_eq!(&after, b"after");

        lc.shutdown();
        assert_eq!(
            right.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        tokio::join!(lc.wait_closed(), rc.wait_closed());
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn exhausted_credit_applies_backpressure_and_recovery_preserves_both_windows() {
    timeout(WAIT, async {
        let (p, q, old) = wire_pair(None);
        let (mut left, lc) = start(p, 0, WAIT);
        let (mut right, rc) = start(q, 0, WAIT);
        let data = vec![7; 2 * WINDOW];
        let payload = data.as_slice();
        tokio::try_join!(left.write_all(payload), right.write_all(payload)).unwrap();
        assert_eq!(left.shared.lock().outgoing.len(), WINDOW);
        assert_eq!(left.shared.lock().incoming.len(), WINDOW);
        assert_eq!(right.shared.lock().outgoing.len(), WINDOW);
        assert_eq!(right.shared.lock().incoming.len(), WINDOW);
        poll_fn(|cx| {
            assert!(Pin::new(&mut left).poll_write(cx, &[0]).is_pending());
            assert!(Pin::new(&mut right).poll_write(cx, &[0]).is_pending());
            Poll::Ready(())
        })
        .await;

        cut(&old);
        tokio::join!(recovering(&lc, 0), recovering(&rc, 0));
        let (p, q, _) = wire_pair(None);
        tokio::try_join!(lc.attach(1, p), rc.attach(1, q)).unwrap();
        let mut at_left = vec![0; payload.len()];
        let mut at_right = vec![0; payload.len()];
        tokio::try_join!(
            left.read_exact(&mut at_left),
            right.read_exact(&mut at_right)
        )
        .unwrap();
        assert_eq!(at_left, payload);
        assert_eq!(at_right, payload);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn failed_attachment_cannot_extend_the_session_recovery_deadline() {
    timeout(WAIT, async {
        let (p, q, link) = wire_pair(None);
        let recovery = Duration::from_millis(80);
        let (mut left, lc) = start(p, 0, recovery);
        let (mut right, _) = start(q, 0, recovery);
        left.write_all(b"x").await.unwrap();
        assert_eq!(right.read_u8().await.unwrap(), b'x');
        cut(&link);
        recovering(&lc, 0).await;
        let (never_ready, _silent_peer) = duplex(128);
        let (attach, read) = tokio::join!(lc.attach(1, never_ready), left.read_u8());
        assert_eq!(attach.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::TimedOut);
        lc.wait_closed().await;
    })
    .await
    .unwrap();
}

#[test]
fn received_offsets_deduplicate_overlap_and_validate_window_and_fin() {
    let shared = Shared::default();
    shared.accept_data(0, b"abc").unwrap();
    shared.accept_data(1, b"bcde").unwrap();
    shared.accept_data(0, b"abc").unwrap();
    assert_eq!(shared.lock().incoming, VecDeque::from(b"abcde".to_vec()));
    assert!(shared.accept_data(6, b"gap").is_err());
    assert!(shared.accept_data(5, &vec![0; WINDOW]).is_err());
    assert!(shared.accept_fin(4).is_err());
    shared.accept_fin(5).unwrap();
    shared.accept_fin(5).unwrap();
    assert!(shared.accept_data(5, b"after FIN").is_err());
}

#[tokio::test]
async fn cancellation_after_sync_starts_cannot_hide_a_committed_route() {
    timeout(WAIT, async {
        let (p, q, _) = wire_pair(None);
        let (mut left, lc) = start(p, 0, WAIT);
        let (mut right, _rc) = start(q, 0, WAIT);
        left.write_all(b"x").await.unwrap();
        assert_eq!(right.read_u8().await.unwrap(), b'x');

        let (candidate, mut remote) = duplex(64);
        let (published, mut observed) = watch::channel(0);
        let attaching = tokio::spawn({
            let lc = lc.clone();
            async move {
                lc.attach_with(1, candidate, move || {
                    published.send_replace(1);
                })
                .await
            }
        });
        let mut probe = [0; 12];
        remote.read_exact(&mut probe).await.unwrap();
        remote.write_all(&probe).await.unwrap();
        let mut sync = [0; 18];
        remote.read_exact(&mut sync).await.unwrap();
        attaching.abort();
        assert!(attaching.await.unwrap_err().is_cancelled());
        // The old receiver acknowledged exactly the byte sent before replacement.
        sync[1..9].copy_from_slice(&1u64.to_be_bytes());
        sync[9..17].copy_from_slice(&1u64.to_be_bytes());
        remote.write_all(&sync).await.unwrap();
        observed
            .wait_for(|&generation| generation == 1)
            .await
            .unwrap();
        lc.subscribe()
            .wait_for(|s| *s == PathState::Active(1))
            .await
            .unwrap();
        lc.shutdown();
        lc.wait_closed().await;
    })
    .await
    .unwrap();
}

#[test]
fn invalid_acknowledgements_never_discard_replay_bytes_or_release_credit() {
    let shared = Shared::default();
    {
        let mut state = shared.lock();
        state.outgoing.extend(b"abcdef");
        state.exposed = 5;
    }
    let ack = |received, consumed, fin| Ack {
        received,
        consumed,
        fin,
    };
    let prior = ack(3, 2, false);
    shared.accept_ack(prior).unwrap();
    shared.accept_ack(prior).unwrap();
    for invalid in [
        ack(2, 2, false), // receipt went backwards
        ack(4, 1, false), // consumption went backwards
        ack(4, 5, false), // credit for unread bytes
        ack(6, 2, false), // last byte has never been exposed
        ack(5, 2, true),  // FIN was not sent
    ] {
        assert_eq!(
            shared.accept_ack(invalid).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let state = shared.lock();
        assert_eq!(state.peer_ack, prior);
        assert_eq!(state.outgoing, b"def");
    }
    shared.accept_ack(ack(5, 5, false)).unwrap();
    assert_eq!(shared.lock().outgoing, b"f");
}
