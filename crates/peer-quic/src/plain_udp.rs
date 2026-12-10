//! Single-datagram UDP for machines without reliable ancillary socket options.
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{io::ReadBuf, net::UdpSocket};

#[derive(Debug)]
pub(super) struct PlainUdp(pub(super) UdpSocket);

type Writable = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;
struct Poller {
    socket: Arc<PlainUdp>,
    writable: Option<Writable>,
}
impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poller").finish_non_exhaustive()
    }
}
impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let future = this.writable.get_or_insert_with(|| {
            let socket = this.socket.clone();
            Box::pin(async move { socket.0.writable().await })
        });
        let result = ready!(future.as_mut().poll(cx));
        this.writable = None;
        Poll::Ready(result)
    }
}

impl AsyncUdpSocket for PlainUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller {
            socket: self,
            writable: None,
        })
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        if tx.segment_size.is_some_and(|size| size < tx.contents.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "segmentation unavailable",
            ));
        }
        self.0.try_send_to(tx.contents, tx.destination).map(|_| ())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut buffer = ReadBuf::new(&mut bufs[0]);
        let addr = ready!(self.0.poll_recv_from(cx, &mut buffer))?;
        let len = buffer.filled().len();
        meta[0] = RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

#[cfg(any(test, target_os = "linux"))]
fn needs_plain_udp(release: &str) -> bool {
    let mut parts = release.split('.');
    let version = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .zip(parts.next().and_then(|s| s.parse::<u32>().ok()));
    version.is_none_or(|v| v < (4, 18))
}

pub(super) fn legacy_kernel() -> bool {
    #[cfg(target_os = "linux")]
    {
        static PLAIN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *PLAIN.get_or_init(|| {
            std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_or(true, |s| needs_plain_udp(&s))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn selects_single_datagrams_for_old_or_unknown_linux() {
        for version in ["4.9.77-lab126", "unknown", "3.18.10"] {
            assert!(super::needs_plain_udp(version));
        }
        assert!(!super::needs_plain_udp("4.18.0"));
        assert!(!super::needs_plain_udp("6.6.1"));
    }
}
