//! Configuration and diagnostics for the actual socket attached to an endpoint.

use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use socket2::SockRef;

/// How an endpoint drives UDP.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum UdpBackend {
    /// Try native Quinn first, with fresh-socket fallback after a capability error.
    #[default]
    Auto,
    /// Require the platform's native Quinn UDP backend.
    Native,
    /// Use single datagrams without ancillary socket options.
    Plain,
}

/// Independent UDP socket buffer targets, expressed in bytes read back from the OS.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpBufferConfig {
    /// Target receive buffer. Leave unset to retain the OS default.
    pub receive: Option<usize>,
    /// Target send buffer. Leave unset to retain the OS default.
    pub send: Option<usize>,
    /// Permit Linux/Android's privileged FORCE options when normal requests fall short.
    pub allow_force: bool,
}

/// Socket option readback and any errors encountered while setting one direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpBufferReport {
    /// Requested effective capacity.
    pub target: Option<usize>,
    /// Capacity before changing the option, if readable.
    pub before: Option<usize>,
    /// Capacity after applying supported socket options, if readable.
    pub effective: Option<usize>,
    /// OS error from the ordinary set operation.
    pub set_errno: Option<i32>,
    /// OS error from reading back the capacity.
    pub read_errno: Option<i32>,
    /// Whether the privileged set operation was attempted.
    pub force_attempted: bool,
    /// OS error from the privileged set operation, if attempted.
    pub force_errno: Option<i32>,
}

/// UDP configuration applied to an endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UdpReport {
    /// Backend actually used.
    pub backend: UdpBackend,
    /// Native initialization errno if Auto fell back.
    pub fallback_errno: Option<i32>,
    /// Receive buffer readback.
    pub receive: UdpBufferReport,
    /// Send buffer readback.
    pub send: UdpBufferReport,
    /// Linux/Android socket inode for correlating per-fd kernel counters.
    pub inode: Option<u64>,
}

/// Cumulative receive observations shared by all connections on one endpoint.
///
/// These count successful socket poll results and metadata from Quinn's UDP backend.
/// They do not count kernel calls, and fields can advance independently during a snapshot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct UdpReceiveStats {
    /// Successful polls returning at least one receive entry.
    pub batches: u64,
    /// Receive metadata entries returned across those polls.
    pub entries: u64,
    /// Entries describing more than one datagram.
    pub gro_entries: u64,
    /// Datagrams described by the coalesced entries.
    pub gro_datagrams: u64,
}

#[derive(Debug)]
pub(super) struct UdpDiagnostics {
    pub(super) report: UdpReport,
    batches: AtomicU64,
    entries: AtomicU64,
    gro_entries: AtomicU64,
    gro_datagrams: AtomicU64,
}

impl UdpDiagnostics {
    pub(super) fn new(report: UdpReport) -> Self {
        Self {
            report,
            batches: AtomicU64::new(0),
            entries: AtomicU64::new(0),
            gro_entries: AtomicU64::new(0),
            gro_datagrams: AtomicU64::new(0),
        }
    }

    pub(super) fn stats(&self) -> UdpReceiveStats {
        UdpReceiveStats {
            batches: self.batches.load(Relaxed),
            entries: self.entries.load(Relaxed),
            gro_entries: self.gro_entries.load(Relaxed),
            gro_datagrams: self.gro_datagrams.load(Relaxed),
        }
    }

    fn record(&self, entries: &[RecvMeta]) {
        if entries.is_empty() {
            return;
        }
        let mut gro_entries = 0;
        let mut gro_datagrams = 0;
        for entry in entries {
            if entry.stride != 0 && entry.len > entry.stride {
                gro_entries += 1;
                gro_datagrams += entry.len.div_ceil(entry.stride) as u64;
            }
        }
        self.batches.fetch_add(1, Relaxed);
        self.entries.fetch_add(entries.len() as u64, Relaxed);
        if gro_entries > 0 {
            self.gro_entries.fetch_add(gro_entries, Relaxed);
            self.gro_datagrams.fetch_add(gro_datagrams, Relaxed);
        }
    }
}

#[derive(Debug)]
pub(super) struct MeasuredUdp {
    pub(super) inner: Arc<dyn AsyncUdpSocket>,
    pub(super) diagnostics: Arc<UdpDiagnostics>,
}

impl AsyncUdpSocket for MeasuredUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        self.diagnostics.record(&meta[..count]);
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub(super) fn tune(socket: &UdpSocket, config: UdpBufferConfig) -> UdpReport {
    UdpReport {
        backend: UdpBackend::Native,
        fallback_errno: None,
        receive: tune_direction(socket, config.receive, config.allow_force, true),
        send: tune_direction(socket, config.send, config.allow_force, false),
        inode: inode(socket),
    }
}

fn tune_direction(
    socket: &UdpSocket,
    target: Option<usize>,
    allow_force: bool,
    receive: bool,
) -> UdpBufferReport {
    let socket_ref = SockRef::from(socket);
    let read = || {
        if receive {
            socket_ref.recv_buffer_size()
        } else {
            socket_ref.send_buffer_size()
        }
    };
    let before = read();
    let mut report = UdpBufferReport {
        target,
        before: before.as_ref().ok().copied(),
        effective: before.as_ref().ok().copied(),
        set_errno: None,
        read_errno: before.err().and_then(|error| error.raw_os_error()),
        force_attempted: false,
        force_errno: None,
    };
    let Some(target) = target else { return report };
    if report.before.is_some_and(|before| before >= target) {
        return report;
    }
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    let request = if linux { target.div_ceil(2) } else { target };
    let result = if receive {
        socket_ref.set_recv_buffer_size(request)
    } else {
        socket_ref.set_send_buffer_size(request)
    };
    report.set_errno = result.err().and_then(|error| error.raw_os_error());

    let mut after = read();
    if linux && allow_force && after.as_ref().is_ok_and(|&value| value < target) {
        report.force_attempted = true;
        report.force_errno = force(socket, request, receive)
            .err()
            .and_then(|error| error.raw_os_error());
        after = read();
    }
    report.effective = after.as_ref().ok().copied();
    report.read_errno = after.err().and_then(|error| error.raw_os_error());
    report
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn force(socket: &UdpSocket, request: usize, receive: bool) -> io::Result<()> {
    if receive {
        rustix::net::sockopt::set_socket_recv_buffer_size_force(socket, request)?;
    } else {
        rustix::net::sockopt::set_socket_send_buffer_size_force(socket, request)?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn force(_socket: &UdpSocket, _request: usize, _receive: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn inode(socket: &UdpSocket) -> Option<u64> {
    use std::os::fd::AsRawFd;
    let path = std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd())).ok()?;
    path.to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn inode(_socket: &UdpSocket) -> Option<u64> {
    None
}

pub(super) fn native_unsupported(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return matches!(
        error
            .raw_os_error()
            .map(rustix::io::Errno::from_raw_os_error),
        Some(rustix::io::Errno::NOPROTOOPT | rustix::io::Errno::OPNOTSUPP)
    );
    #[cfg(windows)]
    return matches!(error.raw_os_error(), Some(10042 | 10045)); // WSAENOPROTOOPT, WSAEOPNOTSUPP
    #[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_observations_count_batches_entries_and_short_final_gro_segments() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let diagnostics = UdpDiagnostics::new(tune(&socket, UdpBufferConfig::default()));
        diagnostics.record(&[]);
        assert_eq!(diagnostics.stats(), UdpReceiveStats::default());
        diagnostics.record(&[RecvMeta {
            len: 1000,
            stride: 1000,
            ..RecvMeta::default()
        }]);
        diagnostics.record(&[
            RecvMeta::default(),
            RecvMeta {
                len: 2500,
                stride: 1000,
                ..RecvMeta::default()
            },
        ]);
        assert_eq!(
            diagnostics.stats(),
            UdpReceiveStats {
                batches: 2,
                entries: 3,
                gro_entries: 1,
                gro_datagrams: 3,
            }
        );
    }
}
