//! Best-effort tuning for the endpoint socket.

use socket2::SockRef;
use std::{io, net::UdpSocket};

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

pub(super) fn tune(socket: &UdpSocket, config: UdpBufferConfig) {
    let sock = SockRef::from(socket);
    let linux = cfg!(any(target_os = "linux", target_os = "android"));
    for (receive, target) in [(true, config.receive), (false, config.send)] {
        let Some(target) = target else { continue };
        let read = || {
            if receive {
                sock.recv_buffer_size()
            } else {
                sock.send_buffer_size()
            }
        };
        if read().is_ok_and(|size| size >= target) {
            continue;
        }
        // Linux reports twice the requested socket buffer size.
        let request = if linux { target.div_ceil(2) } else { target };
        if receive {
            let _ = sock.set_recv_buffer_size(request);
        } else {
            let _ = sock.set_send_buffer_size(request);
        }
        if linux && config.allow_force && read().is_ok_and(|size| size < target) {
            let _ = force(socket, request, receive);
        }
    }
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

#[test]
fn tuning_preserves_untargeted_buffers() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock = SockRef::from(&socket);
    let send = sock.send_buffer_size().unwrap();
    let receive = sock.recv_buffer_size().unwrap();
    tune(
        &socket,
        UdpBufferConfig {
            receive: Some(receive / 2),
            ..Default::default()
        },
    );
    assert_eq!(sock.send_buffer_size().unwrap(), send);
    assert_eq!(sock.recv_buffer_size().unwrap(), receive);
}
