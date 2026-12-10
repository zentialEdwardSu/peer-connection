use std::{
    io,
    os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr, UnixDatagram},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use zeroize::{Zeroize, Zeroizing};

const MAX_REPLY: usize = 65536;
static CLIENT_ID: AtomicU64 = AtomicU64::new(0);

/// Verified responses to read-only supplicant queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointProbe {
    /// Current reported WPA state.
    pub state: String,
    /// P2P is initialized and its peer query is recognized.
    pub p2p_supported: bool,
}

/// Checks a supplicant's Unix datagram endpoint using read-only commands.
///
/// # Errors
/// Returns an error when PING or STATUS fails, including on timeout.
pub fn probe_endpoint(endpoint: &Path, timeout: Duration) -> io::Result<EndpointProbe> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(invalid_reply)?;
    let control = Control::new(endpoint.to_owned(), timeout);
    if control.query("PING", deadline)?.trim_end() != "PONG" {
        return Err(invalid_reply());
    }
    let status = control.query("STATUS", deadline)?;
    let state = field(&status, "wpa_state")
        .ok_or_else(invalid_reply)?
        .into();
    let p2p_supported = field(&status, "p2p_device_address").is_some_and(valid_mac)
        && control
            .query("P2P_PEER FIRST", deadline)
            .is_ok_and(|reply| {
                let first = reply.lines().next().unwrap_or_default();
                first == "FAIL" || valid_mac(first)
            });
    Ok(EndpointProbe {
        state,
        p2p_supported,
    })
}

pub(crate) fn field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status.lines().find_map(|line| {
        let (candidate, value) = line.split_once('=')?;
        (candidate == key && !value.is_empty()).then_some(value)
    })
}

pub(crate) fn valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac.bytes().enumerate().all(|(i, byte)| {
            if i % 3 == 2 {
                byte == b':'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

pub(crate) fn invalid_reply() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid supplicant control reply",
    )
}

fn timeout_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "supplicant control request timed out",
    )
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(timeout_error)
}

fn receive(socket: &UnixDatagram, deadline: Instant) -> io::Result<Zeroizing<String>> {
    let mut buffer = Zeroizing::new(vec![0u8; MAX_REPLY]);
    let size = loop {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        match socket.recv(&mut buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Err(timeout_error()),
            result => break result?,
        }
    };
    if size == MAX_REPLY {
        return Err(invalid_reply());
    }
    let string = std::str::from_utf8(&buffer[..size])
        .map_err(|_| invalid_reply())?
        .to_owned();
    Ok(Zeroizing::new(string))
}

fn client(endpoint: &Path) -> io::Result<UnixDatagram> {
    // Abstract addresses disappear when the descriptor closes, including after
    // crashes. Connected datagrams accept replies only from this supplicant.
    let address = format!(
        "peer-connection.wpa.{}.{}",
        std::process::id(),
        CLIENT_ID.fetch_add(1, Ordering::Relaxed)
    );
    let socket = UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(address.as_bytes())?)?;
    socket.connect(endpoint)?;
    Ok(socket)
}

#[derive(Clone)]
pub(crate) struct Control {
    pub endpoint: PathBuf,
    pub timeout: Duration,
}

impl Control {
    pub fn new(endpoint: PathBuf, timeout: Duration) -> Self {
        Self { endpoint, timeout }
    }

    pub fn deadline(&self) -> Instant {
        Instant::now() + self.timeout
    }

    pub fn query(&self, command: &str, deadline: Instant) -> io::Result<Zeroizing<String>> {
        let deadline = deadline.min(self.deadline());
        let socket = client(&self.endpoint)?;
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        socket.send(command.as_bytes())?;
        receive(&socket, deadline)
    }

    pub fn ok(&self, command: &str, deadline: Instant) -> io::Result<()> {
        if self.query(command, deadline)?.trim_end() == "OK" {
            Ok(())
        } else {
            Err(io::Error::other("supplicant rejected control operation"))
        }
    }

    pub fn subscribe(&self, deadline: Instant) -> io::Result<Events> {
        let deadline = deadline.min(self.deadline());
        let socket = client(&self.endpoint)?;
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        socket.send(b"ATTACH")?;
        let reply = receive(&socket, deadline)?;
        if reply.trim_end() != "OK" {
            return Err(invalid_reply());
        }
        Ok(Events(socket))
    }

    pub fn group(&self, name: &str) -> Self {
        Self::new(self.endpoint.with_file_name(name), self.timeout)
    }
}

pub(crate) struct Events(UnixDatagram);

impl Events {
    pub fn next(&self, deadline: Instant) -> io::Result<Zeroizing<String>> {
        let mut message = receive(&self.0, deadline)?;
        // P2P events may be prefixed with the emitting interface name.
        let body = message
            .find('<')
            .and_then(|start| message[start..].find('>').map(|end| start + end + 1))
            .ok_or_else(invalid_reply)?;
        let event = Zeroizing::new(message[body..].trim_end_matches(['\n', '\r']).to_owned());
        message.zeroize();
        Ok(event)
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        let _ = self.0.set_nonblocking(true);
        let _ = self.0.send(b"DETACH");
    }
}
