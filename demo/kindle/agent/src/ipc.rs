use std::{io, os::fd::OwnedFd, time::Duration};

use rustix::{fs, io::FdFlags, net};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::unix::AsyncFd;
use zeroize::{Zeroize, Zeroizing};

const LIMIT: usize = 32_768;

pub struct Ipc(AsyncFd<OwnedFd>);

#[derive(Deserialize)]
pub struct Request {
    pub v: u8,
    #[serde(rename = "gen")]
    pub generation: u64,
    pub id: u64,
    #[serde(flatten)]
    pub op: Op,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Lan,
    P2p,
}

impl Network {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::P2p => "p2p",
        }
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
pub struct Pin(String);

impl Pin {
    pub fn value(&self) -> &str {
        &self.0
    }
}

impl Drop for Pin {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    Hello {},
    Discover {},
    Select { row: u64 },
    Pin { code: Pin },
    History { page: usize },
    ClearHistory {},
    AutoReceive { peer: String, enabled: bool },
    Overlay { enabled: bool },
    SendExport { mode: Option<String> },
    ConfirmExport { allow: bool },
    Browse { page: usize },
    OpenDir { row: u64 },
    Up {},
    SendBook { row: u64 },
    Accept { transfer: String },
    Reject { transfer: String },
    Cancel {},
    Disconnect {},
    Paired { page: usize },
    Rename { peer: String, name: String },
    Forget { peer: String },
    Shutdown {},
}

impl Ipc {
    fn open(fd: OwnedFd) -> io::Result<Self> {
        if net::sockopt::socket_domain(&fd)? != net::AddressFamily::UNIX
            || net::sockopt::socket_type(&fd)? != net::SocketType::SEQPACKET
            || net::getpeername(&fd)?.is_none()
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        rustix::io::fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
        let flags = fs::fcntl_getfl(&fd)?;
        fs::fcntl_setfl(&fd, flags | fs::OFlags::NONBLOCK)?;
        // OwnedFd stays open with the same descriptor for the lifetime of the registration.
        Ok(Self(unsafe { AsyncFd::register(fd)? }))
    }

    pub async fn recv(&self) -> io::Result<Request> {
        let mut data = Zeroizing::new(vec![0_u8; LIMIT]);
        loop {
            let mut ready = self.0.readable().await?;
            let bytes = ready.try_io(|fd| {
                net::recv(fd.get_ref(), &mut data[..], net::RecvFlags::TRUNC)
                    .map_err(io::Error::from)
            });
            if let Ok(result) = bytes {
                let (copied, packet) = result?;
                if packet == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if packet > LIMIT || copied != packet {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "oversized IPC packet",
                    ));
                }
                return decode(&data[..copied]);
            }
        }
    }

    pub async fn event(&self, generation: u64, event: &str, fields: Value) -> io::Result<()> {
        let mut packet = json!({"v": 1, "gen": generation, "event": event});
        let Value::Object(fields) = fields else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        packet.as_object_mut().expect("IPC envelope").extend(fields);
        let bytes = serde_json::to_vec(&packet)?;
        if bytes.len() > LIMIT {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // A wedged UI must never hold radio ownership indefinitely.
        tokio::time::timeout(Duration::from_millis(300), async {
            loop {
                let mut ready = self.0.writable().await?;
                if let Ok(written) = ready.try_io(|fd| {
                    net::send(fd.get_ref(), &bytes, net::SendFlags::NOSIGNAL)
                        .map_err(io::Error::from)
                }) {
                    return if written? == bytes.len() {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::WriteZero.into())
                    };
                }
            }
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }
}

fn decode(bytes: &[u8]) -> io::Result<Request> {
    let request: Request = serde_json::from_slice(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid IPC request"))?;
    if request.v != 1 || request.id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported IPC envelope",
        ));
    }
    Ok(request)
}

// The agent owns the private listener, never a GTK process. A detached or
// stalled UI must not tear down an authenticated peer or an in-progress save.
pub struct Server {
    _lock: std::fs::File,
    listener: AsyncFd<OwnedFd>,
    client: Option<Ipc>,
    broken: std::cell::Cell<bool>,
    pub ready: bool,
}
impl Server {
    pub fn start(home: &std::path::Path) -> io::Result<Self> {
        use std::fs as disk;
        use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
        let meta = disk::symlink_metadata(home)?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let lock = disk::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(home.join("service.lock"))?;
        fs::flock(&lock, fs::FlockOperation::NonBlockingLockExclusive)?;
        let path = home.join("mercury.sock");
        match disk::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_socket() => disk::remove_file(&path)?,
            Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let socket = net::socket_with(
            net::AddressFamily::UNIX,
            net::SocketType::SEQPACKET,
            net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
            None,
        )?;
        net::bind(&socket, &net::SocketAddrUnix::new(&path)?)?;
        disk::set_permissions(path, disk::Permissions::from_mode(0o600))?;
        net::listen(&socket, 2)?;
        Ok(Self {
            _lock: lock,
            listener: unsafe { AsyncFd::register(socket)? },
            client: None,
            broken: false.into(),
            ready: false,
        })
    }

    pub fn detach(&mut self) {
        self.client = None;
        self.broken.set(false);
        self.ready = false;
    }

    pub async fn recv(&mut self) -> io::Result<Request> {
        if self.broken.get() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        while self.client.is_none() {
            let mut ready = self.listener.readable().await?;
            if let Ok(fd) = ready.try_io(|fd| {
                net::accept_with(
                    fd.get_ref(),
                    net::SocketFlags::CLOEXEC | net::SocketFlags::NONBLOCK,
                )
                .map_err(io::Error::from)
            }) {
                let fd = fd?;
                if net::sockopt::socket_peercred(&fd)?.uid.as_raw() != unsafe { libc::geteuid() } {
                    continue;
                }
                self.client = Some(Ipc::open(fd)?);
            }
        }
        self.client.as_ref().unwrap().recv().await
    }
    pub async fn event(&self, generation: u64, event: &str, fields: Value) -> io::Result<()> {
        if self.ready
            && !self.broken.get()
            && let Some(client) = &self.client
            && client.event(generation, event, fields).await.is_err()
        {
            self.broken.set(true);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_schema_and_leading_zero_pin() {
        let pin = br#"{"v":1,"gen":41,"id":2,"op":"pin","code":"012345"}"#;
        let request = decode(pin).unwrap();
        assert_eq!(request.generation, 41);
        assert!(matches!(request.op, Op::Pin { code } if code.value() == "012345"));
        assert!(matches!(
            decode(br#"{"v":1,"gen":0,"id":3,"op":"discover"}"#)
                .unwrap()
                .op,
            Op::Discover {}
        ));
        assert!(matches!(
            decode(br#"{"v":1,"gen":0,"id":4,"op":"overlay","enabled":true}"#)
                .unwrap()
                .op,
            Op::Overlay { enabled: true }
        ));
        for invalid in [
            r#"{"v":1,"gen":0,"id":4,"op":"overlay","enabled":true,"path":"other"}"#,
            r#"{"v":1,"gen":0,"id":4,"op":"overlay","enabled":1}"#,
            r#"{"v":1,"gen":0,"id":4,"op":"discover","network":"lan"}"#,
            r#"{"v":2,"gen":0,"id":1,"op":"hello"}"#,
            r#"{"v":1,"gen":0,"id":0,"op":"hello"}"#,
            r#"{"v":1,"gen":0,"id":1,"op":"send_book","row":1,"path":"x"}"#,
            r#"{"v":1,"gen":0,"id":1,"op":"hello","extra":1}"#,
            r#"{"v":1,"gen":0,"id":1,"op":"pin","code":123456}"#,
        ] {
            assert!(decode(invalid.as_bytes()).is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn private_service_can_detach_and_reattach() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut server = Server::start(tmp.path()).unwrap();
        assert!(Server::start(tmp.path()).is_err());
        let addr = net::SocketAddrUnix::new(tmp.path().join("mercury.sock")).unwrap();
        for _ in 0..2 {
            let fd =
                net::socket(net::AddressFamily::UNIX, net::SocketType::SEQPACKET, None).unwrap();
            net::connect(&fd, &addr).unwrap();
            net::send(
                &fd,
                br#"{"v":1,"gen":0,"id":1,"op":"hello"}"#,
                net::SendFlags::empty(),
            )
            .unwrap();
            assert!(matches!(server.recv().await.unwrap().op, Op::Hello {}));
            server.ready = true;
            server.event(12, "hello", json!({})).await.unwrap();
            let mut buf = [0u8; 200];
            let (n, _) = net::recv(&fd, &mut buf[..], net::RecvFlags::empty()).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&buf[..n]).unwrap()["gen"],
                12
            );
            drop(fd);
            assert!(server.recv().await.is_err());
            server.detach();
        }
    }
    #[tokio::test]
    async fn rejects_truncation_and_keeps_packet_boundaries() {
        let (a, b) = net::socketpair(
            net::AddressFamily::UNIX,
            net::SocketType::SEQPACKET,
            net::SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        let ipc = Ipc::open(a).unwrap();
        net::send(&b, &vec![b'x'; LIMIT + 1], net::SendFlags::empty()).unwrap();
        assert!(ipc.recv().await.is_err());
        net::send(
            &b,
            br#"{"v":1,"gen":0,"id":1,"op":"hello"}"#,
            net::SendFlags::empty(),
        )
        .unwrap();
        assert!(matches!(ipc.recv().await.unwrap().op, Op::Hello {}));
    }
}
