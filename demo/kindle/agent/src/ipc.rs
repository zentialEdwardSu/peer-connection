use std::{
    io,
    os::fd::{FromRawFd, OwnedFd},
    time::Duration,
};

use rustix::{fs, io::FdFlags, net};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::unix::AsyncFd;
use zeroize::{Zeroize, Zeroizing};

const LIMIT: usize = 32_768;
const APP_FD: libc::c_int = 3;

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
    Discover { network: Network },
    Select { row: u64 },
    Pin { code: Pin },
    Text { text: String },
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
    pub fn inherited() -> io::Result<Self> {
        if std::env::args_os().skip(1).collect::<Vec<_>>() != ["3"] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected IPC descriptor",
            ));
        }
        // The launcher passes exactly this descriptor. Verify it is open before taking ownership.
        if unsafe { libc::fcntl(APP_FD, libc::F_GETFD) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(APP_FD) };
        Self::open(fd)
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_schema_and_leading_zero_pin() {
        let pin = br#"{"v":1,"gen":41,"id":2,"op":"pin","code":"012345"}"#;
        let request = decode(pin).unwrap();
        assert_eq!(request.generation, 41);
        assert!(matches!(request.op, Op::Pin { code } if code.value() == "012345"));
        for invalid in [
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
