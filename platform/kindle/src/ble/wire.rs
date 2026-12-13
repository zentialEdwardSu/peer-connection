use std::{io, time::Duration};

use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fd::OwnedFd,
    io::Errno,
    net::{
        AddressFamily, RecvFlags, SendFlags, Shutdown, SocketFlags, SocketType, recv, send,
        shutdown, socketpair,
    },
};

pub(super) const MAX_VALUE: usize = 512;
const HEADER: usize = 26;
const MAX_BODY: usize = 1024;
const MAX_FRAME: usize = HEADER + MAX_BODY;
const VERSION: u8 = 1;

#[derive(Clone, Copy)]
pub(super) struct Frame<'a> {
    pub kind: u8,
    pub request: u32,
    pub generation: u64,
    pub object: u64,
    pub body: &'a [u8],
}

impl<'a> Frame<'a> {
    pub fn decode(bytes: &'a [u8]) -> io::Result<Self> {
        if !(HEADER..=MAX_FRAME).contains(&bytes.len()) {
            return Err(invalid());
        }
        let (header, body) = bytes.split_at(HEADER);
        let length = usize::from(u16::from_be_bytes([header[24], header[25]]));
        let generation = u64::from_be_bytes(header[8..16].try_into().unwrap());
        if header[0] != VERSION || header[2..4] != [0, 0] || length != body.len() || generation == 0
        {
            return Err(invalid());
        }
        Ok(Self {
            kind: header[1],
            request: u32::from_be_bytes(header[4..8].try_into().unwrap()),
            generation,
            object: u64::from_be_bytes(header[16..24].try_into().unwrap()),
            body,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Transport {
    Seqpacket,
    Stream,
}

pub(super) struct Socket {
    fd: OwnedFd,
    transport: Transport,
}

impl Socket {
    pub fn pair(transport: Transport) -> io::Result<(Self, OwnedFd)> {
        let socket_type = match transport {
            Transport::Seqpacket => SocketType::SEQPACKET,
            Transport::Stream => SocketType::STREAM,
        };
        let (fd, child) = socketpair(AddressFamily::UNIX, socket_type, SocketFlags::CLOEXEC, None)?;
        Ok((Self { fd, transport }, child))
    }

    pub fn preferred_pair() -> io::Result<(Self, OwnedFd)> {
        match Self::pair(Transport::Seqpacket) {
            Err(error)
                if matches!(error.raw_os_error(), Some(code) if [
                Errno::PROTONOSUPPORT,
                Errno::OPNOTSUPP,
                Errno::SOCKTNOSUPPORT,
                Errno::INVAL,
            ].iter().any(|errno| errno.raw_os_error() == code)) =>
            {
                Self::pair(Transport::Stream)
            }
            result => result,
        }
    }

    pub fn write(&self, frame: Frame<'_>) -> io::Result<()> {
        let mut buffer = [0_u8; 4 + MAX_FRAME];
        let frame_size = HEADER + frame.body.len();
        let payload_size = u16::try_from(frame.body.len()).map_err(|_| invalid())?;
        let length = u32::try_from(frame_size).map_err(|_| invalid())?;
        if frame_size > MAX_FRAME {
            return Err(invalid());
        }

        buffer[..4].copy_from_slice(&length.to_be_bytes());
        buffer[4] = VERSION;
        buffer[5] = frame.kind;
        buffer[8..12].copy_from_slice(&frame.request.to_be_bytes());
        buffer[12..20].copy_from_slice(&frame.generation.to_be_bytes());
        buffer[20..28].copy_from_slice(&frame.object.to_be_bytes());
        buffer[28..30].copy_from_slice(&payload_size.to_be_bytes());
        buffer[30..4 + frame_size].copy_from_slice(frame.body);
        let offset = if self.transport == Transport::Stream {
            0
        } else {
            4
        };
        let mut pending = &buffer[offset..4 + frame_size];
        while !pending.is_empty() {
            let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
            let count = match send(&self.fd, pending, flags) {
                Err(Errno::INTR) => continue,
                result => result?,
            };
            if count == 0 || (self.transport == Transport::Seqpacket && count != pending.len()) {
                return Err(io::ErrorKind::WriteZero.into());
            }
            pending = &pending[count..];
        }
        Ok(())
    }

    pub fn finish_writes(&self) {
        let _ = shutdown(&self.fd, Shutdown::Write);
    }

    pub fn readable(&self, wait: Duration) -> io::Result<bool> {
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        let timeout = Timespec {
            tv_sec: i64::try_from(wait.as_secs()).unwrap_or(i64::MAX),
            tv_nsec: wait.subsec_nanos().into(),
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(count) => Ok(count != 0),
            Err(Errno::INTR) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

pub(super) enum Read<'a> {
    Idle,
    Frame(Frame<'a>),
    Eof,
}

pub(super) struct Receiver {
    buffer: [u8; MAX_FRAME],
    prefix: [u8; 4],
    filled: usize,
    length: usize,
}

impl Receiver {
    pub const fn new() -> Self {
        Self {
            buffer: [0; MAX_FRAME],
            prefix: [0; 4],
            filled: 0,
            length: 0,
        }
    }

    pub fn read(&mut self, socket: &Socket) -> io::Result<Read<'_>> {
        if socket.transport == Transport::Seqpacket {
            return match recv(
                &socket.fd,
                &mut self.buffer[..],
                RecvFlags::DONTWAIT | RecvFlags::TRUNC,
            ) {
                Ok((_, 0)) | Err(Errno::CONNRESET) => Ok(Read::Eof),
                Ok((_, count)) if count <= MAX_FRAME => {
                    Frame::decode(&self.buffer[..count]).map(Read::Frame)
                }
                Ok(_) => Err(invalid()),
                Err(Errno::INTR | Errno::AGAIN) => Ok(Read::Idle),
                Err(error) => Err(error.into()),
            };
        }

        loop {
            let buffer = if self.length == 0 {
                &mut self.prefix[self.filled..]
            } else {
                &mut self.buffer[self.filled..self.length]
            };
            let count = match recv(&socket.fd, buffer, RecvFlags::DONTWAIT) {
                Ok((_, 0)) | Err(Errno::CONNRESET) => {
                    return if self.length == 0 && self.filled == 0 {
                        Ok(Read::Eof)
                    } else {
                        Err(invalid())
                    };
                }
                Ok((_, count)) => count,
                Err(Errno::INTR | Errno::AGAIN) => return Ok(Read::Idle),
                Err(error) => return Err(error.into()),
            };
            self.filled += count;
            if self.length == 0 && self.filled == self.prefix.len() {
                self.length =
                    usize::try_from(u32::from_be_bytes(self.prefix)).map_err(|_| invalid())?;
                if !(HEADER..=MAX_FRAME).contains(&self.length) {
                    return Err(invalid());
                }
                self.filled = 0;
            } else if self.length != 0 && self.filled == self.length {
                let length = std::mem::take(&mut self.length);
                self.filled = 0;
                return Frame::decode(&self.buffer[..length]).map(Read::Frame);
            }
        }
    }
}

pub(super) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid Kindle BLE helper message",
    )
}
