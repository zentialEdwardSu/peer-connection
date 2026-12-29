use std::io::{self, ErrorKind};

use ring::hmac;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{Command, MAX_BODY, Response, Role, Stream, VERSION};

const HELLO_LEN: usize = 39;
const NONCE_LEN: usize = 32;
const TAG_LEN: usize = 32;
const FRAME_HEADER_LEN: usize = 5;
const MAGIC: &[u8; 4] = b"PCIP";
const ROLES: [Role; 3] = Role::ALL;
impl TryFrom<u8> for Command {
    type Error = io::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Probe),
            2 => Ok(Self::Status),
            3 => Ok(Self::Discover),
            5 => Ok(Self::Invite),
            6 => Ok(Self::Pair),
            7 => Ok(Self::Connect),
            8 => Ok(Self::Direct),
            9 => Ok(Self::Disconnect),
            10 => Ok(Self::Unpair),
            11 => Ok(Self::Shutdown),
            12 => Ok(Self::Pipe),
            13 => Ok(Self::HotspotStatus),
            14 => Ok(Self::HotspotStart),
            15 => Ok(Self::HotspotStop),
            16 => Ok(Self::P2pList),
            17 => Ok(Self::P2pJoin),
            _ => Err(invalid("unknown IPC command")),
        }
    }
}

pub(crate) struct Transcript {
    hello: [u8; HELLO_LEN],
    server_nonce: [u8; NONCE_LEN],
}

impl Transcript {
    fn tag(&self, key: &hmac::Key, domain: &[u8], header: &[u8], body: &[u8]) -> hmac::Tag {
        let mut context = hmac::Context::with_key(key);
        context.update(domain);
        context.update(&self.hello);
        context.update(&self.server_nonce);
        context.update(header);
        context.update(body);
        context.sign()
    }

    fn verify(
        &self,
        key: &hmac::Key,
        domain: &[u8],
        header: &[u8],
        body: &[u8],
        received: &[u8; TAG_LEN],
    ) -> io::Result<()> {
        // HMAC verification uses a constant-time comparison. Using a streaming
        // context for signing avoids constructing a second copy of the frame.
        let expected = self.tag(key, domain, header, body);
        if bool::from(subtle::ConstantTimeEq::ct_eq(
            expected.as_ref(),
            received.as_slice(),
        )) {
            Ok(())
        } else {
            Err(denied())
        }
    }
}

pub(crate) async fn read_request(
    stream: &mut Stream,
    keys: &[hmac::Key; 3],
) -> io::Result<(Role, Transcript, Command, Vec<u8>)> {
    let mut hello = [0; HELLO_LEN];
    stream.read_exact(&mut hello).await?;
    if &hello[..4] != MAGIC || hello[4..6] != VERSION.to_be_bytes() {
        return Err(invalid("IPC protocol version or magic mismatch"));
    }
    let role = ROLES
        .iter()
        .copied()
        .find(|role| *role as u8 == hello[6])
        .ok_or_else(denied)?;
    let key = &keys[role.index()];
    let transcript = Transcript {
        hello,
        server_nonce: random()?,
    };
    stream.write_all(&transcript.server_nonce).await?;
    stream
        .write_all(transcript.tag(key, b"server", &[], &[]).as_ref())
        .await?;
    let mut proof = [0; TAG_LEN];
    stream.read_exact(&mut proof).await?;
    transcript.verify(key, b"client", &[], &[], &proof)?;

    let header = read_header(stream).await?;
    let command = Command::try_from(header[0])?;
    if role != command.role() {
        return Err(denied());
    }
    let body = read_body(stream, key, &transcript, b"request", &header).await?;
    Ok((role, transcript, command, body))
}

pub(crate) async fn send_request(
    stream: &mut Stream,
    key: &hmac::Key,
    role: Role,
    command: Command,
    body: &[u8],
) -> io::Result<Transcript> {
    let transcript = client_handshake(stream, key, role).await?;
    write_frame(stream, key, &transcript, b"request", command as u8, body).await?;
    Ok(transcript)
}

pub(crate) async fn client_handshake(
    stream: &mut Stream,
    key: &hmac::Key,
    role: Role,
) -> io::Result<Transcript> {
    let mut hello = [0; HELLO_LEN];
    hello[..4].copy_from_slice(MAGIC);
    hello[4..6].copy_from_slice(&VERSION.to_be_bytes());
    hello[6] = role as u8;
    hello[7..].copy_from_slice(&random::<NONCE_LEN>()?);
    stream.write_all(&hello).await?;

    let mut transcript = Transcript {
        hello,
        server_nonce: [0; NONCE_LEN],
    };
    let mut proof = [0; TAG_LEN];
    stream.read_exact(&mut transcript.server_nonce).await?;
    stream.read_exact(&mut proof).await?;
    transcript.verify(key, b"server", &[], &[], &proof)?;
    stream
        .write_all(transcript.tag(key, b"client", &[], &[]).as_ref())
        .await?;
    Ok(transcript)
}

pub(crate) async fn read_response(
    stream: &mut Stream,
    key: &hmac::Key,
    transcript: &Transcript,
) -> io::Result<Response> {
    let header = read_header(stream).await?;
    if header[0] > 1 {
        return Err(invalid("unknown IPC response status"));
    }
    let body = read_body(stream, key, transcript, b"response", &header).await?;
    if header[0] == 0 {
        return Ok(Response::Ok(body));
    }
    let message =
        String::from_utf8(body).map_err(|_| invalid("IPC error response is not UTF-8"))?;
    Ok(Response::Error(message))
}

async fn read_header(stream: &mut Stream) -> io::Result<[u8; FRAME_HEADER_LEN]> {
    let mut header = [0; FRAME_HEADER_LEN];
    stream.read_exact(&mut header).await?;
    Ok(header)
}

async fn read_body(
    stream: &mut Stream,
    key: &hmac::Key,
    transcript: &Transcript,
    domain: &[u8],
    header: &[u8; FRAME_HEADER_LEN],
) -> io::Result<Vec<u8>> {
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_BODY {
        return Err(invalid("IPC body exceeds the size limit"));
    }
    let mut body = vec![0; len];
    let mut tag = [0; TAG_LEN];
    stream.read_exact(&mut body).await?;
    stream.read_exact(&mut tag).await?;
    transcript.verify(key, domain, header, &body, &tag)?;
    Ok(body)
}

pub(crate) async fn write_frame(
    stream: &mut Stream,
    key: &hmac::Key,
    transcript: &Transcript,
    domain: &[u8],
    code: u8,
    body: &[u8],
) -> io::Result<()> {
    let len = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_BODY)
        .ok_or_else(|| invalid("IPC body exceeds the size limit"))?;
    let mut header = [code; FRAME_HEADER_LEN];
    header[1..].copy_from_slice(&len.to_be_bytes());
    let tag = transcript.tag(key, domain, &header, body);
    stream.write_all(&header).await?;
    stream.write_all(body).await?;
    stream.write_all(tag.as_ref()).await
}

pub(crate) fn random<const LEN: usize>() -> io::Result<[u8; LEN]> {
    let mut data = [0; LEN];
    getrandom::fill(&mut data).map_err(io::Error::other)?;
    Ok(data)
}

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

pub(crate) fn denied() -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, "IPC authorization failed")
}
