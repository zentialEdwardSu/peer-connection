//! Versioned, mutually authenticated local daemon requests.
//!
//! Each connection carries exactly one request and one response. The transport,
//! wire version and authentication keys are independent of the peer protocol.

#![forbid(unsafe_code)]

mod storage;
mod wire;

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use ring::hmac;
use tokio::{
    net,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};

#[cfg(unix)]
type Listener = net::UnixListener;
#[cfg(unix)]
type Stream = net::UnixStream;
#[cfg(unix)]
type Address = PathBuf;

#[cfg(windows)]
type Address = u128;
#[cfg(windows)]
trait LocalPipe: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin {}
#[cfg(windows)]
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin> LocalPipe for T {}
#[cfg(windows)]
type Stream = Box<dyn LocalPipe>;
#[cfg(windows)]
struct Listener {
    name: String,
    next: tokio::sync::Mutex<net::windows::named_pipe::NamedPipeServer>,
}

#[cfg(windows)]
fn pipe_name(id: Address) -> String {
    format!(r"\\.\pipe\PeerConnection-{id:032x}")
}

#[cfg(windows)]
impl Listener {
    fn bind(id: Address) -> io::Result<Self> {
        let name = pipe_name(id);
        let next = tokio::sync::Mutex::new(peer_windows_private::pipe(&name, true)?);
        Ok(Self { name, next })
    }

    async fn accept(&self) -> io::Result<(Stream, ())> {
        let mut next = self.next.lock().await;
        next.connect().await?;
        // Keep an instance open at all times so another process cannot claim the name.
        let replacement = peer_windows_private::pipe(&self.name, false)?;
        Ok((Box::new(std::mem::replace(&mut *next, replacement)), ()))
    }
}

#[cfg(windows)]
async fn open_pipe(id: Address) -> io::Result<Stream> {
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
    let name = pipe_name(id);
    loop {
        match net::windows::named_pipe::ClientOptions::new()
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(&name)
        {
            Ok(pipe) => return Ok(Box::new(pipe)),
            Err(error) if error.raw_os_error() == Some(231) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

/// IPC protocol version, independent from the remote peer protocol.
pub const VERSION: u16 = 1;

/// Largest request or response body, in bytes.
pub const MAX_BODY: usize = 1024 * 1024;

/// Largest number of authenticated operations that can run concurrently.
pub const MAX_ACTIVE: usize = 32;

const MAX_PENDING: usize = 16;

const REQUEST_BUDGET: Duration = Duration::from_secs(5);
const OPERATION_BUDGET: Duration = Duration::from_secs(120);
const REPLY_BUDGET: Duration = Duration::from_secs(5);

/// An independent credential domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    /// Query state and discovery information.
    Read = 1,
    /// Manage sessions, trust, and daemon lifecycle.
    Manage = 2,
    /// Run application data operations.
    Data = 3,
}

impl Role {
    const ALL: [Self; 3] = [Self::Read, Self::Manage, Self::Data];

    const fn filename(self) -> &'static str {
        match self {
            Self::Read => "read.credential",
            Self::Manage => "manage.credential",
            Self::Data => "data.credential",
        }
    }

    const fn index(self) -> usize {
        self as usize - 1
    }
}

/// The operation selected by an IPC request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Command {
    /// Check that the daemon is reachable.
    Probe = 1,
    /// Inspect daemon and peer state.
    Status = 2,
    /// Inspect discovered peers.
    Discover = 3,
    // 4 was the retired diagnostics command. Keep its wire value reserved.
    /// Create a pairing invitation.
    Invite = 5,
    /// Pair using an invitation.
    Pair = 6,
    /// Establish a connection.
    Connect = 7,
    /// Select a direct connection.
    Direct = 8,
    /// Close a connection.
    Disconnect = 9,
    /// Revoke a pairing.
    Unpair = 10,
    /// Stop the daemon.
    Shutdown = 11,
    /// Exchange application data.
    Pipe = 12,
    /// Inspect the mobile hotspot and its V5 listener.
    HotspotStatus = 13,
    /// Attach V5 to the shared hotspot, starting it if necessary.
    HotspotStart = 14,
    /// Release the hotspot listener and any daemon-owned sharing session.
    HotspotStop = 15,
    /// Discover nearby native Wi-Fi Direct endpoints on the configured radio.
    P2pList = 16,
    /// Join a selected group and establish the first authenticated V5 path.
    P2pJoin = 17,
}

impl Command {
    /// The only credential domain authorized for this command.
    #[must_use]
    pub const fn role(self) -> Role {
        match self {
            Self::Probe | Self::Status | Self::Discover | Self::HotspotStatus => Role::Read,
            Self::Invite
            | Self::Pair
            | Self::Connect
            | Self::Direct
            | Self::Disconnect
            | Self::Unpair
            | Self::HotspotStart
            | Self::P2pList
            | Self::P2pJoin
            | Self::HotspotStop
            | Self::Shutdown => Role::Manage,
            Self::Pipe => Role::Data,
        }
    }
}

/// The daemon's response to an authenticated operation.
#[derive(Clone, Eq, PartialEq)]
pub enum Response {
    /// Successful response body.
    Ok(Vec<u8>),
    /// Application-level error, encoded as UTF-8.
    Error(String),
}

/// Single-instance IPC server with bounded concurrent admission.
pub struct Server {
    listener: Listener,
    keys: Arc<[hmac::Key; 3]>,
    admission: Arc<Semaphore>,
    operations: Arc<Semaphore>,
    management: Arc<Semaphore>,
    _storage: storage::ServerStorage,
}

impl Server {
    /// Bind a local endpoint and publish fresh credentials under the state directory.
    ///
    /// Call this while entered into a Tokio runtime with I/O enabled.
    ///
    /// # Errors
    ///
    /// Returns an error if the endpoint, private storage, or instance lock cannot be secured.
    pub fn bind(state_dir: &Path) -> io::Result<Self> {
        Self::bind_with_limits(state_dir, MAX_PENDING, MAX_ACTIVE)
    }

    /// Binds an owner-only listener with four pending handshakes and four active requests.
    ///
    /// # Errors
    /// Returns filesystem, credential provisioning, or listener binding errors.
    pub fn bind_compact(state_dir: &Path) -> io::Result<Self> {
        Self::bind_with_limits(state_dir, 4, 4)
    }

    fn bind_with_limits(state_dir: &Path, pending: usize, active: usize) -> io::Result<Self> {
        let storage = storage::ServerStorage::new(state_dir)?;
        #[cfg(windows)]
        let (listener, address) = {
            let mut bytes = [0; 16];
            getrandom::fill(&mut bytes).map_err(io::Error::other)?;
            let id = u128::from_be_bytes(bytes);
            (Listener::bind(id)?, id)
        };
        #[cfg(unix)]
        let (listener, storage) = {
            let mut storage = storage;
            let listener = Listener::bind(storage.socket())?;
            storage.restrict_socket()?;
            (listener, storage)
        };

        let keys = Role::ALL.map(|role| {
            storage.publish(
                role,
                #[cfg(windows)]
                address,
            )
        });
        let [read, manage, data] = keys;
        Ok(Self {
            listener,
            keys: Arc::new([read?, manage?, data?]),
            admission: Arc::new(Semaphore::new(pending)),
            operations: Arc::new(Semaphore::new(active)),
            management: Arc::new(Semaphore::new(2)),
            _storage: storage,
        })
    }

    /// Accept a connection once an admission slot is available.
    ///
    /// Drive each returned connection in its own task so remaining slots can be used.
    ///
    /// # Errors
    ///
    /// Returns a transport error if the underlying listener fails to accept.
    pub async fn accept(&self) -> io::Result<Pending> {
        let permit = self
            .admission
            .clone()
            .acquire_owned()
            .await
            .map_err(io::Error::other)?;
        let stream = self.listener.accept().await?.0;
        Ok(Pending {
            stream,
            keys: self.keys.clone(),
            deadline: Instant::now() + REQUEST_BUDGET,
            _admission: permit,
            operations: self.operations.clone(),
            management: self.management.clone(),
        })
    }
}

/// Accepted connection awaiting authentication and one request.
pub struct Pending {
    stream: Stream,
    keys: Arc<[hmac::Key; 3]>,
    deadline: Instant,
    _admission: OwnedSemaphorePermit,
    operations: Arc<Semaphore>,
    management: Arc<Semaphore>,
}

impl Pending {
    /// Authenticate both endpoints and decode one request within its absolute deadline.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on rejected authentication, malformed input, timeout or disconnect.
    pub async fn request(mut self) -> io::Result<Request> {
        #[cfg(unix)]
        configure_stream(&self.stream)?;
        let (role, transcript, command, body) = timed(
            self.deadline,
            wire::read_request(&mut self.stream, &self.keys),
        )
        .await?;
        let pool = match command {
            Command::Shutdown
            | Command::Status
            | Command::Disconnect
            | Command::Probe
            | Command::Unpair
            | Command::HotspotStop => self.management,
            _ => self.operations,
        };
        let Ok(permit) = pool.try_acquire_owned() else {
            timed(
                self.deadline,
                wire::write_frame(
                    &mut self.stream,
                    &self.keys[role.index()],
                    &transcript,
                    b"response",
                    1,
                    b"capacity",
                ),
            )
            .await?;
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "IPC operation limit reached",
            ));
        };
        Ok(Request {
            command,
            body,
            stream: self.stream,
            keys: self.keys,
            role,
            transcript,
            _permit: permit,
        })
    }
}

/// Authenticated operation and its single-use response sender.
pub struct Request {
    /// Operation authorized by the credential.
    pub command: Command,
    /// Bounded operation payload.
    pub body: Vec<u8>,
    stream: Stream,
    keys: Arc<[hmac::Key; 3]>,
    role: Role,
    transcript: wire::Transcript,
    _permit: OwnedSemaphorePermit,
}

impl Request {
    /// Send the authenticated response and close the connection.
    ///
    /// # Errors
    ///
    /// Returns an error on an oversized response, timeout or transport failure.
    pub async fn reply(mut self, response: Response) -> io::Result<()> {
        let (status, body) = match response {
            Response::Ok(body) => (0, body),
            Response::Error(message) => (1, message.into_bytes()),
        };
        timed(
            Instant::now() + REPLY_BUDGET,
            wire::write_frame(
                &mut self.stream,
                &self.keys[self.role.index()],
                &self.transcript,
                b"response",
                status,
                &body,
            ),
        )
        .await
    }
}

/// Local endpoint client restricted to one credential domain.
pub struct Client {
    address: Address,
    key: hmac::Key,
    role: Role,
}

impl Client {
    /// Load only the selected role credential from a daemon state directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the role credential cannot be found or safely loaded.
    pub fn from_state_dir(state_dir: &Path, role: Role) -> io::Result<Self> {
        Self::from_credential_file(
            &state_dir.join(storage::DIRECTORY).join(role.filename()),
            role,
        )
    }

    /// Locate the credential file for one domain within a daemon state directory.
    #[must_use]
    pub fn credential_path(state_dir: &Path, role: Role) -> PathBuf {
        state_dir.join(storage::DIRECTORY).join(role.filename())
    }

    /// Load a selected role from an explicit role credential file.
    ///
    /// On Unix the socket must be in the same directory as the credential.
    ///
    /// # Errors
    ///
    /// Returns an error if the credential is insecure or malformed.
    pub fn from_credential_file(path: &Path, role: Role) -> io::Result<Self> {
        let (address, key) = storage::load(path)?;
        Ok(Self { address, key, role })
    }

    /// Execute one operation with the selected domain.
    ///
    /// # Errors
    ///
    /// Returns an error on domain mismatch, malformed messages, authentication failure,
    /// a timeout, or transport failure.
    pub async fn call(&self, command: Command, body: &[u8]) -> io::Result<Response> {
        if command.role() != self.role {
            return Err(wire::denied());
        }
        if body.len() > MAX_BODY {
            return Err(wire::invalid("IPC request exceeds the body limit"));
        }
        let deadline = Instant::now() + REQUEST_BUDGET;
        let (mut stream, transcript) = timed(deadline, async {
            #[cfg(unix)]
            let mut stream = Stream::connect(&self.address).await?;
            #[cfg(windows)]
            let mut stream = open_pipe(self.address).await?;
            #[cfg(unix)]
            configure_stream(&stream)?;
            let transcript =
                wire::send_request(&mut stream, &self.key, self.role, command, body).await?;
            Ok((stream, transcript))
        })
        .await?;
        timed(
            Instant::now() + OPERATION_BUDGET,
            wire::read_response(&mut stream, &self.key, &transcript),
        )
        .await
    }
}

/// Check a new private output path before requesting a single-use invitation.
/// A racing creator still cannot overwrite the final file.
///
/// # Errors
/// Returns an error if the target exists or a private file cannot be created in its parent.
pub fn check_private_output(path: &Path) -> io::Result<()> {
    storage::check_private_output(path)
}

/// Create a new current-user-only file without overwriting an existing entry.
///
/// File access is restricted at creation.
///
/// # Errors
///
/// Returns an error if the parent cannot be secured or the file cannot be created privately.
pub fn write_private_new(path: &Path, data: &[u8]) -> io::Result<()> {
    storage::write_private_new(path, data)
}

#[cfg(unix)]
fn configure_stream(stream: &Stream) -> io::Result<()> {
    if stream.peer_cred()?.uid() != rustix::process::geteuid().as_raw() {
        return Err(wire::denied());
    }
    Ok(())
}

async fn timed<T>(deadline: Instant, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    let expired = || io::Error::new(io::ErrorKind::TimedOut, "IPC deadline elapsed");
    if Instant::now() >= deadline {
        return Err(expired());
    }
    let result = timeout_at(deadline, work).await.map_err(|_| expired())?;
    if Instant::now() >= deadline {
        return Err(expired());
    }
    result
}

/// Create or verify a directory whose children inherit current-user-only access.
///
/// The parent directory must exist.
///
/// # Errors
///
/// Returns an error if the path cannot be created or verified as private.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    storage::ensure_private_dir(path)
}

#[cfg(test)]
mod tests;
