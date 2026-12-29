use std::{
    io,
    mem::size_of,
    ptr::{from_mut, from_ref, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
};

use peer_platform::bluetooth::{
    BlockingRfcommSocket, BluetoothAddress, BluetoothPairingMode, BoxBluetoothStream,
    BufferedRfcommStream, ClassicInquiry, RfcommEndpoint, RfcommFuture, RfcommListener,
    RfcommProvider, RfcommService, validate_service,
};
use windows_sys::{
    Win32::{
        Devices::Bluetooth::{
            AF_BTH, BLUETOOTH_ADDRESS, BLUETOOTH_ADDRESS_0, BLUETOOTH_DEVICE_INFO,
            BLUETOOTH_FIND_RADIO_PARAMS, BLUETOOTH_RADIO_INFO, BTHPROTO_RFCOMM,
            BluetoothFindFirstRadio, BluetoothFindNextRadio, BluetoothFindRadioClose,
            BluetoothGetDeviceInfo, BluetoothGetRadioInfo, HBLUETOOTH_RADIO_FIND, NS_BTH,
            SO_BTH_AUTHENTICATE, SO_BTH_ENCRYPT, SOCKADDR_BTH, SOL_RFCOMM,
        },
        Foundation::{CloseHandle, ERROR_NOT_FOUND, HANDLE},
        Networking::WinSock as ws,
    },
    core::GUID,
};

mod inquiry;

const BT_PORT_ANY: u32 = u32::MAX;
const ADDRESS_SIZE: i32 = 30;
const _: () = assert!(size_of::<SOCKADDR_BTH>() == 30);
const RFCOMM_PROTOCOL: i32 = BTHPROTO_RFCOMM.cast_signed();

/// RFCOMM over Windows Winsock. System authentication and encryption are
/// required by default. Application pairing requires an authenticated SDK session.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsRfcomm {
    local_address: Option<BluetoothAddress>,
    mode: BluetoothPairingMode,
}

impl WindowsRfcomm {
    /// Selects a local Classic radio. The default selects the first radio.
    #[must_use]
    pub const fn with_local_address(local_address: BluetoothAddress) -> Self {
        Self {
            local_address: Some(local_address),
            mode: BluetoothPairingMode::System,
        }
    }

    /// Choose the policy for inquiry, listening, and dialing. The application
    /// service never registers an OS pairing callback or overrides OS policy.
    #[must_use]
    pub const fn with_pairing_mode(mut self, mode: BluetoothPairingMode) -> Self {
        self.mode = mode;
        self
    }

    /// Resolve the selected Classic radio without advertising or connecting.
    ///
    /// # Errors
    /// Returns the Windows radio enumeration error if no usable adapter exists.
    pub fn radio_address(&self) -> io::Result<BluetoothAddress> {
        local_radio(self.local_address).map(|(_, address)| address)
    }
}

impl RfcommProvider for WindowsRfcomm {
    fn pairing_mode(&self) -> BluetoothPairingMode {
        self.mode
    }

    fn inquire(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn ClassicInquiry>> {
        Box::pin(async move {
            self.mode.validate_service(service)?;
            inquiry::start(self.local_address, service).await
        })
    }

    fn is_bonded(&self, address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        Box::pin(async move {
            let preferred = self.local_address;
            tokio::task::spawn_blocking(move || {
                let (radio, _) = local_radio(preferred)?;
                let mut info = BLUETOOTH_DEVICE_INFO {
                    dwSize: u32::try_from(size_of::<BLUETOOTH_DEVICE_INFO>())
                        .map_err(io::Error::other)?,
                    Address: BLUETOOTH_ADDRESS {
                        Anonymous: BLUETOOTH_ADDRESS_0 {
                            ullLong: numeric_address(address),
                        },
                    },
                    ..Default::default()
                };
                // SAFETY: the radio guard keeps the handle live and info has a valid size and address.
                match unsafe { BluetoothGetDeviceInfo(radio.0, &raw mut info) } {
                    0 => Ok(info.fAuthenticated != 0),
                    ERROR_NOT_FOUND => Ok(false),
                    error => Err(io::Error::from_raw_os_error(error.cast_signed())),
                }
            })
            .await
            .map_err(io::Error::other)?
        })
    }

    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>> {
        Box::pin(async move {
            let mode = self.mode;
            mode.validate_service(service)?;
            let address = self.local_address;
            let reservation = ServiceReservation::acquire(service).await?;
            let listener = tokio::task::spawn_blocking(move || {
                Listener::register(service, address, reservation, mode)
            })
            .await
            .map_err(io::Error::other)??;
            Ok(Box::new(listener) as Box<dyn RfcommListener>)
        })
    }

    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            let mode = self.mode;
            mode.validate_service(endpoint.service)?;
            let cancel = Cancel::default();
            let cancelled = cancel.0.clone();
            let preferred = self.local_address;
            let socket = tokio::task::spawn_blocking(move || {
                let (_, local) = local_radio(preferred)?;
                let socket = RfcommSocket::new(mode)?;
                let local = sockaddr(local, [0; 16], 0);
                // SAFETY: the socket is owned and local is an initialized SOCKADDR_BTH of ADDRESS_SIZE bytes.
                check(unsafe { ws::bind(socket.raw, from_ref(&local).cast(), ADDRESS_SIZE) })?;
                socket.connect(endpoint, &cancelled)?;
                Ok::<_, io::Error>(socket)
            })
            .await
            .map_err(io::Error::other)??;
            Ok(Box::new(BufferedRfcommStream::new(Arc::new(socket))) as BoxBluetoothStream)
        })
    }
}

#[derive(Default)]
struct Cancel(Arc<AtomicBool>);

impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

fn check_cancelled(cancelled: &AtomicBool) -> io::Result<()> {
    if cancelled.load(Relaxed) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "RFCOMM operation cancelled",
        ));
    }
    Ok(())
}

struct Winsock;

impl Winsock {
    fn start() -> io::Result<Arc<Self>> {
        let mut data = ws::WSADATA::default();
        // SAFETY: initialized, writable WSA data is alive through the call.
        let result = unsafe { ws::WSAStartup(0x0202, &raw mut data) };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result));
        }
        Ok(Arc::new(Self))
    }
}

impl Drop for Winsock {
    fn drop(&mut self) {
        // SAFETY: balances a successful WSAStartup with no remaining sockets owned by this guard.
        unsafe { ws::WSACleanup() };
    }
}

fn last_error() -> io::Error {
    // SAFETY: reads the Winsock error slot of the calling thread.
    io::Error::from_raw_os_error(unsafe { ws::WSAGetLastError() })
}

fn check(result: i32) -> io::Result<i32> {
    if result == ws::SOCKET_ERROR {
        Err(last_error())
    } else {
        Ok(result)
    }
}

const fn signed(option: u32) -> i32 {
    i32::from_ne_bytes(option.to_ne_bytes())
}

fn sockaddr(address: BluetoothAddress, service: RfcommService, channel: u32) -> SOCKADDR_BTH {
    SOCKADDR_BTH {
        addressFamily: AF_BTH,
        btAddr: numeric_address(address),
        serviceClassId: GUID::from_u128(u128::from_be_bytes(service)),
        port: channel,
    }
}

fn numeric_address(address: BluetoothAddress) -> u64 {
    let mut padded = [0; 8];
    padded[2..].copy_from_slice(&address.bytes());
    u64::from_be_bytes(padded)
}

struct Radio(HANDLE);

impl Drop for Radio {
    fn drop(&mut self) {
        // SAFETY: this owns the live radio handle from the Bluetooth enumeration API.
        unsafe { CloseHandle(self.0) };
    }
}

struct RadioSearch(HBLUETOOTH_RADIO_FIND);

impl Drop for RadioSearch {
    fn drop(&mut self) {
        // SAFETY: the search belongs to this guard and is released once.
        unsafe { BluetoothFindRadioClose(self.0) };
    }
}

fn local_radio(preferred: Option<BluetoothAddress>) -> io::Result<(Radio, BluetoothAddress)> {
    let params = BLUETOOTH_FIND_RADIO_PARAMS {
        dwSize: u32::try_from(size_of::<BLUETOOTH_FIND_RADIO_PARAMS>())
            .map_err(io::Error::other)?,
    };
    let mut radio = null_mut();
    // SAFETY: the initialized params and the radio output slot live through the call.
    let search = unsafe { BluetoothFindFirstRadio(&raw const params, &raw mut radio) };
    if search.is_null() {
        return Err(io::Error::last_os_error());
    }
    let search = RadioSearch(search);
    let mut radio = Radio(radio);
    loop {
        let mut info = BLUETOOTH_RADIO_INFO {
            dwSize: u32::try_from(size_of::<BLUETOOTH_RADIO_INFO>()).map_err(io::Error::other)?,
            ..Default::default()
        };
        // SAFETY: the radio handle stays live and the output contains the expected structure size.
        let result = unsafe { BluetoothGetRadioInfo(radio.0, &raw mut info) };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result.cast_signed()));
        }
        // SAFETY: both variants of the address union are initialization-equivalent on Windows.
        let bytes = unsafe { info.address.Anonymous.ullLong }.to_be_bytes();
        let address = BluetoothAddress::new(bytes[2..].try_into().expect("six octets"))?;
        if preferred.is_none_or(|preferred| preferred == address) {
            return Ok((radio, address));
        }
        let mut next = null_mut();
        // SAFETY: the search guard keeps the enumeration handle live and the output is writable.
        if unsafe { BluetoothFindNextRadio(search.0, &raw mut next) } == 0 {
            return Err(io::Error::last_os_error());
        }
        radio = Radio(next);
    }
}

struct RfcommSocket {
    raw: ws::SOCKET,
    winsock: Arc<Winsock>,
    closed: AtomicBool,
}

impl RfcommSocket {
    fn owned(raw: ws::SOCKET, winsock: Arc<Winsock>) -> io::Result<Self> {
        if raw == ws::INVALID_SOCKET {
            return Err(last_error());
        }
        let socket = Self {
            raw,
            winsock,
            closed: AtomicBool::new(false),
        };
        let mut enabled = 1u32;
        // SAFETY: this owns the live socket, and FIONBIO takes a pointer to an unsigned long.
        check(unsafe { ws::ioctlsocket(raw, ws::FIONBIO, &raw mut enabled) })?;
        Ok(socket)
    }

    fn new(mode: BluetoothPairingMode) -> io::Result<Self> {
        let winsock = Winsock::start()?;
        // SAFETY: Winsock is initialized by the guard and these constants select RFCOMM.
        let raw = unsafe { ws::socket(i32::from(AF_BTH), ws::SOCK_STREAM, RFCOMM_PROTOCOL) };
        let socket = Self::owned(raw, winsock)?;
        if mode == BluetoothPairingMode::Application {
            // Leave the radio's own policy intact. Only the separate application
            // service can reach this branch. The SDK authenticates above RFCOMM.
            return Ok(socket);
        }
        let enabled = 1u32;
        for option in [SO_BTH_AUTHENTICATE, SO_BTH_ENCRYPT] {
            // SAFETY: the option data is an initialized DWORD and the socket is live.
            check(unsafe {
                ws::setsockopt(
                    raw,
                    signed(SOL_RFCOMM),
                    signed(option),
                    from_ref(&enabled).cast(),
                    4,
                )
            })?;
        }
        Ok(socket)
    }

    fn connect(&self, endpoint: RfcommEndpoint, cancelled: &AtomicBool) -> io::Result<()> {
        check_cancelled(cancelled)?;
        let target = sockaddr(endpoint.address, endpoint.service, 0);
        // SAFETY: target is an initialized SOCKADDR_BTH, as described by ADDRESS_SIZE and AF_BTH.
        match check(unsafe { ws::connect(self.raw, from_ref(&target).cast(), ADDRESS_SIZE) }) {
            Ok(_) => return Ok(()),
            Err(error) if error.raw_os_error() == Some(ws::WSAEWOULDBLOCK) => (),
            Err(error) => return Err(error),
        }
        self.wait(false, true, cancelled)?;
        let mut error = 0i32;
        let mut size = 4;
        // SAFETY: SO_ERROR writes an integer to the live stack outputs sized by `size`.
        check(unsafe {
            ws::getsockopt(
                self.raw,
                ws::SOL_SOCKET,
                ws::SO_ERROR,
                from_mut(&mut error).cast(),
                &raw mut size,
            )
        })?;
        if error == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(error))
        }
    }

    fn wait(&self, reading: bool, connecting: bool, cancelled: &AtomicBool) -> io::Result<()> {
        let mut watch = ws::FD_SET {
            fd_count: 1,
            ..Default::default()
        };
        watch.fd_array[0] = self.raw;
        let timeout = ws::TIMEVAL {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        loop {
            check_cancelled(cancelled)?;
            check_cancelled(&self.closed)?;
            let mut activity = watch;
            let mut failed = watch;
            let (reads, writes) = if reading {
                (&raw mut activity, null_mut())
            } else {
                (null_mut(), &raw mut activity)
            };
            let errors = if connecting {
                &raw mut failed
            } else {
                null_mut()
            };
            // SAFETY: each non-null set and the timeout are live for the duration of select.
            // The socket is closed only after the final owner (including this worker) returns.
            if check(unsafe { ws::select(0, reads, writes, errors, &raw const timeout) })? != 0 {
                return check_cancelled(cancelled);
            }
        }
    }

    fn retry<T>(
        &self,
        reading: bool,
        cancelled: &AtomicBool,
        mut operation: impl FnMut() -> io::Result<T>,
    ) -> io::Result<T> {
        loop {
            check_cancelled(cancelled)?;
            check_cancelled(&self.closed)?;
            match operation() {
                Err(error) if error.raw_os_error() == Some(ws::WSAEWOULDBLOCK) => {
                    self.wait(reading, false, cancelled)?;
                }
                result => return result,
            }
        }
    }
}

impl BlockingRfcommSocket for RfcommSocket {
    fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let size = buffer.len().try_into().map_err(io::Error::other)?;
        self.retry(true, &self.closed, || {
            // SAFETY: the live writable buffer can hold `size` bytes and the socket is owned.
            check(unsafe { ws::recv(self.raw, buffer.as_mut_ptr(), size, 0) })
                .and_then(|count| usize::try_from(count).map_err(io::Error::other))
        })
    }

    fn write_all(&self, mut buffer: &[u8]) -> io::Result<()> {
        while !buffer.is_empty() {
            let size = buffer.len().try_into().map_err(io::Error::other)?;
            let count = self.retry(false, &self.closed, || {
                // SAFETY: the live buffer has `size` readable bytes and the socket is owned.
                check(unsafe { ws::send(self.raw, buffer.as_ptr(), size, 0) })
                    .and_then(|count| usize::try_from(count).map_err(io::Error::other))
            })?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            buffer = &buffer[count..];
        }
        Ok(())
    }

    fn close(&self) {
        self.closed.store(true, Relaxed);
    }
}

impl Drop for RfcommSocket {
    fn drop(&mut self) {
        // SAFETY: this object owns the Winsock handle and no workers can still reference it.
        unsafe { ws::closesocket(self.raw) };
    }
}

// Reserve each UUID before touching SDP. A new listener can wait for a
// retiring registration, but must never replace a live one.
type Registrations =
    std::collections::BTreeMap<RfcommService, Option<tokio::sync::watch::Receiver<()>>>;
static REGISTRATIONS: std::sync::Mutex<Registrations> = std::sync::Mutex::new(Registrations::new());

struct ServiceReservation(RfcommService);
impl ServiceReservation {
    async fn acquire(service: RfcommService) -> io::Result<Self> {
        loop {
            let mut retired = {
                let mut registry = REGISTRATIONS
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match registry.get(&service) {
                    Some(Some(wait)) => wait.clone(),
                    Some(None) => return Err(io::ErrorKind::AlreadyExists.into()),
                    None => {
                        registry.insert(service, None);
                        return Ok(Self(service));
                    }
                }
            };
            let _ = retired.changed().await;
        }
    }

    fn retiring(&self) -> tokio::sync::watch::Sender<()> {
        let (done, wait) = tokio::sync::watch::channel(());
        REGISTRATIONS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.0, Some(wait));
        done
    }
}

impl Drop for ServiceReservation {
    fn drop(&mut self) {
        REGISTRATIONS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

#[cfg(test)]
#[tokio::test]
async fn mismatched_service_fails_before_opening_the_radio() {
    use BluetoothPairingMode::{Application, System};
    let default = WindowsRfcomm::default();
    assert_eq!(default.pairing_mode(), System);
    let address = BluetoothAddress::new([1; 6]).unwrap();
    for (local, other) in [(System, Application), (Application, System)] {
        let rfcomm = default.with_pairing_mode(local);
        let service = other.default_service();
        let endpoint = RfcommEndpoint { address, service };
        for error in [
            rfcomm.listen(service).await.err(),
            rfcomm.dial(endpoint).await.err(),
            rfcomm.inquire(service).await.err(),
        ] {
            assert_eq!(error.unwrap().kind(), io::ErrorKind::InvalidInput);
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn service_reopen_waits_for_sdp_deletion() {
    let id = [23; 16];
    let active = ServiceReservation::acquire(id).await.unwrap();
    assert_eq!(
        ServiceReservation::acquire(id).await.err().unwrap().kind(),
        io::ErrorKind::AlreadyExists
    );
    let done = active.retiring();
    let reopen = ServiceReservation::acquire(id);
    tokio::pin!(reopen);
    tokio::select! {
        biased;
        _ = &mut reopen => panic!("new registration overtook deletion"),
        () = std::future::ready(()) => {}
    }
    drop(active);
    drop(done);
    assert!(reopen.await.is_ok());
}

struct Listener {
    reservation: Option<ServiceReservation>,
    socket: Arc<RfcommSocket>,
    bound: SOCKADDR_BTH,
    address: BluetoothAddress,
    service: RfcommService,
    accepting: tokio::sync::Mutex<Option<tokio::task::JoinHandle<io::Result<RfcommSocket>>>>,
    cancel: Cancel,
}

impl Listener {
    fn register(
        service: RfcommService,
        address: Option<BluetoothAddress>,
        reservation: ServiceReservation,
        mode: BluetoothPairingMode,
    ) -> io::Result<Self> {
        let (_, address) = local_radio(address)?;
        let socket = RfcommSocket::new(mode)?;
        let mut bound = sockaddr(address, [0; 16], BT_PORT_ANY);
        let mut length = ADDRESS_SIZE;
        // SAFETY: `bound` is an initialized SOCKADDR_BTH, and then acts as the output for getsockname.
        unsafe {
            check(ws::bind(socket.raw, from_ref(&bound).cast(), ADDRESS_SIZE))?;
            check(ws::getsockname(
                socket.raw,
                from_mut(&mut bound).cast(),
                &raw mut length,
            ))?;
            check(ws::listen(socket.raw, 4))?;
        }
        if length != ADDRESS_SIZE
            || bound.addressFamily != AF_BTH
            || !(1..=30).contains(&{ bound.port })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Windows returned an invalid RFCOMM channel",
            ));
        }
        set_service(bound, service, ws::RNRSERVICE_REGISTER)?;
        Ok(Self {
            bound,
            service,
            address,
            socket: Arc::new(socket),
            reservation: Some(reservation),
            accepting: tokio::sync::Mutex::new(None),
            cancel: Cancel::default(),
        })
    }
}

impl RfcommListener for Listener {
    fn local_address(&self) -> Option<BluetoothAddress> {
        Some(self.address)
    }

    fn service(&self) -> RfcommService {
        self.service
    }

    fn accept(&self) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            // Keep the blocking accept and its result across cancelled async waiters.
            let mut accepting = self.accepting.lock().await;
            let task = accepting.get_or_insert_with(|| {
                let cancelled = self.cancel.0.clone();
                let listener = self.socket.clone();
                tokio::task::spawn_blocking(move || {
                    listener.retry(true, &cancelled, || {
                        // SAFETY: the listening handle stays live and the null address outputs
                        // indicate that no peer address is requested.
                        let raw = unsafe { ws::accept(listener.raw, null_mut(), null_mut()) };
                        RfcommSocket::owned(raw, listener.winsock.clone())
                    })
                })
            });
            let result = task.await;
            *accepting = None;
            let socket = result.map_err(io::Error::other)??;
            Ok(Box::new(BufferedRfcommStream::new(Arc::new(socket))) as BoxBluetoothStream)
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.cancel.0.store(true, Relaxed);
        self.socket.close();
        let (bound, service) = (self.bound, self.service);
        let winsock = self.socket.winsock.clone();
        let Some(reservation) = self.reservation.take() else {
            return;
        };
        let done = reservation.retiring();
        let unregister = move || {
            let _guard = winsock;
            let _ = set_service(bound, service, ws::RNRSERVICE_DELETE);
            drop(reservation);
            drop(done);
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(unregister);
        } else {
            unregister();
        }
    }
}

fn set_service(
    mut address: SOCKADDR_BTH,
    service: RfcommService,
    operation: ws::WSAESETSERVICEOP,
) -> io::Result<()> {
    let mut name: Vec<u16> = "Peer Connection\0".encode_utf16().collect();
    let mut service_id = GUID::from_u128(u128::from_be_bytes(service));
    let mut details = ws::CSADDR_INFO {
        LocalAddr: ws::SOCKET_ADDRESS {
            lpSockaddr: from_mut(&mut address).cast(),
            iSockaddrLength: ADDRESS_SIZE,
        },
        iSocketType: ws::SOCK_STREAM,
        iProtocol: RFCOMM_PROTOCOL,
        ..Default::default()
    };
    let query = ws::WSAQUERYSETW {
        dwSize: u32::try_from(size_of::<ws::WSAQUERYSETW>()).map_err(io::Error::other)?,
        lpszServiceInstanceName: name.as_mut_ptr(),
        lpServiceClassId: &raw mut service_id,
        dwNameSpace: NS_BTH,
        dwNumberOfCsAddrs: 1,
        lpcsaBuffer: &raw mut details,
        ..Default::default()
    };
    // SAFETY: all pointed-to data lives through the call, including the terminated UTF-16 name.
    check(unsafe { ws::WSASetServiceW(&raw const query, operation, 0) }).map(|_| ())
}
