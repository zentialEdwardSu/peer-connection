//! Explicit Classic inquiry, followed by a fresh SDP search for our service.
//! No system discoverability, bonding, or RFCOMM connection is requested here.

use std::{
    cmp::Reverse,
    collections::{HashSet, VecDeque},
    io,
    mem::size_of,
    ptr::{from_ref, null, null_mut},
    time::Duration,
};

use peer_platform::bluetooth::{ClassicDevice, ClassicInquiry};
use tokio::{sync::Semaphore, task::JoinSet};
use windows_sys::Win32::{
    Devices::Bluetooth::{
        BLUETOOTH_DEVICE_SEARCH_PARAMS, BluetoothFindDeviceClose, BluetoothFindFirstDevice,
        BluetoothFindNextDevice, HBLUETOOTH_DEVICE_FIND,
    },
    Foundation::ERROR_NO_MORE_ITEMS,
};

use super::{
    ADDRESS_SIZE, BLUETOOTH_DEVICE_INFO, BluetoothAddress, GUID, HANDLE, NS_BTH, RfcommEndpoint,
    RfcommFuture, RfcommService, Winsock, check, local_radio, sockaddr, validate_service, ws,
};

// Windows does not offer cancellation of BluetoothFindFirstDevice or the
// initial SDP call. Bound outstanding system calls even across rapid restarts.
// Dropping the inquiry cancels all queued work and discards late results.
const PARALLEL: usize = 3;
static RADIO: Semaphore = Semaphore::const_new(1);
static CACHE: Semaphore = Semaphore::const_new(1);
static SDP: Semaphore = Semaphore::const_new(PARALLEL);

enum ResultSet {
    Service(Option<ClassicDevice>),
    Devices(VecDeque<ClassicDevice>),
}

struct Inquiry {
    devices: VecDeque<ClassicDevice>,
    searches: JoinSet<io::Result<ResultSet>>,
    scanning: bool,
}

pub(super) async fn start(
    preferred: Option<BluetoothAddress>,
    service: RfcommService,
) -> io::Result<Box<dyn ClassicInquiry>> {
    validate_service(service)?;
    let guard = CACHE.acquire().await.map_err(io::Error::other)?;
    let devices = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        enumerate(preferred, service, false)
    })
    .await
    .map_err(io::Error::other)??;
    let cached: HashSet<_> = devices.iter().map(|d| d.endpoint.address).collect();
    let mut searches = JoinSet::new();
    // The OS may block in active inquiry for several seconds. Let a known
    // device answer SDP first, without holding up discovery of new devices.
    searches.spawn(async move {
        if !cached.is_empty() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let guard = RADIO.acquire().await.map_err(io::Error::other)?;
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let mut fresh = enumerate(preferred, service, true)?;
            fresh.retain(|d| !cached.contains(&d.endpoint.address));
            Ok(ResultSet::Devices(fresh))
        })
        .await
        .map_err(io::Error::other)?
    });
    Ok(Box::new(Inquiry {
        devices,
        searches,
        scanning: true,
    }))
}

impl ClassicInquiry for Inquiry {
    fn next(&mut self) -> RfcommFuture<'_, Option<ClassicDevice>> {
        Box::pin(async move {
            loop {
                while self.searches.len() < PARALLEL + usize::from(self.scanning) {
                    let Some(device) = self.devices.pop_front() else {
                        break;
                    };
                    self.searches.spawn(async move {
                        let guard = SDP.acquire().await.map_err(io::Error::other)?;
                        tokio::task::spawn_blocking(move || {
                            let _guard = guard;
                            has_service(device.endpoint)
                                .map(|found| ResultSet::Service(found.then_some(device)))
                        })
                        .await
                        .map_err(io::Error::other)?
                    });
                }
                let Some(found) = self.searches.join_next().await else {
                    return Ok(None);
                };
                match found.map_err(io::Error::other)?? {
                    ResultSet::Service(Some(device)) => return Ok(Some(device)),
                    ResultSet::Service(None) => (),
                    ResultSet::Devices(fresh) => {
                        self.scanning = false;
                        self.devices.extend(fresh);
                    }
                }
            }
        })
    }
}

struct Search(HBLUETOOTH_DEVICE_FIND);

impl Drop for Search {
    fn drop(&mut self) {
        // SAFETY: owns the successful first-device search handle.
        unsafe { BluetoothFindDeviceClose(self.0) };
    }
}

fn device(info: &BLUETOOTH_DEVICE_INFO, service: RfcommService) -> Option<ClassicDevice> {
    // SAFETY: Windows populates the address union as a 48-bit BTH_ADDR.
    let bytes = unsafe { info.Address.Anonymous.ullLong }.to_be_bytes();
    let address = BluetoothAddress::new(bytes[2..].try_into().ok()?).ok()?;
    let end = info
        .szName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(info.szName.len());
    let name = String::from_utf16(&info.szName[..end])
        .ok()
        .filter(|s| !s.is_empty());
    Some(ClassicDevice {
        endpoint: RfcommEndpoint { address, service },
        name,
    })
}

fn enumerate(
    preferred: Option<BluetoothAddress>,
    service: RfcommService,
    active: bool,
) -> io::Result<VecDeque<ClassicDevice>> {
    let (radio, local) = local_radio(preferred)?;
    let params = BLUETOOTH_DEVICE_SEARCH_PARAMS {
        dwSize: u32::try_from(size_of::<BLUETOOTH_DEVICE_SEARCH_PARAMS>())
            .map_err(io::Error::other)?,
        fReturnAuthenticated: 1,
        fReturnRemembered: i32::from(active),
        fReturnUnknown: i32::from(active),
        fReturnConnected: 1,
        fIssueInquiry: i32::from(active),
        // A short inquiry (2 x 1.28s) repeated by the picker while enabled.
        cTimeoutMultiplier: if active { 2 } else { 0 },
        hRadio: radio.0,
    };
    let mut info = BLUETOOTH_DEVICE_INFO {
        dwSize: u32::try_from(size_of::<BLUETOOTH_DEVICE_INFO>()).map_err(io::Error::other)?,
        ..Default::default()
    };
    // SAFETY: the radio, params, and sized device output stay live for the search.
    let handle = unsafe { BluetoothFindFirstDevice(&raw const params, &raw mut info) };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        return if exhausted(&error) {
            Ok(VecDeque::new())
        } else {
            Err(error)
        };
    }
    let search = Search(handle);
    let mut seen = Vec::new();
    loop {
        if let Some(found) = device(&info, service)
            && found.endpoint.address != local
        {
            // Recent devices go first. Offline entries in the OS bond cache
            // can otherwise delay the first usable result for many seconds.
            let recency = [info.stLastSeen, info.stLastUsed]
                .map(|t| (t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond));
            seen.push((
                Reverse((info.fConnected != 0, recency[0].max(recency[1]))),
                found,
            ));
        }
        // SAFETY: the guard owns the live search handle and info is writable.
        if unsafe { BluetoothFindNextDevice(search.0, &raw mut info) } == 0 {
            let error = io::Error::last_os_error();
            if !exhausted(&error) {
                return Err(error);
            }
            break;
        }
    }
    seen.sort_by_key(|row| row.0);
    Ok(seen.into_iter().map(|(_, found)| found).collect())
}

fn exhausted(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS.cast_signed())
}

struct Lookup(HANDLE);

impl Drop for Lookup {
    fn drop(&mut self) {
        // SAFETY: balances a successful WSALookupServiceBeginW on this thread.
        unsafe { ws::WSALookupServiceEnd(self.0) };
    }
}

// With only LUP_RETURN_ADDR requested a single channel needs just CSADDR_INFO
// and two SOCKADDR_BTHs. Do not parse any untrusted record payload or names.
#[repr(C)]
struct Response {
    query: ws::WSAQUERYSETW,
    storage: [u8; 4096],
}

fn has_service(endpoint: RfcommEndpoint) -> io::Result<bool> {
    let _winsock = Winsock::start()?;
    let remote = sockaddr(endpoint.address, [0; 16], 0);
    let mut context = [0u16; 128];
    let mut chars = u32::try_from(context.len()).map_err(io::Error::other)?;
    // SAFETY: the address has the Windows Bluetooth layout. The UTF-16 output
    // has room for the number of code units supplied in chars.
    check(unsafe {
        ws::WSAAddressToStringW(
            from_ref(&remote).cast(),
            ADDRESS_SIZE.cast_unsigned(),
            null(),
            context.as_mut_ptr(),
            &raw mut chars,
        )
    })?;
    let mut guid = GUID::from_u128(u128::from_be_bytes(endpoint.service));
    let size = u32::try_from(size_of::<ws::WSAQUERYSETW>()).map_err(io::Error::other)?;
    let query = ws::WSAQUERYSETW {
        dwSize: size,
        dwNameSpace: NS_BTH,
        lpszContext: context.as_mut_ptr(),
        lpServiceClassId: &raw mut guid,
        ..Default::default()
    };
    let mut handle = null_mut();
    // SAFETY: the query, address string, GUID and handle output all stay live.
    let begin = unsafe {
        ws::WSALookupServiceBeginW(
            &raw const query,
            ws::LUP_FLUSHCACHE | ws::LUP_RETURN_ADDR,
            &raw mut handle,
        )
    };
    if let Err(error) = check(begin) {
        return absent_or_error(error);
    }
    let lookup = Lookup(handle);
    let mut result = Response {
        query: ws::WSAQUERYSETW {
            dwSize: size,
            ..Default::default()
        },
        storage: [0; 4096],
    };
    let mut length = u32::try_from(size_of::<Response>()).map_err(io::Error::other)?;
    // SAFETY: Response starts with the aligned result structure and provides
    // exactly length writable bytes. The lookup remains live through this call.
    let next = unsafe {
        ws::WSALookupServiceNextW(
            lookup.0,
            ws::LUP_RETURN_ADDR,
            &raw mut length,
            (&raw mut result).cast(),
        )
    };
    match check(next) {
        Ok(_) => Ok(result.query.dwNumberOfCsAddrs != 0 && !result.query.lpcsaBuffer.is_null()),
        Err(error) => absent_or_error(error),
    }
}

fn absent_or_error(error: io::Error) -> io::Result<bool> {
    match error.raw_os_error() {
        // A vanished device or one without this service isn't a failed radio.
        Some(
            ws::WSA_E_NO_MORE
            | ws::WSAENOMORE
            | ws::WSASERVICE_NOT_FOUND
            | ws::WSANO_DATA
            | ws::WSAHOST_NOT_FOUND
            | ws::WSAETIMEDOUT
            | ws::WSAECONNRESET
            | ws::WSAECONNREFUSED
            | ws::WSAEHOSTUNREACH
            | ws::WSAENETUNREACH
            | ws::WSAENOTCONN
            | ws::WSAECONNABORTED,
        ) => Ok(false),
        _ => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peer_platform::bluetooth::DEFAULT_SERVICE;
    use windows_sys::Win32::Devices::Bluetooth::{BLUETOOTH_ADDRESS, BLUETOOTH_ADDRESS_0};

    #[test]
    fn classic_inquiry_decodes_display_order_and_bounded_names() {
        let mut info = BLUETOOTH_DEVICE_INFO::default();
        assert!(device(&info, DEFAULT_SERVICE).is_none());
        info.Address = BLUETOOTH_ADDRESS {
            Anonymous: BLUETOOTH_ADDRESS_0 {
                ullLong: 0xabcd_1234_5678,
            },
        };
        for (slot, c) in info.szName.iter_mut().zip("平板\0ignore".encode_utf16()) {
            *slot = c;
        }
        let result = device(&info, DEFAULT_SERVICE).unwrap();
        assert_eq!(result.endpoint.address.to_string(), "AB:CD:12:34:56:78");
        assert_eq!(result.name.as_deref(), Some("平板"));
        info.szName[0] = 0xd800;
        assert_eq!(device(&info, DEFAULT_SERVICE).unwrap().name, None);
    }

    #[test]
    fn a_missing_service_is_distinct_from_a_local_access_failure() {
        assert!(!absent_or_error(io::Error::from_raw_os_error(ws::WSASERVICE_NOT_FOUND)).unwrap());
        assert!(absent_or_error(io::Error::from_raw_os_error(ws::WSAEACCES)).is_err());
    }
}
