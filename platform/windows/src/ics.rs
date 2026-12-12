use std::{ffi::c_void, io, ptr::NonNull};
use windows_sys::{
    Win32::{
        Foundation::{RPC_E_CHANGED_MODE, SysFreeString},
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, CLSIDFromString, COINIT_MULTITHREADED, CoCreateInstance,
                CoInitializeEx, CoUninitialize,
            },
            Variant::{VARIANT, VT_DISPATCH, VT_UNKNOWN, VariantClear},
        },
    },
    core::{BSTR, GUID, HRESULT},
};

type Raw = *mut c_void;
type QueryInterface = unsafe extern "system" fn(Raw, *const GUID, *mut Raw) -> HRESULT;
type GetInterface = unsafe extern "system" fn(Raw, *mut Raw) -> HRESULT;
type GetInterfaceForConnection = unsafe extern "system" fn(Raw, Raw, *mut Raw) -> HRESULT;

#[repr(C)]
struct Unknown {
    query: QueryInterface,
    add_ref: usize,
    release: unsafe extern "system" fn(Raw) -> u32,
}

#[repr(C)]
struct SharingManager {
    unknown: Unknown,
    dispatch: [usize; 4],
    sharing_installed: usize,
    public_connections: usize,
    private_connections: unsafe extern "system" fn(Raw, u32, *mut Raw) -> HRESULT,
    sharing_configuration: usize,
    all_connections: usize,
    connection_properties: GetInterfaceForConnection,
}

#[repr(C)]
struct Collection {
    unknown: Unknown,
    dispatch: [usize; 4],
    enumerator: GetInterface,
}

#[repr(C)]
struct EnumVariant {
    unknown: Unknown,
    next: unsafe extern "system" fn(Raw, u32, *mut VARIANT, *mut u32) -> HRESULT,
}

#[repr(C)]
struct ConnectionProperties {
    unknown: Unknown,
    dispatch: [usize; 4],
    guid: unsafe extern "system" fn(Raw, *mut BSTR) -> HRESULT,
    name: usize,
    device_name: usize,
    status: unsafe extern "system" fn(Raw, *mut u32) -> HRESULT,
}

struct Com(NonNull<c_void>);

impl Com {
    fn receive(f: impl FnOnce(*mut Raw) -> HRESULT) -> io::Result<Self> {
        let mut result = std::ptr::null_mut();
        hr(f(&raw mut result))?;
        NonNull::new(result)
            .map(Self)
            .ok_or_else(|| io::Error::other("Windows returned an empty ICS COM interface"))
    }

    fn as_ptr(&self) -> Raw {
        self.0.as_ptr()
    }

    unsafe fn vtable<T>(&self) -> &T {
        // SAFETY: callers select the SDK vtable for the interface in this COM object.
        unsafe { &**self.as_ptr().cast::<*const T>() }
    }

    fn query(raw: Raw, iid: &GUID) -> io::Result<Self> {
        // SAFETY: raw is borrowed from a live COM interface of a VARIANT or another Com.
        let table = unsafe { &**raw.cast::<*const Unknown>() };
        // SAFETY: a live IUnknown supports QueryInterface and the output is writable.
        Self::receive(|out| unsafe { (table.query)(raw, iid, out) })
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: every owned COM reference supports Release via IUnknown.
        unsafe { (self.vtable::<Unknown>().release)(self.as_ptr()) };
    }
}

struct Apartment(bool);

impl Apartment {
    fn enter() -> io::Result<Self> {
        // SAFETY: COM initialization requires a null reserved argument.
        let result = unsafe {
            CoInitializeEx(
                std::ptr::null(),
                u32::try_from(COINIT_MULTITHREADED).unwrap(),
            )
        };
        if result == RPC_E_CHANGED_MODE {
            return Ok(Self(false));
        }
        hr(result)?;
        Ok(Self(true))
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: balances this thread's successful CoInitializeEx call.
            unsafe { CoUninitialize() };
        }
    }
}

struct Variant(VARIANT);

impl Variant {
    fn interface(&self) -> Option<Raw> {
        // SAFETY: vt identifies the initialized union field of the live VARIANT.
        let ptr = unsafe {
            let value = self.0.Anonymous.Anonymous;
            match value.vt {
                VT_UNKNOWN => value.Anonymous.punkVal,
                VT_DISPATCH => value.Anonymous.pdispVal,
                _ => return None,
            }
        };
        (!ptr.is_null()).then_some(ptr)
    }
}

impl Drop for Variant {
    fn drop(&mut self) {
        // SAFETY: this owned VARIANT was zero initialized and passed to IEnumVARIANT::Next.
        unsafe { VariantClear(&raw mut self.0) };
    }
}

struct BStr(BSTR);

impl Drop for BStr {
    fn drop(&mut self) {
        // SAFETY: this BSTR is null or owned by this guard.
        unsafe { SysFreeString(self.0) };
    }
}

const SHARING_CLASS: GUID = GUID::from_u128(0x5c63c1ad_3956_4ff8_8486_40034758315b);
const SHARING_MANAGER: GUID = GUID::from_u128(0xc08956b7_1cd3_11d1_b1c5_00805fc1270e);
const NET_CONNECTION: GUID = GUID::from_u128(0xc08956a1_1cd3_11d1_b1c5_00805fc1270e);
const ENUM_VARIANT: GUID = GUID::from_u128(0x00020404_0000_0000_c000_000000000046);
const ICS_ENABLED_CONNECTIONS: u32 = 1;
const CONNECTED: u32 = 2;

pub(crate) fn private_adapters() -> io::Result<Vec<[u8; 16]>> {
    let _apartment = Apartment::enter()?;
    // SAFETY: SDK CLSID and IID identify INetSharingManager, and out is writable.
    let manager = Com::receive(|out| unsafe {
        CoCreateInstance(
            &SHARING_CLASS,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &SHARING_MANAGER,
            out,
        )
    })?;
    // SAFETY: manager is INetSharingManager and private_connections returns a collection.
    let manager_table = unsafe { manager.vtable::<SharingManager>() };
    // SAFETY: the collection's out slot remains writable during the call.
    let private = Com::receive(|out| unsafe {
        (manager_table.private_connections)(manager.as_ptr(), ICS_ENABLED_CONNECTIONS, out)
    })?;
    // SAFETY: this is the collection returned by get_EnumPrivateConnections.
    let enum_unknown = Com::receive(|out| unsafe {
        (private.vtable::<Collection>().enumerator)(private.as_ptr(), out)
    })?;
    let items = Com::query(enum_unknown.as_ptr(), &ENUM_VARIANT)?;
    let mut guids = Vec::new();
    loop {
        let mut entry = Variant(VARIANT::default());
        // SAFETY: the enumerator is IEnumVARIANT and writes one VARIANT.
        let result = unsafe {
            (items.vtable::<EnumVariant>().next)(
                items.as_ptr(),
                1,
                &raw mut entry.0,
                std::ptr::null_mut(),
            )
        };
        hr(result)?;
        if result != 0 {
            break;
        }
        let Some(raw) = entry.interface() else {
            continue;
        };
        let connection = Com::query(raw, &NET_CONNECTION)?;
        // SAFETY: connection is INetConnection and out receives INetConnectionProps.
        let props = Com::receive(|out| unsafe {
            (manager_table.connection_properties)(manager.as_ptr(), connection.as_ptr(), out)
        })?;
        // SAFETY: props is the INetConnectionProps returned by the sharing manager.
        let table = unsafe { props.vtable::<ConnectionProperties>() };
        let mut state = 0;
        // SAFETY: state is a valid NETCON_STATUS out parameter.
        hr(unsafe { (table.status)(props.as_ptr(), &raw mut state) })?;
        if state != CONNECTED {
            continue;
        }
        let mut bstr = BStr(std::ptr::null());
        // SAFETY: the COM getter writes an owned BSTR to the writable slot.
        hr(unsafe { (table.guid)(props.as_ptr(), &raw mut bstr.0) })?;
        if bstr.0.is_null() {
            continue;
        }
        let mut guid = GUID::default();
        // SAFETY: bstr is NUL-terminated and guid is writable.
        hr(unsafe { CLSIDFromString(bstr.0, &raw mut guid) })?;
        guids.push(crate::net_ffi::canonical(guid));
    }
    Ok(guids)
}

fn hr(status: HRESULT) -> io::Result<()> {
    if status >= 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}
