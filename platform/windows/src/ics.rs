use std::{io, ptr::null_mut, slice};
use windows::{
    Win32::{
        Foundation::{RPC_E_CHANGED_MODE, S_FALSE},
        NetworkManagement::WindowsFirewall::{
            ICSSC_ENABLED, INetConnection, INetSharingManager, NCS_CONNECTED, NetSharingManager,
        },
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, CLSIDFromString, COINIT_MULTITHREADED, CoCreateInstance,
                CoInitializeEx, CoUninitialize,
            },
            Ole::IEnumVARIANT,
            Variant::{VARIANT, VT_DISPATCH, VT_UNKNOWN, VariantClear},
        },
    },
    core::{Interface, PCWSTR},
};

struct Apartment(bool);

impl Apartment {
    fn enter() -> io::Result<Self> {
        // SAFETY: a null reserved argument initializes COM for the calling thread.
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if result == RPC_E_CHANGED_MODE {
            return Ok(Self(false));
        }
        result.ok()?;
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

#[derive(Default)]
struct Variant(VARIANT);

impl Variant {
    fn connection(&self) -> windows::core::Result<Option<INetConnection>> {
        // SAFETY: the initialized VARIANT type identifies its owned COM interface.
        unsafe {
            let value = &*self.0.Anonymous.Anonymous;
            match value.vt {
                VT_UNKNOWN => value
                    .Anonymous
                    .punkVal
                    .as_ref()
                    .map(Interface::cast)
                    .transpose(),
                VT_DISPATCH => value
                    .Anonymous
                    .pdispVal
                    .as_ref()
                    .map(Interface::cast)
                    .transpose(),
                _ => Ok(None),
            }
        }
    }
}

impl Drop for Variant {
    fn drop(&mut self) {
        // SAFETY: the guard owns this initialized VARIANT and clears it exactly once.
        let _ = unsafe { VariantClear(&raw mut self.0) };
    }
}

pub(crate) fn private_adapters() -> io::Result<Vec<[u8; 16]>> {
    let _apartment = Apartment::enter()?;
    // SAFETY: the current thread has COM initialized. All interfaces below are owned
    // and used in that apartment. Next receives one writable default-initialized variant.
    unsafe {
        let manager: INetSharingManager =
            CoCreateInstance(&NetSharingManager, None, CLSCTX_INPROC_SERVER)?;
        let private = manager.get_EnumPrivateConnections(ICSSC_ENABLED)?;
        let items: IEnumVARIANT = private._NewEnum()?.cast()?;
        let mut guids = Vec::new();
        loop {
            let mut entry = Variant::default();
            let result = items.Next(slice::from_mut(&mut entry.0), null_mut());
            if result == S_FALSE {
                break;
            }
            result.ok()?;
            let Some(connection) = entry.connection()? else {
                continue;
            };
            let props = manager.get_NetConnectionProps(&connection)?;
            if props.Status()? == NCS_CONNECTED {
                let id = props.Guid()?;
                if !id.is_empty() {
                    guids.push(
                        CLSIDFromString(PCWSTR(id.as_ptr()))?
                            .to_u128()
                            .to_be_bytes(),
                    );
                }
            }
        }
        Ok(guids)
    }
}
