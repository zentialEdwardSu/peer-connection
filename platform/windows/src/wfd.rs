//! In-process Windows ABI. Keep this layout in sync with `native/windows/pt_wfd.h`.
//! The DLL borrows caller-owned storage only for the duration of each call.
use crate::{Error, driver::Operation, legacy_sta::StaStatus};
use peer_platform::WifiRole;

#[cfg(windows)]
pub(crate) const ABI: u32 = 0x0003_0000;

pub(crate) trait WfdApi: Send + Sync {
    fn open<'a>(
        &'a self,
        guid: &[u8; 16],
        sta: &'a StaStatus,
    ) -> Result<Box<dyn Adapter + 'a>, Error>;
}

// The COM apartment and Windows adapter mutex belong to the opening thread.
// A live adapter is never Send, and callbacks cannot outlive the method call.
pub(crate) trait Adapter {
    fn capabilities(&mut self) -> Result<u32, Error>;
    fn recover(&mut self) -> Result<(), Error>;
    fn sta_check(&mut self, allow_disruption: bool) -> Result<(), Error>;
    fn recover_sta(&mut self) -> Result<(), Error>;
    fn scan(&mut self, input: &Fields, op: &mut Operation<'_>) -> Result<(), Error>;
    fn start(
        &mut self,
        role: WifiRole,
        input: &Fields,
        op: &mut Operation<'_>,
    ) -> Result<Fields, Error>;
    fn refresh(&mut self) -> Result<(), Error>;
    fn release(&mut self) -> Result<(), Error>;
    fn abort_sta(&mut self) -> Result<(), Error>;
}

#[repr(C)]
pub(crate) struct Buffer<const N: usize> {
    len: u32,
    data: [u8; N],
}

impl<const N: usize> Default for Buffer<N> {
    fn default() -> Self {
        Self {
            len: 0,
            data: [0; N],
        }
    }
}

impl<const N: usize> Buffer<N> {
    pub(crate) fn new(bytes: &[u8]) -> Result<Self, Error> {
        let mut value = Self::default();
        value
            .data
            .get_mut(..bytes.len())
            .ok_or_else(invalid)?
            .copy_from_slice(bytes);
        value.len = u32::try_from(bytes.len()).map_err(|_| invalid())?;
        Ok(value)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(crate) fn bytes(&self) -> Result<&[u8], Error> {
        self.data.get(..self.len as usize).ok_or_else(invalid)
    }

    pub(crate) fn text(&self) -> Result<&str, Error> {
        let bytes = self.bytes()?;
        if bytes.contains(&0) {
            return Err(invalid());
        }
        str::from_utf8(bytes).map_err(|_| invalid())
    }
}

#[repr(C)]
#[derive(Default)]
pub(crate) struct Fields {
    pub(crate) luid: u64,
    pub(crate) if_index: u32,
    pub(crate) frequency_mhz: u32,
    pub(crate) remaining_ms: u32,
    pub(crate) modes: u32,
    pub(crate) error_domain: u32,
    pub(crate) error_value: u32,
    pub(crate) pair_kind: u32,
    pub(crate) consent: u32,
    pub(crate) system_pairing: u32,
    pub(crate) sta_allow_disruption: u32,
    pub(crate) sta_recovery_outcome: u32,
    pub(crate) sta_uplink_changed: u32,
    pub(crate) sta_association: u32,
    pub(crate) guid: [u8; 16],
    pub(crate) ssid: Buffer<32>,
    pub(crate) pass: Buffer<63>,
    pub(crate) aep: Buffer<1024>,
    pub(crate) name: Buffer<1024>,
    pub(crate) pin: Buffer<8>,
    pub(crate) local: Buffer<16>,
    pub(crate) remote: Buffer<16>,
}

impl Fields {
    pub(crate) fn uplink_changed(&self) -> Option<bool> {
        match self.sta_uplink_changed {
            1 => Some(false),
            2 => Some(true),
            _ => None,
        }
    }
}

impl<const N: usize> Drop for Buffer<N> {
    fn drop(&mut self) {
        if self.len != 0 {
            crate::wipe(&mut self.data);
        }
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Fields>() == 2288);
    assert!(offset_of!(Fields, guid) == 60);
    assert!(offset_of!(Fields, ssid) == 76);
    assert!(offset_of!(Fields, aep) == 180);
    assert!(offset_of!(Fields, pin) == 2236);
    assert!(offset_of!(Fields, remote) == 2268);
};

pub(crate) fn valid_group_frequency(mhz: u32) -> bool {
    (2412..=2472).contains(&mhz) && (mhz - 2407) % 5 == 0
        || mhz == 2484
        || (5160..=5885).contains(&mhz) && mhz % 5 == 0
}

fn invalid() -> Error {
    Error::status("validate Wi-Fi Direct arguments", 14)
}
