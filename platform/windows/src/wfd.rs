//! In-process Windows ABI. Keep this layout in sync with `native/windows/pt_wfd.h`.
//! The DLL borrows caller-owned storage only for the duration of each call.
use crate::Error;

#[cfg(windows)]
pub(crate) const ABI: u32 = 0x0002_0000;
pub(crate) const MAX_ID: u64 = i64::MAX as u64;

// Unlike a Rust enum, this can safely receive an unknown integer from the DLL.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Kind(u32);

impl Kind {
    pub(crate) const QUERY: Self = Self(1);
    pub(crate) const JOIN_STA: Self = Self(2);
    pub(crate) const START_AP: Self = Self(3);
    pub(crate) const FIND_GC: Self = Self(4);
    pub(crate) const JOIN_GC: Self = Self(5);
    pub(crate) const ANSWER: Self = Self(6);
    pub(crate) const CANCEL: Self = Self(7);
    pub(crate) const RELEASE: Self = Self(8);
    pub(crate) const RECOVER: Self = Self(9);
    pub(crate) const STA_CHECK: Self = Self(10);
    pub(crate) const RECOVER_STA: Self = Self(11);
    pub(crate) const CAPS: Self = Self(0x8001);
    pub(crate) const UP: Self = Self(0x8002);
    pub(crate) const FOUND: Self = Self(0x8003);
    pub(crate) const SCAN_END: Self = Self(0x8004);
    pub(crate) const CEREMONY: Self = Self(0x8005);
    pub(crate) const DONE: Self = Self(0x8006);
    pub(crate) const FAILED: Self = Self(0x8007);
    pub(crate) const LOST: Self = Self(0x8008);

    pub(crate) fn cancellable(self) -> bool {
        matches!(
            self,
            Self::JOIN_STA | Self::START_AP | Self::FIND_GC | Self::JOIN_GC
        )
    }

    pub(crate) fn accepts(self, event: Self) -> bool {
        matches!(
            (self, event),
            (_, Self::FAILED)
                | (Self::QUERY, Self::CAPS)
                | (Self::JOIN_STA | Self::START_AP | Self::JOIN_GC, Self::UP)
                | (Self::FIND_GC, Self::FOUND | Self::SCAN_END)
                | (Self::JOIN_GC, Self::CEREMONY)
                | (
                    Self::ANSWER
                        | Self::CANCEL
                        | Self::RELEASE
                        | Self::RECOVER
                        | Self::STA_CHECK
                        | Self::RECOVER_STA,
                    Self::DONE
                )
        )
    }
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
    pub(crate) target: u64,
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

#[repr(C)]
#[derive(Default)]
pub(crate) struct Frame {
    pub(crate) kind: Kind,
    pub(crate) status: u32,
    pub(crate) id: u64,
    pub(crate) generation: u64,
    pub(crate) lease: u64,
    pub(crate) fields: Fields,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Frame>() == 2328);
    assert!(offset_of!(Frame, fields) == 32);
    assert!(offset_of!(Fields, guid) == 68);
    assert!(offset_of!(Fields, ssid) == 84);
    assert!(offset_of!(Fields, aep) == 188);
    assert!(offset_of!(Fields, pin) == 2244);
    assert!(offset_of!(Fields, remote) == 2276);
};

impl Frame {
    pub(crate) fn request(
        kind: Kind,
        id: u64,
        generation: u64,
        lease: u64,
        fields: Fields,
    ) -> Self {
        Self {
            kind,
            status: 0,
            id,
            generation,
            lease,
            fields,
        }
    }

    pub(crate) fn check_event(&self) -> Result<(), Error> {
        let f = &self.fields;
        if !(1..=MAX_ID).contains(&self.id)
            || !(1..=MAX_ID).contains(&self.generation)
            || self.lease > MAX_ID
            || f.sta_uplink_changed > 2
            || f.sta_association > 2
            || f.sta_recovery_outcome > 5
            || f.error_domain > 7
            || (self.status != 0) != matches!(self.kind, Kind::FAILED | Kind::LOST)
        {
            return Err(invalid());
        }
        match self.kind {
            Kind::UP | Kind::LOST if self.lease == 0 => Err(invalid()),
            Kind::UP if f.frequency_mhz != 0 && !valid_group_frequency(f.frequency_mhz) => {
                Err(invalid())
            }
            Kind::CAPS if f.modes > 15 => Err(invalid()),
            Kind::FOUND | Kind::CEREMONY if f.aep.is_empty() => Err(invalid()),
            Kind::CEREMONY if f.pair_kind == 2 => {
                let pin = f.pin.bytes()?;
                if pin.len() >= 4 && pin.iter().all(u8::is_ascii_digit) {
                    Ok(())
                } else {
                    Err(invalid())
                }
            }
            Kind::CEREMONY if !f.pin.is_empty() => Err(invalid()),
            Kind::UP
            | Kind::LOST
            | Kind::CAPS
            | Kind::FOUND
            | Kind::CEREMONY
            | Kind::SCAN_END
            | Kind::FAILED
            | Kind::DONE => Ok(()),
            _ => Err(invalid()),
        }
    }
}

pub(crate) fn valid_group_frequency(mhz: u32) -> bool {
    (2412..=2472).contains(&mhz) && (mhz - 2407) % 5 == 0
        || mhz == 2484
        || (5160..=5885).contains(&mhz) && mhz % 5 == 0
}

fn invalid() -> Error {
    Error::status("validate Wi-Fi Direct arguments", 14)
}
