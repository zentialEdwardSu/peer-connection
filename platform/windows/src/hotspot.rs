use std::{
    io,
    sync::{Arc, Mutex},
    thread,
};
use windows::{
    Networking::{
        Connectivity::NetworkInformation,
        NetworkOperators::{
            NetworkOperatorTetheringManager, NetworkOperatorTetheringOperationResult,
            TetheringOperationStatus, TetheringOperationalState,
        },
    },
    Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    core::AgileReference,
};

static OWNER: Mutex<Option<Owner>> = Mutex::new(None);

struct Owner {
    token: Arc<()>,
    manager: AgileReference<NetworkOperatorTetheringManager>,
}

/// Starts or reuses the Windows Mobile Hotspot and owns any session it starts.
#[derive(Default)]
pub struct MobileHotspot {
    token: Option<Arc<()>>,
}

impl MobileHotspot {
    /// Creates a controller. Windows sharing is accessed when the controller starts.
    #[must_use]
    pub const fn new() -> Self {
        Self { token: None }
    }

    fn owns(&self, owner: &Owner) -> bool {
        self.token
            .as_ref()
            .is_some_and(|token| Arc::ptr_eq(token, &owner.token))
    }

    /// Starts or reuses sharing on the current uplink.
    ///
    /// # Errors
    /// Returns an error if Windows cannot enable sharing or reports multiple private interfaces.
    pub fn start(&mut self) -> io::Result<()> {
        on_mta(|| {
            let mut owner = OWNER
                .lock()
                .map_err(|_| io::Error::other("Windows Mobile Hotspot ownership unavailable"))?;
            let current = owner.as_ref().filter(|owner| self.owns(owner));
            let tethering = if let Some(current) = current {
                current.manager.resolve()?
            } else {
                let profile = NetworkInformation::GetInternetConnectionProfile()?;
                NetworkOperatorTetheringManager::CreateFromConnectionProfile(&profile)?
            };
            let mut state = tethering.TetheringOperationalState()?;
            match state {
                TetheringOperationalState::On => {}
                TetheringOperationalState::Off => {
                    if current.is_some() {
                        *owner = None;
                        self.token = None;
                    }
                    if owner.is_some() {
                        return Err(io::Error::other(
                            "Another controller owns Windows Mobile Hotspot",
                        ));
                    }
                    let manager = AgileReference::new(&tethering)?;
                    check_result(&tethering.StartTetheringAsync()?.join()?)?;
                    let token = Arc::new(());
                    self.token = Some(token.clone());
                    *owner = Some(Owner { token, manager });
                    state = tethering.TetheringOperationalState()?;
                }
                _ => return Err(io::Error::other("Windows Mobile Hotspot is changing state")),
            }
            if state == TetheringOperationalState::On {
                let interfaces = crate::ics::private_adapters()?;
                if let Some(first) = interfaces.first()
                    && interfaces.iter().any(|guid| guid != first)
                {
                    return Err(io::Error::other(
                        "Windows reports multiple connected private sharing interfaces",
                    ));
                }
            }
            Ok(())
        })
    }

    /// Whether this controller started sharing and still owns its cleanup.
    #[must_use]
    pub const fn owned(&self) -> bool {
        self.token.is_some()
    }

    /// Stops sharing owned by this controller.
    ///
    /// # Errors
    /// Returns an error if Windows cannot stop sharing.
    pub fn stop(&mut self) -> io::Result<()> {
        if !self.owned() {
            return Ok(());
        }
        on_mta(|| {
            let mut owner = OWNER
                .lock()
                .map_err(|_| io::Error::other("Windows Mobile Hotspot ownership unavailable"))?;
            if let Some(current) = owner.as_ref().filter(|owner| self.owns(owner)) {
                let tethering = current.manager.resolve()?;
                if tethering.TetheringOperationalState()? != TetheringOperationalState::Off {
                    check_result(&tethering.StopTetheringAsync()?.join()?)?;
                }
                *owner = None;
            }
            self.token = None;
            Ok(())
        })
    }
}

impl Drop for MobileHotspot {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn check_result(result: &NetworkOperatorTetheringOperationResult) -> io::Result<()> {
    let status = result.Status()?;
    if status != TetheringOperationStatus::Success {
        return Err(io::Error::other(format!(
            "Windows tethering error {} {}",
            status.0,
            result.AdditionalErrorMessage()?
        )));
    }
    Ok(())
}

struct Apartment;

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: this guard balances a successful RoInitialize on the same thread.
        unsafe { RoUninitialize() };
    }
}

fn on_mta(call: impl FnOnce() -> io::Result<()> + Send) -> io::Result<()> {
    thread::scope(|scope| {
        thread::Builder::new()
            .name("peer-windows-hotspot".into())
            .spawn_scoped(scope, || {
                // SAFETY: the fresh worker initializes its own apartment and joins before return.
                unsafe { RoInitialize(RO_INIT_MULTITHREADED) }?;
                let _apartment = Apartment;
                call()
            })?
            .join()
            .map_err(|_| io::Error::other("Windows Mobile Hotspot worker failed"))?
    })
}
