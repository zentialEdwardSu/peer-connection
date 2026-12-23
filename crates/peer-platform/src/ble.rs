use std::{io, time::Duration};

use crate::BleRole;

/// Caller-assigned scope for one scan or advertising operation.
/// Use a strictly increasing value for each start on a driver instance, including after stop.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BleGeneration(pub u64);

/// Opaque handle to a candidate within one generation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CandidateId(pub u64);

/// Opaque handle to a GATT link within one generation.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BleLinkId(pub u64);

/// An observation made during scanning. Handles and advertisement data carry no peer identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BleCandidate {
    /// Driver-assigned connection handle.
    pub id: CandidateId,
    /// Service data, when reported.
    pub service_data: Option<Vec<u8>>,
    /// Manufacturer data, when reported.
    pub manufacturer_data: Option<Vec<u8>>,
    /// Received signal strength in dBm, when known.
    pub rssi: Option<i16>,
    /// Whether a connection can be attempted, when known.
    pub connectable: Option<bool>,
}

/// State reached when a start operation completes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BleStartState {
    /// Scanning or advertising is active with the requested configuration.
    Ready,
    /// Connectable service advertising is active without the optional advertisement hint.
    ReadyWithoutHint,
}

/// Reason that the driver could not continue an asynchronous operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BleFailure {
    /// The OS or adapter lacks the requested capability.
    Unsupported,
    /// The requested operation lacks permission.
    PermissionDenied,
    /// The adapter or service is currently unavailable.
    Unavailable,
    /// The bounded event queue filled and the affected activity was invalidated.
    Overflow,
    /// A platform operation failed.
    Platform,
}

/// Owned notification from a BLE driver.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(missing_docs)] // Each shared field has the meaning described on its type.
pub enum BleEvent {
    /// The scan or advertisement is active.
    Started {
        generation: BleGeneration,
        state: BleStartState,
    },
    /// The scanner observed a candidate peripheral.
    CandidateFound {
        generation: BleGeneration,
        candidate: BleCandidate,
    },
    /// The GATT connection is ready for bidirectional records after CCCD subscription.
    LinkReady {
        generation: BleGeneration,
        link: BleLinkId,
        mtu: u16,
    },
    /// The negotiated ATT MTU changed.
    MtuChanged {
        generation: BleGeneration,
        link: BleLinkId,
        mtu: u16,
    },
    /// One GATT value, copied before returning to the OS.
    RecordReceived {
        generation: BleGeneration,
        link: BleLinkId,
        bytes: Vec<u8>,
    },
    /// The GATT connection closed and its handle is invalid.
    LinkClosed {
        generation: BleGeneration,
        link: BleLinkId,
    },
    /// An asynchronous operation failed within a generation or on one link.
    Failed {
        generation: BleGeneration,
        link: Option<BleLinkId>,
        reason: BleFailure,
    },
    /// Activity for the generation ceased and its handles are invalid.
    Stopped { generation: BleGeneration },
}

impl BleEvent {
    /// Returns the generation that originated this notification.
    #[must_use]
    pub const fn generation(&self) -> BleGeneration {
        match self {
            Self::Started { generation, .. }
            | Self::CandidateFound { generation, .. }
            | Self::LinkReady { generation, .. }
            | Self::MtuChanged { generation, .. }
            | Self::RecordReceived { generation, .. }
            | Self::LinkClosed { generation, .. }
            | Self::Failed { generation, .. }
            | Self::Stopped { generation } => *generation,
        }
    }
}

/// Blocking BLE operations to run on a worker.
///
/// Drivers scope native callbacks to their originating generation and link. They discard
/// callbacks from invalidated activity and surface queue overflow to consumers. Adapters
/// keep native addresses private and give each new link a fresh handle within its generation.
/// A stale operation cannot stop or modify a newer generation.
pub trait BleDriver: Send + Sync {
    /// Optional Classic data transport for the same platform. This must not start
    /// discovery, initiate pairing or wait for radio access.
    fn rfcomm_provider(&self) -> Option<std::sync::Arc<dyn crate::bluetooth::RfcommProvider>> {
        None
    }

    /// Whether this driver can scan and advertise D1 concurrently.
    fn supports_dual_discovery(&self) -> bool {
        false
    }

    /// Scan only for dynamic D1 services. Candidate updates carry ten hint bytes in `service_data`.
    /// Drivers may include the optional UTF-8 nearby display name in `manufacturer_data`,
    /// with a single zero byte indicating the advertiser explicitly cleared it.
    /// The driver must roll back partial starts before returning an error.
    ///
    /// # Errors
    /// Returns Unsupported by default, or an error if scanning cannot start.
    fn start_discovery_scan(&self, _generation: BleGeneration) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Register and advertise the exact D1 service UUID with the standard control characteristic.
    /// The driver must roll back partial starts before returning an error.
    ///
    /// # Errors
    /// Returns Unsupported by default, or an error if advertising cannot start.
    fn start_discovery_advertising(
        &self,
        _generation: BleGeneration,
        _hint: [u8; 10],
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Advertise a dynamic service with an optional application display name.
    /// Drivers that cannot include the name may advertise just the service UUID.
    ///
    /// # Errors
    /// Returns an error when the dynamic service cannot start.
    fn start_named_discovery_advertising(
        &self,
        generation: BleGeneration,
        hint: [u8; 10],
        _name: Option<&str>,
    ) -> io::Result<()> {
        self.start_discovery_advertising(generation, hint)
    }

    /// Connect to the selected candidate only while its exact D1 service still matches.
    ///
    /// # Errors
    /// Returns Unsupported by default, or an error on stale selection or connection failure.
    fn connect_discovered(
        &self,
        _generation: BleGeneration,
        _candidate: CandidateId,
        _hint: [u8; 10],
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// Supported roles.
    fn roles(&self) -> Vec<BleRole>;

    /// Whether a successful stop confirms native BLE activity for that generation is quiescent.
    fn supports_confirmed_stop(&self) -> bool {
        false
    }
    /// Starts scanning for the bootstrap service.
    ///
    /// # Errors
    /// Returns an error if the operation cannot start.
    fn start_scan(&self, generation: BleGeneration) -> io::Result<()>;
    /// Starts connectable bootstrap service advertising with an optional hint.
    ///
    /// # Errors
    /// Returns an error if service advertising cannot start.
    fn start_advertising(&self, generation: BleGeneration, hint: Option<&[u8]>) -> io::Result<()>;
    /// Starts connecting to a candidate observed during this generation.
    ///
    /// # Errors
    /// Returns an error for a stale candidate or platform failure.
    fn connect(&self, generation: BleGeneration, candidate: CandidateId) -> io::Result<()>;
    /// Sends one GATT value over a ready link.
    ///
    /// # Errors
    /// Returns an error for a stale or unready link, invalid value size, or platform failure.
    fn send(&self, generation: BleGeneration, link: BleLinkId, bytes: &[u8]) -> io::Result<()>;
    /// Closes the selected link and invalidates its handle.
    ///
    /// # Errors
    /// Returns an error for a stale link or platform failure.
    fn disconnect(&self, generation: BleGeneration, link: BleLinkId) -> io::Result<()>;
    /// Stops the specified generation and wakes blocked consumers.
    ///
    /// # Errors
    /// Returns an error on platform failure.
    fn stop(&self, generation: BleGeneration) -> io::Result<()>;
    /// Waits at most the requested duration for the next notification.
    ///
    /// # Errors
    /// Returns an error for event pump failure.
    fn next_event(&self, timeout: Duration) -> io::Result<Option<BleEvent>>;
}
