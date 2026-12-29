//! Each path keeps its UI handle while advertised. Withdrawn handles are
//! never reused within a scan. Only authenticated sessions can authorize files.
use super::connection::runtime_error;
use peer_platform::{BleDriver, BleRole, D1Authentication};
use peer_platform_kindle::{KindleWlanAddress, SupervisedKindleGroupDriver};
use peer_runtime::{
    BluetoothStatus, Device, Discovery, DiscoveryEvent, LinkSelection, LocalInterfaceLease,
    PathKind, PeerRuntime, PeerSdk,
    bootstrap::{ConnectionRoute, SpakeInvitation, WifiDirectOptions},
};
use std::{
    io,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

type Prompt =
    Box<dyn Fn(BleRole, Instant, &dyn Fn() -> bool) -> io::Result<SpakeInvitation> + Send + Sync>;
pub(super) struct Scan {
    pub sdk: PeerSdk,
    pub events: Discovery,
    rows: Vec<Choice>,
    next_row: u64,
    pub lan: Option<Arc<dyn LocalInterfaceLease>>,
    pub cancelled: Arc<AtomicBool>,
    pub prompt: Arc<OnceLock<Prompt>>,
}
impl Scan {
    pub async fn start(ble: Arc<dyn BleDriver>, runtime: PeerRuntime) -> io::Result<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let station = tokio::task::spawn_blocking(move || {
            let addr = KindleWlanAddress::current()?;
            let lan = addr.lease()?;
            let driver =
                SupervisedKindleGroupDriver::new(addr, move || flag.load(Ordering::Acquire));
            Ok::<_, io::Error>((addr, lan, driver))
        })
        .await
        .map_err(io::Error::other)?;
        // If the station cannot be supervised, ordinary LAN discovery is still
        // useful. Never authorize a group that could replace the stock WLAN.
        let (sdk, lan) = match station {
            Ok((address, lan, Ok(driver))) => {
                let mhz = driver.uplink_frequency_mhz();
                let sdk = PeerSdk::automatic(
                    runtime,
                    ble,
                    lan.clone(),
                    address.prefix,
                    WifiDirectOptions::new(Arc::new(driver)),
                )
                .with_channel_planning(Some(mhz), &[])
                .map_err(runtime_error)?;
                (sdk, Some(lan))
            }
            Ok((address, lan, Err(_))) => {
                let route = ConnectionRoute::Lan {
                    interface: lan.clone(),
                    prefix: address.prefix,
                };
                (PeerSdk::new(runtime, ble, route), Some(lan))
            }
            // The stock station is optional for BLE observations. No group
            // driver or IP route is authorized in this branch.
            Err(_) => (PeerSdk::new(runtime, ble, ConnectionRoute::Bluetooth), None),
        };
        let prompt: Arc<OnceLock<Prompt>> = Arc::default();
        let hook = prompt.clone();
        let mut sdk = sdk.with_pairing(move |role, deadline, stop| {
            hook.get().ok_or(io::ErrorKind::PermissionDenied)?(role, deadline, stop)
        });
        let events = sdk.discover().await.map_err(runtime_error)?;
        Ok(Self {
            sdk,
            events,
            rows: Vec::new(),
            next_row: 0,
            lan,
            cancelled,
            prompt,
        })
    }

    pub fn apply(&mut self, event: DiscoveryEvent) -> Vec<Change> {
        let (key, device) = match event {
            DiscoveryEvent::Upsert(device) => (device.id(), Some(device)),
            DiscoveryEvent::Removed(key) | DiscoveryEvent::Merged { from: key, .. } => (key, None),
        };
        let mut changes = Vec::new();
        let wanted = device
            .map(|d| routes(d, self.lan.is_some()))
            .unwrap_or_default();
        // Withdraw stale handles before adding new ones. Reappearing paths
        // receive fresh handles even within the same discovery generation.
        self.rows.retain(|row| {
            if row.device.id() == key && !wanted.contains(&row.route) {
                changes.push(Change::Removed(row.id));
                false
            } else {
                true
            }
        });
        if let Some(device) = device {
            for route in wanted {
                if let Some(row) = self
                    .rows
                    .iter_mut()
                    .find(|row| row.device.id() == key && row.route == route)
                {
                    let old = std::mem::replace(&mut row.device, device);
                    if old.authentication() != device.authentication()
                        || old.incoming() != device.incoming()
                        || old.short_code() != device.short_code()
                        || old.possible_peer() != device.possible_peer()
                        || old.display_name() != device.display_name()
                    {
                        changes.push(Change::Upsert(*row));
                    }
                } else if self.rows.len() < MAX_CHOICES {
                    let Some(id) = self.next_row.checked_add(1) else {
                        break;
                    };
                    self.next_row = id;
                    let row = Choice { id, device, route };
                    self.rows.push(row);
                    changes.push(Change::Upsert(row));
                }
            }
        }
        changes
    }

    pub fn select(&self, id: u64) -> io::Result<(Device, LinkSelection)> {
        let row = self
            .rows
            .iter()
            .find(|r| r.id == id && r.enabled())
            .ok_or(io::ErrorKind::NotFound)?;
        let path = row.route.path().ok_or(io::ErrorKind::PermissionDenied)?;
        if self.lan.is_none() || !row.device.links().iter().any(|link| link.path == path) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok((row.device, LinkSelection::new(path)))
    }

    pub async fn close(mut self) -> io::Result<()> {
        self.cancelled.store(true, Ordering::Release);
        self.sdk.stop_discovery().await.map_err(runtime_error)
    }
}
// Three possible entries per device: LAN, Direct, unavailable Classic.
const MAX_CHOICES: usize = 96;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Lan,
    Direct,
    ClassicUnavailable,
    DiscoveryOnly,
}

impl Route {
    fn path(self) -> Option<PathKind> {
        match self {
            Self::Lan => Some(PathKind::Lan),
            Self::Direct => Some(PathKind::DirectWifi),
            Self::ClassicUnavailable | Self::DiscoveryOnly => None,
        }
    }
}

fn routes(device: Device, has_station: bool) -> Vec<Route> {
    let mut routes = Vec::new();
    let links = device.links();
    if has_station {
        for route in [Route::Lan, Route::Direct] {
            if links.iter().any(|link| Some(link.path) == route.path()) {
                routes.push(route);
            }
        }
    }
    if device.bluetooth_status() == BluetoothStatus::NoLocalProvider {
        routes.push(Route::ClassicUnavailable);
    }
    if routes.is_empty() {
        routes.push(Route::DiscoveryOnly);
    }
    routes
}

pub(super) enum Change {
    Removed(u64),
    Upsert(Choice),
}

#[derive(Clone, Copy)]
pub(super) struct Choice {
    pub id: u64,
    pub device: Device,
    route: Route,
}

impl Choice {
    pub fn enabled(self) -> bool {
        self.route.path().is_some()
            && matches!(
                self.device.authentication(),
                D1Authentication::Pair | D1Authentication::Resume(_)
            )
    }

    pub fn label(self) -> &'static str {
        match self.route {
            Route::Lan => "局域网",
            Route::Direct => "Wi-Fi 直连",
            Route::ClassicUnavailable => "此版本无蓝牙传输",
            Route::DiscoveryOnly => "仅发现，暂无可用链路",
        }
    }
}
