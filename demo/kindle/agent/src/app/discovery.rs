//! Keep one foreground SDK picker. A row can gain or lose paths without
//! changing its UI handle. Only authenticated sessions can authorize files.
use super::connection::runtime_error;
use peer_platform::{BleDriver, BleRole, D1Authentication};
use peer_platform_kindle::{KindleWlanAddress, SupervisedKindleGroupDriver};
use peer_runtime::{
    Device, Discovery, DiscoveryEvent, LocalInterfaceLease, PeerRuntime, PeerSdk,
    bootstrap::{SpakeInvitation, WifiDirectOptions},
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
    pub rows: Vec<Device>,
    pub lan: Arc<dyn LocalInterfaceLease>,
    pub cancelled: Arc<AtomicBool>,
    pub prompt: Arc<OnceLock<Prompt>>,
}
impl Scan {
    pub async fn start(ble: Arc<dyn BleDriver>, runtime: PeerRuntime) -> io::Result<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let (address, lan, driver) = tokio::task::spawn_blocking(move || {
            let addr = KindleWlanAddress::current()?;
            let lan = addr.lease()?;
            let driver =
                SupervisedKindleGroupDriver::new(addr, move || flag.load(Ordering::Acquire));
            Ok::<_, io::Error>((addr, lan, driver))
        })
        .await
        .map_err(io::Error::other)??;
        // If the station cannot be supervised, ordinary LAN discovery is still
        // useful. Never authorize a group that could replace the stock WLAN.
        let sdk = match driver {
            Ok(driver) => {
                let mhz = driver.uplink_frequency_mhz();
                PeerSdk::automatic(
                    runtime,
                    ble,
                    lan.clone(),
                    address.prefix,
                    WifiDirectOptions::new(Arc::new(driver)),
                )
                .with_channel_planning(Some(mhz), &[])
                .map_err(runtime_error)?
            }
            Err(_) => PeerSdk::lan(runtime, lan.clone(), address.prefix),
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
            lan,
            cancelled,
            prompt,
        })
    }

    pub fn apply(&mut self, event: DiscoveryEvent) -> Option<(u64, Option<Device>)> {
        match event {
            DiscoveryEvent::Upsert(dev) => {
                if let Some(old) = self.rows.iter_mut().find(|d| d.id() == dev.id()) {
                    let previous = std::mem::replace(old, dev);
                    if previous.authentication() == dev.authentication()
                        && previous.incoming() == dev.incoming()
                        && previous.short_code() == dev.short_code()
                        && previous.possible_peer() == dev.possible_peer()
                    {
                        return None;
                    }
                } else if self.rows.len() < 32 {
                    self.rows.push(dev);
                } else {
                    return None;
                }
                Some((dev.id().1, Some(dev)))
            }
            DiscoveryEvent::Removed(key) | DiscoveryEvent::Merged { from: key, .. } => {
                let index = self.rows.iter().position(|d| d.id() == key)?;
                self.rows.remove(index);
                Some((key.1, None))
            }
        }
    }
    pub fn select(&self, id: u64) -> io::Result<Device> {
        self.rows
            .iter()
            .copied()
            .find(|d| d.id().1 == id && enabled(*d))
            .ok_or(io::ErrorKind::NotFound.into())
    }
    pub async fn close(mut self) -> io::Result<()> {
        self.cancelled.store(true, Ordering::Release);
        self.sdk.stop_discovery().await.map_err(runtime_error)
    }
}
pub(super) fn enabled(d: Device) -> bool {
    matches!(
        d.authentication(),
        D1Authentication::Pair | D1Authentication::Resume(_)
    )
}
