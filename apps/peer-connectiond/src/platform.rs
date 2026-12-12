use serde::Serialize;
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Profile {
    Default,
    Kindle,
}

impl Profile {
    pub(crate) fn compact(self) -> bool {
        self == Self::Kindle
    }
}

pub(crate) struct Platform {
    pub(crate) profile: Profile,
    #[cfg(windows)]
    pub(crate) windows: Option<std::sync::Arc<peer_platform_windows::WindowsPlatform>>,
    #[cfg(windows)]
    ble: Option<std::sync::Arc<peer_platform_windows::WindowsBle>>,
    #[cfg(target_os = "linux")]
    power: Option<std::sync::Arc<peer_platform_kindle::KindlePowerManager>>,
    #[cfg(target_os = "linux")]
    probe: tokio::sync::Mutex<(std::time::Instant, Value)>,
    #[cfg(target_os = "linux")]
    hold_errors: std::sync::atomic::AtomicUsize,
}

impl Platform {
    pub(crate) fn start(profile: Profile) -> Self {
        #[cfg(target_os = "linux")]
        let (probe, power) = {
            let kindle = peer_platform_kindle::probe();
            let power = (kindle.detected && kindle.powerd_reachable)
                .then(peer_platform_kindle::KindlePowerManager::start)
                .and_then(Result::ok)
                .map(std::sync::Arc::new);
            (linux_probe(&kindle), power)
        };
        Self {
            profile,
            #[cfg(windows)]
            windows: None,
            #[cfg(windows)]
            ble: None,
            #[cfg(target_os = "linux")]
            power,
            #[cfg(target_os = "linux")]
            probe: tokio::sync::Mutex::new((std::time::Instant::now(), probe)),
            #[cfg(target_os = "linux")]
            hold_errors: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg_attr(not(windows), allow(clippy::unnecessary_wraps))]
    pub(crate) fn for_daemon(profile: Profile) -> std::io::Result<Self> {
        let platform = Self::start(profile);
        #[cfg(windows)]
        let platform = {
            let mut platform = platform;
            platform.configure_windows()?;
            platform
        };
        Ok(platform)
    }

    #[cfg(windows)]
    fn configure_windows(&mut self) -> std::io::Result<()> {
        use std::{io, path::PathBuf, sync::Arc};

        let wfd = match std::env::var("PEER_WFD_VERIFIED_ROLE").as_deref() {
            Ok("gc" | "go") => Some(std::env::var_os("PEER_WFD_DLL").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Wi-Fi Direct requires PEER_WFD_DLL",
                )
            })?),
            _ => None,
        };
        let ble = std::env::var_os("PEER_BLE_DLL");
        let load_path = |path| -> io::Result<PathBuf> {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                path.canonicalize()
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Windows bridge DLL path must be absolute",
                ))
            }
        };
        let wfd = wfd.map(load_path).transpose()?;
        let ble = ble.map(load_path).transpose()?;
        if matches!((&wfd, &ble), (Some(wfd), Some(ble)) if wfd != ble) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BLE and Wi-Fi Direct require the same Windows bridge DLL",
            ));
        }
        if let Some(path) = wfd.or_else(|| ble.clone()) {
            let platform = Arc::new(peer_platform_windows::WindowsPlatform::load(path)?);
            if ble.is_some() {
                self.ble = Some(platform.ble()?);
            }
            self.windows = Some(platform);
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn report(&self) -> impl Future<Output = Value> {
        use peer_platform::BleDriver;
        let mut report = json!({"os": std::env::consts::OS, "profile": self.profile});
        if let Some(ble) = &self.ble {
            report["ble_peripheral"] = json!(!ble.roles().is_empty());
        }
        std::future::ready(report)
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    pub(crate) fn report(&self) -> impl Future<Output = Value> {
        std::future::ready(json!({"os": std::env::consts::OS, "profile": self.profile}))
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn report(&self) -> Value {
        let mut report = json!({"os": std::env::consts::OS, "profile": self.profile});
        {
            let mut cached = self.probe.lock().await;
            if cached.0.elapsed() >= Duration::from_secs(5) {
                // Serialize shell-based probes and run them off the transport event loop.
                if let Ok(value) =
                    tokio::task::spawn_blocking(|| linux_probe(&peer_platform_kindle::probe()))
                        .await
                {
                    *cached = (std::time::Instant::now(), value);
                }
            }
            report["hardware"] = cached.1.clone();
        }
        report["power"] = json!(self.power.as_ref().map(|power| power.snapshot()));
        report["power_hold_errors"] =
            json!(self.hold_errors.load(std::sync::atomic::Ordering::Relaxed));
        report["memory_kib"] = memory();
        report
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn transfer(
        &self,
        active: bool,
        ttl: Duration,
    ) -> Option<peer_platform_kindle::KindleTransferGuard> {
        if !active {
            return None;
        }
        let manager = std::sync::Arc::clone(self.power.as_ref()?);
        if let Ok(Ok(hold)) =
            tokio::task::spawn_blocking(move || manager.acquire_transfer(ttl)).await
        {
            Some(hold)
        } else {
            self.hold_errors
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            None
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self)] // The Linux implementation uses the daemon-owned power manager.
    pub(crate) fn transfer(&self, _: bool, _: Duration) -> impl Future<Output = Option<()>> {
        std::future::ready(None)
    }
}

#[cfg(target_os = "linux")]
fn linux_probe(kindle: &peer_platform_kindle::KindleProbe) -> Value {
    let interfaces = peer_platform_linux::interfaces().ok().map(|list| {
        list.into_iter()
            .map(|i| {
                let netdev = std::path::Path::new("/sys/class/net").join(&i.name);
                json!({
                    "name": i.name,
                    "index": i.index,
                    "up": i.is_up,
                    "loopback": i.is_loopback,
                    "addresses": i.addresses,
                    "wireless": netdev.join("phy80211").exists() || netdev.join("wireless").is_dir()
                })
            })
            .collect::<Vec<_>>()
    });
    json!({"interfaces": interfaces, "kindle": kindle})
}

#[cfg(target_os = "linux")]
fn memory() -> Value {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib = |field| -> Option<u64> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(field))?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    };
    json!({"rss": kib("VmRSS:"), "peak_rss": kib("VmHWM:")})
}
