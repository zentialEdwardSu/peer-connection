//! Optional authenticated SoftAP/station negotiation for dedicated radio adapters.
//! The host opts into both an adapter role and a specific pinned remote identity.
use peer_platform::{
    AttemptScope, ConnectionPolicy, WifiRole, WirelessAttempt, WirelessDriver, WirelessPlan,
};
use peer_runtime::{ConnectedPeer, IncomingCall, PeerId, PeerRuntime};
use serde::{Deserialize, Serialize};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::{App, Failure};

const REQUEST: &[u8] = b"peer-connectiond/soft-ap/v1";
const BUDGET: Duration = Duration::from_secs(75);

pub(crate) struct State {
    driver: Option<Arc<dyn WirelessDriver>>,
    allowed: Option<PeerId>,
    scope: AttemptScope,
    preparing: Mutex<Option<Flight>>,
}

#[derive(Clone)]
struct Flight {
    peer: PeerId,
    attempt: WirelessAttempt,
    stop: watch::Sender<bool>,
}

struct Operation<'a> {
    state: &'a State,
    flight: Flight,
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        self.flight.attempt.cancel();
        let mut slot = self.state.preparing.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|op| op.attempt.generation() == self.flight.attempt.generation())
        {
            slot.take();
        }
    }
}

impl State {
    pub(crate) fn from_env(state_dir: &std::path::Path) -> io::Result<Self> {
        let (driver, allowed) = configured_driver(state_dir)?;
        Ok(Self {
            driver,
            allowed,
            scope: AttemptScope::default(),
            preparing: Mutex::default(),
        })
    }

    pub(crate) fn supported(&self) -> bool {
        self.driver.is_some()
    }

    pub(crate) async fn available(&self) -> bool {
        let Some(driver) = self.driver.clone() else {
            return false;
        };
        tokio::task::spawn_blocking(move || {
            driver
                .capabilities()
                .roles
                .iter()
                .any(|role| matches!(role, WifiRole::LegacySta | WifiRole::SoftAp))
        })
        .await
        .unwrap_or(false)
    }

    async fn begin(&self, peer: PeerId, role: WifiRole) -> Result<Operation<'_>, Failure> {
        let operation = self.reserve(peer)?;
        let driver = Arc::clone(self.driver.as_ref().ok_or(Failure::Unsupported)?);
        operation
            .run(async move {
                let capabilities = tokio::task::spawn_blocking(move || driver.capabilities())
                    .await
                    .map_err(|_| Failure::Transport)?;
                if capabilities.roles.contains(&role) {
                    Ok(())
                } else {
                    Err(Failure::Unsupported)
                }
            })
            .await?;
        Ok(operation)
    }

    fn reserve(&self, peer: PeerId) -> Result<Operation<'_>, Failure> {
        self.driver.as_ref().ok_or(Failure::Unsupported)?;
        if self.allowed != Some(peer) {
            return Err(Failure::Rejected);
        }
        let mut slot = self.preparing.lock().unwrap();
        if slot.is_some() {
            return Err(Failure::Capacity);
        }
        let flight = Flight {
            peer,
            attempt: self
                .scope
                .begin(1, Instant::now() + BUDGET)
                .map_err(|_| Failure::Capacity)?,
            stop: watch::channel(false).0,
        };
        *slot = Some(flight.clone());
        Ok(Operation {
            state: self,
            flight,
        })
    }

    pub(crate) fn cancel(&self, peer: PeerId) {
        if let Some(op) = self
            .preparing
            .lock()
            .unwrap()
            .as_ref()
            .filter(|op| op.peer == peer)
        {
            op.attempt.cancel();
            op.stop.send_replace(true);
        }
    }

    pub(crate) fn cancel_all(&self) {
        if let Some(op) = self.preparing.lock().unwrap().as_ref() {
            op.attempt.cancel();
            op.stop.send_replace(true);
        }
    }
}

type Configuration = (Option<Arc<dyn WirelessDriver>>, Option<PeerId>);

#[cfg(not(any(windows, target_os = "linux")))]
fn configured_driver(_state_dir: &std::path::Path) -> io::Result<Configuration> {
    if std::env::vars_os().any(|(k, _)| k.to_string_lossy().starts_with("PEER_WFD_")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows radio adapter unavailable",
        ));
    }
    Ok((None, None))
}

#[cfg(target_os = "linux")]
fn configured_driver(state_dir: &std::path::Path) -> io::Result<Configuration> {
    use peer_platform_linux::{LinuxDriver, LinuxOptions};

    if std::env::vars_os().any(|(key, _)| key.to_string_lossy().starts_with("PEER_WFD_")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows radio adapter unavailable",
        ));
    }

    let keys = [
        "PEER_LINUX_WIFI_INTERFACE",
        "PEER_LINUX_WIFI_CONTROL",
        "PEER_LINUX_WIFI_ALLOW_PEER",
    ];
    if keys.iter().all(|key| std::env::var_os(key).is_none()) {
        return Ok((None, None));
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "incomplete or invalid Linux secondary radio policy",
        )
    };
    let interface = std::env::var(keys[0]).map_err(|_| invalid())?;
    let endpoint = std::env::var_os(keys[1]).ok_or_else(invalid)?;
    let peer = std::env::var(keys[2])
        .map_err(|_| invalid())?
        .parse::<peer_connectiond::PeerId>()
        .map_err(|_| invalid())?
        .0;
    let mut options = LinuxOptions::new(
        interface,
        endpoint,
        state_dir.canonicalize()?.join("wireless"),
    );
    options.allow_mutation = true;
    let driver = LinuxDriver::new(options)?;
    driver.recover()?;
    Ok((Some(Arc::new(driver)), Some(peer)))
}

#[cfg(windows)]
fn configured_driver(_state_dir: &std::path::Path) -> io::Result<Configuration> {
    use peer_platform_windows::{WindowsPlatform, WirelessPolicy};
    struct Consent(WifiRole);
    impl WirelessPolicy for Consent {
        fn allow_uplink_change(&self, plan: &WirelessPlan) -> bool {
            plan.role == self.0
        }
    }

    let keys = [
        "PEER_WFD_DLL",
        "PEER_WFD_ADAPTER",
        "PEER_WFD_VERIFIED_ROLE",
        "PEER_WFD_ALLOW_PEER",
    ];
    if keys.iter().all(|k| std::env::var_os(k).is_none()) {
        return Ok((None, None));
    }
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "incomplete or invalid Windows radio policy",
        )
    };
    let path = std::path::PathBuf::from(std::env::var_os(keys[0]).ok_or_else(invalid)?);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let guid = std::env::var(keys[1])
        .map_err(|_| invalid())?
        .replace('-', "");
    if guid.len() != 32 || !guid.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut adapter = [0; 16];
    for (i, byte) in adapter.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&guid[2 * i..2 * i + 2], 16).map_err(|_| invalid())?;
    }
    let role = match std::env::var(keys[2]).as_deref() {
        Ok("ap") => WifiRole::SoftAp,
        Ok("sta") => WifiRole::LegacySta,
        _ => return Err(invalid()),
    };
    let peer = std::env::var(keys[3])
        .map_err(|_| invalid())?
        .parse::<peer_connectiond::PeerId>()
        .map_err(|_| invalid())?
        .0;
    let platform = WindowsPlatform::load(path)?;
    Ok((
        Some(Arc::new(platform.wireless(
            adapter,
            [role],
            Arc::new(Consent(role)),
        )?)),
        Some(peer),
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    address: SocketAddr,
    ssid: Vec<u8>,
    password: Vec<u8>,
    quic: bool,
}

impl Drop for Offer {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}

async fn prepare(
    app: &App,
    op: &Operation<'_>,
    plan: WirelessPlan,
) -> Result<PeerRuntime, Failure> {
    let policy = ConnectionPolicy {
        allow_uplink_change: true,
        allowed_roles: vec![plan.role],
    };
    app.runtime
        .prepare_wireless(
            app.wifi.driver.clone().ok_or(Failure::Unsupported)?,
            vec![plan],
            policy,
            op.flight.attempt.clone(),
        )
        .await
        .map_err(|_| Failure::Transport)
}

impl Operation<'_> {
    async fn run<T>(&self, work: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
        let mut stop = self.flight.stop.subscribe();
        tokio::select! {
            biased;
            _ = stop.wait_for(|v| *v) => Err(Failure::Disconnected),
            result = tokio::time::timeout_at(self.flight.attempt.deadline().into(), work) =>
                result.map_err(|_| Failure::Timeout)?,
        }
    }

    fn install(&self, app: &Arc<App>, peer: ConnectedPeer, outbound: bool) -> Result<(), Failure> {
        // Serialize publication with explicit disconnect/revocation of this attempt.
        let _slot = self.state.preparing.lock().unwrap();
        if self.flight.attempt.check().is_err() || !app.runtime.is_pinned(peer.peer_id()) {
            peer.close();
            return Err(Failure::Disconnected);
        }
        app.register(peer, outbound)
    }
}

pub(crate) async fn direct(app: &Arc<App>, session: &ConnectedPeer) -> Result<(), Failure> {
    let id = session.peer_id();
    let op = app.wifi.begin(id, WifiRole::LegacySta).await?;
    op.run(async {
        let bytes = Zeroizing::new(
            session
                .call(REQUEST.to_vec())
                .await
                .map_err(|_| Failure::Rejected)?,
        );
        if bytes.len() > 1024 {
            return Err(Failure::Rejected);
        }
        let mut offer: Offer = serde_json::from_slice(&bytes).map_err(|_| Failure::Rejected)?;
        if offer.address.port() == 0
            || offer.address.ip().is_unspecified()
            || offer.address.ip().is_loopback()
            || offer.address.ip().is_multicast()
            || !(1..=32).contains(&offer.ssid.len())
            || !(8..=63).contains(&offer.password.len())
        {
            return Err(Failure::Rejected);
        }
        // A link-local scope belongs to the sender's host. The wireless
        // runtime will apply the index of the acquiring local interface.
        if let SocketAddr::V6(address) = &mut offer.address {
            address.set_scope_id(0);
        }
        let mut plan = WirelessPlan::new(WifiRole::LegacySta);
        plan.remote = Some(offer.address.ip());
        plan.ssid = Some(std::mem::take(&mut offer.ssid));
        plan.passphrase = Some(std::mem::take(&mut offer.password));
        let runtime = prepare(app, &op, plan).await?;
        let client = runtime.client();
        #[cfg(feature = "quic")]
        let peer = if offer.quic && app.quic.is_some() {
            client.connect_quic(offer.address, id).await
        } else {
            client.connect(offer.address, id).await
        };
        #[cfg(not(feature = "quic"))]
        let peer = client.connect(offer.address, id).await;
        op.install(app, peer.map_err(|_| Failure::Transport)?, true)
    })
    .await
}

pub(crate) async fn call(app: &Arc<App>, session: &ConnectedPeer, call: IncomingCall) {
    let id = session.peer_id();
    if call.payload() != REQUEST {
        let _ = call.fail(1, "unknown service".into()).await;
        return;
    }
    let Ok(op) = app.wifi.begin(id, WifiRole::SoftAp).await else {
        let _ = call.fail(2, "radio unavailable".into()).await;
        return;
    };
    let _ = op
        .run(async {
            let runtime = prepare(app, &op, WirelessPlan::new(WifiRole::SoftAp)).await?;
            let lease = runtime.wireless_lease().ok_or(Failure::Transport)?;
            let credentials = lease.credentials().ok_or(Failure::Transport)?;
            let address = SocketAddr::new(lease.local_addr(), 0);
            #[cfg(feature = "quic")]
            let host = if app.quic.is_some() {
                runtime.host_quic(address).await
            } else {
                runtime.host(address).await
            };
            #[cfg(not(feature = "quic"))]
            let host = runtime.host(address).await;
            let mut host = host.map_err(|_| Failure::Transport)?;
            let reply = Offer {
                address: host.local_addr(),
                ssid: credentials.ssid.clone(),
                password: credentials.passphrase.clone(),
                quic: app.quic.is_some(),
            };
            call.reply(serde_json::to_vec(&reply).map_err(|_| Failure::Transport)?)
                .await
                .map_err(|_| Failure::Transport)?;
            loop {
                let peer = host.accept().await.ok_or(Failure::Disconnected)?;
                if peer.peer_id() == id {
                    return op.install(app, peer, false);
                }
                peer.close();
            }
        })
        .await;
}

#[cfg(test)]
mod tests;
