use crate::{App, Failure, response};
use peer_ipc::Command;
use peer_platform::{LocalInterfaceLease, PathKind};
use peer_platform_windows::{MobileHotspot, WindowsLocalInterface, windows_local_interfaces};
use peer_runtime::InvitationIssuer;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::JoinHandle};

#[derive(Default)]
pub(crate) struct State {
    // Only controller commands wait for the OS. Invite reads the current listener directly.
    control: Mutex<Inner>,
    listener: Mutex<Option<Listener>>,
}

#[derive(Default)]
struct Inner {
    controller: Option<MobileHotspot>,
}
struct Listener {
    tcp: SocketAddr,
    issuer: InvitationIssuer,
    task: JoinHandle<()>,
    stop: tokio::sync::watch::Sender<bool>,
    lease: Arc<dyn LocalInterfaceLease>,
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.issuer.close_invitation();
        self.stop.send_replace(true);
    }
}

fn adapter() -> io::Result<Option<WindowsLocalInterface>> {
    let mut active = windows_local_interfaces()?
        .into_iter()
        .filter(|i| i.kind == PathKind::Hotspot);
    let first = active.next();
    if active.next().is_some() {
        return Err(io::Error::other("ambiguous hotspot address"));
    }
    Ok(first)
}

async fn find() -> Result<Option<WindowsLocalInterface>, Failure> {
    tokio::task::spawn_blocking(adapter)
        .await
        .map_err(|_| Failure::Transport)?
        .map_err(|_| Failure::HotspotBind)
}

impl State {
    pub(crate) async fn invitation(&self) -> Option<(InvitationIssuer, SocketAddr)> {
        let guard = self.listener.lock().await;
        let listener = guard.as_ref()?;
        (!listener.task.is_finished() && !listener.lease.is_lost())
            .then(|| (listener.issuer.clone(), listener.tcp))
    }

    async fn retire(&self) {
        let retired = self.listener.lock().await.take();
        if let Some(mut listener) = retired {
            listener.issuer.close_invitation();
            listener.stop.send_replace(true);
            let _ = (&mut listener.task).await;
        }
    }

    pub(crate) async fn command(
        &self,
        app: &Arc<App>,
        command: Command,
    ) -> Result<Vec<u8>, Failure> {
        let mut state = self.control.lock().await;
        if command == Command::HotspotStop {
            self.retire().await;
            if let Some(controller) = state.controller.take() {
                let (controller, result) = tokio::task::spawn_blocking(move || {
                    let mut controller = controller;
                    let result = controller.stop();
                    (controller, result)
                })
                .await
                .map_err(|_| Failure::Transport)?;
                if result.is_err() {
                    state.controller = Some(controller);
                    return Err(Failure::HotspotSettings);
                }
            }
        }
        let mut active = find().await?;
        if command == Command::HotspotStart {
            if active.is_none() {
                let controller = tokio::task::spawn_blocking(|| {
                    let mut controller = MobileHotspot::new();
                    controller.start()?;
                    Ok::<_, io::Error>(controller)
                })
                .await
                .map_err(|_| Failure::Transport)?
                .map_err(|_| Failure::HotspotSettings)?;
                state.controller = Some(controller);
                for _ in 0..20 {
                    active = find().await?;
                    if active.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            let interface = active.as_ref().ok_or(Failure::HotspotBind)?;
            if !self.listener.lock().await.as_ref().is_some_and(|l| {
                !l.task.is_finished()
                    && !l.lease.is_lost()
                    && l.tcp.ip() == interface.address
                    && l.lease.interface_index() == interface.index
            }) {
                self.retire().await;
                let ready = listen(app, interface).await?;
                *self.listener.lock().await = Some(ready);
            }
        }
        let listener = self.listener.lock().await;
        response(
            &serde_json::json!({"active":active.is_some(),"owned":state.controller.as_ref().is_some_and(MobileHotspot::owned),
            "source":active.as_ref().map(|a|a.address),"tcp":listener.as_ref().filter(|l|!l.task.is_finished()).map(|l|l.tcp)}),
        )
    }

    pub(crate) async fn shutdown(&self) {
        let mut state = self.control.lock().await;
        self.retire().await;
        if let Some(mut controller) = state.controller.take() {
            let _ = tokio::task::spawn_blocking(move || controller.stop()).await;
        }
    }
}

async fn listen(app: &Arc<App>, interface: &WindowsLocalInterface) -> Result<Listener, Failure> {
    let lease = interface.open().map_err(|_| Failure::HotspotBind)?;
    let runtime = app
        .runtime
        .on_local_interface(lease.clone())
        .map_err(|_| Failure::HotspotBind)?;
    let addr = SocketAddr::new(lease.local_addr(), 0);
    #[cfg(feature = "quic")]
    let host = if app.quic.is_some() {
        runtime.host_quic(addr).await
    } else {
        runtime.host(addr).await
    };
    #[cfg(not(feature = "quic"))]
    let host = runtime.host(addr).await;
    let mut host = host.map_err(|_| Failure::HotspotBind)?;
    host.enable_discovery(SocketAddr::new(addr.ip(), peer_connectiond::DISCOVERY_PORT))
        .await
        .map_err(|_| Failure::HotspotBind)?;
    let tcp = host.local_addr();
    let issuer = host.invitation_issuer();
    let owner = Arc::downgrade(app);
    let (stop, mut stopping) = tokio::sync::watch::channel(false);
    let task_lease = lease.clone();
    let task = tokio::spawn(async move {
        loop {
            let peer = tokio::select! {
                biased;
                _ = stopping.changed() => break,
                peer = host.accept() => peer,
            };
            let Some(peer) = peer else { break };
            let Some(app) = owner.upgrade() else { break };
            let _ = app.start_session(peer, false, &runtime, None, Some(tcp));
        }
        drop(host);
        let _ = tokio::task::spawn_blocking(move || task_lease.close()).await;
    });
    Ok(Listener {
        tcp,
        issuer,
        task,
        stop,
        lease,
    })
}
