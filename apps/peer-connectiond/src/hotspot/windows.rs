use crate::{App, Failure, Operation, outcome, response};
use peer_ipc::Command;
use peer_platform::{LocalInterfaceLease, PathKind};
use peer_platform_windows::{MobileHotspot, WindowsLocalInterface, windows_local_interfaces};
use peer_runtime::InvitationIssuer;
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{sync::Mutex, task::JoinHandle};

#[derive(Default)]
pub(crate) struct State(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    controller: Option<MobileHotspot>,
    listener: Option<Listener>,
}
struct Listener {
    tcp: SocketAddr,
    issuer: InvitationIssuer,
    task: JoinHandle<()>,
    lease: Arc<dyn LocalInterfaceLease>,
}
impl Drop for Listener {
    fn drop(&mut self) {
        self.issuer.close_invitation();
        self.task.abort();
        let _ = self.lease.close();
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
        let guard = self.0.lock().await;
        let listener = guard.listener.as_ref()?;
        (!listener.task.is_finished() && !listener.lease.is_lost())
            .then(|| (listener.issuer.clone(), listener.tcp))
    }

    pub(crate) async fn command(
        &self,
        app: &Arc<App>,
        command: Command,
    ) -> Result<Vec<u8>, Failure> {
        let mut state = self.0.lock().await;
        if command == Command::HotspotStop {
            state.listener.take();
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
                    let path = match std::env::var_os("PEER_HOTSPOT_DLL") {
                        Some(path) => PathBuf::from(path),
                        None => std::env::current_exe()?.with_file_name("notelink_windows.dll"),
                    };
                    if !path.is_absolute() {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    let mut controller = MobileHotspot::load(&path)?;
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
            if !state.listener.as_ref().is_some_and(|l| {
                !l.task.is_finished()
                    && !l.lease.is_lost()
                    && l.tcp.ip() == interface.address
                    && l.lease.interface_index() == interface.index
            }) {
                state.listener.take();
                state.listener = Some(listen(app, interface).await?);
            }
        }
        response(
            &serde_json::json!({"active":active.is_some(),"owned":state.controller.as_ref().is_some_and(MobileHotspot::owned),
            "source":active.as_ref().map(|a|a.address),"tcp":state.listener.as_ref().filter(|l|!l.task.is_finished()).map(|l|l.tcp)}),
        )
    }

    pub(crate) async fn shutdown(&self) {
        let mut state = self.0.lock().await;
        state.listener.take();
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
    let task = tokio::spawn(async move {
        while let Some(peer) = host.accept().await {
            let Some(app) = owner.upgrade() else { break };
            let result = app.start_session(peer, false, &runtime, None, Some(tcp));
            app.note(Operation::Accept, outcome(&result));
        }
    });
    Ok(Listener {
        tcp,
        issuer,
        task,
        lease,
    })
}
