use std::{
    io,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use demo_core::{Config, Session};
use peer_platform::LocalInterfaceLease;
use peer_platform_kindle::KindlePowerManager;
use peer_platform_linux::BoundInterface;
use peer_runtime::{
    Error, PeerRuntime,
    bootstrap::{
        handoff::LanScope,
        production::{
            HandoffAuthentication, HandoffBle, HandoffRequest, HandoffSession, HandoffStage,
            Invitation, P2p, SpakeInvitation, establish_lan, establish_p2p,
        },
    },
};
use tokio::{runtime::Runtime, sync::mpsc as channel};

use super::discovery::{Auth, Row, Scan};
use crate::{
    ipc::{Network, Pin},
    uplink::GroupDriver,
};

const CONNECT_BUDGET: Duration = Duration::from_secs(120);

pub(super) enum ConnectEvent {
    Pin(u64),
    Stage(HandoffStage),
    Complete(Result<Box<Link>, Error>),
}

pub(super) struct Link {
    pub live: HandoffSession,
    pub session: Session,
    pub lan: Option<Arc<BoundInterface>>,
    pub network: Network,
}

impl Link {
    pub fn refresh_lan(&self) -> bool {
        self.lan.as_ref().is_none_or(|lease| {
            lease.refresh_loss();
            !lease.loss().is_lost()
        })
    }

    pub async fn close(self) -> io::Result<()> {
        self.session.shutdown().await;
        self.live.shutdown().await.map_err(runtime_error)
    }
}

pub(super) struct Connecting {
    pub events: channel::Receiver<ConnectEvent>,
    cancelled: Arc<AtomicBool>,
    worker: thread::JoinHandle<()>,
    pin: Option<mpsc::SyncSender<Pin>>,
    pin_open: bool,
}

pub(super) struct Context {
    pub executor: Arc<Runtime>,
    pub runtime: PeerRuntime,
    pub power: Arc<KindlePowerManager>,
    pub inbox: PathBuf,
}

impl Connecting {
    pub fn start(context: Context, scan: Scan, row: Row, auth: Auth) -> io::Result<Self> {
        let cancelled = Arc::new(AtomicBool::new(false));
        let worker_flag = cancelled.clone();
        let (pin, code) = mpsc::sync_channel(1);
        let (sender, events) = channel::channel(8);
        let worker = thread::Builder::new()
            .name("peer-demo-handoff".into())
            .spawn(move || {
                let result =
                    connect(&context, scan, row, auth, worker_flag, &sender, code).map(Box::new);
                if let Err(channel::error::SendError(ConnectEvent::Complete(Ok(link)))) =
                    sender.blocking_send(ConnectEvent::Complete(result))
                {
                    let _ = context.executor.block_on(link.close());
                }
            })?;
        Ok(Self {
            events,
            cancelled,
            worker,
            pin: Some(pin),
            pin_open: false,
        })
    }

    pub fn request_code(&mut self) {
        self.pin_open = true;
    }

    pub fn code(&mut self, code: Pin) -> io::Result<()> {
        if !self.pin_open || self.is_cancelled() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let value = code.value();
        if value.len() != 6 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "enter six digits",
            ));
        }
        self.pin_open = false;
        self.pin
            .take()
            .ok_or(io::ErrorKind::NotConnected)?
            .try_send(code)
            .map_err(|_| io::ErrorKind::NotConnected.into())
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub async fn close(self) -> io::Result<()> {
        self.cancel();
        drop(self.pin);
        let mut events = self.events;
        events.close();
        while let Some(event) = events.recv().await {
            if let ConnectEvent::Complete(Ok(link)) = event {
                link.close().await?;
            }
        }
        tokio::task::spawn_blocking(move || self.worker.join())
            .await
            .map_err(io::Error::other)?
            .map_err(|_| io::Error::other("handoff worker failed"))
    }
}

fn connect(
    context: &Context,
    scan: Scan,
    row: Row,
    auth: Auth,
    cancelled: Arc<AtomicBool>,
    events: &channel::Sender<ConnectEvent>,
    code: mpsc::Receiver<Pin>,
) -> Result<Link, Error> {
    let deadline = Instant::now() + CONNECT_BUDGET;
    let _guard = context.power.acquire_transfer(CONNECT_BUDGET)?;
    let network = scan.network;
    let address = scan.address;
    let group = if network == Network::P2p {
        Some(Arc::new(GroupDriver::new(address, cancelled.clone())?))
    } else {
        None
    };
    let lan = if network == Network::Lan {
        Some(address.lease()?)
    } else {
        None
    };
    let ble = scan
        .radio
        .select_outgoing(scan.generation, row.id, row.hint)?;
    let check_cancelled = {
        let cancelled = cancelled.clone();
        let power = context.power.clone();
        let lan = lan.clone();
        Arc::new(move || {
            if let Some(lan) = &lan {
                lan.refresh_loss();
            }
            let power = power.snapshot();
            cancelled.load(Ordering::Acquire)
                || power.suspend_deferral_failed
                || power.cleanup_pending
                || lan.as_ref().is_some_and(|lan| lan.loss().is_lost())
        })
    };
    let authentication = match auth {
        Auth::Resume(peer) => HandoffAuthentication::Resume(peer),
        Auth::Pair => {
            HandoffAuthentication::Pair(Invitation::Deferred(Box::new(move |until, stop| {
                invite(events, &code, until, stop)
            })))
        }
    };
    let request = HandoffRequest {
        ble: HandoffBle::Selected(ble),
        authentication,
        deadline,
        cancelled: check_cancelled.clone(),
    };
    let mut stage = |stage| {
        events
            .blocking_send(ConnectEvent::Stage(stage))
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    };
    let live = if let Some(lan) = &lan {
        let scope = LanScope::new(
            context.runtime.on_local_interface(lan.clone())?,
            address.prefix,
        )?;
        establish_lan(&context.executor, &scope, request, None, &mut stage)?
    } else {
        let p2p = P2p {
            driver: group.expect("P2P driver"),
            port: None,
            client_mode: None,
            preferred_frequency_mhz: None,
            udp_unavailable: false,
            wrong_credentials: false,
        };
        establish_p2p(
            &context.executor,
            &context.runtime,
            request,
            &p2p,
            &mut stage,
        )?
    };
    let config = Config {
        platform: "kindle".into(),
        network: network.name().into(),
        central: true,
        nonce: row.nonce(),
        remote: Some(row.platform().into()),
        inbox: context.inbox.clone(),
        kindle: true,
        disrupted: false,
    };
    let session = context.executor.block_on(async {
        tokio::select! {
            biased;
            () = async {
                while !check_cancelled() { tokio::time::sleep(Duration::from_millis(50)).await; }
            } => Err(io::ErrorKind::Interrupted.into()),
            result = tokio::time::timeout_at(deadline.into(), Session::start(live.peer().clone(), config)) => {
                result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
            }
        }
    });
    match session {
        Ok(session) => Ok(Link {
            live,
            session,
            lan,
            network,
        }),
        Err(error) => {
            context.executor.block_on(live.shutdown())?;
            Err(error.into())
        }
    }
}

fn invite(
    events: &channel::Sender<ConnectEvent>,
    code: &mpsc::Receiver<Pin>,
    until: Instant,
    stopped: &dyn Fn() -> bool,
) -> io::Result<SpakeInvitation> {
    let remaining = until.saturating_duration_since(Instant::now());
    events
        .blocking_send(ConnectEvent::Pin(remaining.as_secs().max(1)))
        .map_err(|_| io::ErrorKind::BrokenPipe)?;
    while !stopped() && Instant::now() < until {
        match code.recv_timeout(Duration::from_millis(50)) {
            Ok(code) => {
                return SpakeInvitation::new(code.value(), Duration::from_secs(30))
                    .map_err(|_| io::ErrorKind::InvalidInput.into());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Err(if stopped() {
        io::ErrorKind::Interrupted
    } else {
        io::ErrorKind::TimedOut
    }
    .into())
}

pub(super) fn runtime_error(error: Error) -> io::Error {
    match error {
        Error::Io(error) => error,
        Error::Timeout => io::ErrorKind::TimedOut.into(),
        Error::UntrustedPeer => io::ErrorKind::PermissionDenied.into(),
        Error::Disconnected => io::ErrorKind::NotConnected.into(),
        _ => io::Error::other("handoff protocol failed"),
    }
}
