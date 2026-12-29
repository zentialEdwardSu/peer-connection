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
use peer_platform::{BleRole, D1Authentication, LocalInterfaceLease};
use peer_platform_kindle::KindlePowerManager;
use peer_runtime::{
    Device, Error, LinkSelection, PathKind,
    bootstrap::{HandoffSession, SpakeInvitation},
};
use tokio::{runtime::Runtime, sync::mpsc as channel};
use zeroize::Zeroizing;

use super::discovery::Scan;
use crate::ipc::{Network, Pin};

const CONNECT_BUDGET: Duration = Duration::from_secs(120);

pub(super) enum ConnectEvent {
    Pin(u64),
    DisplayPin(Zeroizing<[u8; 6]>, u64),
    Complete(Result<Box<Link>, Error>),
}

pub(super) struct Link {
    pub live: HandoffSession,
    pub session: Session,
    pub lan: Option<Arc<dyn LocalInterfaceLease>>,
    pub network: Network,
    pub display_platform: &'static str,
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
    pub power: Arc<KindlePowerManager>,
    pub inbox: PathBuf,
}

impl Connecting {
    pub fn start(context: Context, scan: Scan, row: (Device, LinkSelection)) -> io::Result<Self> {
        let cancelled = scan.cancelled.clone();
        let worker_flag = cancelled.clone();
        let (pin, code) = mpsc::sync_channel(1);
        let (sender, events) = channel::channel(8);
        let worker = thread::Builder::new()
            .name("peer-demo-handoff".into())
            .spawn(move || {
                let result =
                    connect(&context, scan, row, worker_flag, sender.clone(), code).map(Box::new);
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
    mut scan: Scan,
    row: (Device, LinkSelection),
    cancelled: Arc<AtomicBool>,
    events: channel::Sender<ConnectEvent>,
    code: mpsc::Receiver<Pin>,
) -> Result<Link, Error> {
    let (row, link) = row;
    let deadline = Instant::now() + CONNECT_BUDGET;
    let _guard = context.power.acquire_transfer(CONNECT_BUDGET)?;
    let code = std::sync::Mutex::new(code);
    let flag = cancelled.clone();
    let expected = match row.authentication() {
        D1Authentication::Resume(peer) => Some(peer),
        D1Authentication::Pair => None,
        _ => return Err(Error::UntrustedPeer),
    };
    let prompted = AtomicBool::new(false);
    scan.prompt
        .set(Box::new(move |role, until, stop| {
            if expected.is_some()
                || prompted.swap(true, Ordering::AcqRel)
                || flag.load(Ordering::Acquire)
                || stop()
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let until = until.min(Instant::now() + Duration::from_secs(60));
            if role == BleRole::Peripheral {
                let remaining = until.saturating_duration_since(Instant::now());
                let invitation = SpakeInvitation::generate(remaining).map_err(io::Error::other)?;
                let digits = Zeroizing::new(*invitation.code().map_err(io::Error::other)?);
                events
                    .blocking_send(ConnectEvent::DisplayPin(digits, remaining.as_secs().max(1)))
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                Ok(invitation)
            } else {
                let receiver = code.lock().map_err(|_| io::ErrorKind::BrokenPipe)?;
                invite(&events, &receiver, until, &|| {
                    flag.load(Ordering::Acquire) || stop()
                })
            }
        }))
        .map_err(|_| Error::Cancelled)?;
    context.executor.block_on(async {
        let stopped=async {
            loop {
                let status=context.power.snapshot();
                if cancelled.load(Ordering::Acquire)||status.suspend_deferral_failed||status.cleanup_pending {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        };
        tokio::pin!(stopped);
        let result = tokio::select! {
            biased;
            () = &mut stopped => Err(Error::Cancelled),
            result = scan.sdk.connect_via(row,link) => result,
        };
        if result.is_err() {
            scan.sdk.stop_discovery().await?;
        }
        let live=result?;
        if live.info().path!=link.path {
            live.shutdown().await?;
            return Err(Error::Protocol("active medium differs from selected path"));
        }
        if expected.is_some_and(|peer| peer != live.info().peer_id) {
            live.shutdown().await?;
            return Err(Error::UntrustedPeer);
        }
        let direct=matches!(live.info().path,PathKind::DirectWifi|PathKind::Hotspot);
        let config=Config{
            platform:"kindle".into(),network:"auto".into(),central:true,nonce:[0;4],
            remote:None,inbox:context.inbox.clone(),kindle:true,disrupted:false
        };
        let opening = tokio::select! {
            biased;
            () = &mut stopped => Err(Error::Cancelled),
            session = tokio::time::timeout_at(deadline.into(), Session::start(live.peer().clone(), config)) =>
                session.map_err(|_|Error::Timeout).and_then(|r|r.map_err(Error::Io)),
        };
        match opening {
            Ok(session)=> {
                let display_platform=match session.remote() {
                    "android"=>"Android",
                    "windows"=>"Windows",
                    _=> {session.shutdown().await;live.shutdown().await?;return Err(Error::Protocol("invalid Mercury platform"))}
                };
                Ok(Link{live,session,lan:if direct {None} else {scan.lan},network:if direct {Network::P2p} else {Network::Lan},display_platform})
            }
            Err(e)=>{live.shutdown().await?;Err(e)}
        }
    })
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
        Error::UntrustedPeer | Error::Security(_) | Error::InvitationUnavailable => {
            io::ErrorKind::PermissionDenied.into()
        }
        Error::Disconnected => io::ErrorKind::NotConnected.into(),
        _ => io::Error::other("handoff protocol failed"),
    }
}
