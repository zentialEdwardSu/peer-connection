use std::{
    ffi::OsString,
    io::{self, BufRead, IsTerminal, Read},
    net::{Ipv4Addr, SocketAddrV4},
    process::ExitCode,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use peer_platform::{WifiRole, WirelessAttempt, WirelessDriver, WirelessLease, WirelessPlan};
use peer_platform_kindle::{GroupChannel, KindleGroupDriver};
use peer_runtime::PeerRuntime;
use zeroize::Zeroizing;

pub(super) const USAGE: &str = "usage: peer-connectiond kindle-lease-test OWNER_IPV4 [--frequency same|auto|MHZ] [--heartbeat] [--probe-port PORT]";
const SETUP: Duration = Duration::from_secs(90);
const HEARTBEAT: Duration = Duration::from_secs(3);

pub(super) struct GroupOptions {
    pub owner: Ipv4Addr,
    pub channel: GroupChannel,
    pub heartbeat: bool,
}

#[derive(Default)]
pub(super) struct GroupFlags {
    owner: Option<Ipv4Addr>,
    channel: Option<GroupChannel>,
    heartbeat: bool,
}

impl GroupFlags {
    pub(super) fn read_flag(
        &mut self,
        flag: &str,
        args: &mut impl Iterator<Item = OsString>,
    ) -> Result<(), &'static str> {
        match flag {
            "--kindle-group-owner" => {
                self.owner = Some(
                    args.next()
                        .and_then(|value| value.to_str()?.parse::<Ipv4Addr>().ok())
                        .filter(Ipv4Addr::is_private)
                        .ok_or(super::USAGE)?,
                );
            }
            "--kindle-group-frequency" => {
                self.channel = Some(
                    args.next()
                        .as_deref()
                        .and_then(std::ffi::OsStr::to_str)
                        .and_then(channel)
                        .ok_or(super::USAGE)?,
                );
            }
            "--kindle-group-heartbeat" => self.heartbeat = true,
            _ => return Err(super::USAGE),
        }
        Ok(())
    }

    pub(super) fn finish(self, available: bool) -> Result<Option<GroupOptions>, &'static str> {
        match self.owner {
            Some(owner) if available => Ok(Some(GroupOptions {
                owner,
                channel: self.channel.unwrap_or(GroupChannel::Same),
                heartbeat: self.heartbeat,
            })),
            None if self.channel.is_none() && !self.heartbeat => Ok(None),
            _ => Err(super::USAGE),
        }
    }
}

pub(super) async fn scope_runtime(
    runtime: PeerRuntime,
    options: &mut super::Options,
) -> Result<(PeerRuntime, Option<Arc<dyn WirelessLease>>), &'static str> {
    let Some(group) = options.kindle_group.take() else {
        return Ok((runtime, None));
    };
    let lease = acquire(group)
        .await
        .map_err(|_| "Kindle group lease acquisition failed")?;
    let source = lease.local_addr();
    for address in [&mut options.tcp, &mut options.discovery] {
        if !address.ip().is_unspecified() && address.ip() != source {
            return Err("listener address does not match the Kindle group lease");
        }
        address.set_ip(source);
    }
    options.interface = Some(source);
    let scoped = runtime
        .on_lease(lease.clone())
        .map_err(|_| "Kindle group lease lost")?;
    Ok((scoped, Some(lease)))
}

pub(super) async fn finish_group(
    lease: Option<Arc<dyn WirelessLease>>,
    result: Result<(), &'static str>,
) -> Result<(), &'static str> {
    if let Some(lease) = lease {
        return result.and(
            close(lease)
                .await
                .map_err(|_| "Kindle group lease cleanup failed"),
        );
    }
    result
}

pub(super) fn channel(value: &str) -> Option<GroupChannel> {
    match value {
        "same" => Some(GroupChannel::Same),
        "auto" => Some(GroupChannel::Auto),
        value => value.parse().ok().map(GroupChannel::Frequency),
    }
}

pub(super) fn command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut result = || -> io::Result<()> {
        let owner = args
            .next()
            .and_then(|v| v.to_str()?.parse().ok())
            .ok_or_else(invalid_options)?;
        let mut options = GroupOptions {
            owner,
            channel: GroupChannel::Same,
            heartbeat: false,
        };
        let mut port = None;
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--frequency") => {
                    options.channel = args
                        .next()
                        .as_deref()
                        .and_then(std::ffi::OsStr::to_str)
                        .and_then(channel)
                        .ok_or_else(invalid_options)?;
                }
                Some("--heartbeat") => options.heartbeat = true,
                Some("--probe-port") => {
                    port = Some(
                        args.next()
                            .and_then(|v| v.to_str()?.parse::<u16>().ok())
                            .filter(|port| *port != 0)
                            .ok_or_else(invalid_options)?,
                    );
                }
                _ => return Err(invalid_options()),
            }
        }
        let executor = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        executor.block_on(async {
            let lease = acquire(options).await?;
            let probe =
                port.map(|port| verify_connectivity(lease.clone(), SocketAddrV4::new(owner, port)));
            if let Some(probe) = probe {
                let connection = probe.await;
                let closed = close(lease.clone()).await;
                connection?;
                closed?;
            } else {
                close(lease.clone()).await?;
            }
            let frequency = lease
                .operating_frequency_mhz()
                .ok_or_else(|| io::Error::other("frequency unavailable"))?;
            println!(
                "source_ip={} frequency_mhz={frequency} wlan0_preserved=true",
                lease.local_addr()
            );
            Ok(())
        })
    };
    match result() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kindle-lease-test failed ({:?})\n{USAGE}", error.kind());
            ExitCode::FAILURE
        }
    }
}

pub(super) async fn acquire(options: GroupOptions) -> io::Result<Arc<dyn WirelessLease>> {
    if !options.owner.is_private() || io::stdin().is_terminal() {
        return Err(invalid_options());
    }
    let attempt = WirelessAttempt::new(1, 1, Instant::now() + SETUP);
    // A pipe on the original SSH transport may still be open when the daemon
    // stops. Do not tie executor shutdown to a blocking read on that pipe.
    let (result, prepared) = tokio::sync::oneshot::channel();
    let preparing = attempt.clone();
    std::thread::Builder::new()
        .name("kindle-group-prepare".into())
        .spawn(move || {
            let _ = result.send(prepare(options, &preparing));
        })?;
    tokio::select! {
        biased;
        () = super::stop_signal() => {
            attempt.cancel();
            Err(io::ErrorKind::Interrupted.into())
        }
        result = tokio::time::timeout(SETUP, prepared) => {
            match result {
                Ok(Ok(lease)) => lease,
                Ok(Err(error)) => Err(io::Error::other(error)),
                Err(_) => {
                    attempt.cancel();
                    Err(io::ErrorKind::TimedOut.into())
                }
            }
        }
    }
}

fn prepare(options: GroupOptions, attempt: &WirelessAttempt) -> io::Result<Arc<dyn WirelessLease>> {
    let input = io::stdin();
    let mut reader = input.lock();
    let ssid = read_line(&mut reader, 32)?;
    let mut passphrase = read_line(&mut reader, 64)?;
    drop(reader);
    attempt.check()?;
    let mut driver = KindleGroupDriver::new(options.channel);
    if options.heartbeat {
        driver = driver.with_original_heartbeat(start_heartbeat()?);
    }
    let mut plan = WirelessPlan::new(WifiRole::LegacySta);
    plan.remote = Some(options.owner.into());
    plan.ssid = Some(ssid.to_vec());
    plan.passphrase = Some(std::mem::take(&mut *passphrase));
    driver.prepare(attempt, &plan)
}

fn read_line(reader: &mut impl BufRead, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(max + 2));
    reader.take((max + 2) as u64).read_until(b'\n', &mut line)?;
    if line.pop() != Some(b'\n') {
        return Err(invalid_options());
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.is_empty() || line.len() > max {
        return Err(invalid_options());
    }
    Ok(line)
}

fn start_heartbeat() -> io::Result<impl Fn() -> bool + Send + Sync + 'static> {
    let (live, ready) = heartbeat_reader()?;
    ready.recv_timeout(HEARTBEAT).map_err(io::Error::other)?;
    Ok(live)
}

pub(super) fn with_handoff_heartbeat(driver: KindleGroupDriver) -> io::Result<KindleGroupDriver> {
    if io::stdin().is_terminal() {
        return Err(invalid_options());
    }
    let (live, _) = heartbeat_reader()?;
    Ok(driver.with_original_heartbeat(live))
}

fn heartbeat_reader() -> io::Result<(
    impl Fn() -> bool + Send + Sync + 'static,
    mpsc::Receiver<()>,
)> {
    let last = Arc::new(Mutex::new(None));
    let update = last.clone();
    let (received, ready) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("kindle-uplink-heartbeat".into())
        .spawn(move || {
            let input = io::stdin();
            let mut reader = input.lock();
            while read_line(&mut reader, 4).is_ok_and(|line| line.as_slice() == b"beat") {
                *update
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
                if !echo_pulse() {
                    break;
                }
                let _ = received.try_send(());
            }
            *update
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        })?;
    let live = move || {
        last.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|at| at.elapsed() < HEARTBEAT)
    };
    Ok((live, ready))
}

fn echo_pulse() -> bool {
    use io::Write as _;
    let mut output = io::stdout().lock();
    output
        .write_all(b"beat\n")
        .and_then(|()| output.flush())
        .is_ok()
}

async fn verify_connectivity(
    lease: Arc<dyn WirelessLease>,
    endpoint: SocketAddrV4,
) -> io::Result<()> {
    let mut loss = lease.loss().subscribe();
    let connect = async {
        let socket = tokio::task::spawn_blocking(move || lease.tcp_socket())
            .await
            .map_err(io::Error::other)??;
        socket.set_nonblocking(true)?;
        let socket = tokio::net::TcpSocket::from_std_stream(socket.into());
        let _ = socket.connect(endpoint.into()).await?;
        Ok(())
    };
    tokio::select! {
        biased;
        _ = loss.wait_for(|lost| *lost) => Err(io::ErrorKind::NotConnected.into()),
        result = tokio::time::timeout(Duration::from_secs(5), connect) =>
            result.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?,
    }
}

pub(super) async fn close(lease: Arc<dyn WirelessLease>) -> io::Result<()> {
    tokio::task::spawn_blocking(move || {
        lease.close()?;
        lease.close()
    })
    .await
    .map_err(io::Error::other)?
}

fn invalid_options() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid Kindle group options or private input",
    )
}

pub(super) fn legacy_command() -> ExitCode {
    use std::os::unix::process::CommandExt;
    let mut args = std::env::args_os().skip(2).collect::<Vec<_>>();
    let heartbeat = args.last().is_some_and(|arg| arg == "--heartbeat");
    if heartbeat {
        args.pop();
    }
    let parsed = match args.as_slice() {
        [ip] => ip
            .to_str()
            .and_then(|s| s.parse().ok())
            .map(|ip| (ip, GroupChannel::Auto)),
        [ip, mhz] => ip
            .to_str()
            .and_then(|s| s.parse().ok())
            .zip(mhz.to_str().and_then(channel)),
        _ => None,
    };
    let Some((owner, mhz)) = parsed else {
        eprintln!(
            "usage: peer-connectiond kindle-group OWNER_IPV4 [auto|same|GROUP_MHZ] [--heartbeat]"
        );
        return ExitCode::FAILURE;
    };
    let error = match std::env::current_exe()
        .and_then(|exe| peer_platform_kindle::group_command(&exe, owner, mhz, heartbeat))
    {
        Ok(mut command) => command.exec(),
        Err(error) => error,
    };
    eprintln!("kindle-group: {error}");
    ExitCode::FAILURE
}
