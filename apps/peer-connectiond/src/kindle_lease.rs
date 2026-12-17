use std::{
    ffi::OsString,
    io::{self, BufRead, IsTerminal, Read},
    net::Ipv4Addr,
    process::ExitCode,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use peer_platform::{WifiRole, WirelessAttempt, WirelessDriver, WirelessLease, WirelessPlan};
use peer_platform_kindle::{GroupChannel, KindleGroupDriver};
use peer_runtime::PeerRuntime;
use zeroize::Zeroizing;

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

fn channel(value: &str) -> Option<GroupChannel> {
    match value {
        "same" => Some(GroupChannel::Same),
        "auto" => Some(GroupChannel::Auto),
        value => value.parse().ok().map(GroupChannel::Frequency),
    }
}

async fn acquire(options: GroupOptions) -> io::Result<Arc<dyn WirelessLease>> {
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
            let _ = result.send(prepare(&options, &preparing));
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

fn prepare(
    options: &GroupOptions,
    attempt: &WirelessAttempt,
) -> io::Result<Arc<dyn WirelessLease>> {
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
    ready.recv_timeout(HEARTBEAT).map_err(io::Error::other)?;
    Ok(move || {
        last.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|at| at.elapsed() < HEARTBEAT)
    })
}

fn echo_pulse() -> bool {
    use io::Write as _;
    let mut output = io::stdout().lock();
    output
        .write_all(b"beat\n")
        .and_then(|()| output.flush())
        .is_ok()
}

async fn close(lease: Arc<dyn WirelessLease>) -> io::Result<()> {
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
