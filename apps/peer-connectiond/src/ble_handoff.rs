use std::{
    collections::HashMap,
    ffi::OsString,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use peer_platform::{BleDriver, BleGeneration};
use peer_runtime::{
    PeerRuntime,
    bootstrap::{
        handoff::LanScope,
        production::{self, Mtu, Resume, Verification},
    },
};

use crate::{PeerId, platform::Profile};

const USAGE: &str = "usage: peer-connectiond ble-handoff --mode resume|provision --network lan --role central|peripheral --state-dir ABSOLUTE --interface IPv4 --prefix N --peer HEX [--host IPv4:PORT] [--port PORT] [--dll ABSOLUTE|--helper ABSOLUTE] [--mtu 23|247|negotiated] [--prewarm true] [--udp-unavailable true] [--mib 8|100] [--timeout-ms N]";

struct Options {
    provision: bool,
    responder: bool,
    state: PathBuf,
    source: Ipv4Addr,
    prefix: u8,
    peer: PeerId,
    remote: Option<SocketAddrV4>,
    port: u16,
    radio: Option<PathBuf>,
    mtu: Mtu,
    warm: bool,
    no_udp: bool,
    mib: u64,
    timeout: Duration,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let mut fields = HashMap::new();
        while let Some(key) = args.next() {
            if fields
                .insert(key.into_string().ok()?, args.next()?)
                .is_some()
            {
                return None;
            }
        }
        let mut pull = |key: &str, default: &str| {
            fields
                .remove(key)
                .unwrap_or_else(|| default.into())
                .into_string()
                .ok()
        };
        let provision = match pull("--mode", "")?.as_str() {
            "resume" => false,
            "provision" => true,
            _ => return None,
        };
        if pull("--network", "")? != "lan" {
            return None;
        }
        let responder = match pull("--role", "")?.as_str() {
            "central" => false,
            "peripheral" => true,
            _ => return None,
        };
        let state = PathBuf::from(pull("--state-dir", "")?);
        let source = pull("--interface", "")?.parse().ok()?;
        let prefix = pull("--prefix", "")?
            .parse::<u8>()
            .ok()
            .filter(|n| (1..=32).contains(n))?;
        let peer = pull("--peer", "")?.parse().ok()?;
        let remote = match pull("--host", "")?.as_str() {
            "" => None,
            endpoint => Some(endpoint.parse().ok()?),
        };
        let port = pull("--port", "0")?.parse().ok()?;
        let mtu = match pull("--mtu", "negotiated")?.as_str() {
            "23" => Mtu::Force23,
            "247" => Mtu::Cap247,
            "negotiated" => Mtu::Negotiated,
            _ => return None,
        };
        let warm = pull("--prewarm", "false")?.parse().ok()?;
        let no_udp = pull("--udp-unavailable", "false")?.parse().ok()?;
        let mib = pull("--mib", "8")?
            .parse()
            .ok()
            .filter(|n| matches!(n, 8 | 100))?;
        let timeout = pull("--timeout-ms", "90000")?
            .parse()
            .ok()
            .filter(|n| (100..=120_000).contains(n))
            .map(Duration::from_millis)?;
        let radio = fields
            .remove(if cfg!(windows) { "--dll" } else { "--helper" })
            .map(PathBuf::from);
        if !fields.is_empty()
            || !state.is_absolute()
            || (!provision && !radio.as_ref().is_some_and(|path| path.is_absolute()))
            || (responder && remote.is_some())
            || (!responder && (provision || warm) != remote.is_some())
            || (!responder && (port != 0 || no_udp))
            || (provision && (warm || no_udp))
        {
            return None;
        }
        Some(Self {
            provision,
            responder,
            state,
            source,
            prefix,
            peer,
            remote,
            port,
            radio,
            mtu,
            warm,
            no_udp,
            mib,
            timeout,
        })
    }
}

pub(super) fn command(args: impl Iterator<Item = OsString>) -> ExitCode {
    let Some(options) = Options::parse(args) else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    match run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Peer-supplied RPC rejection messages and endpoint errors are not logged.
            eprintln!("result=fail mode=ble-handoff reason={}", failure(&error));
            ExitCode::FAILURE
        }
    }
}

fn failure(error: &peer_runtime::Error) -> &str {
    match error {
        peer_runtime::Error::Io(e) => match e.kind() {
            io::ErrorKind::PermissionDenied => "authentication_or_policy",
            io::ErrorKind::TimedOut => "deadline",
            io::ErrorKind::Interrupted => "cancelled_or_trust_changed",
            io::ErrorKind::NotConnected | io::ErrorKind::AddrNotAvailable => "route_unavailable",
            _ => "io_or_ble",
        },
        peer_runtime::Error::UntrustedPeer => "untrusted_or_revoked",
        peer_runtime::Error::Timeout => "deadline",
        peer_runtime::Error::Protocol(reason) => reason,
        _ => "transport_or_storage",
    }
}

fn run(opts: Options) -> Result<(), peer_runtime::Error> {
    let profile = if cfg!(target_os = "linux") {
        Profile::Kindle
    } else {
        Profile::Default
    };
    let directory = opts.state.join("runtime");
    peer_ipc::ensure_private_dir(&opts.state)?;
    peer_ipc::ensure_private_dir(&directory)?;
    let runtime = if profile.compact() {
        PeerRuntime::open_compact(&directory)?
    } else {
        PeerRuntime::open(&directory)?
    };
    let runtime = crate::tuning::configure(runtime, profile.compact())
        .map_err(peer_runtime::Error::Protocol)?;
    let scoped = runtime.on_local_interface(crate::local::lease(opts.source.into())?)?;
    let lan = LanScope::new(scoped.clone(), opts.prefix)?;
    let executor = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let signal = cancelled.clone();
    executor.spawn(async move {
        crate::stop_signal().await;
        signal.store(true, Ordering::Release);
    });
    if opts.provision {
        let result = executor.block_on(async {
            let operation = async {
                if let Some(remote) = opts.remote {
                    lan.check_destination(remote)?;
                    scoped
                        .client()
                        .provision_ble_psk(remote.into(), opts.peer.0)
                        .await
                } else {
                    let host = scoped
                        .arm_ble_provisioning(
                            SocketAddrV4::new(opts.source, opts.port).into(),
                            opts.peer.0,
                        )
                        .await?;
                    println!("provision=armed listening={}", host.local_addr()?);
                    host.provision().await
                }
            };
            tokio::select! {
                biased;
                () = async {
                    while !cancelled.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                } => Err(peer_runtime::Error::Disconnected),
                result = tokio::time::timeout(opts.timeout, operation) =>
                    result.map_err(|_| peer_runtime::Error::Timeout)?,
            }
        });
        println!(
            "provision={}",
            if result.is_ok() {
                "complete"
            } else {
                "incomplete retry_both=true"
            }
        );
        return result;
    }
    let path = opts.radio.expect("validated BLE path");
    #[cfg(target_os = "linux")]
    let ble = peer_platform_kindle::KindleBleDriver::new(path)?;
    #[cfg(target_os = "linux")]
    if opts.responder {
        return Err(peer_runtime::Error::Protocol("Kindle supports BLE central"));
    }
    #[cfg(windows)]
    let platform = peer_platform_windows::WindowsPlatform::load_for_ble_handoff(path)?;
    #[cfg(windows)]
    let windows_ble = platform.ble()?;
    #[cfg(windows)]
    let ble = windows_ble.as_ref();
    #[cfg(windows)]
    let driver: &dyn BleDriver = ble;
    #[cfg(target_os = "linux")]
    let driver: &dyn BleDriver = &ble;
    let generation = BleGeneration(1);
    let resume = Resume {
        ble: driver,
        generation,
        mtu: opts.mtu,
        peer: opts.peer.0,
        deadline: Instant::now() + opts.timeout,
        cancelled: &|| cancelled.load(Ordering::Acquire),
    };
    let scenario = if opts.responder {
        Verification::Peripheral {
            port: opts.port,
            warm: opts.warm,
            udp_unavailable: opts.no_udp,
        }
    } else {
        Verification::Central { warm: opts.remote }
    };
    let report = production::verify(
        &executor,
        &lan,
        &resume,
        scenario,
        opts.mib * 1024 * 1024,
        &mut |line| {
            println!("{line}");
            Ok(())
        },
    );
    #[cfg(target_os = "linux")]
    if let Some(timing) = ble.timing(generation)
        && let Some([scan, connect, param, discover, mtu, subscribe]) = timing.phases_ms
    {
        println!(
            "kindle_cold_start_ms={} scan_ms={scan} connect_ms={connect} param_ms={param} discover_ms={discover} mtu_ms={mtu} subscribe_ms={subscribe}",
            timing.cold_start.as_millis()
        );
    }
    let report = report?;
    if !opts.responder {
        let endpoint = report.endpoint().into();
        let app = Arc::new(crate::App::new(
            scoped,
            endpoint,
            endpoint,
            None,
            &directory,
            crate::platform::Platform::start(profile),
        )?);
        executor
            .block_on(app.remember(opts.peer, endpoint, None))
            .map_err(|_| peer_runtime::Error::Protocol("verified endpoint could not be saved"))?;
    }
    println!("{report}");
    Ok(())
}
