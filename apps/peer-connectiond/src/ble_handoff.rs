use std::{
    collections::HashMap,
    ffi::OsString,
    io::{self, BufRead, IsTerminal, Read},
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
#[cfg(windows)]
use peer_platform_windows::{
    LegacyStaAssociation, LegacyStaRecovery, LegacyStaStatus, WindowsWireless,
};
#[cfg(windows)]
use peer_runtime::bootstrap::production::P2pClientMode;
use peer_runtime::{
    PeerRuntime,
    bootstrap::{
        handoff::LanScope,
        production::{self, Mtu, P2p, Pair, Resume, SpakeInvitation, Verification},
    },
};

use crate::{PeerId, platform::Profile};

#[cfg(windows)]
pub(super) const USAGE: &str = "usage: peer-connectiond ble-handoff --mode pair|resume|provision --network lan|p2p --role central|peripheral --state-dir ABSOLUTE [--interface IPv4 --prefix N] [--adapter GUID] [--client-mode legacy_sta|native_gc] [--allow-uplink-change true|false] [--aep-file ABSOLUTE] [--frequency-mhz MHZ] [--wrong-credentials true] [--peer HEX] [--host IPv4:PORT] [--port PORT] [--dll ABSOLUTE] [--mtu 23|247|negotiated] [--prewarm true] [--udp-unavailable true] [--mib 8|100] [--timeout-ms N] (pair reads six digits from private stdin)\n       peer-connectiond ble-handoff --mode recover --network p2p --role central --adapter GUID --dll ABSOLUTE [--timeout-ms N] (Windows legacy station recovery)";
#[cfg(not(windows))]
pub(super) const USAGE: &str = "usage: peer-connectiond ble-handoff --mode pair|resume|provision --network lan|p2p --role central|peripheral --state-dir ABSOLUTE [--interface IPv4 --prefix N] [--adapter GUID] [--aep-file ABSOLUTE] [--frequency-mhz MHZ] [--heartbeat true] [--wrong-credentials true] [--peer HEX] [--host IPv4:PORT] [--port PORT] [--dll ABSOLUTE|--helper ABSOLUTE] [--mtu 23|247|negotiated] [--prewarm true] [--udp-unavailable true] [--mib 8|100] [--timeout-ms N] (pair reads six digits from private stdin)";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Pair,
    Resume,
    Provision,
    #[cfg(windows)]
    Recover,
}

struct Options {
    mode: Mode,
    responder: bool,
    p2p: bool,
    #[cfg(windows)]
    adapter: Option<String>,
    #[cfg(windows)]
    client_mode: Option<P2pClientMode>,
    #[cfg(windows)]
    aep_file: Option<PathBuf>,
    #[cfg(windows)]
    frequency: Option<u32>,
    #[cfg(target_os = "linux")]
    heartbeat: bool,
    wrong_credentials: bool,
    state: PathBuf,
    source: Ipv4Addr,
    prefix: u8,
    peer: Option<PeerId>,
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
        #[cfg(windows)]
        let recover = fields.get("--mode").is_some_and(|value| value == "recover");
        #[cfg(not(windows))]
        let recover = false;
        #[cfg(windows)]
        let has_client_mode = fields.contains_key("--client-mode");
        #[cfg(windows)]
        let has_uplink_consent = fields.contains_key("--allow-uplink-change");
        if recover
            && fields.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "--mode" | "--network" | "--role" | "--adapter" | "--dll" | "--timeout-ms"
                )
            })
        {
            return None;
        }
        let mut pull = |key: &str, default: &str| {
            fields
                .remove(key)
                .unwrap_or_else(|| default.into())
                .into_string()
                .ok()
        };
        let mode = match pull("--mode", "")?.as_str() {
            "pair" => Mode::Pair,
            "resume" => Mode::Resume,
            "provision" => Mode::Provision,
            #[cfg(windows)]
            "recover" => Mode::Recover,
            _ => return None,
        };
        let p2p = match pull("--network", "lan")?.as_str() {
            "lan" => false,
            "p2p" => true,
            _ => return None,
        };
        let responder = match pull("--role", "")?.as_str() {
            "central" => false,
            "peripheral" => true,
            _ => return None,
        };
        if recover && (!p2p || responder) {
            return None;
        }
        let state = PathBuf::from(pull("--state-dir", "")?);
        let source = pull("--interface", if p2p { "0.0.0.0" } else { "" })?
            .parse::<Ipv4Addr>()
            .ok()?;
        let prefix = pull("--prefix", if p2p { "0" } else { "" })?
            .parse::<u8>()
            .ok()?;
        if p2p {
            if !source.is_unspecified() || prefix != 0 || mode == Mode::Provision {
                return None;
            }
        } else if source.is_unspecified() || !(1..=32).contains(&prefix) {
            return None;
        }
        #[cfg(windows)]
        let adapter = match pull("--adapter", "")?.as_str() {
            "" if !p2p => None,
            guid if p2p && crate::p2p::adapter_guid(guid).is_ok() => Some(guid.to_owned()),
            _ => return None,
        };
        #[cfg(windows)]
        let client_mode = {
            let mode = pull("--client-mode", "legacy_sta")?;
            let change = pull("--allow-uplink-change", "false")?;
            match (
                p2p && !responder && !recover,
                mode.as_str(),
                change.as_str(),
            ) {
                (true, "legacy_sta", "false") => Some(P2pClientMode::LegacySta {
                    allow_uplink_change: false,
                }),
                (true, "legacy_sta", "true") => Some(P2pClientMode::LegacySta {
                    allow_uplink_change: true,
                }),
                (true, "native_gc", _) if !has_uplink_consent => Some(P2pClientMode::NativeGc),
                (false, _, _) if !has_client_mode && !has_uplink_consent => None,
                _ => return None,
            }
        };
        #[cfg(windows)]
        let aep_file = match pull("--aep-file", "")?.as_str() {
            "" => None,
            path if client_mode == Some(P2pClientMode::NativeGc)
                && PathBuf::from(path).is_absolute() =>
            {
                Some(PathBuf::from(path))
            }
            _ => return None,
        };
        #[cfg(windows)]
        let frequency =
            match pull("--frequency-mhz", "")?.as_str() {
                "" => None,
                value if p2p && responder => Some(value.parse().ok().filter(|mhz| {
                    peer_runtime::bootstrap::production::p2p_frequency_is_valid(*mhz)
                })?),
                _ => return None,
            };
        #[cfg(target_os = "linux")]
        let heartbeat = match (p2p, responder, pull("--heartbeat", "false")?.as_str()) {
            (_, _, "false") => false,
            (true, false, "true") => true,
            _ => return None,
        };
        #[cfg(target_os = "linux")]
        let credential_test = p2p && !responder;
        #[cfg(windows)]
        let credential_test = matches!(client_mode, Some(P2pClientMode::LegacySta { .. }));
        let wrong_credentials = match (
            credential_test,
            pull("--wrong-credentials", "false")?.as_str(),
        ) {
            (_, "false") => false,
            (true, "true") => true,
            _ => return None,
        };
        let peer = match pull("--peer", "")?.as_str() {
            "" if mode == Mode::Pair || recover => None,
            hex if mode != Mode::Pair && !recover => Some(hex.parse().ok()?),
            _ => return None,
        };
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
            || (!recover && !state.is_absolute())
            || (mode != Mode::Provision && !radio.as_ref().is_some_and(|path| path.is_absolute()))
            || (responder && remote.is_some())
            || (!responder && (mode == Mode::Provision || warm) != remote.is_some())
            || (!responder && (port != 0 || no_udp))
            || (mode != Mode::Resume && (warm || no_udp))
            || (p2p && (warm || remote.is_some()))
        {
            return None;
        }
        Some(Self {
            mode,
            responder,
            p2p,
            #[cfg(windows)]
            adapter,
            #[cfg(windows)]
            client_mode,
            #[cfg(windows)]
            aep_file,
            #[cfg(windows)]
            frequency,
            #[cfg(target_os = "linux")]
            heartbeat,
            wrong_credentials,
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
    match run(&options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Peer-supplied RPC rejection messages and endpoint errors are not logged.
            eprintln!("result=fail mode=ble-handoff {}", failure(&error));
            ExitCode::FAILURE
        }
    }
}

fn failure(error: &peer_runtime::Error) -> String {
    use peer_runtime::Error;
    let (reason, kind) = match error {
        Error::Io(error) => {
            let kind = error.kind();
            #[cfg(windows)]
            if let Some(detail) = peer_platform_windows::WindowsWireless::failure_status(error)
                .and_then(|status| match status.native {
                    Some((6, 1)) => Some("gc_correlation_missing"),
                    Some((6, 2)) => Some("gc_correlation_ambiguous"),
                    Some((6, 3)) => Some("gc_frequency_unavailable"),
                    Some((6, 4)) => Some("gc_frequency_mismatch"),
                    Some((6, 5)) => Some("gc_remote_mismatch"),
                    Some((6, 6)) => Some("gc_uplink_changed"),
                    Some((7, 1)) => Some("sta_recovery_pending"),
                    Some((7, 2)) => Some("sta_adapter_changed"),
                    Some((7, 3)) => Some("sta_association_busy"),
                    Some((7, 4)) => Some("sta_uplink_change_denied"),
                    Some((7, 5)) => Some("sta_original_profile_unsafe"),
                    Some((7, 6)) => Some("sta_target_changed"),
                    Some((7, 7)) => Some("sta_frequency_mismatch"),
                    Some((7, 8)) => Some("sta_route_unavailable"),
                    Some((7, 9)) => Some("sta_restoration_unconfirmed"),
                    _ => None,
                })
            {
                return format!("reason={detail} kind={kind:?}");
            }
            let reason = match kind {
                io::ErrorKind::PermissionDenied => "authentication_or_policy",
                io::ErrorKind::TimedOut => "deadline",
                io::ErrorKind::Interrupted => "cancelled_or_trust_changed",
                io::ErrorKind::NotConnected | io::ErrorKind::AddrNotAvailable => {
                    "route_unavailable"
                }
                _ => "io_or_ble",
            };
            return format!("reason={reason} kind={kind:?}");
        }
        Error::UntrustedPeer => ("untrusted_or_revoked", "UntrustedPeer"),
        Error::Timeout => ("deadline", "Timeout"),
        Error::Protocol(reason) => (*reason, "Protocol"),
        Error::SharedDial(error) => return failure(error),
        Error::Rejected { .. } => ("transport_or_storage", "Rejected"),
        Error::Disconnected => ("transport_or_storage", "Disconnected"),
        _ => ("transport_or_storage", "TransportOrStorage"),
    };
    format!("reason={reason} kind={kind}")
}

#[cfg(windows)]
fn read_aep(path: &std::path::Path) -> io::Result<String> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid AEP selection file");
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(1027)
        .read_to_end(&mut bytes)?;
    let value = str::from_utf8(&bytes).map_err(|_| invalid())?;
    let value = value
        .strip_suffix("\r\n")
        .or_else(|| value.strip_suffix('\n'))
        .unwrap_or(value);
    if !(1..=1024).contains(&value.len()) || value.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::failure;
    use peer_runtime::Error;
    use std::io;

    #[test]
    fn failure_reports_only_static_categories() {
        let error = io::Error::new(io::ErrorKind::ConnectionAborted, "private details");
        assert_eq!(
            failure(&Error::Io(error)),
            "reason=io_or_ble kind=ConnectionAborted"
        );
        assert_eq!(
            failure(&Error::Rejected {
                code: 7,
                message: "private peer text".into(),
            }),
            "reason=transport_or_storage kind=Rejected"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_p2p_selects_legacy_sta_by_default_and_requires_explicit_native_gc() {
        use super::{Options, P2pClientMode, PathBuf};
        use std::ffi::OsString;
        let parse = |role: &str, extra: &[&str]| {
            [
                "--mode",
                "pair",
                "--network",
                "p2p",
                "--role",
                role,
                "--state-dir",
                r"C:\test\state",
                "--dll",
                r"C:\test\notelink_windows.dll",
                "--adapter",
                "{01234567-89ab-cdef-fedc-ba9876543210}",
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>()
        };
        assert_eq!(
            Options::parse(parse("central", &[]).into_iter())
                .unwrap()
                .client_mode,
            Some(P2pClientMode::LegacySta {
                allow_uplink_change: false
            })
        );
        let opted_in = Options::parse(
            parse(
                "central",
                &[
                    "--allow-uplink-change",
                    "true",
                    "--wrong-credentials",
                    "true",
                ],
            )
            .into_iter(),
        )
        .unwrap();
        assert_eq!(
            opted_in.client_mode,
            Some(P2pClientMode::LegacySta {
                allow_uplink_change: true
            })
        );
        assert!(opted_in.wrong_credentials);
        let opts = Options::parse(
            parse(
                "central",
                &[
                    "--client-mode",
                    "native_gc",
                    "--aep-file",
                    r"C:\test\selection",
                ],
            )
            .into_iter(),
        )
        .expect("private explicit AEP file");
        assert_eq!(opts.client_mode, Some(P2pClientMode::NativeGc));
        assert_eq!(opts.aep_file, Some(PathBuf::from(r"C:\test\selection")));
        for extra in [
            ["--frequency-mhz", "5745"],
            ["--port", "18080"],
            ["--udp-unavailable", "true"],
            ["--aep-file", "relative"],
            ["--aep-file", r"C:\test\selection"],
            ["--allow-uplink-change", "yes"],
            ["--client-mode", ""],
        ] {
            assert!(Options::parse(parse("central", &extra).into_iter()).is_none());
        }
        assert!(
            Options::parse(
                parse(
                    "central",
                    &[
                        "--client-mode",
                        "native_gc",
                        "--allow-uplink-change",
                        "true",
                    ]
                )
                .into_iter()
            )
            .is_none()
        );
        assert_eq!(
            Options::parse(parse("peripheral", &[]).into_iter())
                .unwrap()
                .client_mode,
            None
        );
        for extra in [
            ["--aep-file", r"C:\test\selection"],
            ["--client-mode", "legacy_sta"],
            ["--allow-uplink-change", "false"],
        ] {
            assert!(Options::parse(parse("peripheral", &extra).into_iter()).is_none());
        }
    }

    #[cfg(windows)]
    #[test]
    fn station_recovery_rejects_handoff_only_options() {
        use super::{Mode, Options};
        use std::ffi::OsString;
        let parse = |role: &str, extra: &[&str]| {
            Options::parse(
                [
                    "--mode",
                    "recover",
                    "--network",
                    "p2p",
                    "--role",
                    role,
                    "--dll",
                    r"C:\test\notelink_windows.dll",
                    "--adapter",
                    "{01234567-89ab-cdef-fedc-ba9876543210}",
                ]
                .into_iter()
                .chain(extra.iter().copied())
                .map(OsString::from),
            )
        };
        assert!(
            parse("central", &["--timeout-ms", "2000"])
                .is_some_and(|opts| opts.mode == Mode::Recover)
        );
        assert!(parse("peripheral", &[]).is_none());
        for extra in [
            ["--state-dir", r"C:\test\state"],
            ["--client-mode", "legacy_sta"],
            ["--allow-uplink-change", "false"],
            ["--mib", "8"],
            ["--wrong-credentials", "false"],
        ] {
            assert!(parse("central", &extra).is_none());
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_measured_safe_station_outcomes_can_pass() {
        use super::LegacyStaRecovery::*;
        use super::{LegacyStaStatus, legacy_sta_clean, legacy_sta_fields, recovery_confirmed};
        let status = |changed, recovery| LegacyStaStatus {
            uplink_changed: changed,
            recovery,
            ..LegacyStaStatus::default()
        };
        let restored = status(Some(true), Some(Restored));
        assert!(legacy_sta_clean(restored));
        assert_eq!(
            legacy_sta_fields(restored),
            "windows_sta_preserved=false windows_uplink_changed=true windows_sta_restored=true recovery_pending=false windows_restore_status=restored"
        );
        let idle = status(Some(false), Some(PreviouslyDisconnected));
        assert!(legacy_sta_clean(idle));
        assert_eq!(
            legacy_sta_fields(idle),
            "windows_sta_preserved=true windows_uplink_changed=false windows_sta_restored=not_required recovery_pending=false windows_restore_status=previously_disconnected"
        );
        for outcome in [Pending, RestoreFailed, UserOverride] {
            assert!(!legacy_sta_clean(status(Some(true), Some(outcome))));
        }
        assert!(!legacy_sta_clean(status(None, Some(Restored))));
        assert!(!legacy_sta_clean(status(Some(false), Some(Restored))));
        // Startup can find a prepared intent before Windows actually switched.
        assert!(recovery_confirmed(status(Some(false), Some(Restored))));
        assert!(recovery_confirmed(idle));
        assert!(recovery_confirmed(restored));
        assert!(recovery_confirmed(status(None, None)));
        assert!(!recovery_confirmed(status(None, Some(Restored))));
        assert!(!recovery_confirmed(status(Some(true), None)));
        assert!(!recovery_confirmed(status(
            Some(true),
            Some(PreviouslyDisconnected)
        )));
        assert!(!legacy_sta_clean(status(
            Some(true),
            Some(PreviouslyDisconnected)
        )));
        assert!(
            legacy_sta_fields(status(Some(true), Some(Pending)))
                .ends_with("recovery_pending=true windows_restore_status=recovery_pending")
        );
    }
}

fn run(opts: &Options) -> Result<(), peer_runtime::Error> {
    #[cfg(windows)]
    if opts.mode == Mode::Recover {
        let platform = peer_platform_windows::WindowsPlatform::load(
            opts.radio.as_ref().expect("validated WLAN path"),
        )?;
        let driver = crate::p2p::wireless_driver(
            &platform,
            opts.adapter.as_deref().expect("validated WFD adapter"),
            peer_platform::WifiRole::LegacySta,
        )?
        .with_legacy_sta_handoff(false);
        let (executor, cancelled) = handoff_executor()?;
        let status = legacy_sta_startup(opts, &executor, &cancelled, &driver)?;
        if status.recovery.is_none() {
            println!("result=pass operation=windows_sta_recovery journal=absent");
        } else {
            println!(
                "result=pass operation=windows_sta_recovery {}",
                legacy_sta_fields(status)
            );
        }
        return Ok(());
    }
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
    let (executor, cancelled) = handoff_executor()?;
    if opts.p2p {
        return run_p2p(opts, &executor, &runtime, cancelled);
    }
    let lease = crate::local::lease(opts.source.into())?;
    let scoped = runtime.on_local_interface(lease.clone())?;
    let lan = LanScope::new(scoped.clone(), opts.prefix)?;
    executor.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(200));
        while !lease.is_lost() {
            interval.tick().await;
            let watched = lease.clone();
            if tokio::task::spawn_blocking(move || watched.refresh_loss())
                .await
                .is_err()
            {
                lease.loss().mark_lost();
                break;
            }
        }
    });
    if opts.mode == Mode::Provision {
        return provision(opts, &executor, &lan, &cancelled);
    }
    let path = opts.radio.as_ref().expect("validated BLE path");
    #[cfg(target_os = "linux")]
    let ble = peer_platform_kindle::KindleBleDriver::new(path.clone())?;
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
    let report = verify_radio(opts, &executor, &lan, driver, generation, cancelled);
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
    let peer = PeerId(report.peer_id());
    if !opts.responder && opts.mode == Mode::Resume {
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
            .block_on(app.remember(peer, endpoint, None))
            .map_err(|_| peer_runtime::Error::Protocol("verified endpoint could not be saved"))?;
    }
    if opts.mode == Mode::Pair {
        println!(
            "pair=complete exporter_proof=true pins_confirmed=true local_peer_id={} remote_peer_id={peer}",
            PeerId(lan.runtime().peer_id())
        );
    }
    println!("{report}");
    Ok(())
}

fn handoff_executor() -> io::Result<(tokio::runtime::Runtime, Arc<AtomicBool>)> {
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
    Ok((executor, cancelled))
}

#[cfg(windows)]
fn legacy_sta_startup(
    opts: &Options,
    executor: &tokio::runtime::Runtime,
    cancelled: &Arc<AtomicBool>,
    driver: &WindowsWireless,
) -> Result<LegacyStaStatus, peer_runtime::Error> {
    use peer_runtime::Error;
    let attempt = peer_platform::WirelessAttempt::new(1, 1, Instant::now() + opts.timeout);
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Disconnected);
    }
    let signal = cancelled.clone();
    let watched = attempt.clone();
    let stop = executor.spawn(async move {
        while !signal.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        watched.cancel();
    });
    let result = (|| {
        let result = driver.recover_legacy_sta(&attempt);
        let status = driver.legacy_sta_status();
        if result.is_err() || status.recovery.is_some() {
            println!("stage=windows_sta_recovery {}", legacy_sta_fields(status));
        }
        let recovered = result?;
        if !recovery_confirmed(recovered) {
            return Err(Error::Protocol(
                "Windows station recovery requires attention",
            ));
        }
        if opts.mode == Mode::Recover {
            return Ok(recovered);
        }
        let result = driver.legacy_sta_preflight(&attempt);
        let association = driver.legacy_sta_status().association;
        let association = match association {
            Some(LegacyStaAssociation::Idle) => "idle",
            Some(LegacyStaAssociation::AssociatedRecoverable) => "associated_recoverable",
            None => "unknown",
        };
        println!(
            "stage=windows_sta_preflight client=legacy_sta windows_sta_association={association}"
        );
        let preflight = result?;
        if preflight.association.is_none() {
            return Err(Error::Protocol(
                "Windows station preflight was not verified",
            ));
        }
        Ok(preflight)
    })();
    stop.abort();
    result.and_then(|status| {
        attempt.check()?;
        Ok(status)
    })
}

#[cfg(windows)]
fn legacy_sta_fields(status: LegacyStaStatus) -> String {
    use LegacyStaRecovery::{
        Pending, PreviouslyDisconnected, RestoreFailed, Restored, UserOverride,
    };
    let (restored, recovery_pending, restore_status) = match status.recovery {
        Some(Restored) => ("true", false, "restored"),
        Some(PreviouslyDisconnected) => ("not_required", false, "previously_disconnected"),
        Some(UserOverride) => ("false", false, "user_override"),
        Some(Pending) => ("false", true, "recovery_pending"),
        Some(RestoreFailed) => ("false", true, "restore_failed"),
        None => ("unknown", false, "unobserved"),
    };
    let (preserved, changed) = match status.uplink_changed {
        Some(true) => ("false", "true"),
        Some(false) => ("true", "false"),
        None => ("unknown", "unknown"),
    };
    format!(
        "windows_sta_preserved={preserved} windows_uplink_changed={changed} windows_sta_restored={restored} recovery_pending={recovery_pending} windows_restore_status={restore_status}"
    )
}

#[cfg(windows)]
fn recovery_confirmed(status: LegacyStaStatus) -> bool {
    // A crash before submission can leave an intent with an untouched original
    // profile. An unknown displacement history must not become a clean pass.
    legacy_sta_clean(status)
        || matches!(
            (status.uplink_changed, status.recovery),
            (None, None) | (Some(false), Some(LegacyStaRecovery::Restored))
        )
}

#[cfg(windows)]
fn legacy_sta_clean(status: LegacyStaStatus) -> bool {
    matches!(
        (status.uplink_changed, status.recovery),
        (Some(true), Some(LegacyStaRecovery::Restored))
            | (Some(false), Some(LegacyStaRecovery::PreviouslyDisconnected))
    )
}

fn run_p2p(
    opts: &Options,
    executor: &tokio::runtime::Runtime,
    runtime: &PeerRuntime,
    cancelled: Arc<AtomicBool>,
) -> Result<(), peer_runtime::Error> {
    let path = opts.radio.as_ref().expect("validated BLE path");
    #[cfg(target_os = "linux")]
    if opts.responder {
        return Err(peer_runtime::Error::Protocol("Kindle supports BLE central"));
    }
    #[cfg(target_os = "linux")]
    let heartbeat = opts.heartbeat;
    #[cfg(windows)]
    let heartbeat = false;
    #[cfg(windows)]
    let platform = peer_platform_windows::WindowsPlatform::load_for_ble_handoff(path)?;
    #[cfg(windows)]
    let aep = opts.aep_file.as_deref().map(read_aep).transpose()?;
    #[cfg(windows)]
    let aep_selection = if aep.is_some() {
        "explicit"
    } else {
        "automatic"
    };
    #[cfg(windows)]
    let wireless = {
        use peer_platform::WifiRole;
        let role = match opts.client_mode {
            None => WifiRole::P2pGo,
            Some(P2pClientMode::NativeGc) => WifiRole::P2pClient,
            Some(P2pClientMode::LegacySta { .. }) => WifiRole::LegacySta,
        };
        let driver = crate::p2p::wireless_driver(
            &platform,
            opts.adapter.as_deref().expect("validated WFD adapter"),
            role,
        )?;
        let driver = if let Some(P2pClientMode::LegacySta {
            allow_uplink_change,
        }) = opts.client_mode
        {
            let driver = driver.with_legacy_sta_handoff(allow_uplink_change);
            legacy_sta_startup(opts, executor, &cancelled, &driver)?;
            driver
        } else {
            driver.with_handoff_diagnostics(aep, |line| println!("{line}"))
        };
        Arc::new(driver)
    };
    let invitation = (opts.mode == Mode::Pair)
        .then(|| read_private_invitation(opts.timeout, heartbeat))
        .transpose()?;
    #[cfg(windows)]
    let ble = platform.ble()?;
    #[cfg(target_os = "linux")]
    let ble = Arc::new(peer_platform_kindle::KindleBleDriver::new(path.clone())?);
    #[cfg(target_os = "linux")]
    let wireless = Arc::new({
        let driver = peer_platform_kindle::KindleGroupDriver::default();
        if heartbeat {
            crate::kindle_lease::with_handoff_heartbeat(driver)?
        } else {
            driver
        }
    });
    let network = P2p {
        driver: wireless.clone(),
        port: opts.responder.then_some(opts.port),
        #[cfg(windows)]
        client_mode: opts.client_mode,
        #[cfg(target_os = "linux")]
        client_mode: None,
        #[cfg(windows)]
        preferred_frequency_mhz: opts.frequency,
        #[cfg(target_os = "linux")]
        preferred_frequency_mhz: None,
        udp_unavailable: opts.no_udp,
        wrong_credentials: opts.wrong_credentials,
    };
    let bytes = opts.mib * 1024 * 1024;
    let deadline = Instant::now() + opts.timeout;
    let cancelled = Arc::new(move || cancelled.load(Ordering::Acquire));
    #[cfg(windows)]
    let mut ble_stopped = false;
    let mut progress = |line: &str| {
        #[cfg(windows)]
        if line.starts_with("stage=ble_stopped ") {
            ble_stopped = true;
        }
        println!("{line}");
        Ok(())
    };
    let generation = BleGeneration(1);
    let verified = if let Some(invitation) = invitation {
        production::verify_p2p_pair(
            executor,
            runtime,
            Pair {
                ble: &*ble,
                generation,
                mtu: opts.mtu,
                invitation,
                deadline,
                cancelled,
            },
            &network,
            bytes,
            &mut progress,
        )
    } else {
        production::verify_p2p_resume(
            executor,
            runtime,
            &Resume {
                ble: &*ble,
                generation,
                mtu: opts.mtu,
                peer: opts.peer.expect("validated Resume peer").0,
                deadline,
                cancelled: &*cancelled,
            },
            &network,
            bytes,
            &mut progress,
        )
    };
    #[cfg(windows)]
    let sta_fields = if matches!(opts.client_mode, Some(P2pClientMode::LegacySta { .. })) {
        let status = wireless.legacy_sta_status();
        let fields = legacy_sta_fields(status);
        if verified.is_err() && ble_stopped {
            println!("stage=windows_sta_cleanup client=legacy_sta ble_stopped=true {fields}");
        }
        if verified.is_ok() && !legacy_sta_clean(status) {
            println!("stage=windows_sta_cleanup client=legacy_sta ble_stopped=true {fields}");
            return Err(peer_runtime::Error::Protocol(
                "Windows station cleanup was not verified",
            ));
        }
        Some(fields)
    } else {
        None
    };
    let verified = verified?;
    if opts.mode == Mode::Pair {
        println!(
            "pair=complete exporter_proof=true pins_confirmed=true local_peer_id={} remote_peer_id={}",
            PeerId(runtime.peer_id()),
            PeerId(verified.peer_id()),
        );
    }
    #[cfg(target_os = "linux")]
    println!("{verified} wlan0_preserved=true");
    #[cfg(windows)]
    if opts.responder {
        println!("{verified} sta_preserved=true");
    } else if let Some(fields) = sta_fields {
        println!("{verified} client=legacy_sta {fields}");
    } else {
        println!("stage=gc_cleanup_complete");
        println!("{verified} client=native_gc aep_selection={aep_selection} sta_preserved=true");
    }
    Ok(())
}

fn provision(
    opts: &Options,
    executor: &tokio::runtime::Runtime,
    lan: &LanScope,
    cancelled: &AtomicBool,
) -> Result<(), peer_runtime::Error> {
    let peer = opts.peer.expect("validated pinned mode");
    let result = executor.block_on(async {
        let operation = async {
            if let Some(remote) = opts.remote {
                lan.check_destination(remote)?;
                lan.runtime()
                    .client()
                    .provision_ble_psk(remote.into(), peer.0)
                    .await
            } else {
                let host = lan
                    .runtime()
                    .arm_ble_provisioning(SocketAddrV4::new(opts.source, opts.port).into(), peer.0)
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
    result
}

fn verify_radio(
    opts: &Options,
    executor: &tokio::runtime::Runtime,
    lan: &LanScope,
    driver: &dyn BleDriver,
    generation: BleGeneration,
    cancelled: Arc<AtomicBool>,
) -> Result<peer_runtime::bootstrap::handoff::Report, peer_runtime::Error> {
    let deadline = Instant::now() + opts.timeout;
    let cancelled = Arc::new(move || cancelled.load(Ordering::Acquire));
    let mut progress = |line: &str| {
        println!("{line}");
        Ok(())
    };
    let bytes = opts.mib * 1024 * 1024;
    if let Some(peer) = opts.peer {
        let resume = Resume {
            ble: driver,
            generation,
            mtu: opts.mtu,
            peer: peer.0,
            deadline,
            cancelled: &*cancelled,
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
        production::verify(executor, lan, &resume, scenario, bytes, &mut progress)
    } else {
        let invitation = read_invitation(opts.timeout)?;
        production::verify_pair(
            executor,
            lan,
            Pair {
                ble: driver,
                generation,
                mtu: opts.mtu,
                invitation,
                deadline: Instant::now() + opts.timeout,
                cancelled,
            },
            opts.responder.then_some(opts.port),
            bytes,
            &mut progress,
        )
    }
}

fn read_invitation(timeout: Duration) -> Result<SpakeInvitation, peer_runtime::Error> {
    read_private_invitation(timeout, false)
}

fn read_private_invitation(
    timeout: Duration,
    heartbeat_follows: bool,
) -> Result<SpakeInvitation, peer_runtime::Error> {
    let input = io::stdin();
    if input.is_terminal() {
        return Err(peer_runtime::Error::Protocol("pair_requires_private_stdin"));
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(9));
    let mut bounded = input.lock().take(9);
    if heartbeat_follows {
        bounded.read_until(b'\n', &mut bytes)?;
        if bytes.last() != Some(&b'\n') {
            return Err(peer_runtime::Error::Protocol("invalid_private_invitation"));
        }
    } else {
        bounded.read_to_end(&mut bytes)?;
    }
    let digits = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(&bytes);
    let code = std::str::from_utf8(digits)
        .map_err(|_| peer_runtime::Error::Protocol("invalid_private_invitation"))?;
    SpakeInvitation::new(code, timeout)
        .map_err(|_| peer_runtime::Error::Protocol("invalid_private_invitation"))
}
