use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

use peer_platform::{BleDriver, BleFailure, BleGeneration};
use peer_platform_kindle::{
    KindleBleDriver, KindleBleFailure, KindleBleFailureStage, KindleBleTiming,
};
use peer_runtime::bootstrap::diagnostic::{Mode, Mtu, Secrets, central_round, echo_central_round};
use tokio::signal::unix::{SignalKind, signal};

pub(super) const USAGE: &str = "usage: peer-connectiond ble-kindle-test --helper ABSOLUTE_PATH --mode echo|pair|resume --mtu 23|247|negotiated --rounds 1..30 [--secret-file ABSOLUTE_PATH]";

struct Options {
    helper: PathBuf,
    secure_mode: Option<Mode>,
    mtu: Mtu,
    rounds: u8,
    secret_file: Option<PathBuf>,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let mut helper = None;
        let mut mode = None;
        let mut mtu = None;
        let mut rounds = None;
        let mut secret_file = None;
        while let Some(flag) = args.next() {
            let value = args.next()?;
            match flag.to_str() {
                Some("--helper") if helper.is_none() => helper = Some(absolute_path(value)?),
                Some("--mode") if mode.is_none() => {
                    mode = Some(match value.to_str()? {
                        "echo" => None,
                        "pair" => Some(Mode::Pair),
                        "resume" => Some(Mode::Resume),
                        _ => return None,
                    });
                }
                Some("--mtu") if mtu.is_none() => {
                    mtu = Some(match value.to_str()? {
                        "23" => Mtu::Force23,
                        "247" => Mtu::Cap247,
                        "negotiated" => Mtu::Negotiated,
                        _ => return None,
                    });
                }
                Some("--rounds") if rounds.is_none() => {
                    let count = value.to_str()?;
                    if count.starts_with('0') || !count.bytes().all(|byte| byte.is_ascii_digit()) {
                        return None;
                    }
                    let number = count.parse().ok()?;
                    if !(1..=30).contains(&number) {
                        return None;
                    }
                    rounds = Some(number);
                }
                Some("--secret-file") if secret_file.is_none() => {
                    secret_file = Some(absolute_path(value)?);
                }
                _ => return None,
            }
        }
        let secure_mode = mode?;
        if secure_mode.is_some() != secret_file.is_some() {
            return None;
        }
        Some(Self {
            helper: helper?,
            secure_mode,
            mtu: mtu?,
            rounds: rounds?,
            secret_file,
        })
    }
}

fn absolute_path(value: OsString) -> Option<PathBuf> {
    let path = PathBuf::from(value);
    path.is_absolute().then_some(path)
}

pub(super) fn command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let first = args.next();
    if first
        .as_ref()
        .is_some_and(|flag| flag == "--help" || flag == "-h")
        && args.next().is_none()
    {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some(options) = Options::parse(first.into_iter().chain(args)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => ExitCode::from(130),
        Err(error) => {
            eprintln!("Kindle BLE test failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: Options) -> io::Result<()> {
    let Options {
        helper,
        secure_mode,
        mtu,
        rounds,
        secret_file,
    } = options;
    let mut secrets = secret_file
        .zip(secure_mode)
        .map(|(path, mode)| Secrets::read(&path, mode, rounds))
        .transpose()?;
    let driver = Arc::new(KindleBleDriver::new(helper)?);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut sigint = signal(SignalKind::interrupt())?;
            let mut sigterm = signal(SignalKind::terminate())?;
            let cancelled = Arc::new(AtomicBool::new(false));
            let generation = Arc::new(AtomicU8::new(0));
            let mut worker = tokio::task::spawn_blocking({
                let driver = Arc::clone(&driver);
                let cancelled = Arc::clone(&cancelled);
                let generation = Arc::clone(&generation);
                move || {
                    let cancelled = || cancelled.load(Ordering::Acquire);
                    let mut completed = 0;
                    let mut passed = 0;
                    let result = (|| {
                        for round in 1..=rounds {
                            generation.store(round, Ordering::Release);
                            if cancelled() {
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            let scope = BleGeneration(u64::from(round));
                            let result = match &mut secrets {
                                Some(secrets) => {
                                    central_round(&*driver, scope, secrets, round, mtu, &cancelled)
                                }
                                None => echo_central_round(&*driver, scope, round, mtu, &cancelled),
                            };
                            let timing = driver.timing(scope);
                            let failure = driver.failure(scope);
                            completed += 1;
                            match result {
                                Ok(line) => {
                                    passed += 1;
                                    print_round(&line, timing, failure);
                                }
                                Err(error) => {
                                    print_round(&error.to_string(), timing, failure);
                                    return Err(io::Error::new(
                                        error.kind(),
                                        "diagnostic round failed",
                                    ));
                                }
                            }
                        }
                        Ok(())
                    })();
                    println!("summary completed={completed} passed={passed} requested={rounds}");
                    result
                }
            });
            tokio::select! {
                biased;
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
                result = &mut worker => return result.map_err(io::Error::other)?,
            }
            cancelled.store(true, Ordering::Release);
            let scope = BleGeneration(u64::from(generation.load(Ordering::Acquire)));
            let cleanup = tokio::task::spawn_blocking(move || driver.stop(scope));
            let (result, cleanup) = tokio::join!(worker, cleanup);
            result
                .map_err(io::Error::other)
                .and(cleanup.map_err(io::Error::other)?)?;
            Err(io::ErrorKind::Interrupted.into())
        })
}

fn print_round(line: &str, timing: Option<KindleBleTiming>, failure: Option<KindleBleFailure>) {
    let failure = failure.map_or_else(String::new, failure_fields);
    if let Some(timing) = timing {
        let cold_start_ms = timing.cold_start.as_millis();
        if let Some([scan, connect, param, discover, mtu, subscribe]) = timing.phases_ms {
            println!(
                "{line} cold_start_ms={cold_start_ms} scan_ms={scan} connect_ms={connect} param_ms={param} discover_ms={discover} mtu_ms={mtu} subscribe_ms={subscribe}{failure}"
            );
        } else {
            println!("{line} cold_start_ms={cold_start_ms}{failure}");
        }
    } else {
        println!("{line} cold_start_ms=unavailable{failure}");
    }
}

fn failure_fields(failure: KindleBleFailure) -> String {
    let reason = match failure.reason {
        BleFailure::Unsupported => "unsupported",
        BleFailure::PermissionDenied => "permission_denied",
        BleFailure::Unavailable => "unavailable",
        BleFailure::Overflow => "overflow",
        BleFailure::Platform => "platform",
    };
    let Some(details) = failure.details else {
        return format!(" helper_failure={reason}");
    };
    let stage = match details.stage {
        KindleBleFailureStage::PreLinkConnect => "pre_link_connect",
        KindleBleFailureStage::PreLinkCallback => "pre_link_callback",
        KindleBleFailureStage::PreLinkTimeout => "pre_link_timeout",
        KindleBleFailureStage::PostConnectSetup => "post_connect_setup",
        KindleBleFailureStage::Session => "session",
    };
    let status = details
        .status
        .map_or_else(|| "unavailable".to_owned(), |status| status.to_string());
    let state = details
        .state
        .map_or_else(|| "unavailable".to_owned(), |state| state.to_string());
    format!(
        " helper_failure={reason} failure_stage={stage} raw_status={status} raw_state={state} connect_attempts={}",
        details.attempts,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_options_require_explicit_absolute_paths_and_mode_credentials() {
        let parse = |args: &str| Options::parse(args.split_ascii_whitespace().map(OsString::from));
        assert!(parse("--helper /mock --mode echo --mtu 23 --rounds 1").is_some());
        assert!(
            parse("--helper /mock --mode resume --mtu 247 --rounds 30 --secret-file /secret")
                .is_some()
        );
        assert!(
            parse("--helper /mock --mode pair --mtu negotiated --rounds 1 --secret-file /secret")
                .is_some()
        );
        for args in [
            "--helper /mock --mode echo --mtu 23 --rounds 1 --secret-file /secret",
            "--helper /mock --mode pair --mtu 23 --rounds 1",
            "--helper mock --mode echo --mtu 23 --rounds 1",
            "--helper /mock --mode echo --mtu 517 --rounds 1",
            "--helper /mock --mode echo --mtu 23 --rounds 01",
            "--helper /mock --mode echo --mtu 23 --rounds 31",
            "--helper /mock --mode echo --mtu 23 --rounds 1 --mode echo",
        ] {
            assert!(parse(args).is_none());
        }
    }
}
