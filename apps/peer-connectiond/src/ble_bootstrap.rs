use std::{
    ffi::OsString,
    io,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use peer_platform::BleGeneration;
use peer_platform_windows::WindowsPlatform;
use peer_runtime::bootstrap::diagnostic::{Mode, Mtu, Secrets, peripheral};

pub(crate) const USAGE: &str = "peer-connectiond ble-bootstrap --dll <absolute-path> --mode pair|resume --mtu 23|247|negotiated --rounds 1..30 --secret-file <absolute-path>";
const ADVERTISING: BleGeneration = BleGeneration(1);

struct Options {
    dll: PathBuf,
    mode: Mode,
    mtu: Mtu,
    rounds: u8,
    secret_file: PathBuf,
}

impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Option<Self> {
        let mut dll = None;
        let mut mode = None;
        let mut mtu = None;
        let mut rounds = None;
        let mut secret_file = None;
        while let Some(flag) = args.next() {
            let value = args.next()?;
            match flag.to_str() {
                Some("--dll") if dll.is_none() => dll = Some(absolute_path(value)?),
                Some("--mode") if mode.is_none() => {
                    mode = Some(match value.to_str()? {
                        "pair" => Mode::Pair,
                        "resume" => Mode::Resume,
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
                    let number: u8 = count.parse().ok()?;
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
        Some(Self {
            dll: dll?,
            mode: mode?,
            mtu: mtu?,
            rounds: rounds?,
            secret_file: secret_file?,
        })
    }
}

fn absolute_path(value: OsString) -> Option<PathBuf> {
    let path = PathBuf::from(value);
    path.is_absolute().then_some(path)
}

pub(crate) fn command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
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
            eprintln!("BLE bootstrap failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: Options) -> io::Result<()> {
    let mut secrets = Secrets::read(&options.secret_file, options.mode, options.rounds)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let cancel = Arc::new(AtomicBool::new(false));
            let mut worker = tokio::task::spawn_blocking({
                let cancel = Arc::clone(&cancel);
                move || {
                    let platform = WindowsPlatform::load(&options.dll)?;
                    let ble = platform.ble()?;
                    peripheral(
                        &*ble,
                        ADVERTISING,
                        &mut secrets,
                        options.mtu,
                        &|| cancel.load(Ordering::Acquire),
                        &mut |message| println!("{message}"),
                    )
                }
            });
            let result = tokio::select! {
                biased;
                signal = tokio::signal::ctrl_c() => {
                    cancel.store(true, Ordering::Release);
                    let result = worker.await;
                    signal?;
                    result
                }
                result = &mut worker => result,
            };
            result.map_err(io::Error::other)?
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARGS: [&str; 10] = [
        "--dll",
        r"C:\diagnostic\notelink_windows.dll",
        "--mode",
        "pair",
        "--mtu",
        "23",
        "--rounds",
        "1",
        "--secret-file",
        r"C:\diagnostic\secret",
    ];

    fn parse(args: &[&str]) -> Option<Options> {
        Options::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn requires_explicit_options_and_supports_both_handshakes() {
        let mut args = ARGS;
        for mtu in ["23", "247", "negotiated"] {
            args[5] = mtu;
            let options = parse(&args).unwrap();
            assert_eq!(options.mode, Mode::Pair);
            assert_eq!(options.rounds, 1);
        }
        args[3] = "resume";
        args[7] = "30";
        let options = parse(&args).unwrap();
        assert_eq!(options.mode, Mode::Resume);
        assert_eq!(options.rounds, 30);
        assert!(parse(&args[2..]).is_none());
        assert!(parse(&args[..8]).is_none());
    }

    #[test]
    fn rejects_duplicate_unknown_relative_and_noncanonical_options() {
        for (index, replacement) in [
            (1, r"C:relative.dll"),
            (2, "--code"),
            (3, "PAIR"),
            (5, "517"),
            (7, "+1"),
            (7, "01"),
            (7, "0"),
            (7, "31"),
            (9, "relative.txt"),
        ] {
            let mut args = ARGS;
            args[index] = replacement;
            assert!(parse(&args).is_none());
        }
        let mut args = Vec::from(ARGS);
        args.extend(["--mode", "pair"]);
        assert!(parse(&args).is_none());
    }
}
