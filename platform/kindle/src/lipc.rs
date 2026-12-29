use std::{
    io::{self, Read},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    thread,
    time::Duration,
};

use rustix::{
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    time::{ClockId, clock_gettime},
};

use crate::{KindleBluetoothProbe, KindleProbe, KindleWifiProbe, power::PowerBackend};

const POWERD: &str = "com.lab126.powerd";
const READY: &str = "readyToSuspend";
const GET_PROP: &str = "/usr/bin/lipc-get-prop";
const SET_PROP: &str = "/usr/bin/lipc-set-prop";
const WAIT_EVENT: &str = "/usr/bin/lipc-wait-event";
const COMMAND_TIMEOUT: Duration = Duration::from_millis(750);
const RETRY_LISTENER: Duration = Duration::from_secs(1);
const CHILD_POLL: Duration = Duration::from_millis(10);
const ACE_LIBRARIES: [&str; 2] = ["/usr/lib/libace_bt.so.1", "/usr/lib/libace_bt.so.1.0"];

pub(crate) fn boottime() -> Duration {
    let time = clock_gettime(ClockId::Boottime);
    Duration::new(
        time.tv_sec.try_into().unwrap_or_default(),
        time.tv_nsec.try_into().unwrap_or_default(),
    )
}

struct Process(Child);

impl Process {
    fn spawn(program: &str, args: &[&str]) -> io::Result<(Self, ChildStdout)> {
        let mut child = Self(
            Command::new(program)
                .args(args)
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()?,
        );
        let stdout = child.0.stdout.take().expect("stdout was piped");
        fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
        Ok((child, stdout))
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(Some(_))) {
            return;
        }
        let _ = self.0.kill();
        let deadline = boottime() + Duration::from_millis(150);
        while boottime() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(CHILD_POLL);
        }
    }
}

fn run(program: &str, args: &[&str], max_output: usize) -> io::Result<Vec<u8>> {
    let deadline = boottime() + COMMAND_TIMEOUT;
    let (mut process, mut stdout) = Process::spawn(program, args)?;
    let mut output = Vec::new();
    let mut buffer = [0_u8; 4096];
    let mut eof = false;
    while boottime() < deadline {
        let mut progress = false;
        match stdout.read(&mut buffer) {
            Ok(0) => eof = true,
            Ok(read) if output.len() + read <= max_output => {
                output.extend_from_slice(&buffer[..read]);
                progress = true;
            }
            Ok(_) => return Err(io::Error::other("Kindle helper output too large")),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(err) => return Err(err),
        }
        if let Some(status) = process.0.try_wait()? {
            if !status.success() {
                return Err(io::Error::other("Kindle helper command failed"));
            }
            if eof {
                return Ok(output);
            }
        }
        if !progress {
            thread::sleep(CHILD_POLL);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "Kindle helper command timed out",
    ))
}

fn get(service: &str, property: &str) -> io::Result<Vec<u8>> {
    run(GET_PROP, &[service, property], 4096)
}

fn set(property: &str, value: u32) -> io::Result<()> {
    run(
        SET_PROP,
        &["-i", POWERD, property, &value.to_string()],
        4096,
    )?;
    Ok(())
}

fn property_value(output: &[u8]) -> Option<&str> {
    let value = std::str::from_utf8(output).ok()?.trim();
    Some(value.trim_matches(['[', ']']).trim())
}

fn file_contains(path: &str, marker: &str) -> bool {
    let mut contents = Vec::new();
    std::fs::File::open(path).is_ok_and(|file| {
        file.take(4096).read_to_end(&mut contents).is_ok()
            && String::from_utf8_lossy(&contents)
                .to_ascii_lowercase()
                .contains(marker)
    })
}

pub(crate) fn probe() -> KindleProbe {
    let detected = [
        "/proc/cpuinfo",
        "/proc/device-tree/model",
        "/etc/prettyversion.txt",
    ]
    .into_iter()
    .any(|path| file_contains(path, "kindle"))
        || (file_contains("/proc/sys/kernel/osrelease", "-lab126")
            && ACE_LIBRARIES.iter().any(|path| Path::new(path).is_file()));
    if !detected {
        return KindleProbe::default();
    }
    let wlan0 = peer_platform_linux::interfaces()
        .ok()
        .and_then(|interfaces| {
            interfaces
                .into_iter()
                .find(|interface| interface.name == "wlan0")
        });
    let wifi_state = get("com.lab126.wifid", "cmState");
    let supplicant = peer_platform_linux::probe_endpoint(
        Path::new("/var/run/wpa_supplicant/wlan0"),
        COMMAND_TIMEOUT,
    )
    .ok();
    let btfd_running = get("com.lab126.btfd", "isBtchRunning");
    KindleProbe {
        detected,
        wifi: KindleWifiProbe {
            wlan0_present: wlan0.is_some(),
            wlan0_up: wlan0.is_some_and(|interface| interface.is_up),
            wifid_reachable: wifi_state.is_ok(),
            wifid_connected: wifi_state.as_deref().ok().and_then(property_value)
                == Some("CONNECTED"),
            supplicant_reachable: supplicant.is_some(),
            supplicant_connected: supplicant
                .as_ref()
                .map(|endpoint| endpoint.state == "COMPLETED"),
            supplicant_p2p_commands: supplicant.map(|endpoint| endpoint.p2p_supported),
            ..KindleWifiProbe::default()
        },
        bluetooth: KindleBluetoothProbe {
            ace_library_present: ACE_LIBRARIES
                .iter()
                .any(|path| Path::new(path).is_file() && std::fs::File::open(path).is_ok()),
            btfd_reachable: btfd_running.is_ok(),
            // The ACE adapter exposes a GATT client only. BTch cannot attest to socket access.
            sdk_rfcomm_dial: false,
            sdk_rfcomm_listen: false,
            btfd_btch_running: match btfd_running.as_deref().ok().and_then(property_value) {
                Some("0") => Some(false),
                Some("1") => Some(true),
                _ => None,
            },
        },
        powerd_reachable: get(POWERD, "state").is_ok(),
    }
}

struct Listener {
    process: Process,
    stdout: ChildStdout,
    line: Vec<u8>,
    overflow: bool,
}

impl Listener {
    fn start() -> io::Result<Self> {
        let (process, stdout) = Process::spawn(WAIT_EVENT, &["-m", POWERD, READY])?;
        Ok(Self {
            process,
            stdout,
            line: Vec::new(),
            overflow: false,
        })
    }

    fn poll(&mut self) -> io::Result<bool> {
        let mut buffer = [0_u8; 4096];
        let read = match self.stdout.read(&mut buffer) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            Ok(read) => read,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                if self.process.0.try_wait()?.is_some() {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                return Ok(false);
            }
            Err(err) => return Err(err),
        };
        Ok(self.ingest(&buffer[..read]))
    }

    fn ingest(&mut self, bytes: &[u8]) -> bool {
        let mut ready = false;
        for byte in bytes {
            if *byte == b'\n' {
                if !self.overflow {
                    ready |= std::str::from_utf8(&self.line).is_ok_and(|line| {
                        let mut fields = line.split_ascii_whitespace();
                        match fields.next() {
                            Some(READY) => true,
                            Some(POWERD) => fields.next() == Some(READY),
                            _ => false,
                        }
                    });
                }
                self.line.clear();
                self.overflow = false;
            } else if self.line.len() < 256 {
                self.line.push(*byte);
            } else {
                self.overflow = true;
            }
        }
        ready
    }
}

pub(crate) struct LipcPower {
    listener: Option<Listener>,
    next_listener_attempt: Duration,
}

impl LipcPower {
    pub(crate) fn start() -> io::Result<Self> {
        get(POWERD, "state")?;
        Ok(Self {
            listener: Some(Listener::start()?),
            next_listener_attempt: Duration::ZERO,
        })
    }
}

impl PowerBackend for LipcPower {
    fn now(&self) -> Duration {
        boottime()
    }

    fn read_screen_saver_inhibited(&self) -> io::Result<bool> {
        match property_value(&get(POWERD, "preventScreenSaver")?) {
            Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => Err(io::Error::other("Unknown powerd screen saver state")),
        }
    }

    fn suspend_pending(&self) -> io::Result<bool> {
        Ok(property_value(&get(POWERD, "state")?)
            .is_some_and(|state| state.eq_ignore_ascii_case(READY)))
    }

    fn inhibit_screen_saver(&self, inhibit: bool) -> io::Result<()> {
        set("preventScreenSaver", u32::from(inhibit))
    }

    fn defer_suspend(&self, seconds: u32) -> io::Result<()> {
        set("deferSuspend", seconds)
    }

    fn poll_suspend(&mut self) -> bool {
        if self.listener.is_none() && self.now() >= self.next_listener_attempt {
            self.listener = Listener::start().ok();
            self.next_listener_attempt = self.now() + RETRY_LISTENER;
        }
        let Some(listener) = &mut self.listener else {
            return false;
        };
        if let Ok(ready) = listener.poll() {
            ready
        } else {
            self.listener = None;
            self.next_listener_attempt = self.now() + RETRY_LISTENER;
            false
        }
    }

    fn listener_running(&self) -> bool {
        self.listener.is_some()
    }

    fn stop_listener(&mut self) {
        self.listener = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_helper_timeout_and_output_limit() {
        let error = run("sleep", &["10"], 4096).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let error = run("printf", &["12345"], 4).unwrap_err();
        assert_eq!(error.to_string(), "Kindle helper output too large");
    }

    #[test]
    fn named_power_events_accept_fragmented_lines_and_discard_oversized_input() {
        let (process, stdout) = Process::spawn("true", &[]).unwrap();
        let mut listener = Listener {
            process,
            stdout,
            line: Vec::new(),
            overflow: false,
        };
        assert!(!listener.ingest(b"com.lab126.powerd readyTo"));
        assert!(listener.ingest(b"Suspend 5\n"));
        assert!(listener.ingest(b"readyToSuspend 5\n"));
        assert!(!listener.ingest(b"com.lab126.btfd readyToSuspend 5\n"));
        assert!(!listener.ingest(b"readyToSuspend "));
        assert!(!listener.ingest(&[b'a'; 256]));
        assert!(!listener.ingest(b"\n"));
        assert!(listener.ingest(b"readyToSuspend 5\n"));
    }
}
