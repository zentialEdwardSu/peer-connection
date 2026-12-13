use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::Ipv4Addr,
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use peer_platform::{LeaseLoss, WirelessAttempt};

const POLL: Duration = Duration::from_millis(50);
const PULSE: Duration = Duration::from_millis(500);
const CLEANUP: Duration = Duration::from_secs(16);

pub(super) type Heartbeat = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Clone, Copy)]
pub(super) struct Ready {
    pub generation: u64,
    pub interface_index: u32,
    pub source: Ipv4Addr,
    pub frequency: u32,
}

impl Ready {
    fn parse(line: &str, generation: u64) -> Option<Self> {
        let mut fields = line.split_ascii_whitespace();
        if fields.next()? != "ready" || fields.next()?.parse::<u64>().ok()? != generation {
            return None;
        }
        let original: u32 = fields.next()?.parse().ok()?;
        let interface_index = fields.next()?.parse().ok()?;
        let source: Ipv4Addr = fields.next()?.parse().ok()?;
        let frequency = fields.next()?.parse().ok()?;
        (fields.next().is_none()
            && original != 0
            && interface_index != 0
            && interface_index != original
            && source.is_private()
            && matches!(frequency, 2412..=2472 | 5000..=5924))
        .then_some(Self {
            generation,
            interface_index,
            source,
            frequency,
        })
    }
}

struct Control {
    stop: mpsc::Sender<()>,
    worker: Option<JoinHandle<io::Result<()>>>,
    cleanup_error: Option<io::ErrorKind>,
}

/// The child owns the radio ledger. This handle owns its private control pipe
/// and reaps just that child, including on failed or cancelled preparation.
pub(super) struct GroupSupervisor {
    control: Mutex<Control>,
    loss: LeaseLoss,
}

impl GroupSupervisor {
    pub(super) fn start(
        mut command: Command,
        attempt: &WirelessAttempt,
        ssid: &[u8],
        psk: &[u8],
        heartbeat: Option<Heartbeat>,
    ) -> io::Result<(Self, Ready)> {
        attempt.check()?;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        if let Err(error) = input
            .write_all(ssid)
            .and_then(|()| input.write_all(b"\n"))
            .and_then(|()| input.write_all(psk))
            .and_then(|()| input.write_all(b"\nbeat\n"))
        {
            drop(input);
            let _ = reap(&mut child);
            return Err(error);
        }
        let (send_ready, recv_ready) = mpsc::sync_channel(1);
        let (stop, request) = mpsc::channel();
        let loss = LeaseLoss::default();
        let reader_loss = loss.clone();
        let generation = attempt.generation();
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reader_ready = ready.clone();
        let reader = thread::spawn(move || {
            let mut output = BufReader::new(stdout);
            let mut line = String::new();
            let record = Read::by_ref(&mut output)
                .take(128)
                .read_line(&mut line)
                .ok()
                .and_then(|_| Ready::parse(&line, generation));
            reader_ready.store(record.is_some(), std::sync::atomic::Ordering::Release);
            let valid = record.is_some();
            let _ = send_ready.send(record);
            if valid {
                // The shell emits one terminal byte before starting cleanup.
                let _ = output.read(&mut [0]);
            }
            reader_loss.mark_lost();
        });
        let worker_loss = loss.clone();
        let active = attempt.clone();
        let worker = thread::spawn(move || {
            let outcome = supervise(
                &mut child,
                input,
                &request,
                &active,
                &ready,
                &worker_loss,
                heartbeat.as_ref(),
            );
            let _ = reader.join();
            outcome
        });
        let supervisor = Self {
            control: Mutex::new(Control {
                stop,
                worker: Some(worker),
                cleanup_error: None,
            }),
            loss,
        };
        let remaining = attempt.deadline().saturating_duration_since(Instant::now());
        let ready = match recv_ready.recv_timeout(remaining) {
            Ok(Some(ready)) => ready,
            Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                attempt.check()?;
                return Err(io::Error::other(
                    "Kindle group supervisor did not acquire a lease",
                ));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
        };
        attempt.check()?;
        if supervisor.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok((supervisor, ready))
    }

    pub(super) const fn loss(&self) -> &LeaseLoss {
        &self.loss
    }

    pub(super) fn close(&self) -> io::Result<()> {
        let mut control = self
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(worker) = control.worker.take() {
            let _ = control.stop.send(());
            self.loss.mark_lost();
            let result = worker
                .join()
                .map_err(|_| io::Error::other("Kindle supervisor worker failed"))
                .and_then(std::convert::identity);
            control.cleanup_error = result.err().map(|error| error.kind());
        }
        control.cleanup_error.map_or(Ok(()), |kind| {
            Err(io::Error::new(kind, "Kindle group supervision stopped"))
        })
    }
}

impl Drop for GroupSupervisor {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn supervise(
    child: &mut Child,
    mut input: ChildStdin,
    stop: &mpsc::Receiver<()>,
    attempt: &WirelessAttempt,
    ready: &std::sync::atomic::AtomicBool,
    loss: &LeaseLoss,
    heartbeat: Option<&Heartbeat>,
) -> io::Result<()> {
    let mut next_pulse = Instant::now() + PULSE;
    let requested = loop {
        if child.try_wait()?.is_some() {
            break false;
        }
        if attempt.is_cancelled()
            || (!ready.load(std::sync::atomic::Ordering::Acquire) && attempt.check().is_err())
        {
            break true;
        }
        if loss.is_lost() || heartbeat.is_some_and(|live| !live()) {
            break false;
        }
        if Instant::now() >= next_pulse {
            if input.write_all(b"beat\n").is_err() {
                break false;
            }
            next_pulse = Instant::now() + PULSE;
        }
        if !matches!(
            stop.recv_timeout(POLL),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break true;
        }
    };
    loss.mark_lost();
    if requested {
        let _ = input.write_all(b"close\n");
    }
    drop(input);
    let clean = reap(child)?;
    if requested && clean {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "Kindle group lease lost",
        ))
    }
}

fn reap(child: &mut Child) -> io::Result<bool> {
    let end = Instant::now() + CLEANUP;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= end {
            child.kill()?;
            child.wait()?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(POLL);
    }
}
