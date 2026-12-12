use std::{
    io, thread,
    time::{Duration, Instant},
};

use peer_platform::{BleDriver, BleEvent, BleGeneration, BleLinkId};
use peer_proto::bootstrap::{self, Reassembler, Record, RecordKind};

pub(crate) mod bootstrap_diagnostic;
mod peripheral;
pub(crate) use peripheral::run as run_peripheral;

pub(crate) const CHALLENGE_BYTES: usize = 196;
const SCAN_TIMEOUT: Duration = Duration::from_secs(22);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(40);
const ECHO_TIMEOUT: Duration = Duration::from_secs(8);
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Stats {
    scan_ms: u128,
    connect_ms: u128,
    echo_ms: u128,
    disconnect_ms: u128,
    mtu: u16,
    challenge_fragments: usize,
    echo_fragments: usize,
    ack_fragments: usize,
}

pub(crate) fn run(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    force_23: bool,
    challenge: &[u8],
) -> String {
    let started = Instant::now();
    let mut stats = Stats::default();
    let result = exchange(driver, generation, force_23, challenge, &mut stats);
    let outcome = match result {
        Ok(()) => "PASS".to_owned(),
        Err(error) => format!("FAIL reason={error}"),
    };
    let software_mtu = if force_23 { 23 } else { stats.mtu };
    format!(
        "{outcome} mtu={} software_mtu={software_mtu} fragments_tx={} fragments_rx={} ack_fragments={} scan_ms={} connect_subscribe_ms={} echo_ms={} disconnect_ms={} total_ms={}",
        stats.mtu,
        stats.challenge_fragments,
        stats.echo_fragments,
        stats.ack_fragments,
        stats.scan_ms,
        stats.connect_ms,
        stats.echo_ms,
        stats.disconnect_ms,
        started.elapsed().as_millis(),
    )
}

type EchoError = Box<dyn std::error::Error>;

fn exchange(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    force_23: bool,
    challenge: &[u8],
    stats: &mut Stats,
) -> Result<(), EchoError> {
    if challenge.len() != CHALLENGE_BYTES {
        return Err("invalid challenge length".into());
    }
    let scan_start = Instant::now();
    driver.start_scan(generation)?;
    let mut active_link = None;
    let result = (|| {
        let candidate = await_matching(
            driver,
            generation,
            scan_start + SCAN_TIMEOUT,
            "scan",
            |event| match event {
                BleEvent::CandidateFound { candidate, .. }
                    if candidate.connectable != Some(false) =>
                {
                    Some(candidate.id)
                }
                _ => None,
            },
        );
        stats.scan_ms = scan_start.elapsed().as_millis();
        let candidate = candidate?;
        let connect_start = Instant::now();
        driver.connect(generation, candidate)?;
        let ready = await_matching(
            driver,
            generation,
            connect_start + CONNECT_TIMEOUT,
            "connect/subscribe",
            |event| match event {
                BleEvent::LinkReady { link, mtu, .. } => Some((link, mtu)),
                _ => None,
            },
        );
        stats.connect_ms = connect_start.elapsed().as_millis();
        let (link, mtu) = ready?;
        active_link = Some(link);
        stats.mtu = mtu;
        // The remote subscription callback can be scheduled after the CCCD write response.
        thread::sleep(Duration::from_millis(125));
        echo(driver, generation, link, force_23, challenge, stats)?;
        // Keep the connection open briefly for the remote application to process the ACK.
        thread::sleep(Duration::from_millis(350));
        let started = Instant::now();
        let result = disconnect(driver, generation, link, started);
        stats.disconnect_ms = started.elapsed().as_millis();
        result?;
        active_link = None;
        Ok(())
    })();
    if let Some(link) = active_link {
        let _ = driver.disconnect(generation, link);
    }
    let stopped = driver.stop(generation);
    result.and_then(|()| stopped.map_err(Into::into))
}

fn echo(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    link: BleLinkId,
    force_23: bool,
    challenge: &[u8],
    stats: &mut Stats,
) -> Result<(), EchoError> {
    let started = Instant::now();
    let deadline = started + ECHO_TIMEOUT;
    let software_mtu = if force_23 { 23 } else { stats.mtu };
    stats.challenge_fragments = send(
        driver,
        generation,
        link,
        &Record {
            kind: RecordKind::Challenge,
            sequence: 1,
            payload: challenge.to_vec(),
        },
        software_mtu,
        deadline,
    )?;

    let mut reassembler = Reassembler::new(ECHO_TIMEOUT);
    let mut rx_mtu = stats.mtu;
    let echoed = loop {
        match wait(driver, generation, deadline, "echo")? {
            BleEvent::MtuChanged {
                link: changed, mtu, ..
            } if changed == link => rx_mtu = mtu,
            BleEvent::RecordReceived {
                link: source,
                bytes,
                ..
            } if source == link => {
                stats.echo_fragments += 1;
                let inbound_mtu = if force_23 { 23 } else { rx_mtu };
                if let Some(record) = reassembler.push(Instant::now(), inbound_mtu, &bytes)? {
                    break record;
                }
            }
            _ => {}
        }
    };
    stats.echo_ms = started.elapsed().as_millis();
    if echoed.kind != RecordKind::Echo || echoed.sequence != 1 || echoed.payload != challenge {
        return Err("echo mismatch".into());
    }
    stats.ack_fragments = send(
        driver,
        generation,
        link,
        &Record {
            kind: RecordKind::Ack,
            sequence: 2,
            payload: Vec::new(),
        },
        software_mtu.min(rx_mtu),
        deadline,
    )?;
    Ok(())
}

fn disconnect(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    link: BleLinkId,
    started: Instant,
) -> io::Result<()> {
    driver.disconnect(generation, link)?;
    loop {
        let remaining = DISCONNECT_TIMEOUT.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "disconnect timed out",
            ));
        }
        match driver.next_event(remaining)? {
            Some(BleEvent::LinkClosed {
                generation: scope,
                link: closed,
            }) if scope == generation && closed == link => return Ok(()),
            Some(BleEvent::Failed {
                generation: scope,
                reason,
                ..
            }) if scope == generation => {
                return Err(io::Error::other(format!("disconnect: {reason:?}")));
            }
            Some(_) => {}
            None => {
                return Err(io::Error::other(
                    "BLE disconnected without a link close event",
                ));
            }
        }
    }
}

fn await_matching<T>(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    deadline: Instant,
    stage: &'static str,
    mut select: impl FnMut(BleEvent) -> Option<T>,
) -> io::Result<T> {
    loop {
        if let Some(item) = select(wait(driver, generation, deadline, stage)?) {
            return Ok(item);
        }
    }
}

fn send(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    link: BleLinkId,
    record: &Record,
    mtu: u16,
    deadline: Instant,
) -> Result<usize, EchoError> {
    let fragments = bootstrap::encode(record, mtu)?;
    for bytes in &fragments {
        if Instant::now() >= deadline {
            return Err("echo write timed out".into());
        }
        driver.send(generation, link, bytes)?;
    }
    Ok(fragments.len())
}

fn wait(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    deadline: Instant,
    stage: &'static str,
) -> io::Result<BleEvent> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{stage} timed out"),
            ));
        }
        let Some(event) = driver.next_event(remaining)? else {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{stage} ended or timed out"),
            ));
        };
        let scope = match &event {
            BleEvent::Started { generation, .. }
            | BleEvent::CandidateFound { generation, .. }
            | BleEvent::LinkReady { generation, .. }
            | BleEvent::MtuChanged { generation, .. }
            | BleEvent::RecordReceived { generation, .. }
            | BleEvent::LinkClosed { generation, .. }
            | BleEvent::Failed { generation, .. }
            | BleEvent::Stopped { generation } => *generation,
        };
        if scope != generation {
            continue;
        }
        return match event {
            BleEvent::Failed { reason, .. } => {
                Err(io::Error::other(format!("{stage}: {reason:?}")))
            }
            BleEvent::LinkClosed { .. } | BleEvent::Stopped { .. } => {
                Err(io::Error::other(format!("{stage}: BLE closed")))
            }
            event => Ok(event),
        };
    }
}
