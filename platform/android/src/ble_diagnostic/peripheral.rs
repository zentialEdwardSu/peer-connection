use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use peer_platform::{BleDriver, BleEvent, BleGeneration, BleLinkId, BleStartState};
use peer_proto::bootstrap::{Reassembler, Record, RecordKind, encode};

use super::CHALLENGE_BYTES;

#[cfg(test)]
mod tests;

const ADVERTISING_TIMEOUT: Duration = Duration::from_secs(15);
const LINK_TIMEOUT: Duration = Duration::from_secs(120);
const ROUND_TIMEOUT: Duration = Duration::from_secs(15);
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(3);
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) fn run(
    driver: &dyn BleDriver,
    generation: BleGeneration,
    force_23: bool,
    rounds: u32,
    closed: &AtomicBool,
    mut progress: impl FnMut(String) -> io::Result<()>,
) -> io::Result<()> {
    if !(1..=30).contains(&rounds) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "BLE echo requires 1 through 30 rounds",
        ));
    }

    let mut session = Session {
        driver,
        generation,
        closed,
        started: false,
        active_link: None,
        last_ready_id: None,
    };
    let mut completed = 0;
    let mut passed = 0;
    let mut progress_failed = false;
    let mut report = |line| {
        let result = progress(line);
        progress_failed = result.is_err();
        result
    };
    let result = (|| {
        let startup = Instant::now();
        session.advertise(startup + ADVERTISING_TIMEOUT)?;
        let mode = if force_23 { "23" } else { "negotiated" };
        report(format!(
            "advertising=Ready mode={mode} rounds={rounds} startup_ms={}",
            startup.elapsed().as_millis(),
        ))?;

        for number in 1..=rounds {
            let waiting = Instant::now();
            let (link, mtu) = session.wait_link(waiting + LINK_TIMEOUT)?;
            let mut round = Round::new(link, mtu, force_23);
            report(format!(
                "round={number} start link_ready_ms={} negotiated_mtu={mtu} software_mtu={}",
                waiting.elapsed().as_millis(),
                round.mtu(),
            ))?;
            let outcome = round.exchange(&mut session);
            completed += 1;
            passed += u32::from(outcome.is_ok());

            let terminal = outcome.as_ref().is_err_and(|error| {
                matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::Interrupted
                )
            });
            let disconnected = if outcome.is_err() && !terminal {
                session.close_failed_link()
            } else {
                Ok(())
            };
            report(round.report(number, &outcome))?;
            if terminal {
                return outcome;
            }
            disconnected?;
        }
        if passed == rounds {
            Ok(())
        } else {
            Err(io::Error::other("one or more BLE echo rounds failed"))
        }
    })();
    let stopped = session.stop();
    if !progress_failed {
        progress(format!(
            "summary completed={completed} passed={passed} requested={rounds}",
        ))?;
    }
    result.and(stopped)
}

struct Session<'a> {
    driver: &'a dyn BleDriver,
    generation: BleGeneration,
    closed: &'a AtomicBool,
    started: bool,
    active_link: Option<BleLinkId>,
    last_ready_id: Option<u64>,
}

impl Session<'_> {
    fn advertise(&mut self, deadline: Instant) -> io::Result<()> {
        self.check_open()?;
        self.driver.start_advertising(self.generation, None)?;
        self.started = true;
        loop {
            match self.next_event(deadline, "advertising start")? {
                BleEvent::Started {
                    state: BleStartState::Ready,
                    ..
                } => return Ok(()),
                BleEvent::Started { .. } => {
                    return Err(io::Error::other("unexpected BLE advertising state"));
                }
                BleEvent::LinkReady { link, .. } => {
                    let _ = self.driver.disconnect(self.generation, link);
                }
                _ => {}
            }
        }
    }

    fn wait_link(&mut self, deadline: Instant) -> io::Result<(BleLinkId, u16)> {
        loop {
            if let BleEvent::LinkReady { link, mtu, .. } =
                self.next_event(deadline, "client link")?
            {
                self.active_link = Some(link);
                return Ok((link, mtu));
            }
        }
    }

    // Drain through the active link's close event so a concurrent LinkReady already in
    // the queue is rejected here instead of being selected for the next round.
    fn close_failed_link(&mut self) -> io::Result<()> {
        let Some(link) = self.active_link else {
            return Ok(());
        };
        let deadline = Instant::now() + DISCONNECT_TIMEOUT;
        let _ = self.driver.disconnect(self.generation, link);
        while self.active_link.is_some() {
            self.next_event(deadline, "failed link disconnect")?;
        }
        Ok(())
    }

    fn stop(&mut self) -> io::Result<()> {
        if let Some(link) = self.active_link.take() {
            let _ = self.driver.disconnect(self.generation, link);
        }
        if std::mem::take(&mut self.started) {
            self.driver.stop(self.generation)?;
        }
        Ok(())
    }

    fn check_open(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "BLE echo cancelled",
            ))
        } else {
            Ok(())
        }
    }

    fn remaining(&self, deadline: Instant, stage: &str) -> io::Result<Duration> {
        self.check_open()?;
        deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| timed_out(stage))
    }

    fn next_event(&mut self, deadline: Instant, stage: &str) -> io::Result<BleEvent> {
        loop {
            let event = self.driver.next_event(self.remaining(deadline, stage)?)?;
            self.check_open()?;
            let event = event.ok_or_else(|| timed_out(stage))?;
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
            if scope != self.generation {
                continue;
            }
            match event {
                BleEvent::Failed {
                    link: None, reason, ..
                } => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("BLE advertising failed: {reason:?}"),
                    ));
                }
                BleEvent::Stopped { .. } => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "BLE advertising stopped",
                    ));
                }
                BleEvent::LinkReady { link, .. } => {
                    // Android allocates increasing link IDs and emits READY under the same lock.
                    if self
                        .last_ready_id
                        .is_some_and(|previous| link.0 <= previous)
                    {
                        continue;
                    }
                    self.last_ready_id = Some(link.0);
                    if self.active_link.is_some() {
                        let _ = self.driver.disconnect(self.generation, link);
                        continue;
                    }
                }
                BleEvent::LinkClosed { link, .. } if self.active_link == Some(link) => {
                    self.active_link = None;
                }
                _ => {}
            }
            return Ok(event);
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

struct Round {
    link: BleLinkId,
    force_23: bool,
    negotiated_mtu: u16,
    started: Instant,
    challenge_fragments: usize,
    echo_fragments: usize,
    ack_fragments: usize,
    echo_ms: u128,
    ack_ms: u128,
}

#[derive(Clone, Copy)]
enum Awaiting {
    Challenge,
    Ack,
    Close,
}

impl Round {
    fn new(link: BleLinkId, mtu: u16, force_23: bool) -> Self {
        Self {
            link,
            force_23,
            negotiated_mtu: mtu,
            started: Instant::now(),
            challenge_fragments: 0,
            echo_fragments: 0,
            ack_fragments: 0,
            echo_ms: 0,
            ack_ms: 0,
        }
    }

    fn mtu(&self) -> u16 {
        if self.force_23 {
            23
        } else {
            self.negotiated_mtu
        }
    }

    fn exchange(&mut self, session: &mut Session<'_>) -> io::Result<()> {
        let deadline = self.started + ROUND_TIMEOUT;
        let mut receive = Reassembler::new(FRAGMENT_TIMEOUT);
        let mut awaiting = Awaiting::Challenge;
        loop {
            match session.next_event(deadline, "echo round")? {
                BleEvent::MtuChanged { link, mtu, .. } if link == self.link => {
                    self.negotiated_mtu = mtu;
                }
                BleEvent::RecordReceived { link, bytes, .. } if link == self.link => {
                    if matches!(awaiting, Awaiting::Challenge) {
                        self.challenge_fragments += 1;
                    } else {
                        self.ack_fragments += 1;
                    }
                    let Some(record) = receive
                        .push(Instant::now(), self.mtu(), &bytes)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?
                    else {
                        continue;
                    };
                    match (awaiting, record.kind, record.sequence, record.payload.len()) {
                        (Awaiting::Challenge, RecordKind::Challenge, 1, CHALLENGE_BYTES) => {
                            self.send_echo(session, record, deadline)?;
                            awaiting = Awaiting::Ack;
                        }
                        (Awaiting::Ack, RecordKind::Ack, 2, 0) => {
                            awaiting = Awaiting::Close;
                            self.ack_ms = self.started.elapsed().as_millis();
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected BLE echo record",
                            ));
                        }
                    }
                }
                BleEvent::Failed {
                    link: Some(link),
                    reason,
                    ..
                } if link == self.link => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        format!("BLE link failed: {reason:?}"),
                    ));
                }
                BleEvent::LinkClosed { link, .. } if link == self.link => {
                    return if matches!(awaiting, Awaiting::Close) {
                        Ok(())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "link closed before ACK",
                        ))
                    };
                }
                _ => {}
            }
        }
    }

    fn send_echo(
        &mut self,
        session: &Session<'_>,
        challenge: Record,
        deadline: Instant,
    ) -> io::Result<()> {
        let echo = Record {
            kind: RecordKind::Echo,
            ..challenge
        };
        for fragment in encode(&echo, self.mtu()).map_err(io::Error::other)? {
            session.remaining(deadline, "echo write")?;
            let result = session
                .driver
                .send(session.generation, self.link, &fragment);
            session.check_open()?;
            result?;
            self.echo_fragments += 1;
        }
        self.echo_ms = self.started.elapsed().as_millis();
        Ok(())
    }

    fn report(&self, number: u32, outcome: &io::Result<()>) -> String {
        let result = if outcome.is_ok() { "pass" } else { "fail" };
        let reason = outcome
            .as_ref()
            .err()
            .map_or_else(String::new, |error| format!(" reason={error}"));
        format!(
            "round={number} result={result} negotiated_mtu={} software_mtu={} challenge_fragments={} echo_fragments={} ack_fragments={} echo_ms={} ack_ms={} total_ms={}{reason}",
            self.negotiated_mtu,
            self.mtu(),
            self.challenge_fragments,
            self.echo_fragments,
            self.ack_fragments,
            self.echo_ms,
            self.ack_ms,
            self.started.elapsed().as_millis(),
        )
    }
}

fn timed_out(stage: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, format!("{stage} timed out"))
}
