use std::{
    collections::HashSet,
    io,
    time::{Duration, Instant},
};

use peer_platform::{
    BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId, BleStartState, CandidateId,
};
use peer_proto::bootstrap::{self, Reassembler, Record};

use super::{decode_handshake, encode_handshake};

const POLL: Duration = Duration::from_millis(50);
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SEEN_LINKS: usize = 64;

/// Software ATT MTU used for secure diagnostic records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mtu {
    /// Limit both directions to the minimum ATT MTU.
    Force23,
    /// Limit both directions to 247 or the actual ATT MTU, whichever is smaller.
    Cap247,
    /// Use the actual ATT MTU.
    Negotiated,
}

impl Mtu {
    pub(super) fn effective(self, negotiated: u16) -> u16 {
        match self {
            Self::Force23 => 23,
            Self::Cap247 => negotiated.min(247),
            Self::Negotiated => negotiated,
        }
    }
}

pub(super) struct Activity<'a> {
    ble: &'a dyn BleDriver,
    generation: BleGeneration,
    cancelled: &'a dyn Fn() -> bool,
    started: bool,
    active_link: Option<BleLinkId>,
    closing: bool,
    seen_links: HashSet<BleLinkId>,
}

impl<'a> Activity<'a> {
    pub(super) fn new(
        ble: &'a dyn BleDriver,
        generation: BleGeneration,
        cancelled: &'a dyn Fn() -> bool,
    ) -> Self {
        Self {
            ble,
            generation,
            cancelled,
            started: false,
            active_link: None,
            closing: false,
            seen_links: HashSet::new(),
        }
    }

    pub(super) fn start(
        &mut self,
        advertise: bool,
        deadline: Instant,
    ) -> io::Result<BleStartState> {
        self.remaining(deadline, "BLE start timed out")?;
        // Stop even if the driver's start call reports a partial failure.
        self.started = true;
        platform(
            if advertise {
                self.ble.start_advertising(self.generation, None)
            } else {
                self.ble.start_scan(self.generation)
            },
            "BLE start failed",
        )?;
        loop {
            match self.next(deadline, "BLE start timed out")? {
                BleEvent::Started { state, .. } => return Ok(state),
                BleEvent::LinkReady { link, .. } => self.reject_link(link)?,
                _ => {}
            }
        }
    }

    pub(super) fn candidate(&mut self, deadline: Instant) -> io::Result<CandidateId> {
        loop {
            match self.next(deadline, "BLE scan timed out")? {
                BleEvent::CandidateFound { candidate, .. }
                    if candidate.connectable != Some(false) =>
                {
                    return Ok(candidate.id);
                }
                BleEvent::LinkReady { link, .. } => self.reject_link(link)?,
                _ => {}
            }
        }
    }

    pub(super) fn connect(&self, candidate: CandidateId, deadline: Instant) -> io::Result<()> {
        self.remaining(deadline, "BLE connect timed out")?;
        platform(
            self.ble.connect(self.generation, candidate),
            "BLE connect failed",
        )?;
        self.remaining(deadline, "BLE connect timed out")?;
        Ok(())
    }

    pub(super) fn link(
        &mut self,
        outgoing: bool,
        mtu: Mtu,
        deadline: Instant,
    ) -> io::Result<RecordLink<'_, 'a>> {
        self.link_with_receiver(
            outgoing,
            mtu,
            deadline,
            Reassembler::new_secure(FRAGMENT_TIMEOUT),
        )
    }

    pub(super) fn echo_link(
        &mut self,
        mtu: Mtu,
        deadline: Instant,
    ) -> io::Result<RecordLink<'_, 'a>> {
        self.link_with_receiver(true, mtu, deadline, Reassembler::new(FRAGMENT_TIMEOUT))
    }

    fn link_with_receiver(
        &mut self,
        outgoing: bool,
        mtu: Mtu,
        deadline: Instant,
        receiver: Reassembler,
    ) -> io::Result<RecordLink<'_, 'a>> {
        loop {
            match self.next(deadline, "BLE link ready timed out")? {
                BleEvent::LinkReady {
                    link,
                    mtu: negotiated,
                    ..
                } => {
                    if !self.remember_link(link)? {
                        continue;
                    }
                    self.active_link = Some(link);
                    self.closing = false;
                    validate_mtu(negotiated)?;
                    return Ok(RecordLink {
                        activity: self,
                        link,
                        mtu,
                        negotiated,
                        receiver,
                        tx_fragments: 0,
                        rx_fragments: 0,
                    });
                }
                BleEvent::Failed {
                    link: Some(link),
                    reason,
                    ..
                } if outgoing && !self.seen_links.contains(&link) => {
                    return Err(failed(reason));
                }
                BleEvent::LinkClosed { link, .. }
                    if outgoing && !self.seen_links.contains(&link) =>
                {
                    return Err(closed("BLE link failed before it was ready"));
                }
                _ => {}
            }
        }
    }

    pub(super) fn stop(&mut self) -> io::Result<()> {
        let disconnected = if let Some(link) = self.active_link.take().filter(|_| !self.closing) {
            platform(
                self.ble.disconnect(self.generation, link),
                "BLE link cleanup failed",
            )
        } else {
            Ok(())
        };
        let stopped = if std::mem::take(&mut self.started) {
            platform(self.ble.stop(self.generation), "BLE stop failed")
        } else {
            Ok(())
        };
        disconnected.and(stopped)
    }

    fn remember_link(&mut self, link: BleLinkId) -> io::Result<bool> {
        if self.seen_links.contains(&link) {
            return Ok(false);
        }
        if self.seen_links.len() == MAX_SEEN_LINKS {
            let _ = self.ble.disconnect(self.generation, link);
            return Err(invalid("too many BLE links in this diagnostic run"));
        }
        Ok(self.seen_links.insert(link))
    }

    fn reject_link(&mut self, link: BleLinkId) -> io::Result<()> {
        if self.remember_link(link)? {
            let _ = self.ble.disconnect(self.generation, link);
        }
        Ok(())
    }

    fn remaining(&self, deadline: Instant, timeout: &'static str) -> io::Result<Duration> {
        if (self.cancelled)() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "secure BLE diagnostic cancelled",
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(timed_out(timeout));
        }
        Ok(remaining)
    }

    fn next(&mut self, deadline: Instant, timeout: &'static str) -> io::Result<BleEvent> {
        loop {
            if let Some(event) = self.poll(deadline, POLL, timeout)? {
                return Ok(event);
            }
        }
    }

    fn poll(
        &mut self,
        deadline: Instant,
        wait: Duration,
        timeout: &'static str,
    ) -> io::Result<Option<BleEvent>> {
        let began = Instant::now();
        loop {
            let wait = wait
                .saturating_sub(began.elapsed())
                .min(self.remaining(deadline, timeout)?);
            let event = self.ble.next_event(wait);
            self.remaining(deadline, timeout)?;
            let Some(event) = platform(event, "BLE event polling failed")? else {
                return Ok(None);
            };
            if generation(&event) != self.generation {
                continue;
            }
            return match event {
                BleEvent::Stopped { .. } => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "BLE activity stopped",
                )),
                BleEvent::Failed {
                    link: None, reason, ..
                } => Err(failed(reason)),
                BleEvent::LinkClosed { link, .. } if Some(link) == self.active_link => {
                    self.active_link = None;
                    Ok(Some(event))
                }
                _ => Ok(Some(event)),
            };
        }
    }
}

impl Drop for Activity<'_> {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn generation(event: &BleEvent) -> BleGeneration {
    match *event {
        BleEvent::Started { generation, .. }
        | BleEvent::CandidateFound { generation, .. }
        | BleEvent::LinkReady { generation, .. }
        | BleEvent::MtuChanged { generation, .. }
        | BleEvent::RecordReceived { generation, .. }
        | BleEvent::LinkClosed { generation, .. }
        | BleEvent::Failed { generation, .. }
        | BleEvent::Stopped { generation } => generation,
    }
}

/// Record I/O for a subscribed link, independent of the handshake and application plan.
pub(super) struct RecordLink<'a, 'b> {
    activity: &'a mut Activity<'b>,
    link: BleLinkId,
    mtu: Mtu,
    negotiated: u16,
    receiver: Reassembler,
    tx_fragments: usize,
    rx_fragments: usize,
}

enum LinkEvent {
    Ignored,
    Data(Vec<u8>),
    Closed,
}

impl RecordLink<'_, '_> {
    pub(super) fn send_flight(
        &mut self,
        kind: bootstrap::RecordKind,
        payload: &[u8],
        deadline: Instant,
    ) -> io::Result<()> {
        let record = encode_handshake(kind, payload)
            .map_err(|_| invalid("invalid outbound secure BLE handshake flight"))?;
        self.send(&record, deadline)
    }

    pub(super) fn receive_flight(
        &mut self,
        kind: bootstrap::RecordKind,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let record = self.receive(deadline)?;
        decode_handshake(kind, &record)
            .map_err(|_| invalid("unexpected secure BLE handshake flight"))?;
        Ok(record.payload)
    }

    pub(super) fn counts(&self) -> (u16, u16, usize, usize) {
        (
            self.negotiated,
            self.mtu.effective(self.negotiated),
            self.tx_fragments,
            self.rx_fragments,
        )
    }

    pub(super) fn send(&mut self, record: &Record, deadline: Instant) -> io::Result<()> {
        const TIMEOUT: &str = "BLE record write timed out";
        // Apply a queued MTU update before freezing the record's fragment size.
        while let Some(event) = self.activity.poll(deadline, Duration::ZERO, TIMEOUT)? {
            self.expect_idle(event)?;
        }
        let mtu = self.mtu.effective(self.negotiated);
        let fragments =
            bootstrap::encode(record, mtu).map_err(|_| invalid("invalid BLE record"))?;
        for fragment in fragments {
            self.activity.remaining(deadline, TIMEOUT)?;
            let sent = self
                .activity
                .ble
                .send(self.activity.generation, self.link, &fragment);
            platform(sent, "BLE record write failed")?;
            self.tx_fragments += 1;
            self.activity.remaining(deadline, TIMEOUT)?;
        }
        Ok(())
    }

    pub(super) fn receive(&mut self, deadline: Instant) -> io::Result<Record> {
        let mut first_fragment = None;
        loop {
            let (read_deadline, timeout) = first_fragment.map_or(
                (deadline, "BLE record read timed out"),
                |(fragment_deadline, _)| {
                    if fragment_deadline < deadline {
                        (fragment_deadline, "BLE fragment reassembly timed out")
                    } else {
                        (deadline, "BLE record read timed out")
                    }
                },
            );
            let event = self.activity.next(read_deadline, timeout)?;
            match self.link_event(event)? {
                LinkEvent::Data(bytes) => {
                    let now = Instant::now();
                    let &mut (_, mtu) = first_fragment.get_or_insert_with(|| {
                        (now + FRAGMENT_TIMEOUT, self.mtu.effective(self.negotiated))
                    });
                    self.rx_fragments += 1;
                    let record = self
                        .receiver
                        .push(now, mtu, &bytes)
                        .map_err(|_| invalid("invalid secure BLE fragment"))?;
                    if let Some(record) = record {
                        return Ok(record);
                    }
                }
                LinkEvent::Closed => return Err(closed("BLE link closed during secure exchange")),
                LinkEvent::Ignored => {}
            }
        }
    }

    pub(super) fn settle(&mut self, duration: Duration, deadline: Instant) -> io::Result<()> {
        if self.settle_until_closed(duration, deadline)? {
            return Err(closed("BLE link closed before authorized disconnect"));
        }
        Ok(())
    }

    /// Called only once the encrypted Accept record has been sent successfully.
    pub(super) fn close_after_accept(
        &mut self,
        grace: Duration,
        deadline: Instant,
    ) -> io::Result<()> {
        if self.settle_until_closed(grace, deadline)? {
            return Ok(());
        }
        let disconnect = self.request_disconnect(deadline);
        // The driver may already have dropped the link and queued LinkClosed.
        // Accept that race only if the matching close event actually arrives.
        match self.wait_closed(deadline) {
            Ok(()) => Ok(()),
            Err(error) => disconnect.and(Err(error)),
        }
    }

    fn settle_until_closed(&mut self, duration: Duration, deadline: Instant) -> io::Result<bool> {
        const TIMEOUT: &str = "BLE exchange timed out";
        let until = Instant::now() + duration;
        loop {
            self.activity.remaining(deadline, TIMEOUT)?;
            let wait = until.saturating_duration_since(Instant::now());
            if let Some(event) = self.activity.poll(deadline, POLL.min(wait), TIMEOUT)? {
                if self.idle_closed(event)? {
                    return Ok(true);
                }
            } else if Instant::now() >= until {
                return Ok(false);
            }
        }
    }

    pub(super) fn disconnect(&mut self, deadline: Instant) -> io::Result<()> {
        self.request_disconnect(deadline)?;
        self.wait_closed(deadline)
    }

    fn request_disconnect(&mut self, deadline: Instant) -> io::Result<()> {
        self.activity
            .remaining(deadline, "BLE disconnect timed out")?;
        platform(
            self.activity
                .ble
                .disconnect(self.activity.generation, self.link),
            "BLE disconnect failed",
        )?;
        self.activity.closing = true;
        Ok(())
    }

    pub(super) fn wait_closed(&mut self, deadline: Instant) -> io::Result<()> {
        loop {
            let event = self.activity.next(deadline, "BLE disconnect timed out")?;
            match self.link_event(event)? {
                LinkEvent::Closed => return Ok(()),
                LinkEvent::Data(_) => {
                    return Err(invalid("unexpected secure BLE data after Accept"));
                }
                LinkEvent::Ignored => {}
            }
        }
    }

    fn expect_idle(&mut self, event: BleEvent) -> io::Result<()> {
        if self.idle_closed(event)? {
            return Err(closed("BLE link closed before authorized disconnect"));
        }
        Ok(())
    }

    fn idle_closed(&mut self, event: BleEvent) -> io::Result<bool> {
        match self.link_event(event)? {
            LinkEvent::Ignored => Ok(false),
            LinkEvent::Closed => Ok(true),
            LinkEvent::Data(_) => Err(invalid("unexpected secure BLE data")),
        }
    }

    fn link_event(&mut self, event: BleEvent) -> io::Result<LinkEvent> {
        match event {
            BleEvent::MtuChanged { link, mtu, .. } if link == self.link => {
                validate_mtu(mtu)?;
                self.negotiated = mtu;
            }
            BleEvent::RecordReceived { link, bytes, .. } if link == self.link => {
                return Ok(LinkEvent::Data(bytes));
            }
            BleEvent::LinkClosed { link, .. } if link == self.link => return Ok(LinkEvent::Closed),
            BleEvent::Failed {
                link: Some(link),
                reason,
                ..
            } if link == self.link => return Err(failed(reason)),
            BleEvent::LinkReady { link, .. } => self.activity.reject_link(link)?,
            _ => {}
        }
        Ok(LinkEvent::Ignored)
    }
}

fn validate_mtu(mtu: u16) -> io::Result<()> {
    bootstrap::value_limit(mtu)
        .map(|_| ())
        .map_err(|_| invalid("invalid negotiated BLE MTU"))
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn closed(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, message)
}

fn timed_out(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

fn failed(reason: BleFailure) -> io::Error {
    let (kind, message) = match reason {
        BleFailure::Unsupported => (io::ErrorKind::Unsupported, "BLE operation unsupported"),
        BleFailure::PermissionDenied => (io::ErrorKind::PermissionDenied, "BLE permission denied"),
        BleFailure::Unavailable => (
            io::ErrorKind::NotConnected,
            "BLE adapter or service unavailable",
        ),
        BleFailure::Overflow => (io::ErrorKind::ConnectionAborted, "BLE event queue overflow"),
        BleFailure::Platform => (
            io::ErrorKind::ConnectionAborted,
            "BLE platform operation failed",
        ),
    };
    io::Error::new(kind, message)
}

fn platform<T>(result: io::Result<T>, message: &'static str) -> io::Result<T> {
    result.map_err(|error| {
        let kind = error.kind();
        let message = match kind {
            io::ErrorKind::UnexpectedEof => "BLE event stream ended unexpectedly",
            _ => message,
        };
        io::Error::new(kind, message)
    })
}
