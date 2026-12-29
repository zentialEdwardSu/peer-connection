use std::{
    collections::HashSet,
    io,
    time::{Duration, Instant},
};

#[cfg(test)]
use peer_platform::CandidateId;
use peer_platform::{BleDriver, BleEvent, BleFailure, BleGeneration, BleLinkId};
use peer_proto::bootstrap::{self, Reassembler, Record};

use super::{decode_handshake, encode_handshake};

const POLL: Duration = Duration::from_millis(50);
const FRAGMENT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_SEEN_LINKS: usize = 64;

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
            started: true,
            active_link: None,
            closing: false,
            seen_links: HashSet::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn start(&mut self, advertise: bool, deadline: Instant) -> io::Result<()> {
        self.remaining(deadline, "BLE start timed out")?;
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
                BleEvent::Started { .. } => return Ok(()),
                BleEvent::LinkReady { link, .. } => self.reject_link(link)?,
                _ => {}
            }
        }
    }

    #[cfg(test)]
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

    #[cfg(test)]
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
        deadline: Instant,
    ) -> io::Result<RecordLink<'_, 'a>> {
        let receiver = Reassembler::new_secure(FRAGMENT_TIMEOUT);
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
                        negotiated,
                        receiver,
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
            return Err(invalid("too many BLE links in this exchange"));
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
                "BLE exchange cancelled",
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
            if event.generation() != self.generation {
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

/// Record I/O for a subscribed link, independent of the handshake and application plan.
pub(super) struct RecordLink<'a, 'b> {
    activity: &'a mut Activity<'b>,
    link: BleLinkId,
    negotiated: u16,
    receiver: Reassembler,
}

enum LinkEvent {
    Ignored,
    Data(Vec<u8>),
    Closed,
}

impl RecordLink<'_, '_> {
    pub(super) fn link_scope(&self) -> (u64, u64) {
        (self.activity.generation.0, self.link.0)
    }

    // Temporary numeric comparison occurs between the two standard Hello
    // messages and SPAKE2. The three typed flights each fit two minimum-MTU
    // ATT values. They cannot be decoded as secure-channel fragments.
    pub(super) fn temporary_compare(
        &mut self,
        initiator: bool,
        context: &[u8],
        deadline: Instant,
    ) -> io::Result<crate::temporary::Comparison> {
        let exchange = crate::temporary::Exchange::new()?;
        let remote = if initiator {
            self.send_temporary(1, crate::temporary::commitment(&exchange.public), deadline)?;
            let peer = self.receive_temporary(2, deadline)?;
            self.send_temporary(3, exchange.public, deadline)?;
            peer
        } else {
            let expected = self.receive_temporary(1, deadline)?;
            self.send_temporary(2, exchange.public, deadline)?;
            let peer = self.receive_temporary(3, deadline)?;
            if crate::temporary::commitment(&peer) != expected {
                return Err(invalid("temporary commitment mismatch"));
            }
            peer
        };
        exchange.compare(initiator, remote, context)
    }

    fn send_temporary(&mut self, step: u8, bytes: [u8; 32], deadline: Instant) -> io::Result<()> {
        for (part, payload) in [0u8, 1].into_iter().zip(bytes.as_chunks::<16>().0) {
            self.activity
                .remaining(deadline, "temporary invitation timed out")?;
            let mut value = [0u8; 20];
            value[..4].copy_from_slice(&[b'T', b'I', step, part]);
            value[4..].copy_from_slice(payload);
            platform(
                self.activity
                    .ble
                    .send(self.activity.generation, self.link, &value),
                "temporary invitation write failed",
            )?;
        }
        Ok(())
    }

    fn receive_temporary(&mut self, step: u8, deadline: Instant) -> io::Result<[u8; 32]> {
        let mut bytes = [0u8; 32];
        for (part, payload) in [0u8, 1].into_iter().zip(bytes.as_chunks_mut::<16>().0) {
            loop {
                let event = self
                    .activity
                    .next(deadline, "temporary invitation timed out")?;
                match self.link_event(event)? {
                    LinkEvent::Ignored => {}
                    LinkEvent::Closed => return Err(closed("temporary invitation disconnected")),
                    LinkEvent::Data(value) => {
                        if value.len() != 20 || value[..4] != [b'T', b'I', step, part] {
                            return Err(invalid("unexpected temporary invitation fragment"));
                        }
                        payload.copy_from_slice(&value[4..]);
                        break;
                    }
                }
            }
        }
        Ok(bytes)
    }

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

    pub(super) fn send(&mut self, record: &Record, deadline: Instant) -> io::Result<()> {
        const TIMEOUT: &str = "BLE record write timed out";
        // Apply a queued MTU update before freezing the record's fragment size.
        while let Some(event) = self.activity.poll(deadline, Duration::ZERO, TIMEOUT)? {
            self.expect_idle(event)?;
        }
        let mtu = self.negotiated;
        let fragments =
            bootstrap::encode(record, mtu).map_err(|_| invalid("invalid BLE record"))?;
        for fragment in fragments {
            self.activity.remaining(deadline, TIMEOUT)?;
            let sent = self
                .activity
                .ble
                .send(self.activity.generation, self.link, &fragment);
            platform(sent, "BLE record write failed")?;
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
                    let &mut (_, mtu) = first_fragment
                        .get_or_insert_with(|| (now + FRAGMENT_TIMEOUT, self.negotiated));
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
