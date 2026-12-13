use crate::{
    app::{Failure, Result},
    args::{Network, hex},
    console::{self, Console},
    presentation::{DiscoveryCommand, discovery_command, plain},
    state::Book,
};
use peer_platform::{
    BleCandidate, BleDiscovery, BleDriver, BleEvent, BleGeneration, BleLinkId, BleStartState,
    CandidateId, D1Hint, LocalInterfaceLease, SelectedBle,
};
use peer_runtime::{PeerId, PeerRuntime};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const PAIR: u8 = 1 << 2;
const RESUME: u8 = 1 << 3;
const PERIPHERAL: u8 = 1 << 4;
const DIRECTED: u8 = 1 << 5;
const PAGED: u8 = 1 << 6;
const ROW_TTL: Duration = Duration::from_secs(15);
const ROUND: Duration = Duration::from_secs(60);
const PAGE: Duration = Duration::from_secs(3);

#[derive(Default)]
pub struct Numbers {
    generation: u64,
    row: u64,
}

impl Numbers {
    fn generation(&mut self) -> BleGeneration {
        self.generation += 1;
        BleGeneration(self.generation)
    }
    fn row(&mut self) -> u64 {
        self.row += 1;
        self.row
    }
}

pub struct Selection {
    pub ble: SelectedBle,
    pub peer: Option<PeerId>,
    pub remote: Option<&'static str>,
}

pub enum Action {
    Selected(Selection),
    PrepareStation,
    Exit,
}

#[derive(Clone)]
struct Row {
    candidate: CandidateId,
    generation: BleGeneration,
    hint: D1Hint,
    first_seen: Instant,
    seen: Instant,
    current: Vec<PeerId>,
    possible: Vec<PeerId>,
}

#[derive(Clone, Copy)]
struct Incoming {
    row: u64,
    generation: BleGeneration,
    link: BleLinkId,
    until: Instant,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Authentication {
    Pair,
    Resume(PeerId),
    Wait,
    Unavailable,
}

impl Row {
    fn authentication(&self) -> Authentication {
        if self.possible.len() > 1 {
            return Authentication::Unavailable;
        }
        match (self.current.as_slice(), self.possible.as_slice()) {
            ([id], [_]) => Authentication::Resume(*id),
            ([], [_]) => Authentication::Wait,
            ([], [])
                if self.hint.bytes()[1] & PAGED != 0 && self.first_seen.elapsed() < 16 * PAGE =>
            {
                Authentication::Wait
            }
            ([], []) if self.hint.bytes()[1] & PAIR != 0 => Authentication::Pair,
            _ => Authentication::Unavailable,
        }
    }
}

fn nonce(hint: D1Hint) -> [u8; 4] {
    hint.bytes()[2..6].try_into().expect("four nonce bytes")
}
fn short_nonce(hint: D1Hint) -> u16 {
    u16::from_be_bytes(hint.bytes()[4..6].try_into().expect("two nonce bytes"))
}

pub struct Discovery<'a> {
    pub network: Network,
    pub runtime: &'a PeerRuntime,
    pub book: &'a Book,
    pub terminal: &'a Arc<Mutex<Console>>,
    pub numbers: &'a mut Numbers,
    pub driver: Arc<dyn BleDriver>,
    pub station_ready: bool,
    pub lan: Option<&'a dyn LocalInterfaceLease>,
}

impl Discovery<'_> {
    pub fn run(&mut self) -> Result<Action> {
        let flags = PAIR | RESUME | PERIPHERAL | if self.network == Network::P2p { 2 } else { 0 };
        let mut hint = self
            .runtime
            .discovery_hint(flags, [0; 4], 0, None)
            .map_err(Failure::authentication_io)?;
        let mut radio = Some(self.start(hint)?);
        let mut round = Instant::now();
        let mut page_since = round;
        let mut page = 0;
        let pages = self
            .runtime
            .paired_peers()
            .iter()
            .filter(|(_, resumable)| *resumable)
            .count()
            .div_ceil(2)
            .max(1);
        let mut rows = BTreeMap::new();
        let mut incoming: Option<Incoming> = None;
        let mut invite: Option<(Instant, Option<PeerId>)> = None;
        self.status(&format!(
            "{} · local {:04X} · Scanning and available for connections",
            self.network.as_str(),
            short_nonce(hint)
        ));
        self.status("list, select <number>, accept <number>, reject <number>, back, quit");

        let result = (|| loop {
            let active = radio.as_mut().expect("active discovery");
            if console::cancelled() {
                break Err(Failure::cancelled());
            }
            if self.lan.is_some_and(|lease| lease.loss().is_lost()) {
                break Err(Failure::new(5, "The selected LAN interface was lost."));
            }
            let now = Instant::now();
            rows.retain(|_, candidate: &mut Row| now.duration_since(candidate.seen) < ROW_TTL);

            if let Some(pending) = incoming.filter(|pending| now >= pending.until) {
                self.status(&format!("Incoming connection #{} expired.", pending.row));
                if let Err(error) = self.reset_advertiser(active, hint) {
                    break Err(error);
                }
                incoming = None;
            }
            if incoming.is_none() {
                match active.next_event(Duration::from_millis(30)) {
                    Ok(Some(BleEvent::CandidateFound {
                        generation,
                        candidate,
                    })) => {
                        self.observe(&mut rows, generation, candidate, hint)?;
                    }
                    Ok(Some(BleEvent::LinkReady {
                        generation, link, ..
                    })) => {
                        let pending = Incoming {
                            row: self.numbers.row(),
                            generation,
                            link,
                            until: now + ROW_TTL,
                        };
                        self.status(&format!(
                            "Incoming connection #{} · accept {} or reject {}",
                            pending.row, pending.row, pending.row
                        ));
                        incoming = Some(pending);
                    }
                    Ok(Some(
                        BleEvent::Failed { .. }
                        | BleEvent::Started {
                            state: BleStartState::ReadyWithoutHint,
                            ..
                        },
                    ))
                    | Err(_) => {
                        break Err(Failure::new(
                            3,
                            "BLE discovery is unavailable on this adapter.",
                        ));
                    }
                    _ => {}
                }
            }
            if incoming.is_none() {
                if invite.is_some_and(|(until, _)| now >= until) {
                    invite = None;
                    page = 0;
                    page_since = now;
                    hint = self
                        .runtime
                        .discovery_hint(flags, nonce(hint), 0, None)
                        .map_err(Failure::authentication_io)?;
                    self.status("The directed invitation expired. Discovery resumed.");
                    if let Err(error) = self.advertise(active, hint) {
                        break Err(error);
                    }
                }
                if invite.is_none() && now.duration_since(round) >= ROUND {
                    if let Err(error) = active.shutdown() {
                        break Err(Failure::discovery_cleanup(&error));
                    }
                    hint = self
                        .runtime
                        .discovery_hint(flags, [0; 4], 0, None)
                        .map_err(Failure::authentication_io)?;
                    radio = Some(self.start(hint)?);
                    round = Instant::now();
                    page_since = round;
                    rows.clear();
                    page = 0;
                    self.status(&format!(
                        "Refreshed discovery · local {:04X}",
                        short_nonce(hint)
                    ));
                    continue;
                }
                if invite.is_none() && pages > 1 && now.duration_since(page_since) >= PAGE {
                    page = (page + 1) % pages;
                    hint = self
                        .runtime
                        .discovery_hint(flags, nonce(hint), page, None)
                        .map_err(Failure::authentication_io)?;
                    if let Err(error) = self.advertise(active, hint) {
                        break Err(error);
                    }
                    page_since = now;
                }
            }

            let wait = if incoming.is_some() {
                Duration::from_millis(30)
            } else {
                Duration::ZERO
            };
            let polled = self.terminal.lock().unwrap().poll(wait);
            let line = match polled {
                Ok(Some(line)) => line,
                Ok(None) => continue,
                Err(error) => break Err(Failure::input(error)),
            };
            match discovery_command(&line) {
                Some(DiscoveryCommand::List) => {
                    if rows.is_empty() {
                        self.status(
                            "No nearby devices yet. Windows is available for incoming connections.",
                        );
                    }
                    for (number, row) in &rows {
                        self.print_row(*number, row, &rows);
                    }
                    if let Some(pending) = incoming {
                        self.status(&format!(
                            "Incoming connection #{} · accept or reject",
                            pending.row
                        ));
                    }
                }
                Some(DiscoveryCommand::Back | DiscoveryCommand::Quit) => break Ok(Action::Exit),
                Some(DiscoveryCommand::Accept(id))
                    if incoming.is_some_and(|link| link.row == id) =>
                {
                    let pending = incoming.expect("matching inbound link");
                    active.stop_scan().map_err(|_| {
                        Failure::new(
                            7,
                            "Could not confirm the scanner stopped before inbound takeover.",
                        )
                    })?;
                    let selected = radio
                        .take()
                        .expect("owned discovery")
                        .select_incoming(pending.generation, pending.link)
                        .map_err(|_| {
                            Failure::new(5, "The incoming connection is no longer available.")
                        })?;
                    break Ok(Action::Selected(Selection {
                        ble: selected,
                        peer: invite.and_then(|(_, peer)| peer),
                        remote: invite.map(|_| "android"),
                    }));
                }
                Some(DiscoveryCommand::Reject(id))
                    if incoming.is_some_and(|link| link.row == id) =>
                {
                    if let Err(error) = self.reset_advertiser(active, hint) {
                        break Err(error);
                    }
                    incoming = None;
                    self.status("Incoming connection rejected.");
                }
                Some(DiscoveryCommand::Select(_)) if incoming.is_some() => {
                    self.status("Accept or reject the pending incoming connection first.")
                }
                Some(DiscoveryCommand::Select(id)) => {
                    let Some(row) = rows.get(&id) else {
                        self.status("That entry expired. Type list to see current entries.");
                        continue;
                    };
                    let peer = match row.authentication() {
                        Authentication::Resume(peer) => Some(peer),
                        Authentication::Pair => None,
                        Authentication::Wait => {
                            self.status("Waiting for a matching advertisement page.");
                            continue;
                        }
                        Authentication::Unavailable => {
                            self.status(
                                "This entry needs an unambiguous pairing or recovery option.",
                            );
                            continue;
                        }
                    };
                    if self.network == Network::Lan {
                        let remote = short_nonce(row.hint);
                        if rows
                            .values()
                            .filter(|other| short_nonce(other.hint) == remote)
                            .count()
                            != 1
                        {
                            self.status("Two peers share that invitation marker. Wait for the next discovery round.");
                            continue;
                        }
                        hint = self
                            .runtime
                            .discovery_hint(flags, nonce(hint), 0, Some((remote, peer)))
                            .map_err(Failure::authentication_io)?;
                        if let Err(error) = self.advertise(active, hint) {
                            break Err(error);
                        }
                        invite = Some((Instant::now() + ROW_TTL, peer));
                        self.status(
                            "Invitation sent. The other device must accept and connect back.",
                        );
                    } else if !self.station_ready {
                        break Ok(Action::PrepareStation);
                    } else {
                        active.stop_advertising().map_err(|_| {
                            Failure::new(
                                7,
                                "Could not confirm advertising stopped before outbound takeover.",
                            )
                        })?;
                        let selected = radio.take().expect("owned discovery").select_outgoing(row.generation, row.candidate, row.hint)
                            .map_err(|_| Failure::new(5, "The advertised service changed before connection. Start discovery again."))?;
                        break Ok(Action::Selected(Selection {
                            ble: selected,
                            peer,
                            remote: Some("android"),
                        }));
                    }
                }
                _ => self.status(
                    "Use list, select <number>, accept <number>, reject <number>, back, or quit.",
                ),
            }
        })();
        if let Some(mut radio) = radio
            && let Err(error) = radio.shutdown()
        {
            return Err(Failure::discovery_cleanup(&error));
        }
        result
    }

    fn start(&mut self, hint: D1Hint) -> Result<BleDiscovery> {
        let scan = self.numbers.generation();
        let adv = self.numbers.generation();
        BleDiscovery::start(self.driver.clone(), scan, Some((adv, hint))).map_err(|_| {
            // The coordinator attempts both stops on error; repeat explicitly to surface unconfirmed cleanup.
            let scan_stop = self.driver.stop(scan);
            let adv_stop = self.driver.stop(adv);
            if scan_stop.is_err() || adv_stop.is_err() {
                Failure::new(7, "BLE discovery cleanup could not be confirmed.")
            } else {
                Failure::new(3, "Concurrent Windows BLE discovery could not be started.")
            }
        })
    }

    fn advertise(&mut self, radio: &mut BleDiscovery, hint: D1Hint) -> Result<()> {
        radio
            .update_advertising(self.numbers.generation(), hint)
            .map_err(|_| Failure::new(7, "Could not confirm the advertising transition."))
    }

    fn reset_advertiser(&mut self, radio: &mut BleDiscovery, hint: D1Hint) -> Result<()> {
        radio
            .stop_advertising()
            .map_err(|_| Failure::new(7, "Advertising stop was not confirmed."))?;
        self.advertise(radio, hint)
    }

    fn observe(
        &mut self,
        rows: &mut BTreeMap<u64, Row>,
        generation: BleGeneration,
        candidate: BleCandidate,
        local: D1Hint,
    ) -> Result<()> {
        let existing = rows.iter().find_map(|(n, row)| {
            (row.generation == generation && row.candidate == candidate.id).then_some(*n)
        });
        let hint = candidate
            .service_data
            .as_deref()
            .and_then(|bytes| bytes.try_into().ok())
            .and_then(|bytes| D1Hint::decode(bytes).ok());
        let Some(hint) =
            hint.filter(|hint| eligible(*hint, local, self.network, candidate.connectable))
        else {
            if let Some(number) = existing {
                rows.remove(&number);
            }
            return Ok(());
        };
        let now = Instant::now();
        let current = self
            .runtime
            .discovery_matches(hint)
            .map_err(Failure::authentication_io)?;
        let previous = existing
            .and_then(|number| rows.get(&number))
            .filter(|row| nonce(row.hint) == nonce(hint));
        let first_seen = previous.map_or(now, |row| row.first_seen);
        let mut possible = previous.map_or_else(Vec::new, |row| row.possible.clone());
        possible.extend(current.iter().copied());
        possible.sort_unstable();
        possible.dedup();
        let row = Row {
            candidate: candidate.id,
            generation,
            hint,
            first_seen,
            seen: now,
            current,
            possible,
        };
        let update = previous.is_none_or(|old| {
            old.authentication() != row.authentication()
                || old.hint.bytes()[1] & DIRECTED != hint.bytes()[1] & DIRECTED
        });
        if rows.len() == 32 && existing.is_none() {
            return Ok(());
        }
        let id = existing.unwrap_or_else(|| self.numbers.row());
        rows.insert(id, row);
        if update {
            self.print_row(id, &rows[&id], rows);
        }
        Ok(())
    }

    fn print_row(&self, id: u64, entry: &Row, rows: &BTreeMap<u64, Row>) {
        let short = short_nonce(entry.hint);
        let mark = if rows
            .values()
            .filter(|row| short_nonce(row.hint) == short)
            .count()
            > 1
        {
            hex(&nonce(entry.hint)).to_uppercase()
        } else {
            format!("{short:04X}")
        };
        let age = if entry.seen.elapsed() >= Duration::from_secs(8) {
            " · last seen several seconds ago"
        } else {
            ""
        };
        let invite = if entry.hint.bytes()[1] & DIRECTED != 0 {
            " · inviting you"
        } else {
            ""
        };
        let action = match entry.authentication() {
            Authentication::Resume(peer) => {
                let name = self
                    .book
                    .get(&hex(&peer))
                    .and_then(|entry| entry.alias.as_deref())
                    .map_or_else(|| "paired device".to_owned(), plain);
                format!("possibly {name} · reconnect")
            }
            Authentication::Pair => "nearby device · first pairing".to_owned(),
            Authentication::Wait => "nearby device · identifying".to_owned(),
            Authentication::Unavailable => {
                "nearby device · no safe authentication option".to_owned()
            }
        };
        self.status(&format!("  {id}  {mark}  {action}{invite}{age}"));
    }

    fn status(&self, text: &str) {
        self.terminal.lock().unwrap().status(text);
    }
}

fn eligible(hint: D1Hint, local: D1Hint, network: Network, connectable: Option<bool>) -> bool {
    let bytes = hint.bytes();
    connectable != Some(false)
        && bytes[1] & 1 != 0
        && hint.is_p2p() == (network == Network::P2p)
        && (network == Network::Lan || bytes[1] & PERIPHERAL != 0)
        && (bytes[1] & DIRECTED == 0
            || u16::from_be_bytes([bytes[6], bytes[7]]) == short_nonce(local))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hint(flags: u8, target: [u8; 2]) -> D1Hint {
        D1Hint::decode([
            0xd1, flags, 0xab, 0xcd, 0x12, 0x34, target[0], target[1], 0x10, 0x7c,
        ])
        .unwrap()
    }

    #[test]
    fn routes_android_via_the_fixed_direction_and_checks_directed_nonce() {
        let local = hint(PAIR | PERIPHERAL, [0, 0]);
        assert!(eligible(
            hint(1 | PAIR, [0, 0]),
            local,
            Network::Lan,
            Some(true)
        ));
        assert!(!eligible(
            hint(1 | 2 | PAIR, [0, 0]),
            local,
            Network::P2p,
            None
        ));
        assert!(eligible(
            hint(1 | 2 | PAIR | PERIPHERAL, [0, 0]),
            local,
            Network::P2p,
            None
        ));
        assert!(!eligible(
            hint(1 | PAIR | DIRECTED, [0x12, 0x35]),
            local,
            Network::Lan,
            None
        ));
        assert!(eligible(
            hint(1 | PAIR | DIRECTED, [0x12, 0x34]),
            local,
            Network::Lan,
            None
        ));
        assert!(!eligible(
            hint(1 | PAIR, [0, 0]),
            local,
            Network::Lan,
            Some(false)
        ));
    }
}
