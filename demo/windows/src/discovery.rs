use crate::{
    app::{Failure, Result},
    args::Network,
    console::Console,
    presentation::{DiscoveryCommand, discovery_command},
};
use hex::encode_upper;
use peer_platform::{
    BleDiscovery, BleDriver, BleEvent, BleGeneration, BleLinkId, BleStartState, CandidateId,
    D1Authentication as Authentication, D1CandidateMatches, D1Hint, LocalInterfaceLease,
    SelectedBle,
};
use peer_runtime::{PeerId, PeerRuntime};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

const ROW_TTL: Duration = Duration::from_secs(15);
const ROUND: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(30);
const COMMANDS: &str = "list, select <number>, accept <number>, reject <number>, back, quit";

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

struct Row {
    number: u64,
    candidate: CandidateId,
    generation: BleGeneration,
    hint: D1Hint,
    seen: Instant,
    matches: D1CandidateMatches,
}

#[derive(Clone, Copy)]
struct Incoming {
    row: u64,
    generation: BleGeneration,
    link: BleLinkId,
    until: Instant,
}

pub struct Discovery<'a> {
    pub settings: &'a crate::settings::Devices,
    pub network: Network,
    pub d3: bool,
    pub runtime: &'a PeerRuntime,
    pub terminal: &'a mut Console,
    pub numbers: Numbers,
    pub driver: Arc<dyn BleDriver>,
    pub station_ready: bool,
    pub lan: Option<&'a dyn LocalInterfaceLease>,
}

impl Discovery<'_> {
    pub fn run(&mut self) -> Result<Action> {
        let runtime = self.runtime;
        let d3 = self.d3;
        let flags = D1Hint::connectable_flags(false, self.network == Network::P2p);
        let make_hint = |nonce, page, target| {
            if d3 {
                // WinRT manages the GO channel. This adapter is not authorized
                // for a station join just because it is also scanning.
                return runtime
                    .direct_owner_hint(false, false)
                    .map_err(Failure::authentication_io);
            }
            runtime
                .discovery_hint(flags, nonce, page, target)
                .map_err(Failure::authentication_io)
        };
        let mut hint = make_hint([0; 4], 0, None)?;
        let mut active = self.start(hint)?;
        let mut round = Instant::now();
        let mut page_since = round;
        let mut page = 0;
        let pages = D1Hint::resume_page_count(
            runtime
                .paired_peers()
                .iter()
                .filter(|(_, resumable)| *resumable)
                .count(),
        );
        let mut rows: Vec<Row> = Vec::new();
        let mut previous_scan = Vec::new();
        let mut incoming: Option<Incoming> = None;
        let mut invite: Option<(Instant, Option<PeerId>)> = None;
        self.status(&format!(
            "{} · local {:04X} · Scanning and available for connections",
            self.network.as_str(),
            hint.short_nonce()
        ));
        self.status(COMMANDS);

        loop {
            if self.lan.is_some_and(|lease| lease.loss().is_lost()) {
                return Err(Failure::new(5, "The selected LAN interface was lost."));
            }
            let now = Instant::now();
            rows.retain(|row| now.duration_since(row.seen) < ROW_TTL);

            if let Some(pending) = incoming.filter(|pending| now >= pending.until) {
                self.status(&format!("Incoming connection #{} expired.", pending.row));
                self.reset_advertiser(&mut active, hint)?;
                incoming = None;
            }
            if incoming.is_none() {
                match active.next_event(POLL) {
                    Ok(Some(BleEvent::CandidateFound {
                        generation,
                        candidate,
                    })) => {
                        self.observe(
                            &mut rows,
                            &previous_scan,
                            generation,
                            candidate.id,
                            active.candidate_hint(generation, candidate.id),
                            hint,
                        )?;
                    }
                    Ok(Some(BleEvent::LinkReady {
                        generation,
                        mut link,
                        ..
                    })) => {
                        if d3 {
                            let Ok(Some((selected, _))) =
                                active.nearby_request(Duration::from_secs(5))
                            else {
                                self.reset_advertiser(&mut active, hint)?;
                                self.status("Missing or invalid D3 request. Discovery resumed.");
                                continue;
                            };
                            link = selected;
                            if let Some(mhz) = active.incoming_uplink_mhz() {
                                self.status(&format!("D3 BLE · peer WLAN hint {mhz} MHz · system-selected group channel"));
                            } else {
                                self.status(
                                    "D3 BLE · peer WLAN unknown · system-selected group channel",
                                );
                            }
                        }
                        let row = self.numbers.row();
                        incoming = Some(Incoming {
                            row,
                            generation,
                            link,
                            until: now + ROW_TTL,
                        });
                        self.status(&format!(
                            "Incoming connection #{row} · accept {row} or reject {row}"
                        ));
                    }
                    Ok(Some(
                        BleEvent::Failed { .. }
                        | BleEvent::Started {
                            state: BleStartState::ReadyWithoutHint,
                            ..
                        },
                    ))
                    | Err(_) => {
                        return Err(Failure::new(
                            3,
                            "BLE discovery is unavailable on this adapter.",
                        ));
                    }
                    _ => {}
                }
            }
            let invite_expired =
                incoming.is_none() && invite.is_some_and(|(until, _)| now >= until);
            if invite_expired {
                invite = None;
                self.status("The directed invitation expired. Discovery resumed.");
            }
            if incoming.is_none() && invite.is_none() {
                if now.duration_since(round) >= ROUND {
                    active.shutdown().map_err(Failure::discovery_cleanup)?;
                    hint = make_hint([0; 4], 0, None)?;
                    active = self.start(hint)?;
                    round = Instant::now();
                    page_since = round;
                    previous_scan = std::mem::take(&mut rows);
                    page = 0;
                    self.status(&format!(
                        "Refreshed discovery · local {:04X}",
                        hint.short_nonce()
                    ));
                    continue;
                }
                if invite_expired
                    || !d3 && pages > 1 && now.duration_since(page_since) >= D1Hint::PAGE_INTERVAL
                {
                    page = if invite_expired {
                        0
                    } else {
                        (page + 1) % pages
                    };
                    hint = make_hint(hint.nonce(), page, None)?;
                    self.advertise(&mut active, hint)?;
                    page_since = now;
                }
            }

            self.terminal.event(crate::gui::Event::Devices(
                rows.iter()
                    .map(|row| {
                        (
                            row.number,
                            self.row_label(row, &rows),
                            matches!(
                                row.matches.authentication(Instant::now()),
                                Authentication::Resume(_) | Authentication::Pair
                            ),
                        )
                    })
                    .collect(),
                incoming
                    .into_iter()
                    .map(|row| (row.row, format!("附近设备 {}", row.row)))
                    .collect(),
            ));
            let wait = if incoming.is_some() {
                POLL
            } else {
                Duration::ZERO
            };
            let Some(line) = self.terminal.poll(wait)? else {
                continue;
            };
            match discovery_command(&line) {
                Some(DiscoveryCommand::List) => {
                    if rows.is_empty() {
                        self.status(
                            "No nearby devices yet. Windows is available for incoming connections.",
                        );
                    }
                    for row in &rows {
                        self.print_row(row, &rows);
                    }
                    if let Some(pending) = incoming {
                        self.status(&format!(
                            "Incoming connection #{} · accept or reject",
                            pending.row
                        ));
                    }
                }
                Some(DiscoveryCommand::Back | DiscoveryCommand::Quit) => {
                    active.shutdown().map_err(Failure::discovery_cleanup)?;
                    return Ok(Action::Exit);
                }
                Some(DiscoveryCommand::Accept(id))
                    if incoming.is_some_and(|link| link.row == id) =>
                {
                    let pending = incoming.expect("matching inbound link");
                    let ble = active
                        .select_incoming(pending.generation, pending.link)
                        .map_err(selection_error)?;
                    return Ok(Action::Selected(Selection {
                        ble,
                        peer: invite.and_then(|(_, peer)| peer),
                        remote: invite.map(|_| "android"),
                    }));
                }
                Some(DiscoveryCommand::Reject(id))
                    if incoming.is_some_and(|link| link.row == id) =>
                {
                    self.reset_advertiser(&mut active, hint)?;
                    incoming = None;
                    self.status("Incoming connection rejected.");
                }
                Some(DiscoveryCommand::Select(_)) if incoming.is_some() => {
                    self.status("Accept or reject the pending incoming connection first.")
                }
                Some(DiscoveryCommand::Select(id)) => {
                    let Some(row) = rows.iter().find(|row| row.number == id) else {
                        self.status("That entry expired. Type list to see current entries.");
                        continue;
                    };
                    let peer = match row.matches.authentication(Instant::now()) {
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
                    if self.network == Network::P2p || !row.hint.is_android() {
                        if self.network == Network::P2p && !self.station_ready {
                            active.shutdown().map_err(Failure::discovery_cleanup)?;
                            return Ok(Action::PrepareStation);
                        }
                        let ble = active
                            .select_outgoing(row.generation, row.candidate, row.hint)
                            .map_err(selection_error)?;
                        return Ok(Action::Selected(Selection {
                            ble,
                            peer,
                            remote: Some(if row.hint.is_android() {
                                "android"
                            } else {
                                "windows"
                            }),
                        }));
                    }
                    let remote = row.hint.short_nonce();
                    if shared_marker(remote, &rows) {
                        self.status(
                            "Two peers share that invitation marker. Wait for the next discovery round.",
                        );
                        continue;
                    }
                    hint = make_hint(hint.nonce(), 0, Some((remote, peer)))?;
                    self.advertise(&mut active, hint)?;
                    invite = Some((Instant::now() + ROW_TTL, peer));
                    self.status("Invitation sent. The other device must accept and connect back.");
                }
                _ => self.status(COMMANDS),
            }
        }
    }

    fn start(&mut self, hint: D1Hint) -> Result<BleDiscovery> {
        let scan = self.numbers.generation();
        let adv = self.numbers.generation();
        BleDiscovery::start(self.driver.clone(), scan, Some((adv, hint)))
            .map_err(|_| Failure::new(3, "Cannot start concurrent BLE discovery."))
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
        rows: &mut Vec<Row>,
        previous_scan: &[Row],
        generation: BleGeneration,
        candidate: CandidateId,
        observed: Option<D1Hint>,
        local: D1Hint,
    ) -> Result<()> {
        let existing = rows.iter().position(|row| row.candidate == candidate);
        let Some(hint) = observed.filter(|hint| eligible(*hint, local, self.network)) else {
            if let Some(index) = existing {
                rows.remove(index);
            }
            return Ok(());
        };
        let now = Instant::now();
        let current = self
            .runtime
            .discovery_matches(hint)
            .map_err(Failure::authentication_io)?;
        if rows.len() == 32 && existing.is_none() {
            return Ok(());
        }
        let previous = existing.map(|index| &rows[index]);
        let history = previous
            .filter(|row| row.matches.same_round(hint))
            .or_else(|| {
                previous_scan.iter().find(|row| {
                    now.duration_since(row.seen) < ROW_TTL && row.matches.same_round(hint)
                })
            });
        let matches =
            D1CandidateMatches::observe(history.map(|row| row.matches), hint, &current, now);
        let row = Row {
            number: previous.map_or_else(|| self.numbers.row(), |row| row.number),
            candidate,
            generation,
            hint,
            seen: now,
            matches,
        };
        let update = previous.is_none_or(|old| {
            old.hint.nonce() != hint.nonce()
                || old.matches.authentication(now) != matches.authentication(now)
                || old.hint.directed_target() != hint.directed_target()
        });
        let index = existing.unwrap_or(rows.len());
        if existing.is_some() {
            rows[index] = row;
        } else {
            rows.push(row);
        }
        if update {
            self.print_row(&rows[index], rows);
        }
        Ok(())
    }

    fn print_row(&self, entry: &Row, rows: &[Row]) {
        self.status(&format!(
            "  {}  {}",
            entry.number,
            self.row_label(entry, rows)
        ));
    }

    fn row_label(&self, entry: &Row, rows: &[Row]) -> String {
        let short = entry.hint.short_nonce();
        let mark = if shared_marker(short, rows) {
            encode_upper(entry.hint.nonce())
        } else {
            format!("{short:04X}")
        };
        let invite = if entry.hint.directed_target().is_some() {
            " · inviting you"
        } else {
            ""
        };
        let auth = entry.matches.authentication(Instant::now());
        if let Authentication::Resume(peer) = auth {
            let identity = hex::encode(peer);
            if let Some(device) = self.settings.0.get(&identity) {
                return if self.terminal.is_gui() {
                    device.name(&identity)
                } else {
                    format!("{} · {}", device.name(&identity), &identity[..8])
                };
            }
        }
        if self.terminal.is_gui() {
            return match auth {
                Authentication::Resume(_) => format!("已配对设备 {mark}"),
                Authentication::Pair => format!("附近设备 {mark}"),
                Authentication::Wait => format!("正在识别 {mark}"),
                Authentication::Unavailable => format!("无法配对 {mark}"),
            };
        }
        let action = match entry.matches.authentication(Instant::now()) {
            Authentication::Resume(_) => "possibly paired device · reconnect",
            Authentication::Pair => "nearby device · first pairing",
            Authentication::Wait => "nearby device · identifying",
            Authentication::Unavailable => "nearby device · no safe authentication option",
        };
        format!("{mark}  {action}{invite}")
    }

    fn status(&self, message: &str) {
        self.terminal.status(message);
    }
}

fn selection_error(error: std::io::Error) -> Failure {
    if error.kind() == std::io::ErrorKind::NotConnected {
        Failure::new(5, "BLE selection expired. Start discovery again.")
    } else {
        Failure::new(7, "Could not complete BLE takeover.")
    }
}

fn shared_marker(short: u16, rows: &[Row]) -> bool {
    rows.iter()
        .filter(|row| row.hint.short_nonce() == short)
        .take(2)
        .count()
        == 2
}

fn eligible(hint: D1Hint, local: D1Hint, network: Network) -> bool {
    // D2 uses the SDK picker protocol, not this demo's manual invitation.
    (hint.bytes()[0] == 0xd1 || hint.group_owner().is_some())
        && hint.nonce() != local.nonce()
        && (hint.is_android() || hint.can_accept())
        && hint.is_p2p() == (network == Network::P2p)
        && (network == Network::Lan || hint.can_accept())
        && hint
            .directed_target()
            .is_none_or(|target| target == local.short_nonce())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAIR: u8 = 1 << 2;
    const PERIPHERAL: u8 = 1 << 4;
    const DIRECTED: u8 = 1 << 5;

    fn hint(flags: u8, target: [u8; 2]) -> D1Hint {
        D1Hint::decode([
            0xd1, flags, 0xab, 0xcd, 0x12, 0x34, target[0], target[1], 0x10, 0x7c,
        ])
        .unwrap()
    }

    #[test]
    fn routes_android_via_the_fixed_direction_and_checks_directed_nonce() {
        let local =
            D1Hint::decode([0xd1, PAIR | PERIPHERAL, 1, 2, 0x12, 0x34, 0, 0, 0, 0]).unwrap();
        assert!(eligible(hint(1 | PAIR, [0, 0]), local, Network::Lan,));
        assert!(!eligible(hint(1 | 2 | PAIR, [0, 0]), local, Network::P2p,));
        assert!(eligible(
            hint(1 | 2 | PAIR | PERIPHERAL, [0, 0]),
            local,
            Network::P2p,
        ));
        assert!(!eligible(
            hint(1 | PAIR | DIRECTED, [0x12, 0x35]),
            local,
            Network::Lan,
        ));
        assert!(eligible(
            hint(1 | PAIR | DIRECTED, [0x12, 0x34]),
            local,
            Network::Lan,
        ));
    }

    #[test]
    fn windows_peer_must_offer_a_compatible_route_and_cannot_be_self() {
        let lan = hint(PAIR | PERIPHERAL, [0, 0]);
        let other = D1Hint::decode([0xd1, PAIR | PERIPHERAL, 9, 2, 3, 4, 0, 0, 0, 0]).unwrap();
        let owner = D1Hint::decode([0xd3, 0x9e, 9, 2, 3, 4, 0, 0, 1, 1]).unwrap();
        assert!(eligible(other, lan, Network::Lan));
        assert!(eligible(owner, lan, Network::P2p));
        assert!(!eligible(lan, lan, Network::Lan));
        assert!(!eligible(owner, lan, Network::Lan));
        assert!(!eligible(other, lan, Network::P2p));
    }
}
