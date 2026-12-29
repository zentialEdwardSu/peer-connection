use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, VecDeque},
    time::{Duration, Instant},
};

use peer_platform::{BleGeneration, BleLinkId, CandidateId, D1Hint};

use super::{
    Device, DiscoveryEvent, DiscoveryName, Incoming, Media, PeerId, RfcommEndpoint, Source, lan,
};
use crate::discovery::{MAX_CANDIDATES, nearby_peer_hint};

const PATH_TTL: Duration = super::PICKER_PATH_TTL;
const PATHS_PER_ROW: usize = 32;
type RoundId = [u8; 8];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Path {
    Classic {
        endpoint: RfcommEndpoint,
        name: Option<DiscoveryName>,
    },
    Ble {
        generation: BleGeneration,
        id: CandidateId,
        hint: D1Hint,
        peer: Option<PeerId>,
        rssi: Option<i16>,
        ready: bool,
        name: Option<DiscoveryName>,
        name_available: bool,
    },
    IncomingBle {
        rfcomm: bool,
        temporary: bool,
        generation: BleGeneration,
        link: BleLinkId,
        round: RoundId,
        uplink_mhz: Option<u16>,
        caller_group: bool,
        peer: Option<PeerId>,
        direct: bool,
        ready: bool,
    },
    Lan(lan::Offer),
    IncomingLan(lan::Request),
}

impl Path {
    pub(super) fn media(self, access: Media) -> Media {
        match self {
            Self::Classic { .. } => Media {
                bluetooth: access.bluetooth,
                ..Media::default()
            },
            Self::Ble { hint, .. } => Media {
                local: access
                    .local
                    .filter(|_| !hint.is_p2p() && !hint.bluetooth_only()),
                direct: access.direct && hint.is_p2p(),
                bluetooth: access.bluetooth && hint.offers_rfcomm(),
            },
            Self::IncomingBle { direct, rfcomm, .. } => Media {
                local: access.local.filter(|_| !direct && !rfcomm),
                direct: access.direct && direct && !rfcomm,
                bluetooth: access.bluetooth && rfcomm,
            },
            Self::Lan(_) | Self::IncomingLan(_) => Media {
                local: access.local,
                ..Media::default()
            },
        }
    }

    fn retain_name(self, previous: Self) -> Self {
        if self.evidence().round != previous.evidence().round {
            return self;
        }
        match (self, previous) {
            (Self::Lan(mut offer), Self::Lan(old)) if !offer.name_available => {
                offer.name = old.name;
                offer.name_available = old.name_available;
                Self::Lan(offer)
            }
            (
                mut updated @ Self::Ble {
                    name_available: false,
                    ..
                },
                Self::Ble {
                    name: old,
                    name_available: available,
                    ..
                },
            ) => {
                if let Self::Ble {
                    name,
                    name_available,
                    ..
                } = &mut updated
                {
                    *name = old;
                    *name_available = available;
                }
                updated
            }
            _ => self,
        }
    }
    pub(super) const fn source(self) -> Source {
        match self {
            Self::Classic { .. } => Source::Classic,
            Self::Ble { .. } | Self::IncomingBle { .. } => Source::Ble,
            Self::Lan(_) | Self::IncomingLan(_) => Source::Udp,
        }
    }

    pub(super) const fn incoming(self) -> bool {
        matches!(self, Self::IncomingBle { .. } | Self::IncomingLan(_))
    }

    pub(super) const fn temporary(self) -> bool {
        matches!(
            self,
            Self::IncomingBle {
                temporary: true,
                ..
            } | Self::IncomingLan(lan::Request {
                commitment: Some(_),
                ..
            })
        )
    }

    pub(super) fn paired(self) -> bool {
        self.evidence().peer.is_some()
    }

    const fn usable(self) -> bool {
        match self {
            Self::Ble { ready, .. } | Self::IncomingBle { ready, .. } => ready,
            _ => true,
        }
    }

    fn evidence(self) -> Evidence {
        match self {
            // An SDP address and name alone do not identify a BLE/UDP peer.
            Self::Classic { .. } => Evidence::default(),
            Self::Ble { hint, peer, .. } => Evidence {
                round: hint.round_id(),
                peer,
                tag: None,
            },
            Self::IncomingBle { round, peer, .. } => Evidence {
                round: Some(round),
                peer,
                tag: None,
            },
            Self::Lan(offer) => Evidence {
                round: Some(offer.id),
                peer: offer.peer,
                tag: Some(offer.peer_hint),
            },
            Self::IncomingLan(request) => Evidence {
                round: Some(request.client),
                peer: request.peer,
                tag: Some(request.peer_hint),
            },
        }
    }

    fn same_handle(self, other: Self) -> bool {
        match (self, other) {
            (Self::Classic { endpoint: a, .. }, Self::Classic { endpoint: b, .. }) => a == b,
            (
                Self::Ble {
                    generation: a,
                    id: i,
                    ..
                },
                Self::Ble {
                    generation: b,
                    id: j,
                    ..
                },
            ) => a == b && i == j,
            (
                Self::IncomingBle {
                    generation: a,
                    link: i,
                    ..
                },
                Self::IncomingBle {
                    generation: b,
                    link: j,
                    ..
                },
            ) => a == b && i == j,
            (Self::Lan(a), Self::Lan(b)) => {
                a.endpoint == b.endpoint
                    && a.responder == b.responder
                    && (a.id != b.id || a.peer_hint == b.peer_hint)
            }
            (Self::IncomingLan(a), Self::IncomingLan(b)) => {
                a.commitment.is_some() == b.commitment.is_some()
                    && a.source == b.source
                    && (a.client != b.client || a.peer_hint == b.peer_hint)
            }
            (a, b) => a == b,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Evidence {
    round: Option<RoundId>,
    peer: Option<PeerId>,
    tag: Option<[u8; 16]>,
}

impl Evidence {
    fn accepts(self, other: Self) -> bool {
        if self.round != other.round {
            // A known peer can restart its picker before the old paths expire.
            // Both observations must independently resolve to exactly that pin.
            return self.peer.is_some()
                && self.peer == other.peer
                && self.valid_tag()
                && other.valid_tag();
        }
        if matches!((self.peer, other.peer), (Some(a), Some(b)) if a != b)
            || matches!((self.tag, other.tag), (Some(a), Some(b)) if a != b)
        {
            return false;
        }
        match (self.round, self.peer.or(other.peer), self.tag.or(other.tag)) {
            (Some(round), Some(peer), Some(tag)) => nearby_peer_hint(peer, round) == tag,
            _ => true,
        }
    }

    fn valid_tag(self) -> bool {
        match (self.round, self.peer, self.tag) {
            (Some(round), Some(peer), Some(tag)) => nearby_peer_hint(peer, round) == tag,
            (Some(_), Some(_), None) => true,
            _ => false,
        }
    }

    fn observe(&mut self, other: Self) {
        if self.round != other.round {
            // Do not reuse a tag across its advertiser's round change.
            *self = other;
            return;
        }
        self.peer = self.peer.or(other.peer);
        self.tag = self.tag.or(other.tag);
    }
}

struct Row {
    evidence: Evidence,
    paths: Vec<(Path, Instant)>,
    published: Option<Device>,
}

impl Row {
    // A public round ID cannot authorize changing the requested trust mode.
    // Keep temporary invitations separate from ordinary discovery and accepts.
    fn temporary(&self) -> bool {
        self.paths.first().is_some_and(|(path, _)| path.temporary())
    }

    fn selectable(&self, path: Path, previously_pinned: bool) -> bool {
        let pin = self.evidence.peer;
        path.usable()
            && (!previously_pinned || pin.is_some())
            && pin.is_none_or(|peer| path.evidence().peer == Some(peer))
    }

    fn identity(&self, round: u64, id: u64) -> Device {
        Device {
            round,
            row: id,
            incoming: None,
            incoming_media: Media::default(),
            ready: false,
            short_code: self
                .evidence
                .round
                .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]])),
            direct: false,
            rssi: None,
            peer: self.evidence.peer,
            sources: [false; 3],
            service: None,
            bluetooth: super::BluetoothStatus::NotOffered,
            media: Media::default(),
            display_name: None,
            remote_round: self.evidence.round,
            remote_tag: self.evidence.tag,
        }
    }

    fn device(
        &self,
        round: u64,
        id: u64,
        previously_pinned: bool,
        access: Media,
    ) -> Option<Device> {
        if self.paths.is_empty()
            || (self.published.is_none()
                && !self
                    .paths
                    .iter()
                    .any(|(path, _)| self.selectable(*path, previously_pinned)))
        {
            return None;
        }
        let mut device = self.identity(round, id);
        let mut observed_signal = None;
        let mut named_lan = None;
        let mut named_ble = None;
        for &(path, seen) in &self.paths {
            if self.selectable(path, previously_pinned) {
                device.media.include(path.media(access));
                device.ready = device.media != Media::default();
            }
            if path.incoming() && self.selectable(path, previously_pinned) {
                device.incoming_media.include(path.media(access));
                device.incoming = Some(if path.temporary() {
                    Incoming::Temporary
                } else {
                    Incoming::Ordinary
                });
            }
            device.sources[path.source() as usize] = true;
            match path {
                Path::Classic { endpoint, name } => {
                    device.bluetooth = super::BluetoothStatus::ServiceDiscovered;
                    device.service = Some(endpoint);
                    named_ble = Some((seen, name));
                }
                Path::Ble {
                    hint,
                    rssi,
                    name,
                    name_available,
                    ..
                } => {
                    if hint.offers_rfcomm() {
                        device.bluetooth = if access.bluetooth {
                            super::BluetoothStatus::NeedsBootstrap
                        } else {
                            super::BluetoothStatus::NoLocalProvider
                        };
                    }
                    device.direct |= hint.is_p2p();
                    if observed_signal.is_none_or(|current| seen > current) {
                        observed_signal = Some(seen);
                        device.rssi = rssi;
                    }
                    if hint.round_id() == self.evidence.round
                        && name_available
                        && named_ble.is_none_or(|(current, _)| seen > current)
                    {
                        named_ble = Some((seen, name));
                    }
                }
                Path::IncomingBle { direct, rfcomm, .. } => {
                    if rfcomm {
                        device.bluetooth = if access.bluetooth {
                            super::BluetoothStatus::NeedsBootstrap
                        } else {
                            super::BluetoothStatus::NoLocalProvider
                        };
                    }
                    device.direct |= direct;
                }
                Path::Lan(offer)
                    if Some(offer.id) == self.evidence.round
                        && offer.name_available
                        && named_lan.is_none_or(|(current, _)| seen > current) =>
                {
                    named_lan = Some((seen, offer.name));
                }
                _ => {}
            }
        }
        let previous_name = self
            .published
            .filter(|old| old.remote_round == device.remote_round)
            .and_then(|old| old.display_name);
        device.display_name = if let Some((_, name)) = named_lan {
            name
        } else if let Some((_, name)) = named_ble {
            // Preserve a more complete LAN name while its truncated BLE spelling agrees.
            previous_name
                .filter(|old| name.is_some_and(|name| old.as_str().starts_with(name.as_str())))
                .or(name)
        } else {
            previous_name
        };
        Some(device)
    }
}

pub(super) struct Rows {
    round: u64,
    pub(super) access: Media,
    next: u64,
    entries: BTreeMap<u64, Row>,
    aliases: HashMap<u64, u64>,
    history: std::collections::HashSet<RoundId>,
    pub(super) events: VecDeque<DiscoveryEvent>,
}

impl Rows {
    pub(super) fn new(round: u64) -> Self {
        Self {
            round,
            access: Media {
                local: Some(crate::PathKind::Lan),
                direct: true,
                bluetooth: true,
            },
            next: 1,
            entries: BTreeMap::new(),
            aliases: HashMap::new(),
            history: std::collections::HashSet::new(),
            events: VecDeque::new(),
        }
    }

    pub(super) fn observe(&mut self, path: Path, now: Instant) {
        self.expire(now);
        let evidence = path.evidence();
        if let (Some(round), Some(_)) = (evidence.round, evidence.peer)
            && self.history.len() < MAX_CANDIDATES
        {
            self.history.insert(round);
        }
        let existing = self.find_handle(path, evidence);
        let mut correlated: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(&id, row)| {
                (evidence.round.is_some()
                    && row.temporary() == path.temporary()
                    && row.evidence.accepts(evidence))
                .then_some(id)
            })
            .collect();
        // An observation without identity evidence cannot choose between
        // conflicting claims to one round identifier.
        if correlated.len() > 1 && evidence.peer.is_none() && evidence.tag.is_none() {
            correlated.clear();
            if existing.is_none() {
                return;
            }
        }
        if let Some((id, _)) = existing {
            correlated.push(id);
        }
        correlated.sort_unstable_by_key(|id| (self.entries[id].published.is_none(), *id));
        correlated.dedup();

        if correlated.is_empty()
            && evidence.peer.is_some()
            && self.entries.len() == MAX_CANDIDATES
            && let Some((&oldest, _)) = self
                .entries
                .iter()
                .filter(|(_, row)| row.evidence.peer.is_none())
                .min_by_key(|(_, row)| row.paths.iter().map(|(_, seen)| *seen).max())
        {
            if let Some(row) = self.entries.get_mut(&oldest) {
                row.paths.clear();
            }
            self.publish(oldest);
        }
        let id = if let Some(&id) = correlated.first() {
            id
        } else if self.entries.len() < MAX_CANDIDATES {
            let id = self.next;
            self.next += 1;
            self.entries.insert(
                id,
                Row {
                    evidence,
                    paths: Vec::new(),
                    published: None,
                },
            );
            id
        } else {
            return;
        };

        if let Some((owner, index)) = existing {
            let row = self.entries.get_mut(&owner).unwrap();
            row.evidence.observe(evidence);
            row.paths[index] = (path.retain_name(row.paths[index].0), now);
        } else {
            let row = self.entries.get_mut(&id).unwrap();
            if row.paths.len() == PATHS_PER_ROW {
                return;
            }
            row.evidence.observe(evidence);
            row.paths.push((path, now));
        }
        for other in correlated.into_iter().skip(1) {
            self.merge(id, other);
        }
        self.publish(id);
        if let Some((owner, _)) = existing
            && owner != id
            && self.entries.contains_key(&owner)
        {
            self.publish(owner);
        }
    }

    fn find_handle(&mut self, path: Path, evidence: Evidence) -> Option<(u64, usize)> {
        let (id, index) = self.entries.iter().find_map(|(&id, row)| {
            row.paths
                .iter()
                .position(|(old, _)| path.same_handle(*old))
                .map(|index| (id, index))
        })?;
        if self.entries[&id].temporary() == path.temporary()
            && self.entries[&id].evidence.accepts(evidence)
        {
            return Some((id, index));
        }
        self.entries.get_mut(&id).unwrap().paths.swap_remove(index);
        self.publish(id);
        None
    }

    fn merge(&mut self, id: u64, other: u64) {
        let a = &self.entries[&id];
        let b = &self.entries[&other];
        if a.paths.len() + b.paths.len() > PATHS_PER_ROW
            || self.aliases.len() >= MAX_CANDIDATES
            || !a.evidence.accepts(b.evidence)
        {
            return;
        }
        let old = self.entries.remove(&other).unwrap();
        let row = self.entries.get_mut(&id).unwrap();
        row.evidence.observe(old.evidence);
        row.paths.extend(old.paths);
        for target in self.aliases.values_mut() {
            if *target == other {
                *target = id;
            }
        }
        self.aliases.insert(other, id);
        if old.published.is_some() {
            self.events.push_back(DiscoveryEvent::Merged {
                from: (self.round, other),
                into: (self.round, id),
            });
        }
    }

    pub(super) fn remove_path(&mut self, lost: Path) {
        let evidence = lost.evidence();
        self.retain(|path, _| {
            !(path.same_handle(lost)
                && path.evidence().round == evidence.round
                && path.evidence().accepts(evidence))
        });
    }

    // An advertiser can restart its listener or BLE address while preserving its
    // round identifier. Withdraw all observations for that source when it no
    // longer offers pairing, including the previous path's still-live handle.
    pub(super) fn hide_source(&mut self, hidden: Path) {
        let evidence = hidden.evidence();
        self.retain(|path, _| {
            !(path.source() == hidden.source()
                && path.evidence().round == evidence.round
                && path.evidence().accepts(evidence))
        });
    }

    pub(super) fn next_expiry(&self) -> Instant {
        self.entries
            .values()
            .flat_map(|row| row.paths.iter().map(|(_, seen)| *seen))
            .min()
            .unwrap_or_else(Instant::now)
            + PATH_TTL
    }

    pub(super) fn remove_source(&mut self, source: Source) {
        self.retain(|path, _| path.source() != source);
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.retain(|_, seen| now.saturating_duration_since(seen) < PATH_TTL);
    }

    fn retain(&mut self, mut predicate: impl FnMut(Path, Instant) -> bool) {
        let mut changed = Vec::new();
        for (&id, row) in &mut self.entries {
            let len = row.paths.len();
            row.paths.retain(|&(path, seen)| predicate(path, seen));
            if row.paths.len() != len {
                changed.push(id);
            }
        }
        for id in changed {
            self.publish(id);
        }
    }

    fn publish(&mut self, id: u64) {
        let row = self.entries.get_mut(&id).unwrap();
        let pinned = row
            .evidence
            .round
            .is_some_and(|round| self.history.contains(&round));
        match (
            row.published,
            row.device(self.round, id, pinned, self.access),
        ) {
            (Some(old), None) => self.events.push_back(DiscoveryEvent::Removed(old.id())),
            (old, Some(new)) if old != Some(new) => {
                self.events.push_back(DiscoveryEvent::Upsert(new));
                row.published = Some(new);
            }
            _ => {}
        }
        if row.paths.is_empty() {
            self.entries.remove(&id);
            self.aliases.retain(|_, target| *target != id);
        }
    }

    pub(super) fn paths(&mut self, row: u64) -> Vec<Path> {
        self.expire(Instant::now());
        let mut id = row;
        while let Some(&alias) = self.aliases.get(&id) {
            id = alias;
        }
        let Some(row) = self.entries.get(&id) else {
            return Vec::new();
        };
        let pinned = row
            .evidence
            .round
            .is_some_and(|round| self.history.contains(&round));
        let mut selectable: Vec<_> = row
            .paths
            .iter()
            .copied()
            .filter(|(path, _)| row.selectable(*path, pinned))
            .collect();
        selectable.sort_unstable_by_key(|(path, seen)| {
            (
                !matches!(path, Path::IncomingBle { .. }),
                !path.incoming(),
                Reverse(*seen),
            )
        });
        selectable.into_iter().map(|(path, _)| path).collect()
    }

    pub(super) fn incoming(&self) -> Option<Device> {
        self.entries.iter().find_map(|(&id, row)| {
            let pinned = row
                .evidence
                .round
                .is_some_and(|round| self.history.contains(&round));
            row.device(self.round, id, pinned, self.access)
                .filter(|device| device.incoming() && !device.temporary_invitation())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REMOTE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn ble(id: u64, peer: Option<PeerId>) -> Path {
        let mut wire = [0xd2, 0x1c, 0, 0, 0, 0, 0, 0, 0, 0];
        wire[2..].copy_from_slice(&REMOTE);
        Path::Ble {
            generation: BleGeneration(1),
            id: CandidateId(id),
            hint: D1Hint::decode(wire).unwrap(),
            peer,
            rssi: Some(-35),
            ready: true,
            name: None,
            name_available: false,
        }
    }

    fn lan(address: &str, peer: Option<PeerId>, claimed: PeerId) -> Path {
        Path::Lan(lan::Offer {
            endpoint: address.parse().unwrap(),
            responder: "127.0.0.2:44195".parse().unwrap(),
            id: REMOTE,
            peer_hint: nearby_peer_hint(claimed, REMOTE),
            peer,
            name: None,
            name_available: false,
        })
    }

    fn incoming(claimed: PeerId) -> Path {
        Path::IncomingLan(lan::Request {
            commitment: None,
            source: "127.0.0.2:54879".parse().unwrap(),
            client: REMOTE,
            peer_hint: nearby_peer_hint(claimed, REMOTE),
            peer: None,
        })
    }

    fn incoming_ble(peer: Option<PeerId>) -> Path {
        Path::IncomingBle {
            rfcomm: false,
            temporary: false,
            generation: BleGeneration(2),
            link: BleLinkId(34),
            round: REMOTE,
            uplink_mhz: None,
            caller_group: false,
            peer,
            direct: false,
            ready: true,
        }
    }

    fn upsert(rows: &mut Rows) -> Device {
        match rows.events.pop_front().unwrap() {
            DiscoveryEvent::Upsert(device) => device,
            event => panic!("unexpected {event:?}"),
        }
    }

    #[test]
    fn temporary_datagram_cannot_replace_an_ordinary_incoming_request() {
        let mut spoof = incoming([9; 32]);
        let Path::IncomingLan(ref mut request) = spoof else {
            unreachable!()
        };
        request.commitment = Some([42; 32]);
        for ordinary in [incoming_ble(None), incoming([9; 32])] {
            for order in [[ordinary, spoof], [spoof, ordinary]] {
                let mut rows = Rows::new(7);
                for path in order {
                    rows.observe(path, Instant::now());
                }
                let a = upsert(&mut rows);
                let b = upsert(&mut rows);
                assert_ne!(a.id(), b.id());
                assert!(!rows.incoming().unwrap().temporary_invitation());
                for device in [a, b] {
                    let path = if device.temporary_invitation() {
                        spoof
                    } else {
                        ordinary
                    };
                    assert_eq!(rows.paths(device.row), [path]);
                }
            }
        }
    }

    #[test]
    fn failed_merge_still_publishes_the_updated_owner() {
        let now = Instant::now();
        let mut rows = Rows::new(7);
        // Two previously independent rows can become compatible after a
        // pin resolves. Simulate an older row already at its path limit.
        let pin = Some([9; 32]);
        for index in 1..=32 {
            rows.observe(ble(index, pin), now);
        }
        let mut other = Rows::new(7);
        other.next = 2;
        other.observe(ble(33, pin), now);
        rows.entries.append(&mut other.entries);
        rows.events.clear();
        let mut update = ble(33, pin);
        if let Path::Ble { rssi, .. } = &mut update {
            *rssi = Some(-65);
        }
        rows.observe(update, now);
        let event = upsert(&mut rows);
        assert_eq!(event.row, 2);
        assert_eq!(event.rssi, Some(-65));
        assert_eq!(rows.paths(2), vec![update]);
    }

    #[test]
    fn source_withdrawal_preserves_the_other_route_without_retargeting_a_snapshot() {
        let now = Instant::now();
        let mut rows = Rows::new(7);
        rows.observe(lan("127.0.0.2:44222", None, [9; 32]), now);
        let lan_only = upsert(&mut rows);
        let mut d4 = ble(1, None);
        let Path::Ble { ref mut hint, .. } = d4 else {
            unreachable!()
        };
        *hint = hint.with_rfcomm(true).unwrap();
        rows.observe(d4, now);
        let both = upsert(&mut rows);
        assert!(both.only_medium().is_err());
        rows.remove_source(Source::Udp);
        let remaining = upsert(&mut rows);
        assert_eq!(lan_only.id(), remaining.id());
        assert_eq!(lan_only.only_medium().unwrap().path, crate::PathKind::Lan);
        assert_eq!(
            remaining.only_medium().unwrap().path,
            crate::PathKind::Bluetooth
        );
        assert!(remaining.has_ble() && !remaining.has_lan());
        assert_eq!(rows.paths(remaining.row), [d4]);
        rows.remove_source(Source::Ble);
        assert_eq!(
            rows.events.pop_front(),
            Some(DiscoveryEvent::Removed(remaining.id()))
        );
    }

    #[test]
    fn a_live_peer_hint_matches_across_unpaired_lan_discovery() {
        let mut rows = Rows::new(7);
        rows.observe(lan("127.0.0.2:44222", None, [9; 32]), Instant::now());
        let row = upsert(&mut rows);
        assert!(row.advertises_peer([9; 32]));
        assert!(!row.advertises_peer([8; 32]));
        assert_eq!(row.authentication(), peer_platform::D1Authentication::Pair);
    }

    #[test]
    fn same_identity_keeps_a_named_row_on_both_source_orders_and_refresh() {
        let full = DiscoveryName::new("Kindle 阅读器".as_bytes()).unwrap();
        let shorter = DiscoveryName::new(b"Kindle").unwrap();
        let renamed = DiscoveryName::new("新的设备名称".as_bytes()).unwrap();
        let mut radio = ble(1, None);
        let Path::Ble {
            name,
            name_available,
            ..
        } = &mut radio
        else {
            unreachable!()
        };
        *name = Some(shorter);
        *name_available = true;
        let Path::Lan(mut offer) = lan("127.0.0.2:44222", None, [9; 32]) else {
            unreachable!()
        };
        offer.name = Some(full);
        offer.name_available = true;
        for paths in [[radio, Path::Lan(offer)], [Path::Lan(offer), radio]] {
            let now = Instant::now();
            let mut rows = Rows::new(7);
            rows.observe(paths[0], now);
            let first = upsert(&mut rows);
            rows.observe(paths[1], now + Duration::from_millis(1));
            let both = upsert(&mut rows);
            assert_eq!(both.id(), first.id());
            assert!(both.has_lan() && both.has_ble());
            assert_eq!(both.display_name(), Some(full.as_str()));

            // A compatibility announcement or scan update must not erase the name.
            rows.observe(
                lan("127.0.0.2:44222", None, [9; 32]),
                now + Duration::from_millis(2),
            );
            rows.observe(ble(1, None), now + Duration::from_millis(3));
            assert_eq!(rows.events, std::collections::VecDeque::new());
            rows.remove_source(Source::Udp);
            let remaining = upsert(&mut rows);
            assert_eq!(remaining.id(), first.id());
            assert_eq!(remaining.display_name(), Some(full.as_str()));

            let mut cleared = radio;
            let Path::Ble { name, .. } = &mut cleared else {
                unreachable!()
            };
            *name = None;
            rows.observe(cleared, now + Duration::from_millis(4));
            assert_eq!(upsert(&mut rows).display_name(), None);

            let mut changed = offer;
            changed.name = Some(renamed);
            rows.observe(Path::Lan(changed), now + Duration::from_millis(5));
            let changed = upsert(&mut rows);
            assert_eq!(changed.id(), first.id());
            assert_eq!(changed.display_name(), Some(renamed.as_str()));
            assert_eq!(rows.entries.len(), 1);
        }
    }

    #[test]
    fn same_name_on_different_devices_never_correlates() {
        let name = DiscoveryName::new(b"Same name").unwrap();
        let Path::Lan(mut a) = lan("127.0.0.2:44222", None, [9; 32]) else {
            unreachable!()
        };
        a.name = Some(name);
        a.name_available = true;
        let mut b = a;
        b.endpoint = "127.0.0.3:44222".parse().unwrap();
        b.responder = "127.0.0.3:44195".parse().unwrap();
        b.id = [8; 8];
        b.peer_hint = nearby_peer_hint([8; 32], b.id);
        let now = Instant::now();
        let mut rows = Rows::new(7);
        rows.observe(Path::Lan(a), now);
        let first = upsert(&mut rows);
        rows.observe(Path::Lan(b), now);
        let second = upsert(&mut rows);
        assert_eq!(first.display_name(), second.display_name());
        assert_ne!(first.id(), second.id());
        assert_eq!(rows.entries.len(), 2);
    }

    #[test]
    fn round_id_merges_both_sources_multiple_handles_and_incoming_in_any_order() {
        let claim = [9; 32];
        let paths = [
            ble(1, None),
            lan("127.0.0.2:44222", None, claim),
            incoming(claim),
            incoming_ble(None),
            ble(2, None),
            lan("127.0.0.3:44222", None, claim),
        ];
        for reverse in [false, true] {
            for first in 0..paths.len() {
                let mut rows = Rows::new(7);
                let now = Instant::now();
                rows.observe(paths[first], now);
                let original = upsert(&mut rows);
                for offset in 1..paths.len() {
                    let index = if reverse {
                        paths.len() - offset
                    } else {
                        offset
                    };
                    rows.observe(paths[(first + index) % paths.len()], now);
                }
                let mut last = original;
                while !rows.events.is_empty() {
                    last = upsert(&mut rows);
                    assert_eq!(last.id(), original.id());
                }
                assert!(last.has_ble() && last.has_lan() && last.incoming());
                assert_eq!(rows.paths(original.row).len(), paths.len());
                assert_eq!(rows.paths(original.row)[0], incoming_ble(None));

                rows.remove_source(Source::Udp);
                let remaining = upsert(&mut rows);
                assert_eq!(remaining.id(), original.id());
                assert!(remaining.has_ble() && !remaining.has_lan() && remaining.incoming());
                assert_eq!(rows.paths(original.row).len(), 3);
                rows.expire(now + PATH_TTL);
                assert_eq!(
                    rows.events.pop_front(),
                    Some(DiscoveryEvent::Removed(original.id()))
                );
            }
        }
    }

    #[test]
    fn pinned_ble_request_keeps_its_row_and_expected_peer() {
        let peer = [9; 32];
        let now = Instant::now();
        let mut rows = Rows::new(7);
        rows.observe(lan("127.0.0.2:44222", Some(peer), peer), now);
        let selected = upsert(&mut rows);
        rows.observe(ble(1, Some(peer)), now);
        assert_eq!(upsert(&mut rows).id(), selected.id());
        rows.observe(incoming_ble(Some(peer)), now);
        let request = upsert(&mut rows);
        assert_eq!(request.id(), selected.id());
        assert_eq!(request.possible_peer(), Some(peer));
        assert!(request.incoming());
        assert_eq!(rows.paths(selected.row)[0], incoming_ble(Some(peer)));
    }

    #[test]
    fn known_peer_changing_round_and_interface_keeps_one_selectable_row() {
        let pin = [9; 32];
        let now = Instant::now();
        let mut rows = Rows::new(7);
        rows.observe(ble(1, Some(pin)), now);
        let first = upsert(&mut rows);
        let Path::Lan(mut next) = lan("127.0.0.2:44111", Some(pin), pin) else {
            unreachable!()
        };
        next.id = [12; 8];
        next.peer_hint = nearby_peer_hint(pin, next.id);
        rows.observe(Path::Lan(next), now + Duration::from_secs(5));
        assert_eq!(upsert(&mut rows).id(), first.id());
        assert_eq!(rows.paths(first.row).len(), 2);
        rows.expire(now + PATH_TTL);
        let remaining = upsert(&mut rows);
        assert_eq!(remaining.id(), first.id());
        assert!(remaining.has_lan() && !remaining.has_ble());
        assert_eq!(rows.paths(first.row), [Path::Lan(next)]);
        assert_eq!(rows.entries.len(), 1);
    }

    #[test]
    fn conflicting_identity_cannot_transfer_an_existing_rows_trust() {
        let a = [9; 32];
        let b = [8; 32];
        let mut rows = Rows::new(7);
        let now = Instant::now();
        rows.observe(ble(1, Some(a)), now);
        let first = upsert(&mut rows);
        rows.observe(lan("127.0.0.2:44222", Some(b), b), now);
        let conflicting = upsert(&mut rows);
        assert_ne!(first.id(), conflicting.id());
        assert_eq!(first.possible_peer(), Some(a));
        assert_eq!(conflicting.possible_peer(), Some(b));

        rows.observe(ble(2, None), now);
        assert_eq!(rows.events.pop_front(), None);
        assert_eq!(rows.paths(first.row), [ble(1, Some(a))]);
        assert_ne!(rows.paths(conflicting.row), rows.paths(first.row));
    }

    #[test]
    fn losing_a_pinned_path_does_not_downgrade_to_pairing_on_another_source() {
        let pin = [9; 32];
        let now = Instant::now();
        let mut rows = Rows::new(7);
        rows.observe(ble(1, Some(pin)), now);
        let original = upsert(&mut rows);
        rows.observe(
            lan("127.0.0.2:44222", None, pin),
            now + Duration::from_secs(10),
        );
        assert_eq!(upsert(&mut rows).id(), original.id());
        rows.expire(now + PATH_TTL);
        let remaining = upsert(&mut rows);
        assert_eq!(remaining.id(), original.id());
        assert_eq!(remaining.possible_peer(), Some(pin));
        assert!(remaining.has_lan() && !remaining.has_ble());
        assert_eq!(rows.paths(original.row), []);

        rows.expire(now + Duration::from_secs(25));
        assert_eq!(
            rows.events.pop_front(),
            Some(DiscoveryEvent::Removed(original.id()))
        );
        rows.observe(ble(2, None), now + Duration::from_secs(26));
        assert_eq!(rows.events.pop_front(), None);
        assert_eq!(rows.paths(original.row), []);
    }
}
