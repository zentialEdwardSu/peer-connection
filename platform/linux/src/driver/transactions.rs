use std::{
    collections::BTreeMap, fmt::Write as _, io, os::unix::net::UnixDatagram, sync::Arc,
    time::Instant,
};

use peer_platform::{WifiCredentials, WifiRole, WirelessAttempt, WirelessPlan};
use zeroize::Zeroizing;

const MAX_BASE_NETWORKS: usize = 24;

use super::{
    Control, Identity, Lease, LinuxDriver, Pending, Store, denied, invalid_reply, next_event,
    unsupported, wait_binding,
};
use crate::{
    control::{field, valid_mac},
    network::{interface, valid_name},
};

impl LinuxDriver {
    pub(super) fn join_sta(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
        guard: UnixDatagram,
        identity: Identity,
        store: Store,
    ) -> io::Result<Arc<Lease>> {
        let deadline = attempt.deadline();
        let networks = networks(&self.control, deadline)?;
        if networks.len() > MAX_BASE_NETWORKS {
            return Err(unsupported());
        }
        let marker = std::fs::read_to_string("/proc/sys/kernel/random/uuid")?
            .trim()
            .to_owned();
        let disconnected = self.idle_status(deadline)?;
        let mut pending = Pending::Sta {
            marker: marker.clone(),
            disconnected,
            selected: false,
            id: None,
            networks,
        };
        attempt.authorize_side_effect()?;
        let transaction = self.transaction(guard, identity, store, &pending)?;
        attempt.check()?;
        let id = self
            .control
            .query("ADD_NETWORK", deadline)?
            .trim_end()
            .parse::<u32>()
            .map_err(|_| invalid_reply())?;
        if let Pending::Sta {
            id: slot, networks, ..
        } = &mut pending
        {
            if networks.contains_key(&id) {
                return Err(invalid_reply());
            }
            *slot = Some(id);
        }
        transaction.save(&pending)?;
        self.station_set(
            id,
            "id_str",
            &format!("\"peer-connection-{marker}\""),
            attempt,
        )?;
        let ssid = plan.ssid.as_deref().ok_or_else(invalid_reply)?;
        self.station_set(id, "ssid", &hex(ssid), attempt)?;
        if let Some(bssid) = &plan.target {
            self.station_set(id, "bssid", bssid, attempt)?;
        }
        if let Some(passphrase) = &plan.passphrase {
            let passphrase = std::str::from_utf8(passphrase).map_err(|_| invalid_reply())?;
            let secret = Zeroizing::new(if passphrase.len() == 64 {
                passphrase.to_owned()
            } else {
                // Supplicant's quoted PSK parser takes the literal contents
                // between the first and last quote, without escape expansion.
                format!("\"{passphrase}\"")
            });
            self.station_set(id, "key_mgmt", "WPA-PSK", attempt)?;
            self.station_set(id, "psk", &secret, attempt)?;
        } else {
            self.station_set(id, "key_mgmt", "NONE", attempt)?;
        }
        if let Pending::Sta { selected, .. } = &mut pending {
            *selected = true;
        }
        transaction.save(&pending)?;
        attempt.check()?;
        self.control.ok(&format!("SELECT_NETWORK {id}"), deadline)?;
        let binding = wait_binding(
            &self.control,
            &self.options.interface,
            plan.remote,
            Some(id),
            attempt,
        )?;
        Lease::new(binding, plan.role, Some(id), None, None, transaction)
    }

    fn station_set(
        &self,
        id: u32,
        field: &str,
        value: &str,
        attempt: &WirelessAttempt,
    ) -> io::Result<()> {
        attempt.check()?;
        let command = Zeroizing::new(format!("SET_NETWORK {id} {field} {value}"));
        self.control.ok(&command, attempt.deadline())
    }

    pub(super) fn join_group(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
        guard: UnixDatagram,
        identity: Identity,
        store: Store,
    ) -> io::Result<Arc<Lease>> {
        let deadline = attempt.deadline();
        if !self.probe_p2p(deadline)? {
            return Err(unsupported());
        }
        let events = self.control.subscribe(deadline)?;
        self.idle_status(deadline)?;
        attempt.authorize_side_effect()?;
        let transaction =
            self.transaction(guard, identity, store, &Pending::Group { owned: None })?;
        attempt.check()?;
        if plan.role == WifiRole::P2pGo {
            self.control.ok("P2P_GROUP_ADD", deadline)?;
        } else {
            // OOB PIN supplied by the authenticated peer that operates the GO.
            let mac = plan.target.as_deref().ok_or_else(invalid_reply)?;
            let pin = plan
                .passphrase
                .as_deref()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .ok_or_else(invalid_reply)?;
            let command = Zeroizing::new(format!("P2P_CONNECT {mac} {pin} keypad join"));
            self.control.ok(&command, deadline)?;
        }
        let (group, credentials) = loop {
            let event = next_event(&events, attempt)?;
            if let Some(started) = event.strip_prefix("P2P-GROUP-STARTED ") {
                let mut fields = started.splitn(3, ' ');
                let group = fields
                    .next()
                    .filter(|name| self.is_group_name(name))
                    .ok_or_else(denied)?;
                let role = fields.next().ok_or_else(invalid_reply)?;
                if role
                    != if plan.role == WifiRole::P2pGo {
                        "GO"
                    } else {
                        "client"
                    }
                {
                    return Err(invalid_reply());
                }
                let index = interface(group)?.index;
                transaction.save(&Pending::Group {
                    owned: Some((group.to_owned(), index)),
                })?;
                let credentials = if plan.role == WifiRole::P2pGo {
                    let group_control = self.control.group(group);
                    let status = group_control.query("STATUS", deadline)?;
                    let ssid = field(&status, "ssid").ok_or_else(invalid_reply)?;
                    // Autonomous groups use the supplicant-generated ASCII
                    // DIRECT-* SSID. Fail if the firmware supplies an escaped one.
                    if !ssid.starts_with("DIRECT-") || !ssid.is_ascii() {
                        return Err(invalid_reply());
                    }
                    let reply = group_control.query("P2P_GET_PASSPHRASE", deadline)?;
                    let passphrase = reply.trim_end_matches(['\r', '\n']);
                    if !(8..=63).contains(&passphrase.len()) {
                        return Err(invalid_reply());
                    }
                    Some(WifiCredentials {
                        ssid: ssid.as_bytes().to_vec(),
                        passphrase: passphrase.as_bytes().to_vec(),
                    })
                } else {
                    None
                };
                break (group.to_owned(), credentials);
            }
            if event.starts_with("P2P-GROUP-FORMATION-FAILURE")
                || event.starts_with("P2P-GO-NEG-FAILURE")
            {
                return Err(io::Error::other("supplicant P2P group formation failed"));
            }
        };
        let control = self.control.group(&group);
        let binding = wait_binding(&control, &group, plan.remote, None, attempt)?;
        Lease::new(
            binding,
            plan.role,
            None,
            Some(control),
            credentials,
            transaction,
        )
    }

    pub(super) fn p2p_peers(&self, attempt: &WirelessAttempt) -> io::Result<Vec<String>> {
        let mut peers = Vec::<String>::new();
        loop {
            attempt.check()?;
            let command = peers.last().map_or_else(
                || "P2P_PEER FIRST".into(),
                |mac| format!("P2P_PEER NEXT-{mac}"),
            );
            let response = self.control.query(&command, attempt.deadline())?;
            let mac = response.lines().next().ok_or_else(invalid_reply)?;
            if mac == "FAIL" {
                return Ok(peers);
            }
            if !valid_mac(mac) || peers.iter().any(|peer| peer == mac) || peers.len() >= 1024 {
                return Err(invalid_reply());
            }
            peers.push(mac.to_owned());
        }
    }

    fn is_group_name(&self, name: &str) -> bool {
        (name == self.options.interface
            || name
                .strip_prefix("p2p-")
                .and_then(|name| name.strip_prefix(&self.options.interface))
                .and_then(|name| name.strip_prefix('-'))
                .is_some_and(|index| {
                    !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
                }))
            && valid_name(name)
    }

    pub(super) fn group_names(&self, deadline: Instant) -> io::Result<Vec<String>> {
        let interfaces = self.control.query("INTERFACES", deadline)?;
        let base = &self.options.interface;
        let device = format!("p2p-dev-{base}");
        let mut found_base = false;
        let mut groups = Vec::new();
        for name in interfaces.lines() {
            if name == base {
                found_base = true;
            } else if self.is_group_name(name) {
                groups.push(name.to_owned());
            } else if name != device {
                return Err(denied());
            }
        }
        if !found_base || groups.len() > 1 {
            return Err(denied());
        }
        Ok(groups)
    }

    pub(super) fn cleanup(&self, pending: &Pending) -> io::Result<()> {
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        self.validate_control_target(deadline)?;
        match pending {
            Pending::Sta { .. } => self.restore_sta(pending, deadline),
            Pending::Discovery => {
                self.group_names(deadline)?;
                self.control.ok("P2P_STOP_FIND", deadline)
            }
            Pending::Group { owned } => self.restore_group(owned.as_ref(), deadline),
        }
    }

    fn observed_groups(&self, deadline: Instant) -> io::Result<Vec<String>> {
        let mut groups = self.group_names(deadline)?;
        let status = self.control.query("STATUS", deadline)?;
        let on_base = matches!(
            field(&status, "mode"),
            Some("P2P GO" | "P2P GO - group formation")
        ) || (field(&status, "mode") == Some("station")
            && field(&status, "ssid").is_some_and(|ssid| ssid.starts_with("DIRECT-")));
        if on_base {
            groups.push(self.options.interface.clone());
        }
        if groups.len() > 1 {
            return Err(denied());
        }
        Ok(groups)
    }

    fn restore_group(&self, owned: Option<&(String, u32)>, deadline: Instant) -> io::Result<()> {
        let mut groups = self.observed_groups(deadline)?;
        if let Some((name, index)) = owned {
            if let Some(actual) = groups.first()
                && (name != actual || interface(actual)?.index != *index)
            {
                return Err(denied());
            }
        } else {
            // The command may have created a group before the event could be
            // recorded. Cancel pending negotiation on this dedicated daemon.
            let reply = self.control.query("P2P_CANCEL", deadline)?;
            if !matches!(reply.trim_end(), "OK" | "FAIL") {
                return Err(invalid_reply());
            }
            groups = self.observed_groups(deadline)?;
        }
        if let Some(name) = groups.first() {
            self.control
                .ok(&format!("P2P_GROUP_REMOVE {name}"), deadline)?;
            if !self.observed_groups(deadline)?.is_empty() {
                return Err(io::Error::other(
                    "supplicant P2P group removal was not confirmed",
                ));
            }
        }
        Ok(())
    }

    fn restore_sta(&self, pending: &Pending, deadline: Instant) -> io::Result<()> {
        let Pending::Sta {
            marker,
            disconnected,
            selected,
            id,
            networks: before,
        } = pending
        else {
            return Err(invalid_reply());
        };
        if !self.group_names(deadline)?.is_empty() {
            return Err(denied());
        }
        let now = networks(&self.control, deadline)?;
        let mut extra = now.keys().filter(|id| !before.contains_key(id)).copied();
        let candidate = extra.next();
        if extra.next().is_some() || before.keys().any(|id| !now.contains_key(id)) {
            return Err(io::Error::other(
                "supplicant networks changed outside the wireless transaction",
            ));
        }
        let status = self.control.query("STATUS", deadline)?;
        let active = field(&status, "id").and_then(|id| id.parse::<u32>().ok());
        if *selected
            && (active.is_some() && active != candidate
                || field(&status, "wpa_state") == Some("COMPLETED") && active.is_none())
        {
            return Err(denied());
        }
        if let Some(candidate) = candidate {
            let get = |field: &str| {
                self.control
                    .query(&format!("GET_NETWORK {candidate} {field}"), deadline)
            };
            let recorded = format!("\"peer-connection-{marker}\"");
            if get("id_str")?.trim_end() != recorded {
                // ADD_NETWORK starts disabled and empty. This also covers a
                // crash or a lost reply between ADD_NETWORK and SET_NETWORK.
                if *selected
                    || id.unwrap_or_else(|| {
                        before
                            .keys()
                            .next_back()
                            .map_or(0, |id| id.saturating_add(1))
                    }) != candidate
                    || now[&candidate] != 1
                    || !matches!(get("ssid")?.trim_end(), "FAIL" | "\"\"" | "")
                    || get("id_str")?.trim_end() != "FAIL"
                {
                    return Err(io::Error::other(
                        "unowned supplicant network during recovery",
                    ));
                }
            }

            if *selected && *disconnected {
                self.control.ok("DISCONNECT", deadline)?;
            }
            self.control
                .ok(&format!("REMOVE_NETWORK {candidate}"), deadline)?;
        }
        if *selected {
            for (&id, &disabled) in before {
                if now[&id] != disabled {
                    self.control
                        .ok(&format!("SET_NETWORK {id} disabled {disabled}"), deadline)?;
                }
            }
            if networks(&self.control, deadline)? != *before {
                return Err(io::Error::other(
                    "supplicant network flags were not restored",
                ));
            }
        }
        Ok(())
    }
}

fn networks(control: &Control, deadline: Instant) -> io::Result<BTreeMap<u32, u8>> {
    let result = control.query("LIST_NETWORKS", deadline)?;
    if result.len() >= 3500 {
        return Err(invalid_reply());
    }
    let mut lines = result.lines();
    if lines.next() != Some("network id / ssid / bssid / flags") {
        return Err(invalid_reply());
    }
    let mut networks = BTreeMap::new();
    for line in lines {
        let mut columns = line.split('\t');
        let id = columns
            .next()
            .and_then(|id| id.parse::<u32>().ok())
            .ok_or_else(invalid_reply)?;
        let flags = columns.nth(2).ok_or_else(invalid_reply)?;
        let disabled = if flags.contains("[P2P-PERSISTENT]") {
            2
        } else {
            u8::from(flags.contains("[DISABLED]"))
        };
        if columns.next().is_some() || networks.insert(id, disabled).is_some() {
            return Err(invalid_reply());
        }
    }
    if networks.len() > MAX_BASE_NETWORKS + 1 {
        return Err(invalid_reply());
    }
    Ok(networks)
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}
