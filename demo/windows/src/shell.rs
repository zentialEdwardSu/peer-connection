use crate::{
    app::{Failure, Result},
    console::Console,
    presentation::{plain, session_command},
};
use demo_core::{Command, Session, Update};
use peer_runtime::{Carrier, Connection, LinkSelection};
use std::{borrow::Cow, time::Duration};

fn upgrade_target(line: &str) -> Option<LinkSelection> {
    let mut words = line.split_whitespace();
    if words.next()? != "upgrade" {
        return None;
    }
    let mut target = crate::automatic::route(words.next()?)?;
    if let Some(carrier) = words.next() {
        target.carrier = Some(crate::automatic::protocol(carrier)?);
    }
    (words.next().is_none() && target.is_supported()).then_some(target)
}

fn current(link: &Connection) -> LinkSelection {
    LinkSelection::exact(link.path_kind(), link.control_route().carrier)
}

fn describe(link: LinkSelection) -> String {
    let medium = crate::automatic::medium_name(link.path);
    match link.carrier {
        Some(Carrier::Tcp) => format!("{medium} TCP"),
        Some(Carrier::Quic) => format!("{medium} QUIC"),
        Some(Carrier::Rfcomm) => format!("{medium} RFCOMM"),
        _ => medium.into(),
    }
}

fn show_links(terminal: &Console, active: LinkSelection, links: &[LinkSelection]) {
    let available: Vec<_> = links
        .iter()
        .copied()
        .filter(|link| *link != active && link.is_supported())
        .map(|link| {
            let path = link.path.as_str();
            let command = match link.carrier {
                Some(carrier) => format!("upgrade {path} {carrier:?}").to_ascii_lowercase(),
                None => format!("upgrade {path}"),
            };
            (describe(link), command)
        })
        .collect();
    if terminal.is_gui() {
        terminal.event(crate::gui::Event::Links(describe(active), available));
    } else {
        terminal.status(&format!("Active · {}", describe(active)));
        for (label, command) in available {
            terminal.status(&format!("  {label} · {command}"));
        }
    }
}

pub async fn run(
    session: &mut Session,
    link: &Connection,
    terminal: &mut Console,
    root: &std::path::Path,
) -> Result<()> {
    let info = link.info();
    let identity = hex::encode(info.peer_id);
    let remote = plain(session.remote());
    let connection = |active: LinkSelection| {
        format!(
            "{} {}…{} · {:?} · {:?}{}",
            remote,
            &identity[..4],
            &identity[60..],
            active.path,
            active.carrier.unwrap_or(info.carrier),
            info.frequency_mhz
                .filter(|_| active.path == info.path)
                .map_or_else(String::new, |frequency| format!(" · {frequency} MHz"))
        )
    };
    let mut settings = crate::settings::Devices::load(root)?;
    let device = settings.0.entry(identity.clone()).or_default();
    device.platform = session.remote().to_owned();
    let automatic = device.automatic;
    let name = device.name(&identity);
    settings.save(root)?;
    terminal.event(crate::gui::Event::Connected(format!(
        "{} · {}",
        session.remote(),
        name
    )));
    let mut display = Display {
        terminal,
        offer_number: 0,
        pending: None,
        failed: false,
        remote: name,
        automatic,
        root: root.to_owned(),
        active: None,
    };
    let mut active = current(link);
    let mut candidates = link.subscribe_candidates();
    let mut available = candidates
        .as_mut()
        .map(|c| c.borrow_and_update().clone())
        .unwrap_or_default();
    let mut switching = tokio::task::JoinSet::new();
    display.terminal.status(&format!(
        "Connected · {}\nfile \"<path>\", accept <number>, reject <number>, status, links, upgrade <medium> [tcp|quic|rfcomm], cancel, quit",
        connection(active),
    ));
    show_links(display.terminal, active, &available);
    let mut clock = tokio::time::interval(Duration::from_millis(40));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            update = session.next() => match update {
                None | Some(Update::Closed) => break,
                Some(update) => display.update(update, session),
            },
            result = switching.join_next(), if !switching.is_empty() => {
                display.terminal.status(if matches!(result, Some(Ok(Ok(())))) {
                    "Link switch completed."
                } else {
                    "Link switch failed. Use links to refresh the available choices."
                });
            }
            _ = clock.tick() => {
                let now = current(link);
                let changed = candidates.as_ref().is_some_and(|rx| rx.has_changed().unwrap_or(false));
                if changed || active != now {
                    active = now;
                    if let Some(rx) = &mut candidates {
                        available = rx.borrow_and_update().clone();
                    }
                    show_links(display.terminal, active, &available);
                }
                let line = match display.terminal.poll(Duration::ZERO) {
                    Ok(Some(line)) => line,
                    Ok(None) => continue,
                    Err(error) => { display.finish("Disconnected"); return Err(error.into()); }
                };
                if line.trim() == "links" {
                    show_links(display.terminal, active, &available);
                } else if line.split_whitespace().next() == Some("upgrade") {
                    if !switching.is_empty() {
                        display.terminal.status("Switching link. Wait for the pending change.");
                    } else if let Some(target) = upgrade_target(&line) {
                        display.terminal.status("Switching link…");
                        let peer = link.peer().clone();
                        switching.spawn(async move { peer.upgrade(target).await });
                    } else {
                        display.terminal.status("Use upgrade <lan|bluetooth|usb|p2p|hotspot> [tcp|quic|rfcomm].");
                    }
                } else if !display.command(session, &line, &connection(active)) {
                    break;
                }
            }
        }
    }
    display.finish("Disconnected");
    if display.failed {
        return Err(Failure::new(
            6,
            "A file operation failed. Check the final transfer status.",
        ));
    }
    Ok(())
}

struct Display<'a> {
    terminal: &'a mut Console,
    offer_number: u64,
    pending: Option<String>,
    failed: bool,
    remote: String,
    active: Option<(String, u64, &'static str)>,
    automatic: bool,
    root: std::path::PathBuf,
}

impl Display<'_> {
    fn update(&mut self, event: Update, session: &Session) {
        let notice: Cow<'_, str> = match event {
            Update::Offer(offer) => {
                self.offer_number += 1;
                self.pending = Some(offer.id);
                let number = self.offer_number;
                self.active = Some((offer.name.clone(), offer.size, "Received"));
                if self.automatic
                    && session
                        .command(Command::Accept(self.pending.as_ref().unwrap().clone()))
                        .is_ok()
                {
                    self.pending = None;
                    self.terminal
                        .event(crate::gui::Event::Sending(offer.name.clone()));
                    self.terminal.status("Receiving");
                    return;
                }
                self.terminal.event(crate::gui::Event::Offer(
                    number,
                    format!("{} · {} bytes", offer.name, offer.size),
                ));
                if self.terminal.is_gui() {
                    return;
                }
                format!(
                    "Incoming file #{number} · {} · {} bytes · accept {number} or reject {number}",
                    plain(&offer.name),
                    offer.size
                )
                .into()
            }
            Update::Progress { bytes, size, .. } => {
                self.terminal
                    .event(crate::gui::Event::Progress(bytes, size));
                let percent = bytes
                    .saturating_mul(100)
                    .checked_div(size)
                    .unwrap_or(0)
                    .min(100);
                if self.terminal.is_gui() {
                    "Transferring".into()
                } else {
                    format!("File transfer · {bytes} / {size} bytes · {percent}%").into()
                }
            }
            Update::Saved(path) => {
                self.finish("Saved");
                self.pending = None;
                let name = path
                    .file_name()
                    .map_or_else(|| "book".to_owned(), |name| plain(&name.to_string_lossy()));
                format!("Saved {name}. Size and SHA-256 verified.").into()
            }
            Update::Sent(_) => {
                self.finish("Saved");
                self.pending = None;
                "The peer confirmed the file was saved. Size and SHA-256 verified.".into()
            }
            Update::TransferError(reason) => {
                self.finish(&reason);
                self.pending = None;
                self.failed |= !matches!(reason.as_str(), "cancelled" | "rejected");
                format!("Operation ended · {}", plain(&reason)).into()
            }
            Update::Error(reason) if reason == "idle_timeout" => {
                "The session closed after inactivity.".into()
            }
            Update::Error(reason) => {
                self.failed = true;
                format!("Session operation ended · {}", plain(&reason)).into()
            }
            Update::Closed => return,
        };
        self.terminal.status(&notice);
    }

    fn finish(&mut self, result: &str) {
        if let Some((name, size, direction)) = self.active.take() {
            crate::gui::history(&self.root, &name, size, &self.remote, direction, result);
        }
        self.terminal.event(crate::gui::Event::Finished);
    }

    fn command(&mut self, session: &Session, line: &str, connection: &str) -> bool {
        use crate::presentation::SessionCommand::*;

        let (command, notice): (_, Option<Cow<'_, str>>) = match session_command(line) {
            Some(File(_)) if self.active.is_some() => {
                self.terminal.status("A file transfer is already active.");
                return true;
            }
            Some(File(path)) => (
                Command::File(path),
                Some("Preparing file and waiting for peer acceptance".into()),
            ),
            Some(command @ (Accept(number) | Reject(number))) => {
                let Some(id) = self
                    .pending
                    .as_ref()
                    .filter(|_| number == self.offer_number)
                else {
                    self.terminal
                        .status("That incoming file is no longer awaiting a decision.");
                    return true;
                };
                if matches!(command, Accept(_)) {
                    (Command::Accept(id.clone()), None)
                } else {
                    (
                        Command::Reject(id.clone()),
                        Some(format!("File #{number} declined.").into()),
                    )
                }
            }
            Some(Status) => {
                self.terminal.status(connection);
                return true;
            }
            Some(Cancel) => (Command::Cancel, Some("Cancelling the active file.".into())),
            Some(Quit) => return false,
            None => {
                self.terminal
                    .status("Invalid command. Use file, accept, reject, status, links, upgrade, cancel, or quit.");
                return true;
            }
        };
        let outgoing = match &command {
            Command::File(path) => Some((
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned(),
                path.metadata().map(|m| m.len()).unwrap_or(0),
                "Sent",
            )),
            _ => None,
        };
        let decision = matches!(command, Command::Accept(_) | Command::Reject(_));
        if session.command(command).is_err() {
            self.terminal
                .status("The command could not be queued. Check session status.");
        } else {
            if let Some(file) = outgoing {
                self.terminal
                    .event(crate::gui::Event::Sending(file.0.clone()));
                self.active = Some(file);
            }
            if decision {
                self.pending = None;
            }
            if let Some(notice) = notice {
                self.terminal.status(&notice);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peer_runtime::PathKind;

    #[test]
    fn choose_a_medium_or_an_exact_business_carrier() {
        assert_eq!(
            upgrade_target("upgrade bluetooth"),
            Some(LinkSelection::new(PathKind::Bluetooth))
        );
        assert_eq!(
            upgrade_target("upgrade bluetooth rfcomm"),
            Some(LinkSelection::exact(PathKind::Bluetooth, Carrier::Rfcomm))
        );
        assert_eq!(
            upgrade_target("upgrade direct_wifi tcp"),
            upgrade_target("upgrade p2p tcp")
        );
        for invalid in [
            "upgrade ble",
            "upgrade bluetooth gatt",
            "upgrade bluetooth tcp",
            "upgrade lan rfcomm",
            "upgrade lan tcp now",
            "upgrade",
            "automatic lan",
        ] {
            assert_eq!(upgrade_target(invalid), None, "{invalid}");
        }
    }
}
