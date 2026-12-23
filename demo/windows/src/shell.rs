use crate::{
    app::{Failure, Result},
    console::Console,
    presentation::{plain, session_command},
};
use demo_core::{Command, Session, Update};
use peer_runtime::bootstrap::HandoffInfo;
use std::{borrow::Cow, time::Duration};

pub async fn run(
    session: &mut Session,
    info: &HandoffInfo,
    terminal: &mut Console,
    root: &std::path::Path,
) -> Result<()> {
    let identity = hex::encode(info.peer_id);
    let connection = format!(
        "{} {}…{} · {:?} · {:?}{}",
        plain(session.remote()),
        &identity[..4],
        &identity[60..],
        info.path,
        info.carrier,
        info.frequency_mhz
            .map_or_else(String::new, |frequency| format!(" · {frequency} MHz"))
    );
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
    display.terminal.status(&format!(
        "Connected · {connection}\nfile \"<path>\", accept <number>, reject <number>, status, cancel, quit",
    ));
    let mut clock = tokio::time::interval(Duration::from_millis(40));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            update = session.next() => match update {
                None | Some(Update::Closed) => break,
                Some(update) => display.update(update, session),
            },
            _ = clock.tick() => {
                if let Some(line) = match display.terminal.poll(Duration::ZERO) { Ok(line) => line, Err(error) => { display.finish("Disconnected"); return Err(error.into()); } }
                    && !display.command(session, &line, &connection)
                {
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
                    .status("Invalid command. Use file, accept, reject, status, cancel, or quit.");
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
