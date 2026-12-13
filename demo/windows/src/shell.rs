use crate::{
    app::{Failure, Result},
    console::Console,
    presentation::{plain, received_text, session_command},
};
use demo_core::{Command, Session, Update};
use peer_runtime::bootstrap::HandoffInfo;
use std::{borrow::Cow, time::Duration};

pub async fn run(session: &mut Session, info: &HandoffInfo, terminal: &mut Console) -> Result<()> {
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
    let mut display = Display {
        terminal,
        offer_number: 0,
        pending: None,
        failed: false,
    };
    display.terminal.status(&format!(
        "Connected · {connection}\ntext <message>, file \"<path>\", accept <number>, reject <number>, status, cancel, quit",
    ));
    let mut clock = tokio::time::interval(Duration::from_millis(40));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            update = session.next() => match update {
                None | Some(Update::Closed) => break,
                Some(update) => display.update(update),
            },
            _ = clock.tick() => {
                if let Some(line) = display.terminal.poll(Duration::ZERO)?
                    && !display.command(session, &line, &connection)
                {
                    break;
                }
            }
        }
    }
    if display.failed {
        return Err(Failure::new(
            6,
            "A file or message operation failed. Check the final transfer status.",
        ));
    }
    Ok(())
}

struct Display<'a> {
    terminal: &'a mut Console,
    offer_number: u64,
    pending: Option<String>,
    failed: bool,
}

impl Display<'_> {
    fn update(&mut self, event: Update) {
        let notice: Cow<'_, str> = match event {
            Update::Text(body) => return self.terminal.received(&received_text(&body)),
            Update::Delivered(_) => "Message delivered.".into(),
            Update::Offer(offer) => {
                self.offer_number += 1;
                self.pending = Some(offer.id);
                let number = self.offer_number;
                format!(
                    "Incoming file #{number} · {} · {} bytes · accept {number} or reject {number}",
                    plain(&offer.name),
                    offer.size
                )
                .into()
            }
            Update::Progress { bytes, size, .. } => {
                let percent = bytes
                    .saturating_mul(100)
                    .checked_div(size)
                    .unwrap_or(0)
                    .min(100);
                format!("File transfer · {bytes} / {size} bytes · {percent}%").into()
            }
            Update::Saved(path) => {
                self.pending = None;
                let name = path
                    .file_name()
                    .map_or_else(|| "book".to_owned(), |name| plain(&name.to_string_lossy()));
                format!("Saved {name}. Size and SHA-256 verified.").into()
            }
            Update::Sent(_) => {
                self.pending = None;
                "The peer confirmed the file was saved. Size and SHA-256 verified.".into()
            }
            Update::TransferError(reason) => {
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

    fn command(&mut self, session: &Session, line: &str, connection: &str) -> bool {
        use crate::presentation::SessionCommand::*;

        let (command, notice): (_, Option<Cow<'_, str>>) = match session_command(line) {
            Some(Text(text)) => (Command::Text(text.to_owned()), None),
            Some(File(path)) => (
                Command::File(path),
                Some("Preparing book and waiting for peer acceptance".into()),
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
                self.terminal.status(
                    "Invalid command. Use text, file, accept, reject, status, cancel, or quit.",
                );
                return true;
            }
        };
        let decision = matches!(command, Command::Accept(_) | Command::Reject(_));
        if session.command(command).is_err() {
            self.terminal
                .status("The command could not be queued. Check session status.");
        } else {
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
