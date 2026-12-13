use crate::{
    app::{Failure, Result},
    args::hex,
    console::{self, Console},
    presentation::{SessionCommand, plain, received_text, session_command, valid_text},
    state::State,
};
use demo_core::{Command, Session, Update};
use peer_platform_windows::WindowsPlatform;
use peer_runtime::bootstrap::production::HandoffInfo;
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

type Terminal = Arc<Mutex<Console>>;

struct Pending {
    number: u64,
    id: String,
    until: Instant,
}

struct Display {
    pending: Option<Pending>,
    composing: Option<(String, bool)>,
    current: String,
    next_number: u64,
    progress: Option<(u64, u64)>,
    last_progress: Instant,
    failed: bool,
    last_activity: Instant,
    file_active: bool,
}

pub async fn run(
    session: &mut Session,
    info: &HandoffInfo,
    terminal: &Terminal,
    input: &Path,
    platform: &WindowsPlatform,
    state: &State,
    disrupted: bool,
) -> Result<()> {
    let now = Instant::now();
    let mut display = Display {
        pending: None,
        composing: None,
        current: String::from("No active file"),
        next_number: 0,
        progress: None,
        last_progress: now,
        failed: false,
        last_activity: now,
        file_active: false,
    };
    let mut clock = tokio::time::interval(Duration::from_millis(40));
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let identity = hex(&info.peer_id);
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
    status(terminal, &format!("Connected · {connection}"));
    status(
        terminal,
        "text <message>, compose, file \"<path>\", accept <number>, reject <number>, status, cancel, quit",
    );
    loop {
        tokio::select! {
            update = session.next() => {
                let Some(update) = update else { break };
                if !display.update(update, terminal, info, platform, state) { break; }
            }
            _ = clock.tick() => {
                if console::cancelled() { return Err(Failure::cancelled()); }
                display.tick(session, terminal);
                let idle = if disrupted { Duration::from_secs(120) } else { Duration::from_secs(300) };
                if !display.file_active && display.pending.is_none() && display.last_activity.elapsed() >= idle {
                    status(terminal, "The session closed after inactivity.");
                    break;
                }
                let line = terminal.lock().unwrap().poll(Duration::ZERO).map_err(Failure::input)?;
                if let Some(line) = line {
                    display.last_activity = Instant::now();
                    if !display.command(&line, session, terminal, input, &connection, disrupted) { break; }
                }
            }
        }
    }
    terminal.lock().unwrap().prompt("> ");
    if display.failed {
        Err(Failure::new(
            6,
            "A file or message operation failed. Check the final transfer status.",
        ))
    } else {
        Ok(())
    }
}

impl Display {
    fn update(
        &mut self,
        event: Update,
        terminal: &Terminal,
        info: &HandoffInfo,
        platform: &WindowsPlatform,
        state: &State,
    ) -> bool {
        match event {
            Update::Text(body) => {
                self.last_activity = Instant::now();
                terminal.lock().unwrap().received(&received_text(&body));
            }
            Update::Delivered(_) => status(terminal, "Message delivered."),
            Update::Offer(offer) => {
                self.last_activity = Instant::now();
                self.next_number += 1;
                let number = self.next_number;
                self.current = format!("Waiting for a decision on file #{number}");
                self.pending = Some(Pending {
                    number,
                    id: offer.id,
                    until: Instant::now() + Duration::from_secs(60),
                });
                status(
                    terminal,
                    &format!(
                        "Incoming file #{number} · {} · {} bytes · accept {number} or reject {number}",
                        plain(&offer.name),
                        offer.size
                    ),
                );
            }
            Update::Progress { bytes, size, .. } => {
                self.file_active = true;
                self.last_activity = Instant::now();
                self.progress = Some((bytes, size));
            }
            Update::Saved(path) => {
                self.finish();
                let name = path
                    .file_name()
                    .map_or_else(|| "book".to_owned(), |name| plain(&name.to_string_lossy()));
                status(
                    terminal,
                    &format!("Saved {name}. Size and SHA-256 verified."),
                );
                if state.receipt(platform, info.peer_id, &path).is_err() {
                    status(
                        terminal,
                        "The file was saved. Its private receipt could not be recorded.",
                    );
                }
            }
            Update::Sent(_) => {
                self.finish();
                status(
                    terminal,
                    "The peer confirmed the file was saved. Size and SHA-256 verified.",
                );
            }
            Update::TransferError(reason) => {
                self.finish();
                self.failed |= reason != "cancelled" && reason != "rejected";
                status(terminal, &format!("Operation ended · {}", plain(&reason)));
            }
            Update::Error(reason) => {
                self.failed = true;
                status(
                    terminal,
                    &format!("Session operation ended · {}", plain(&reason)),
                );
            }
            Update::Closed => return false,
        }
        true
    }

    fn finish(&mut self) {
        self.file_active = false;
        self.pending = None;
        self.progress = None;
        self.current = String::from("No active file");
        self.last_activity = Instant::now();
    }

    fn tick(&mut self, session: &Session, terminal: &Terminal) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| Instant::now() >= pending.until)
        {
            let pending = self.pending.take().expect("expired offer");
            let _ = session.command(Command::Reject(pending.id));
            status(
                terminal,
                &format!("File #{} expired and was declined.", pending.number),
            );
            self.current = String::from("No active file");
        }
        if self.last_progress.elapsed() >= Duration::from_millis(250)
            && let Some((bytes, size)) = self.progress.take()
        {
            let percent = bytes
                .saturating_mul(100)
                .checked_div(size)
                .unwrap_or(0)
                .min(100);
            self.current = format!("File transfer · {bytes} / {size} bytes · {percent}%");
            status(terminal, &self.current);
            self.last_progress = Instant::now();
        }
    }

    fn command(
        &mut self,
        line: &str,
        session: &Session,
        terminal: &Terminal,
        input: &Path,
        connection: &str,
        disrupted: bool,
    ) -> bool {
        if let Some((text, started)) = &mut self.composing {
            if line == ".end" {
                let (text, _) = self.composing.take().expect("active compose");
                terminal.lock().unwrap().prompt("> ");
                if valid_text(&text) {
                    self.send(session, terminal, Command::Text(text));
                } else {
                    status(terminal, "Enter 1 to 8192 UTF-8 bytes before .end.");
                }
            } else if text
                .len()
                .saturating_add(line.len())
                .saturating_add(usize::from(*started))
                <= 8192
            {
                if *started {
                    text.push('\n');
                }
                text.push_str(line);
                *started = true;
            } else {
                status(
                    terminal,
                    "This line would exceed the UTF-8 composition limit.",
                );
            }
            return true;
        }
        match session_command(line) {
            Some(SessionCommand::Text(text)) => {
                self.send(session, terminal, Command::Text(text.to_owned()));
            }
            Some(SessionCommand::Compose) => {
                self.composing = Some((String::new(), false));
                status(
                    terminal,
                    "Type .end on its own line to send the composition.",
                );
                terminal.lock().unwrap().prompt("compose> ");
            }
            Some(SessionCommand::File(path)) => {
                if self.send(session, terminal, Command::File(path)) {
                    self.current = String::from("Preparing book and waiting for peer acceptance");
                    self.file_active = true;
                    status(terminal, &self.current);
                }
            }
            Some(command @ (SessionCommand::Accept(number) | SessionCommand::Reject(number))) => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.number == number)
                {
                    let pending = self.pending.take().expect("selected offer");
                    if matches!(command, SessionCommand::Accept(_)) {
                        if self.send(session, terminal, Command::Accept(pending.id)) {
                            self.current = format!("Receiving file #{number}");
                            self.file_active = true;
                        }
                    } else if self.send(session, terminal, Command::Reject(pending.id)) {
                        self.current = String::from("No active file");
                        status(terminal, &format!("File #{number} declined."));
                    }
                } else {
                    status(
                        terminal,
                        "That incoming file is no longer awaiting a decision.",
                    );
                }
            }
            Some(SessionCommand::Status) => {
                status(terminal, connection);
                status(terminal, &self.current);
                status(
                    terminal,
                    &format!("Inbox · {}", plain(&input.to_string_lossy())),
                );
                if disrupted {
                    status(
                        terminal,
                        "Windows will check WLAN restoration at disconnect.",
                    );
                }
            }
            Some(SessionCommand::Cancel) => {
                if self.send(session, terminal, Command::Cancel) {
                    status(terminal, "Cancelling the active file.");
                }
            }
            Some(SessionCommand::Quit) => return false,
            None => status(
                terminal,
                "Invalid command. Use text, compose, file, accept, reject, status, cancel, or quit.",
            ),
        }
        true
    }

    fn send(&mut self, session: &Session, terminal: &Terminal, command: Command) -> bool {
        if session.command(command).is_ok() {
            true
        } else {
            status(
                terminal,
                "The command could not be queued. Check session status.",
            );
            false
        }
    }
}

fn status(terminal: &Terminal, message: &str) {
    terminal.lock().unwrap().status(message);
}
