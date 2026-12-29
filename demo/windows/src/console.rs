use std::{
    io::{self, Write as _},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0},
    System::{Console::*, Threading::WaitForSingleObject},
};
use zeroize::{Zeroize as _, Zeroizing};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
const ERASE: &str = "\r\x1b[2K";

fn checked(success: i32) -> io::Result<()> {
    (success != 0)
        .then_some(())
        .ok_or_else(io::Error::last_os_error)
}

pub fn attach_parent() {
    // SAFETY: ATTACH_PARENT_PROCESS uses the documented process sentinel and takes no pointers.
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

pub fn cancel() {
    INTERRUPTED.store(true, Ordering::Release);
}

pub fn cancelled() -> bool {
    INTERRUPTED.load(Ordering::Acquire)
}

unsafe extern "system" fn interrupt(event: u32) -> i32 {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        INTERRUPTED.store(true, Ordering::Release);
        1
    } else {
        0
    }
}

pub struct Interrupt;

impl Interrupt {
    pub fn install() -> io::Result<Self> {
        INTERRUPTED.store(false, Ordering::Release);
        // SAFETY: the static callback has the Console API ABI and makes no blocking calls.
        checked(unsafe { SetConsoleCtrlHandler(Some(interrupt), 1) })?;
        Ok(Self)
    }
}

impl Drop for Interrupt {
    fn drop(&mut self) {
        // SAFETY: this removes the same static handler installed by this guard.
        unsafe { SetConsoleCtrlHandler(Some(interrupt), 0) };
    }
}

struct Mode {
    // Windows standard handles are borrowed process handles. Integer storage preserves their value
    // while allowing the console to be used by the SDK's Send invitation callback.
    handle: usize,
    mode: u32,
}

impl Mode {
    fn change(kind: u32, configure: impl FnOnce(u32) -> u32) -> io::Result<Self> {
        let mut mode = 0;
        // SAFETY: GetConsoleMode validates the standard handle and writes into mode.
        let handle = unsafe {
            let handle = GetStdHandle(kind);
            checked(GetConsoleMode(handle, &raw mut mode)).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "an attached console is required",
                )
            })?;
            checked(SetConsoleMode(handle, configure(mode)))?;
            handle
        };
        Ok(Self {
            handle: handle as usize,
            mode,
        })
    }

    fn handle(&self) -> HANDLE {
        self.handle as HANDLE
    }
}

impl Drop for Mode {
    fn drop(&mut self) {
        // SAFETY: this restores the original mode of the same borrowed console handle.
        unsafe { SetConsoleMode(self.handle(), self.mode) };
    }
}

pub struct Console {
    input: Option<Mode>,
    output: Option<Mode>,
    gui: Option<crate::gui::Bridge>,
    editing: Zeroizing<Vec<u16>>,
    prompt: &'static str,
    masked: bool,
    secret: Option<Zeroizing<String>>,
}

impl Console {
    pub fn open() -> io::Result<Self> {
        if let Some(gui) = crate::gui::take_bridge() {
            return Ok(Self {
                input: None,
                output: None,
                gui: Some(gui),
                editing: Zeroizing::default(),
                prompt: "> ",
                masked: false,
                secret: None,
            });
        }
        let input = Mode::change(STD_INPUT_HANDLE, |mode| {
            (mode | ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS)
                & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_QUICK_EDIT_MODE)
        })?;
        let output = Mode::change(STD_ERROR_HANDLE, |mode| {
            mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        })?;
        let console = Self {
            input: Some(input),
            output: Some(output),
            gui: None,
            editing: Zeroizing::default(),
            prompt: "> ",
            masked: false,
            secret: None,
        };
        console.redraw();
        Ok(console)
    }

    fn redraw(&self) {
        self.redraw_with(|_| {});
    }

    fn redraw_with(&self, print: impl FnOnce(&mut io::StderrLock<'_>)) {
        if self.gui.is_some() {
            return;
        }
        let mut status = io::stderr().lock();
        let _ = status.write_all(ERASE.as_bytes());
        print(&mut status);
        if let Some(secret) = &self.secret {
            let _ = write!(status, "Pairing code {}", secret.as_str());
        } else {
            let tail = self.editing.len().saturating_sub(self.visible_units());
            let value = if self.masked {
                "*".repeat(self.editing.len() - tail)
            } else {
                String::from_utf16_lossy(&self.editing[tail..])
            };
            let _ = write!(status, "{}{value}", self.prompt);
        }
        let _ = status.flush();
    }

    fn visible_units(&self) -> usize {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: output is a valid standard output handle and info has the SDK layout.
        if unsafe {
            GetConsoleScreenBufferInfo(self.output.as_ref().unwrap().handle(), &raw mut info)
        } != 0
        {
            let width = usize::try_from(info.dwSize.X).unwrap_or(80);
            // Reserve space for the prompt and allow two columns per UTF-16 unit.
            (width.saturating_sub(self.prompt.len() + 2) / 2).max(1)
        } else {
            32
        }
    }

    pub fn status(&self, message: &str) {
        if let Some(gui) = &self.gui {
            gui.emit(crate::gui::Event::Status(message.to_owned()));
            return;
        }
        self.redraw_with(|status| {
            let _ = writeln!(status, "{message}");
        });
    }

    pub fn reveal(&mut self, code: &[u8; 6]) -> io::Result<()> {
        let code = std::str::from_utf8(code).map_err(io::Error::other)?;
        self.secret = Some(Zeroizing::new(code.to_owned()));
        self.event(crate::gui::Event::PairCode(code.to_owned()));
        self.redraw();
        Ok(())
    }

    pub fn clear_secret(&mut self) {
        if self.secret.take().is_some() {
            self.event(crate::gui::Event::PairCode(String::new()));
            self.redraw();
        }
    }

    pub fn poll(&mut self, timeout: Duration) -> io::Result<Option<String>> {
        if let Some(gui) = &self.gui {
            return gui.poll(timeout);
        }
        let deadline = Instant::now() + timeout;
        for _ in 0..128 {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let wait = deadline.saturating_duration_since(Instant::now());
            let milliseconds = wait.as_millis().min(1000) as u32;
            // SAFETY: the borrowed standard console input handle is waitable.
            match unsafe {
                WaitForSingleObject(self.input.as_ref().unwrap().handle(), milliseconds)
            } {
                WAIT_OBJECT_0 => {}
                WAIT_FAILED => return Err(io::Error::last_os_error()),
                _ => return Ok(None),
            }
            let mut record = INPUT_RECORD::default();
            let mut count = 0;
            // SAFETY: record is one writable INPUT_RECORD. No other thread reads console input.
            checked(unsafe {
                ReadConsoleInputW(
                    self.input.as_ref().unwrap().handle(),
                    &raw mut record,
                    1,
                    &raw mut count,
                )
            })?;
            if count != 1 || u32::from(record.EventType) != KEY_EVENT {
                continue;
            }
            // SAFETY: the event type identifies KeyEvent and ReadConsoleInputW fills its Unicode member.
            let (key, unit) = unsafe {
                let key = record.Event.KeyEvent;
                (key, key.uChar.UnicodeChar)
            };
            if key.bKeyDown != 0
                && let Some(line) = self.key(unit, key.wRepeatCount)?
            {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }

    fn key(&mut self, unit: u16, repeats: u16) -> io::Result<Option<String>> {
        match unit {
            13 => {
                let value = String::from_utf16(&self.editing).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid console text")
                });
                self.editing.zeroize();
                self.redraw_with(|status| {
                    if !self.masked {
                        let line = value.as_deref().unwrap_or_default();
                        let _ = writeln!(status, "{}{line}", self.prompt);
                    }
                });
                return value.map(Some);
            }
            26 => return Err(io::ErrorKind::UnexpectedEof.into()),
            27 => self.editing.zeroize(),
            8 => {
                self.editing.pop();
                if self
                    .editing
                    .last()
                    .is_some_and(|u| (0xd800..=0xdbff).contains(u))
                {
                    self.editing.pop();
                }
            }
            0..=31 | 127..=159 => return Ok(None),
            _ => {
                let limit: usize = if self.masked { 64 } else { 8192 };
                let repeat = usize::from(repeats).min(limit.saturating_sub(self.editing.len()));
                self.editing.extend(std::iter::repeat_n(unit, repeat));
            }
        }
        self.redraw();
        Ok(None)
    }

    pub fn ask(
        &mut self,
        label: &'static str,
        masked: bool,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<Zeroizing<String>> {
        self.event(crate::gui::Event::Prompt(label.to_owned(), masked));
        let prev = std::mem::replace(&mut self.prompt, label);
        self.editing.zeroize();
        self.masked = masked;
        self.redraw();
        let answer = loop {
            if cancelled() {
                break Err(io::ErrorKind::Interrupted.into());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(io::ErrorKind::TimedOut.into());
            }
            match self.poll(remaining.min(Duration::from_millis(100))) {
                Ok(None) => {}
                Ok(Some(line)) => break Ok(Zeroizing::new(line)),
                Err(error) => break Err(error),
            }
        };
        self.editing.zeroize();
        self.masked = false;
        self.prompt = prev;
        self.redraw();
        self.event(crate::gui::Event::Prompt(String::new(), false));
        answer
    }

    pub fn is_gui(&self) -> bool {
        self.gui.is_some()
    }

    pub fn event(&self, event: crate::gui::Event) {
        if let Some(gui) = &self.gui {
            gui.emit(event);
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        if self.gui.is_some() {
            return;
        }
        let mut status = io::stderr().lock();
        let _ = status.write_all(ERASE.as_bytes());
        let _ = status.flush();
    }
}
