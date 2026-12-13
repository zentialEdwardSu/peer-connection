use std::{
    io::{self, IsTerminal as _, Write as _},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_FAILED, WAIT_OBJECT_0},
    System::{Console::*, Threading::WaitForSingleObject},
};
use zeroize::{Zeroize as _, Zeroizing};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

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
        if unsafe { SetConsoleCtrlHandler(Some(interrupt), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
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
        // SAFETY: the kind is a standard console selector and mode is writable.
        let handle = unsafe { GetStdHandle(kind) };
        // SAFETY: GetConsoleMode checks the handle returned by GetStdHandle.
        if unsafe { GetConsoleMode(handle, &raw mut mode) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the live console handle is borrowed, and configure supplies a mode bitmask.
        if unsafe { SetConsoleMode(handle, configure(mode)) } == 0 {
            return Err(io::Error::last_os_error());
        }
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
    input: Mode,
    output: Mode,
    editing: Vec<u16>,
    prompt: &'static str,
    masked: bool,
    secret: Option<Zeroizing<String>>,
}

impl Console {
    pub fn open() -> io::Result<Self> {
        if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "an attached console is required",
            ));
        }
        let input = Mode::change(STD_INPUT_HANDLE, |mode| {
            (mode | ENABLE_PROCESSED_INPUT | ENABLE_EXTENDED_FLAGS)
                & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_QUICK_EDIT_MODE)
        })?;
        let output = Mode::change(STD_ERROR_HANDLE, |mode| {
            mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        })?;
        let result = Self {
            input,
            output,
            editing: Vec::new(),
            prompt: "> ",
            masked: false,
            secret: None,
        };
        result.redraw();
        Ok(result)
    }

    fn erase() {
        let _ = write!(io::stderr(), "\r\x1b[2K");
    }

    fn redraw(&self) {
        Self::erase();
        let mut status = io::stderr().lock();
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
        if unsafe { GetConsoleScreenBufferInfo(self.output.handle(), &raw mut info) } != 0 {
            // Keep one room for a potentially double-width UTF-16 unit and the prompt.
            (usize::try_from(info.dwSize.X)
                .unwrap_or(80)
                .saturating_sub(self.prompt.len() + 2)
                / 2)
            .max(1)
        } else {
            32
        }
    }

    pub fn status(&self, message: &str) {
        Self::erase();
        eprintln!("{message}");
        self.redraw();
    }

    pub fn received(&self, message: &str) {
        Self::erase();
        let _ = io::stderr().flush();
        let mut output = io::stdout().lock();
        let _ = writeln!(output, "{message}");
        let _ = output.flush();
        self.redraw();
    }

    pub fn prompt(&mut self, label: &'static str) {
        self.prompt = label;
        self.redraw();
    }

    pub fn reveal(&mut self, code: &[u8; 6]) -> io::Result<()> {
        let code = std::str::from_utf8(code).map_err(io::Error::other)?;
        self.secret = Some(Zeroizing::new(code.to_owned()));
        self.redraw();
        Ok(())
    }

    pub fn clear_secret(&mut self) {
        if self.secret.take().is_some() {
            self.redraw();
        }
    }

    pub fn poll(&mut self, timeout: Duration) -> io::Result<Option<String>> {
        let deadline = Instant::now() + timeout;
        for _ in 0..128 {
            if cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let wait = deadline.saturating_duration_since(Instant::now());
            let milliseconds = u32::try_from(wait.as_millis()).unwrap_or(1000).min(1000);
            // SAFETY: the borrowed standard console input handle is waitable.
            match unsafe { WaitForSingleObject(self.input.handle(), milliseconds) } {
                WAIT_OBJECT_0 => {}
                WAIT_FAILED => return Err(io::Error::last_os_error()),
                _ => return Ok(None),
            }
            let mut record = INPUT_RECORD::default();
            let mut count = 0;
            // SAFETY: record is one writable INPUT_RECORD. No other thread reads console input.
            if unsafe { ReadConsoleInputW(self.input.handle(), &raw mut record, 1, &raw mut count) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
            if count == 1 && u32::from(record.EventType) == KEY_EVENT {
                // SAFETY: the console event type identifies KeyEvent and its Unicode character.
                let key = unsafe { record.Event.KeyEvent };
                if key.bKeyDown != 0 {
                    // SAFETY: ReadConsoleInputW initializes the Unicode member of KeyEvent.
                    let unit = unsafe { key.uChar.UnicodeChar };
                    if let Some(line) = self.key(unit, key.wRepeatCount)? {
                        return Ok(Some(line));
                    }
                }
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
                Self::erase();
                if !self.masked {
                    eprintln!("{}{}", self.prompt, value.as_deref().unwrap_or_default());
                }
                self.redraw();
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
        let prev = self.prompt;
        self.editing.zeroize();
        self.prompt = label;
        self.masked = masked;
        self.redraw();
        let answer = loop {
            if cancelled() {
                break Err(io::ErrorKind::Interrupted.into());
            }
            let now = Instant::now();
            if now >= deadline {
                break Err(io::ErrorKind::TimedOut.into());
            }
            match self.poll((deadline - now).min(Duration::from_millis(100))) {
                Ok(None) => {}
                Ok(Some(line)) => break Ok(Zeroizing::new(line)),
                Err(error) => break Err(error),
            }
        };
        self.editing.zeroize();
        self.masked = false;
        self.prompt = prev;
        self.redraw();
        answer
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        self.editing.zeroize();
        Self::erase();
        let _ = io::stderr().flush();
    }
}
