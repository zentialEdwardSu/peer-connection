use std::{
    cell::RefCell,
    collections::VecDeque,
    ffi::OsString,
    io,
    os::windows::ffi::OsStringExt,
    path::PathBuf,
    process::ExitCode,
    ptr::null_mut,
    sync::{Mutex, OnceLock, mpsc},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::{
        LibraryLoader::GetModuleHandleW,
        SystemServices::SS_CENTER,
        Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
    },
    UI::{
        Controls::{Dialogs::*, *},
        Input::KeyboardAndMouse::*,
        Shell::*,
        WindowsAndMessaging::*,
    },
};

pub enum Event {
    Status(String),
    Devices(Vec<(u64, String, bool)>, Vec<(u64, String)>),
    Links(String, Vec<(String, String)>),
    Searching,
    Prompt(String, bool),
    PairCode(String),
    Connected(String),
    Offer(u64, String),
    Progress(u64, u64),
    Sending(String),
    Finished,
    Inbox(PathBuf),
    End(String),
}
pub struct Bridge {
    tx: mpsc::Sender<Event>,
    rx: mpsc::Receiver<String>,
}
impl Bridge {
    pub fn emit(&self, event: Event) {
        let _ = self.tx.send(event);
    }
    pub fn poll(&self, timeout: Duration) -> io::Result<Option<String>> {
        if crate::console::cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match self.rx.recv_timeout(timeout) {
            Ok(line) => Ok(Some(line)),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(_) => Err(io::ErrorKind::Interrupted.into()),
        }
    }
}
thread_local! { static BRIDGE: RefCell<Option<Bridge>> = const { RefCell::new(None) }; }
pub fn take_bridge() -> Option<Bridge> {
    BRIDGE.with(|b| b.borrow_mut().take())
}
fn local_status(text: &str) -> Option<&'static str> {
    let s = text.to_ascii_lowercase();
    Some(if text == "待命" || s == "ready" {
        "待命"
    } else if s.starts_with("link switch failed") {
        "链路切换失败，请检查可用链路"
    } else if s.starts_with("link switch completed") {
        "链路已切换"
    } else if s.starts_with("switching link") {
        "正在切换链路…"
    } else if s.contains("scan") && s.contains("available") {
        "正在查找设备…"
    } else if s.starts_with("incoming connection") && s.contains("expired") {
        "配对请求已超时"
    } else if s.starts_with("incoming connection") {
        "收到配对请求"
    } else if s.contains("authenticat") && (s.contains("failed") || s.contains("error")) {
        "身份验证失败"
    } else if s.contains("authenticat") || s.contains("invitation sent") {
        "连接中…"
    } else if s.contains("waiting for") && !s.contains("acceptance") {
        "正在确认设备…"
    } else if s.contains("preparing file") {
        "等待对方接收…"
    } else if s == "receiving" || s == "transferring" || s.starts_with("file transfer") {
        "传输中"
    } else if s.starts_with("saved ") || s.contains("confirmed the file was saved") {
        "已保存"
    } else if s.contains("rejected") || s.contains("declined") {
        "已拒绝"
    } else if s.contains("cancelled") || s.contains("cancelling") {
        "已取消"
    } else if s.contains("outcome_unknown") {
        "保存结果待核实"
    } else if s.contains("too_large") {
        "超过文件大小限制"
    } else if s.contains("unsupported_file_type") {
        "文件格式不支持"
    } else if s.contains("no_space") {
        "存储空间不足"
    } else if s.contains("hash") || s.contains("length") {
        "文件校验失败"
    } else if s.contains("timeout") || s.contains("expired") {
        "操作超时"
    } else if s.contains("no matching interface")
        || s.contains("invalid interface")
        || s.contains("no discovery sources")
        || s.contains("no usable connection")
    {
        "网络不可用"
    } else if s.contains("may temporarily disconnect") {
        "连接可能暂时断开当前 Wi-Fi"
    } else if s.contains("check interrupted") {
        "检测到上次网络连接未清理"
    } else if s.contains("ble discovery is unavailable") {
        "蓝牙不可用"
    } else if s.contains("private state") || s.contains("protected identity") {
        "设备配置无法访问"
    } else if s.contains("downloads") || s.contains("inbox") {
        "收件位置不可用"
    } else if s.contains("native windows bridge") || s.contains("missing peer_connection") {
        "网络组件不可用"
    } else if s.contains("already active") || s.contains("busy") {
        "正在处理另一项任务"
    } else if s.contains("operation ended")
        || s.contains("failed")
        || s.contains("error")
        || s.contains("unavailable")
        || s.contains("lost")
        || s.contains("not be")
    {
        "操作未完成"
    } else if s.contains("closing the connection") {
        "正在断开…"
    } else {
        return None;
    })
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
const START: isize = 101;
const DEVICES: isize = 102;
const SELECT: isize = 103;
const FILE: isize = 104;
const ACCEPT: isize = 105;
const REJECT: isize = 106;
const CANCEL: isize = 107;
const INPUT: isize = 108;
const CONFIRM: isize = 109;
const INBOX: isize = 110;
const HISTORY: isize = 111;
const CLEAR: isize = 112;

const SEND: isize = 114;
const MANAGE: isize = 115;
const RENAME: isize = 116;
const AUTO: isize = 117;
const FORGET: isize = 118;
const DISCONNECT: isize = 119;
const FOLDER: isize = 120;

const OPEN_INBOX: isize = 122;
const LINKS: isize = 123;
const BLUETOOTH_ONLY: isize = 124;
const BLUETOOTH_PAIRING: isize = 125;

fn popup(window: HWND, anchor: HWND, choices: &[(String, String)]) -> Option<String> {
    // SAFETY: the UI thread owns both windows and the new popup. AppendMenuW
    // copies the label, and the menu is destroyed once tracking has ended.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return None;
        }
        if choices.is_empty() {
            AppendMenuW(
                menu,
                MF_STRING | MF_GRAYED,
                0,
                wide("暂无其他可用链路").as_ptr(),
            );
        }
        for (index, (label, _)) in choices.iter().enumerate() {
            AppendMenuW(
                menu,
                MF_STRING,
                index + 1,
                wide(&label.replace('&', "&&")).as_ptr(),
            );
        }
        let mut rect = RECT::default();
        GetWindowRect(anchor, &mut rect);
        let item = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_BOTTOMALIGN,
            rect.left,
            rect.top,
            0,
            window,
            null_mut(),
        );
        DestroyMenu(menu);
        choices
            .get(usize::try_from(item).ok()?.checked_sub(1)?)
            .map(|(_, command)| command.clone())
    }
}

struct Ui {
    window: HWND,
    status: HWND,
    peer_label: HWND,
    cancel: HWND,
    history_button: HWND,
    inbox_button: HWND,
    folder: HWND,
    managing: bool,
    has_paired: bool,
    closing: bool,
    prompt: bool,
    consent: bool,
    pair_code: bool,
    selected: bool,
    hero: std::cell::Cell<bool>,
    peer_name: String,
    devices: HWND,
    detail: HWND,
    progress: HWND,
    input: HWND,
    start: HWND,
    bluetooth_only: HWND,
    pairing_button: HWND,
    pairing_mode: crate::args::Pairing,
    select: HWND,
    file: HWND,
    send_button: HWND,
    manage: HWND,
    rename: HWND,
    automatic: HWND,
    forget: HWND,
    disconnect: HWND,
    links: HWND,
    alternatives: Vec<(String, String)>,
    requests: Vec<(u64, String)>,
    paired: Vec<(String, crate::settings::Device)>,
    editing: Option<String>,
    files: VecDeque<PathBuf>,
    sending_queue: bool,
    accept: HWND,
    reject: HWND,
    confirm: HWND,
    tx: Option<mpsc::Sender<String>>,
    rx: Option<mpsc::Receiver<Event>>,
    rows: Vec<(u64, String, bool)>,
    pending: Option<u64>,
    connected: bool,
    busy: bool,
    kindle: bool,
    inbox: Option<PathBuf>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Ui {
    fn render(&self) {
        let idle = self.worker.is_none() && !self.managing;
        let scanning = self.worker.is_some() && !self.connected && !self.prompt && !self.pair_code;
        let managing = self.managing && self.worker.is_none();
        let editing = self.editing.is_some();
        let ready = self.connected && !self.busy && self.pending.is_none();
        let sending = self.connected && self.busy && self.pending.is_none();
        let decision = self.pending.is_some();
        let input = self.prompt || editing;
        // SAFETY: All controls belong to this live UI and are placed on their owning thread.
        unsafe {
            let place = |handle: HWND, visible: bool, x, y, w, h| {
                if visible {
                    let mut rect = RECT::default();
                    GetWindowRect(handle, &mut rect);
                    let mut origin = POINT {
                        x: rect.left,
                        y: rect.top,
                    };
                    ScreenToClient(self.window, &mut origin);
                    if (
                        origin.x,
                        origin.y,
                        rect.right - rect.left,
                        rect.bottom - rect.top,
                    ) != (x, y, w, h)
                    {
                        MoveWindow(handle, x, y, w, h, 1);
                    }
                    if IsWindowEnabled(handle) == 0 {
                        EnableWindow(handle, 1);
                    }
                    if GetWindowLongPtrW(handle, GWL_STYLE) as u32 & WS_VISIBLE == 0 {
                        ShowWindow(handle, SW_SHOWNA);
                    }
                } else {
                    if GetWindowLongPtrW(handle, GWL_STYLE) as u32 & WS_VISIBLE != 0 {
                        ShowWindow(handle, SW_HIDE);
                    }
                    if IsWindowEnabled(handle) != 0 {
                        EnableWindow(handle, 0);
                    }
                }
            };
            let nav = idle || (managing && !editing) || (ready && self.files.is_empty());
            let list = (scanning && !decision && !self.rows.is_empty())
                || (managing && !self.paired.is_empty() && !editing);
            place(self.devices, list, 32, 122, 280, 275);
            set(
                self.start,
                if self.has_paired {
                    "选择设备"
                } else {
                    "配对设备"
                },
            );
            place(self.start, idle, 276, 335, 218, 44);
            place(self.bluetooth_only, idle, 276, 389, 218, 38);
            place(self.pairing_button, idle, 504, 474, 222, 36);
            place(
                self.select,
                scanning && !decision && self.selected && !self.rows.is_empty(),
                32,
                410,
                280,
                42,
            );
            place(self.manage, nav && (idle || managing), 32, 474, 112, 36);
            set(self.manage, if managing { "返回" } else { "设备" });
            place(self.history_button, nav, 150, 474, 112, 36);
            place(self.inbox_button, nav, 268, 474, 112, 36);
            place(self.folder, false, 386, 474, 112, 36);
            place(self.disconnect, ready, 602, 474, 124, 36);
            place(self.links, self.connected && !decision, 390, 474, 202, 36);
            place(
                self.rename,
                managing && !editing && self.selected,
                354,
                200,
                184,
                38,
            );
            place(
                self.automatic,
                managing && !editing && self.selected,
                354,
                248,
                184,
                38,
            );
            place(
                self.forget,
                managing && !editing && self.selected,
                354,
                296,
                184,
                38,
            );
            place(
                self.input,
                input && !self.consent,
                if managing { 354 } else { 220 },
                275,
                330,
                36,
            );
            place(
                self.confirm,
                input,
                if managing { 354 } else { 276 },
                325,
                218,
                42,
            );
            set(self.confirm, if self.consent { "继续" } else { "确认" });
            place(
                self.file,
                ready,
                if self.files.is_empty() { 276 } else { 180 },
                360,
                218,
                44,
            );
            place(
                self.send_button,
                ready && !self.files.is_empty(),
                410,
                360,
                218,
                44,
            );
            set(
                self.file,
                if self.files.is_empty() {
                    "选择文件"
                } else {
                    "重新选择"
                },
            );
            place(self.accept, decision, 396, 365, 170, 44);
            place(self.reject, decision, 204, 365, 170, 44);
            place(
                self.cancel,
                (scanning && !decision)
                    || input
                    || sending
                    || self.pair_code
                    || (ready && !self.files.is_empty()),
                326,
                420,
                118,
                36,
            );
            place(self.progress, sending, 170, 352, 430, 14);
            place(self.peer_label, self.connected, 32, 126, 706, 40);
            place(
                self.detail,
                !idle && !managing || editing,
                if editing {
                    354
                } else if list {
                    344
                } else {
                    170
                },
                if self.connected {
                    197
                } else if editing {
                    175
                } else {
                    160
                },
                if editing {
                    330
                } else if list {
                    390
                } else {
                    430
                },
                if input { 104 } else { 142 },
            );
            if managing && !self.selected && !editing {
                set(self.detail, "");
            }
            if self.hero.replace(idle) != idle {
                InvalidateRect(self.window, null_mut(), 1);
            }
        }
    }
    fn send(&self, value: String) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(value);
        }
    }
    fn start(&mut self, bluetooth_only: bool) {
        if self.worker.is_some() {
            return;
        }
        self.paired.clear();
        self.managing = false;
        self.selected = false;
        self.prompt = false;
        self.consent = false;
        self.pair_code = false;
        self.editing = None;
        // SAFETY: The window owns the management buttons for the duration of this handler.
        unsafe {
            self.management_controls(false);
        }
        let (send, rx) = mpsc::channel();
        let (tx, receive) = mpsc::channel();
        self.tx = Some(send);
        self.rx = Some(receive);
        let pairing = match self.pairing_mode {
            crate::args::Pairing::System => "system",
            crate::args::Pairing::Application => "application",
        };
        self.worker = Some(std::thread::spawn(move || {
            BRIDGE.with(|b| *b.borrow_mut() = Some(Bridge { tx: tx.clone(), rx }));
            let args = crate::args::parse([
                "connect".to_owned(),
                "--network".to_owned(),
                if bluetooth_only { "bluetooth" } else { "auto" }.to_owned(),
                "--pairing".to_owned(),
                pairing.to_owned(),
            ])
            .unwrap();
            let message = match crate::app::execute(args) {
                Ok(()) => "待命".into(),
                Err(e) => e.message,
            };
            let _ = tx.send(Event::End(message));
        }));
        // SAFETY: The worker communicates by messages. Only this UI thread changes these child controls.
        unsafe {
            EnableWindow(self.start, 0);
            EnableWindow(self.manage, 0);
            set(self.status, "正在查找设备…");
            set(self.detail, "");
        }
    }
    unsafe fn receive(&mut self) {
        let events: Vec<_> = self
            .rx
            .as_ref()
            .map(|rx| rx.try_iter().collect())
            .unwrap_or_default();
        if events.is_empty() {
            return;
        }
        for event in events {
            // SAFETY: Events own their data. The window and its children are live while the UI timer runs.
            unsafe {
                match event {
                    Event::Searching => {
                        self.requests.clear();
                        self.alternatives.clear();
                        self.connected = false;
                        self.busy = false;
                        self.pending = None;
                        self.selected = false;
                        self.prompt = false;
                        self.consent = false;
                        self.pair_code = false;
                        self.rows.clear();
                        self.files.clear();
                        self.sending_queue = false;
                        SendMessageW(self.devices, LB_RESETCONTENT, 0, 0);
                        set(self.status, "正在查找设备…");
                        set(self.detail, "");
                    }
                    Event::Status(s) => {
                        if let Some(message) = local_status(&s) {
                            set(self.status, message);
                        }
                    }
                    Event::Devices(rows, incoming) => {
                        if rows != self.rows {
                            let selected = SendMessageW(self.devices, LB_GETCURSEL, 0, 0);
                            let id = self.rows.get(selected as usize).map(|r| r.0);
                            SendMessageW(self.devices, LB_RESETCONTENT, 0, 0);
                            for (i, (number, label, _)) in rows.iter().enumerate() {
                                SendMessageW(
                                    self.devices,
                                    LB_ADDSTRING,
                                    0,
                                    wide(label).as_ptr() as isize,
                                );
                                if Some(*number) == id {
                                    SendMessageW(self.devices, LB_SETCURSEL, i, 0);
                                }
                            }
                            self.rows = rows;
                            self.selected = self
                                .rows
                                .get(SendMessageW(self.devices, LB_GETCURSEL, 0, 0) as usize)
                                .is_some_and(|row| row.2);
                        }
                        self.requests = incoming;
                        self.pending = self.requests.first().map(|r| r.0);
                        if self.requests.len() > 1 {
                            set(self.detail, "收到多个连接请求，请选择要接受的链路");
                        } else if let Some((_, label)) = self.requests.first() {
                            set(self.detail, &format!("收到连接请求\n{label}"));
                        } else if !self.prompt && !self.pair_code {
                            set(self.detail, "");
                        }
                        set(
                            self.accept,
                            if self.requests.len() > 1 {
                                "选择并接受"
                            } else {
                                "接受"
                            },
                        );
                        set(
                            self.reject,
                            if self.requests.len() > 1 {
                                "全部拒绝"
                            } else {
                                "拒绝"
                            },
                        );
                        EnableWindow(
                            self.select,
                            (!self.rows.is_empty() && self.pending.is_none()) as i32,
                        );
                        EnableWindow(self.accept, self.pending.is_some() as i32);
                        EnableWindow(self.reject, self.pending.is_some() as i32);
                    }
                    Event::Links(current, options) => {
                        self.alternatives = options;
                        set(self.links, &format!("{current}  ▾"));
                    }
                    Event::Prompt(label, secret) => {
                        self.prompt = !label.is_empty();
                        self.consent = label.trim() == "confirm>";
                        if self.prompt {
                            let text = if secret {
                                "输入六位配对码"
                            } else {
                                "是否继续？"
                            };
                            set(self.detail, text);
                        } else {
                            set(self.detail, "");
                        }
                        SendMessageW(
                            self.input,
                            EM_SETPASSWORDCHAR,
                            if secret { 42 } else { 0 },
                            0,
                        );
                        ShowWindow(self.input, if label.is_empty() { SW_HIDE } else { SW_SHOW });
                        ShowWindow(
                            self.confirm,
                            if label.is_empty() { SW_HIDE } else { SW_SHOW },
                        );
                        if !label.is_empty() {
                            SetFocus(if self.consent {
                                self.confirm
                            } else {
                                self.input
                            });
                        }
                    }
                    Event::PairCode(code) => {
                        self.pair_code = !code.is_empty();
                        set(self.detail, &code);
                        if self.pair_code {
                            set(self.status, "配对码");
                        }
                    }
                    Event::Connected(remote) => {
                        self.requests.clear();
                        set(self.accept, "接收");
                        set(self.reject, "拒绝");
                        self.connected = true;
                        self.has_paired = true;
                        self.pending = None;
                        self.kindle = remote.starts_with("kindle ");
                        self.peer_name = remote
                            .split_once(" · ")
                            .map(|(_, name)| name.to_owned())
                            .unwrap_or(remote);
                        set(self.peer_label, &self.peer_name);
                        set(self.status, "待命");
                        set(self.detail, "");
                        EnableWindow(self.file, 1);
                        EnableWindow(self.send_button, !self.files.is_empty() as i32);
                        EnableWindow(self.select, 0);
                        EnableWindow(self.accept, 0);
                        EnableWindow(self.reject, 0);
                        EnableWindow(self.disconnect, 1);
                    }
                    Event::Offer(number, label) => {
                        self.pending = Some(number);
                        self.busy = true;
                        set(self.status, "收件");
                        set(self.detail, &label.replace(" bytes", " 字节"));
                        EnableWindow(self.send_button, 0);
                        EnableWindow(self.accept, 1);
                        EnableWindow(self.reject, 1);
                        EnableWindow(self.file, 0);
                    }
                    Event::Sending(name) => {
                        self.busy = true;
                        set(self.status, "传输中");
                        set(self.detail, &name);
                        EnableWindow(self.file, 0);
                        SendMessageW(self.progress, PBM_SETPOS, 0, 0);
                    }
                    Event::Progress(bytes, size) => {
                        let percentage = ((u128::from(bytes) * 100)
                            .checked_div(u128::from(size))
                            .unwrap_or(0))
                        .min(100);
                        SendMessageW(self.progress, PBM_SETPOS, percentage as usize, 0);
                    }
                    Event::Finished => {
                        self.pending = None;
                        self.busy = false;
                        EnableWindow(self.accept, 0);
                        EnableWindow(self.reject, 0);
                        EnableWindow(self.file, self.connected as i32);
                        if self.sending_queue {
                            self.send_next();
                        } else {
                            EnableWindow(self.send_button, !self.files.is_empty() as i32);
                        }
                    }
                    Event::Inbox(path) => self.inbox = Some(path),
                    Event::End(reason) => {
                        self.connected = false;
                        self.prompt = false;
                        self.consent = false;
                        self.pair_code = false;
                        self.selected = false;
                        self.pending = None;
                        self.busy = false;
                        self.rows.clear();
                        self.files.clear();
                        self.sending_queue = false;
                        SendMessageW(self.devices, LB_RESETCONTENT, 0, 0);
                        set(self.status, local_status(&reason).unwrap_or("连接未完成"));
                        set(self.detail, "");
                        EnableWindow(self.start, 1);
                        EnableWindow(self.manage, 1);
                        EnableWindow(self.disconnect, 0);
                        EnableWindow(self.select, 0);
                        EnableWindow(self.accept, 0);
                        EnableWindow(self.reject, 0);
                        EnableWindow(self.file, 0);
                        EnableWindow(self.send_button, 0);
                        ShowWindow(self.input, SW_HIDE);
                        ShowWindow(self.confirm, SW_HIDE);
                        if let Some(worker) = self.worker.take() {
                            let _ = worker.join();
                        }
                    }
                }
            }
        }
        if !self.closing {
            self.render();
        }
    }
    unsafe fn management_controls(&self, show: bool) {
        // SAFETY: These handles identify children of the current management window.
        unsafe {
            for handle in [self.rename, self.automatic, self.forget] {
                ShowWindow(handle, if show { SW_SHOW } else { SW_HIDE });
                EnableWindow(handle, 0);
            }
        }
    }
    fn show_paired(&mut self) {
        if self.worker.is_some() {
            return;
        }
        match crate::app::paired_devices() {
            Ok(rows) => {
                self.paired = rows;
                self.has_paired = !self.paired.is_empty();
                self.managing = true;
                self.selected = false;
                self.editing = None;
                // SAFETY: List box messages copy the supplied UTF-16 text before returning.
                unsafe {
                    self.management_controls(true);
                    EnableWindow(self.select, 0);
                    SendMessageW(self.devices, LB_RESETCONTENT, 0, 0);
                    for (id, device) in &self.paired {
                        let name = device.name(id);
                        let duplicate = self
                            .paired
                            .iter()
                            .filter(|(id, d)| d.name(id) == name)
                            .count()
                            > 1;
                        let label = if duplicate {
                            format!("{name} · {}", &id[..8])
                        } else {
                            name
                        };
                        SendMessageW(
                            self.devices,
                            LB_ADDSTRING,
                            0,
                            wide(&label).as_ptr() as isize,
                        );
                    }
                    set(
                        self.status,
                        if self.paired.is_empty() {
                            "暂无已配对设备"
                        } else {
                            "已配对设备"
                        },
                    );
                    set(self.detail, "");
                    ShowWindow(self.input, SW_HIDE);
                    ShowWindow(self.confirm, SW_HIDE);
                }
            }
            // SAFETY: The status control is owned by this window.
            Err(e) => unsafe {
                set(
                    self.status,
                    local_status(&e.message).unwrap_or("操作未完成"),
                )
            },
        }
    }
    fn selected_device(&self) -> Option<&(String, crate::settings::Device)> {
        // SAFETY: LB_GETCURSEL takes no pointers. get() below handles LB_ERR and stale indices.
        let index = unsafe { SendMessageW(self.devices, LB_GETCURSEL, 0, 0) } as usize;
        self.paired.get(index)
    }
    fn refresh_device_selection(&mut self) {
        // SAFETY: LB_GETCURSEL takes no pointers and the resulting index is bounds checked.
        self.selected = unsafe {
            let index = SendMessageW(self.devices, LB_GETCURSEL, 0, 0) as usize;
            if self.managing {
                self.paired.get(index).is_some()
            } else {
                self.rows.get(index).is_some_and(|row| row.2)
            }
        };
        // SAFETY: Both controls belong to this window and set() copies each label synchronously.
        unsafe {
            if let Some((_, device)) = self.selected_device() {
                set(
                    self.automatic,
                    if device.automatic {
                        "自动接收 ✓"
                    } else {
                        "自动接收"
                    },
                );
                for handle in [self.rename, self.automatic, self.forget] {
                    EnableWindow(handle, 1);
                }
            }
        }
    }
    fn edit_selected(&mut self, hwnd: HWND, action: isize) {
        let Some((id, device)) = self.selected_device().cloned() else {
            return;
        };
        if action == RENAME {
            self.editing = Some(id);
            // SAFETY: These controls remain live while the current device is edited.
            unsafe {
                set(self.detail, "设备名称");
                SendMessageW(self.input, EM_SETPASSWORDCHAR, 0, 0);
                set(self.input, &device.alias);
                ShowWindow(self.input, SW_SHOW);
                ShowWindow(self.confirm, SW_SHOW);
                SetFocus(self.input);
            }
            return;
        }
        let result = if action == AUTO {
            crate::app::edit_device(&id, None, Some(!device.automatic), false)
        } else {
            // SAFETY: Both strings live through this synchronous owner-window prompt.
            if unsafe {
                MessageBoxW(
                    hwnd,
                    wide("忘记此设备？自动接收授权也会移除。").as_ptr(),
                    wide("Mercury").as_ptr(),
                    MB_YESNO | MB_ICONQUESTION,
                )
            } != IDYES
            {
                return;
            }
            crate::app::edit_device(&id, None, None, true)
        };
        match result {
            Ok(()) => self.show_paired(),
            // SAFETY: The status control belongs to the live window.
            Err(e) => unsafe {
                set(
                    self.status,
                    local_status(&e.message).unwrap_or("操作未完成"),
                )
            },
        }
    }
    fn select_files(&mut self, paths: Vec<PathBuf>) {
        if !self.connected || self.busy {
            return;
        }
        let mut rejected = Vec::new();
        self.files.clear();
        for path in paths {
            if !path.is_file()
                || self.kindle
                    && (demo_core::book::kind(
                        &path.file_name().unwrap_or_default().to_string_lossy(),
                    )
                    .is_err()
                        || path
                            .metadata()
                            .map(|m| m.len() == 0 || m.len() > 1_073_741_824)
                            .unwrap_or(true))
            {
                rejected.push(
                    path.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                );
            } else {
                self.files.push_back(path);
            }
        }
        // SAFETY: The owner window and message strings remain valid through the synchronous prompt.
        unsafe {
            if !rejected.is_empty() {
                MessageBoxW(
                    null_mut(),
                    wide(&format!(
                        "以下文件无法发送至此设备：\n{}",
                        rejected.join("\n")
                    ))
                    .as_ptr(),
                    wide("Mercury").as_ptr(),
                    MB_OK | MB_ICONINFORMATION,
                );
            }
            let names = self
                .files
                .iter()
                .map(|p| p.file_name().unwrap_or_default().to_string_lossy())
                .collect::<Vec<_>>()
                .join("\n");
            set(self.detail, &names);
            set(self.status, "待命");
            EnableWindow(self.send_button, (!self.files.is_empty()) as i32);
        }
    }
    fn send_next(&mut self) {
        if self.busy || !self.connected {
            return;
        }
        if let Some(path) = self.files.pop_front() {
            self.busy = true;
            self.sending_queue = true;
            // SAFETY: The status control is live on this UI thread.
            unsafe {
                set(self.status, "准备发送…");
            }
            // SAFETY: Both buttons belong to the sender's window.
            unsafe {
                EnableWindow(self.file, 0);
                EnableWindow(self.send_button, 0);
            }
            self.send(format!("file \"{}\"", path.to_string_lossy()));
        } else {
            self.sending_queue = false;
        }
    }
}
unsafe fn choose_menu(button: HWND, entries: &[(isize, &str)]) -> isize {
    // SAFETY: The caller provides a live child button. The popup owns copies of its labels until destroyed.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return 0;
        }
        for (id, label) in entries {
            AppendMenuW(menu, MF_STRING, *id as usize, wide(label).as_ptr());
        }
        let mut rect = RECT::default();
        GetWindowRect(button, &mut rect);
        let chosen = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_LEFTALIGN | TPM_TOPALIGN,
            rect.left,
            rect.bottom,
            0,
            GetParent(button),
            null_mut(),
        );
        DestroyMenu(menu);
        chosen as isize
    }
}
unsafe fn choose_folder(hwnd: HWND) -> Option<PathBuf> {
    // SAFETY: Buffers outlive the shell dialog. Balance successful COM initialization and free the returned PIDL.
    unsafe {
        let com = windows_sys::Win32::System::Com::CoInitializeEx(
            null_mut(),
            windows_sys::Win32::System::Com::COINIT_APARTMENTTHREADED as u32,
        );
        let mut display = vec![0u16; 260];
        let title = wide("选择收件位置");
        let info = BROWSEINFOW {
            hwndOwner: hwnd,
            pszDisplayName: display.as_mut_ptr(),
            lpszTitle: title.as_ptr(),
            ulFlags: BIF_RETURNONLYFSDIRS | if com >= 0 { BIF_NEWDIALOGSTYLE } else { 0 },
            ..Default::default()
        };
        let pidl = SHBrowseForFolderW(&info);
        if pidl.is_null() {
            if com >= 0 {
                windows_sys::Win32::System::Com::CoUninitialize();
            }
            return None;
        }
        let mut path = vec![0u16; 32768];
        let ok = SHGetPathFromIDListW(pidl, path.as_mut_ptr());
        windows_sys::Win32::System::Com::CoTaskMemFree(pidl.cast());
        if com >= 0 {
            windows_sys::Win32::System::Com::CoUninitialize();
        }
        if ok == 0 {
            return None;
        }
        let count = path.iter().position(|v| *v == 0)?;
        Some(PathBuf::from(OsString::from_wide(&path[..count])))
    }
}
unsafe fn set(hwnd: HWND, value: &str) {
    // SAFETY: The caller supplies a live window and SetWindowTextW copies the terminated string synchronously.
    unsafe {
        SetWindowTextW(hwnd, wide(value).as_ptr());
    }
}
fn ui_fonts() -> (HFONT, HFONT) {
    static FONTS: OnceLock<(usize, usize)> = OnceLock::new();
    // SAFETY: CreateFontW copies its face name. The two immutable fonts live for the process lifetime.
    let (normal, title) = *FONTS.get_or_init(|| unsafe {
        let name = wide("Segoe UI");
        let normal = CreateFontW(
            -20,
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            DEFAULT_PITCH as u32,
            name.as_ptr(),
        );
        let title = CreateFontW(
            -44,
            0,
            0,
            0,
            FW_BOLD as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            DEFAULT_PITCH as u32,
            name.as_ptr(),
        );
        (normal as usize, title as usize)
    });
    (normal as HFONT, title as HFONT)
}
unsafe fn draw_button(draw: &DRAWITEMSTRUCT) {
    // SAFETY: WM_DRAWITEM supplies a live control and drawing context for this call. Restore GDI selections before returning.
    unsafe {
        let primary = matches!(
            draw.CtlID as isize,
            START | SELECT | FILE | SEND | ACCEPT | CONFIRM
        );
        let selected = draw.itemState & ODS_SELECTED != 0;
        let background = if primary {
            if selected { 0x00555555 } else { 0x001b1b1b }
        } else if selected {
            0x00eeeeee
        } else {
            0x00ffffff
        };
        let foreground = if primary { 0x00ffffff } else { 0x00222222 };
        let brush = CreateSolidBrush(background);
        FillRect(draw.hDC, &draw.rcItem, brush);
        DeleteObject(brush);
        if !primary && !matches!(draw.CtlID as isize, MANAGE | HISTORY | INBOX | FOLDER) {
            let pen = CreateSolidBrush(0x00cccccc);
            FrameRect(draw.hDC, &draw.rcItem, pen);
            DeleteObject(pen);
        }
        SetBkMode(draw.hDC, TRANSPARENT as i32);
        SetTextColor(draw.hDC, foreground);
        let old = SelectObject(draw.hDC, ui_fonts().0 as HGDIOBJ);
        let mut text = vec![0u16; 256];
        let count = GetWindowTextW(draw.hwndItem, text.as_mut_ptr(), text.len() as i32);
        let mut rect = draw.rcItem;
        DrawTextW(
            draw.hDC,
            text.as_mut_ptr(),
            count,
            &mut rect,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        if draw.itemState & ODS_FOCUS != 0 {
            let mut focus = draw.rcItem;
            InflateRect(&mut focus, -4, -4);
            DrawFocusRect(draw.hDC, &focus);
        }
        SelectObject(draw.hDC, old);
    }
}
unsafe fn paint_hero(hwnd: HWND, idle: bool) {
    // SAFETY: WM_PAINT supplies this window. BeginPaint and EndPaint bracket all drawing.
    unsafe {
        let mut paint = PAINTSTRUCT::default();
        let dc = BeginPaint(hwnd, &mut paint);
        if idle {
            let pen = CreatePen(PS_SOLID, 2, 0x00222222);
            let old = SelectObject(dc, pen as HGDIOBJ);
            let stroke = |points: &[(i32, i32)]| {
                if let Some((x, y)) = points.first() {
                    MoveToEx(dc, *x, *y, null_mut());
                    for (x, y) in &points[1..] {
                        LineTo(dc, *x, *y);
                    }
                }
            };
            stroke(&[
                (293, 216),
                (463, 162),
                (403, 284),
                (361, 248),
                (337, 265),
                (341, 229),
                (293, 216),
            ]);
            stroke(&[(341, 229), (463, 162), (350, 244), (337, 265)]);
            stroke(&[(350, 244), (361, 248)]);
            stroke(&[
                (327, 267),
                (314, 278),
                (301, 282),
                (293, 277),
                (294, 269),
                (303, 265),
                (313, 270),
                (315, 279),
                (305, 289),
                (290, 296),
            ]);
            SelectObject(dc, old);
            DeleteObject(pen);
        }
        EndPaint(hwnd, &paint);
    }
}
unsafe fn control(
    parent: HWND,
    class: &str,
    name: &str,
    style: u32,
    id: isize,
    (x, y, w, h): (i32, i32, i32, i32),
) -> HWND {
    // SAFETY: Class and title strings outlive CreateWindowExW, which creates a child of the supplied parent.
    unsafe {
        let hwnd = CreateWindowExW(
            0,
            wide(class).as_ptr(),
            wide(name).as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            h,
            parent,
            id as HMENU,
            GetModuleHandleW(null_mut()),
            null_mut(),
        );
        SendMessageW(hwnd, WM_SETFONT, ui_fonts().0 as usize, 1);
        hwnd
    }
}
unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // SAFETY: Win32 invokes this procedure on the window thread. WM_CREATE stores the boxed UI in GWLP_USERDATA and destruction releases it.
    unsafe {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Ui;
        match msg {
            WM_CREATE => {
                let label = |name, x, y, w, h| control(hwnd, "STATIC", name, 0, 0, (x, y, w, h));
                let button = |name, id| {
                    control(
                        hwnd,
                        "BUTTON",
                        name,
                        WS_TABSTOP | BS_OWNERDRAW as u32,
                        id,
                        (0, 0, 1, 1),
                    )
                };
                let title = label("Mercury", 32, 20, 350, 58);
                SendMessageW(title, WM_SETFONT, ui_fonts().1 as usize, 1);
                let status = label("待命", 35, 82, 700, 34);
                let peer_label = label("", 32, 126, 706, 40);
                let detail = control(hwnd, "STATIC", "", SS_CENTER, 0, (180, 197, 430, 120));
                let devices = control(
                    hwnd,
                    "LISTBOX",
                    "",
                    WS_BORDER | WS_VSCROLL | WS_TABSTOP | LBS_NOTIFY as u32,
                    DEVICES,
                    (32, 122, 280, 275),
                );
                let start = button("配对设备", START);
                let select = button("连接", SELECT);
                let manage = button("设备", MANAGE);
                let rename = button("改名", RENAME);
                let automatic = button("自动接收", AUTO);
                let forget = button("忘记设备", FORGET);
                let disconnect = button("切换设备", DISCONNECT);
                let file = button("选择文件", FILE);
                let send_button = button("发送", SEND);
                let progress = control(hwnd, "msctls_progress32", "", 0, 0, (170, 352, 430, 14));
                let accept = button("接收", ACCEPT);
                let reject = button("拒绝", REJECT);
                let cancel = button("取消", CANCEL);
                let input = control(
                    hwnd,
                    "EDIT",
                    "",
                    WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL as u32,
                    INPUT,
                    (220, 275, 330, 36),
                );
                let confirm = button("确认", CONFIRM);
                let inbox_button = button("收件文件", INBOX);
                let history_button = button("历史", HISTORY);
                let folder = button("收件位置", FOLDER);
                let state = Box::new(Ui {
                    window: hwnd,
                    status,
                    peer_label,
                    cancel,
                    history_button,
                    inbox_button,
                    folder,
                    managing: false,
                    has_paired: crate::app::paired_devices()
                        .is_ok_and(|devices| !devices.is_empty()),
                    closing: false,
                    prompt: false,
                    consent: false,
                    pair_code: false,
                    selected: false,
                    hero: std::cell::Cell::new(false),
                    peer_name: String::new(),
                    devices,
                    detail,
                    progress,
                    input,
                    start,
                    bluetooth_only: button("仅用蓝牙查找", BLUETOOTH_ONLY),
                    pairing_button: button("蓝牙 · 系统配对", BLUETOOTH_PAIRING),
                    pairing_mode: crate::args::Pairing::System,
                    select,
                    file,
                    send_button,
                    manage,
                    rename,
                    automatic,
                    forget,
                    disconnect,
                    links: button("当前链路", LINKS),
                    alternatives: Vec::new(),
                    requests: Vec::new(),
                    paired: Vec::new(),
                    editing: None,
                    files: VecDeque::new(),
                    sending_queue: false,
                    accept,
                    reject,
                    confirm,
                    tx: None,
                    rx: None,
                    rows: Vec::new(),
                    pending: None,
                    connected: false,
                    busy: false,
                    kindle: false,
                    inbox: None,
                    worker: None,
                });
                state.render();
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
                DragAcceptFiles(hwnd, 1);
                SetTimer(hwnd, 1, 100, None);
                0
            }
            WM_COMMAND if !ptr.is_null() => {
                let ui = &mut *ptr;
                match (w & 0xffff) as isize {
                    START => ui.start(false),
                    BLUETOOTH_ONLY => ui.start(true),
                    BLUETOOTH_PAIRING if ui.worker.is_none() => {
                        let modes = [
                            ("系统配对（默认）".into(), "system".into()),
                            ("应用独立配对（双方需选择）".into(), "application".into()),
                        ];
                        if let Some(mode) = popup(hwnd, ui.pairing_button, &modes) {
                            let (selected, label, hint) = if mode == "application" {
                                (
                                    crate::args::Pairing::Application,
                                    "蓝牙 · 应用独立配对",
                                    "请在两端选择应用配对。若系统要求配对，请取消。",
                                )
                            } else {
                                (
                                    crate::args::Pairing::System,
                                    "蓝牙 · 系统配对",
                                    "首次连接时，请核对两端的系统配对码。",
                                )
                            };
                            ui.pairing_mode = selected;
                            set(ui.pairing_button, label);
                            set(ui.status, hint);
                        }
                    }
                    MANAGE => {
                        if ui.managing {
                            ui.managing = false;
                            ui.editing = None;
                            ui.selected = false;
                            set(ui.status, "待命");
                        } else {
                            ui.show_paired()
                        }
                    }
                    DEVICES => {
                        ui.refresh_device_selection();
                        if ((w >> 16) & 0xffff) as u32 == LBN_DBLCLK
                            && !ui.managing
                            && let Some(row) = ui
                                .rows
                                .get(SendMessageW(ui.devices, LB_GETCURSEL, 0, 0) as usize)
                                .filter(|row| row.2)
                        {
                            ui.send(format!("select {}", row.0));
                        }
                    }
                    RENAME | AUTO | FORGET => ui.edit_selected(hwnd, (w & 0xffff) as isize),
                    DISCONNECT => {
                        if ui.connected && !ui.busy {
                            ui.send("quit".into());
                        } else {
                            set(ui.status, "请先结束当前任务");
                        }
                    }
                    SELECT => {
                        let i = SendMessageW(ui.devices, LB_GETCURSEL, 0, 0) as usize;
                        if let Some(row) = ui.rows.get(i).filter(|row| row.2) {
                            ui.send(format!("select {}", row.0));
                        }
                    }
                    LINKS if ui.connected => {
                        if let Some(command) = popup(hwnd, ui.links, &ui.alternatives.clone()) {
                            ui.send(command);
                        }
                    }
                    ACCEPT if !ui.connected && ui.requests.len() > 1 => {
                        let choices: Vec<_> = ui
                            .requests
                            .iter()
                            .map(|(id, name)| (name.clone(), format!("accept {id}")))
                            .collect();
                        if let Some(command) = popup(hwnd, ui.accept, &choices) {
                            ui.send(command);
                        }
                    }
                    ACCEPT | REJECT => {
                        if let Some(id) = ui.pending.take() {
                            ui.send(format!(
                                "{} {id}",
                                if (w & 0xffff) as isize == ACCEPT {
                                    "accept"
                                } else {
                                    "reject"
                                }
                            ));
                            EnableWindow(ui.accept, 0);
                            EnableWindow(ui.reject, 0);
                        }
                    }
                    SEND => ui.send_next(),
                    FILE => {
                        let mut path = vec![0u16; 32768];
                        let mut options = OPENFILENAMEW {
                            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
                            hwndOwner: hwnd,
                            lpstrFile: path.as_mut_ptr(),
                            nMaxFile: path.len() as u32,
                            Flags: OFN_FILEMUSTEXIST
                                | OFN_PATHMUSTEXIST
                                | OFN_NOCHANGEDIR
                                | OFN_ALLOWMULTISELECT
                                | OFN_EXPLORER,
                            ..Default::default()
                        };
                        if GetOpenFileNameW(&mut options) != 0 {
                            let parts: Vec<_> = path
                                .split(|value| *value == 0)
                                .take_while(|part| !part.is_empty())
                                .map(OsString::from_wide)
                                .collect();
                            let paths = if parts.len() == 1 {
                                vec![PathBuf::from(&parts[0])]
                            } else {
                                parts
                                    .get(1..)
                                    .unwrap_or_default()
                                    .iter()
                                    .map(|part| PathBuf::from(&parts[0]).join(part))
                                    .collect()
                            };
                            ui.select_files(paths);
                        }
                    }
                    CANCEL => {
                        if ui.consent {
                            ui.send("n".into());
                            ui.consent = false;
                            ui.prompt = false;
                            ui.render();
                            return 0;
                        }
                        if ui.editing.take().is_some() {
                            set(ui.input, "");
                            ui.render();
                            return 0;
                        }
                        ui.files.clear();
                        ui.sending_queue = false;
                        EnableWindow(ui.send_button, 0);
                        if ui.connected && ui.busy {
                            ui.send("cancel".into())
                        } else if !ui.connected {
                            crate::console::cancel()
                        } else {
                            set(ui.detail, "");
                        }
                    }
                    CONFIRM => {
                        if ui.consent {
                            ui.send("y".into());
                            ui.consent = false;
                            ui.prompt = false;
                            ui.render();
                            return 0;
                        }
                        let length = GetWindowTextLengthW(ui.input);
                        let mut text = vec![0u16; length as usize + 1];
                        GetWindowTextW(ui.input, text.as_mut_ptr(), length + 1);
                        let value = String::from_utf16_lossy(&text[..length as usize]);
                        if let Some(id) = ui.editing.take() {
                            if value.chars().count() > 80 {
                                ui.editing = Some(id);
                                set(ui.status, "名称过长");
                            } else {
                                match crate::app::edit_device(&id, Some(&value), None, false) {
                                    Ok(()) => ui.show_paired(),
                                    Err(e) => set(
                                        ui.status,
                                        local_status(&e.message).unwrap_or("操作未完成"),
                                    ),
                                }
                            }
                        } else {
                            ui.send(value);
                        }
                        set(ui.input, "");
                    }
                    INBOX => {
                        let action = if ui.worker.is_none() {
                            choose_menu(
                                ui.inbox_button,
                                &[(OPEN_INBOX, "打开收件文件夹"), (FOLDER, "更改收件位置")],
                            )
                        } else {
                            OPEN_INBOX
                        };
                        if action == FOLDER {
                            PostMessageW(hwnd, WM_COMMAND, FOLDER as usize, 0);
                            ui.render();
                            return 0;
                        }
                        if action != OPEN_INBOX {
                            return 0;
                        }
                        if ui.inbox.is_none() {
                            ui.inbox = crate::app::inbox_path().ok();
                        }
                        if let Some(path) = &ui.inbox {
                            ShellExecuteW(
                                hwnd,
                                wide("open").as_ptr(),
                                wide(&path.to_string_lossy()).as_ptr(),
                                null_mut(),
                                null_mut(),
                                SW_SHOW,
                            );
                        }
                    }
                    HISTORY => show_history(hwnd),
                    FOLDER if ui.worker.is_none() => {
                        if let Some(path) = choose_folder(hwnd) {
                            match crate::app::configure_inbox(&path) {
                                Ok(()) => {
                                    ui.inbox = Some(path);
                                    set(ui.status, "收件位置已更新");
                                }
                                Err(_) => set(ui.status, "收件位置不可用"),
                            }
                        }
                    }
                    CLEAR
                        if MessageBoxW(
                            hwnd,
                            wide("清空传输历史？").as_ptr(),
                            wide("Mercury").as_ptr(),
                            MB_YESNO | MB_ICONQUESTION,
                        ) == IDYES =>
                    {
                        let _guard = HISTORY_LOCK.lock().unwrap();
                        let _ = std::fs::remove_file(history_path());
                    }
                    _ => {}
                };
                ui.render();
                0
            }
            WM_PAINT => {
                paint_hero(
                    hwnd,
                    ptr.is_null() || ((*ptr).worker.is_none() && !(*ptr).managing),
                );
                0
            }
            WM_DRAWITEM => {
                draw_button(&*(l as *const DRAWITEMSTRUCT));
                1
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
                let dc = w as HDC;
                SetTextColor(dc, 0x00222222);
                SetBkColor(dc, 0x00ffffff);
                GetStockObject(WHITE_BRUSH) as isize
            }
            WM_DROPFILES if !ptr.is_null() => {
                let h = w as HDROP;
                let mut paths = Vec::new();
                for i in 0..DragQueryFileW(h, 0xffffffff, null_mut(), 0) {
                    let n = DragQueryFileW(h, i, null_mut(), 0);
                    let mut value = vec![0u16; n as usize + 1];
                    DragQueryFileW(h, i, value.as_mut_ptr(), n + 1);
                    paths.push(OsString::from_wide(&value[..n as usize]).into());
                }
                (*ptr).select_files(paths);
                (*ptr).render();
                DragFinish(h);
                0
            }
            WM_TIMER if !ptr.is_null() => {
                (*ptr).receive();
                if (*ptr).closing && (*ptr).worker.is_none() {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_CLOSE if !ptr.is_null() => {
                crate::console::cancel();
                if (*ptr).worker.is_some() {
                    (*ptr).closing = true;
                    ShowWindow(hwnd, SW_HIDE);
                } else {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                if !ptr.is_null() {
                    drop(Box::from_raw(ptr));
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                }
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}
static HISTORY_LOCK: Mutex<()> = Mutex::new(());
fn history_path() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default())
        .join("PeerConnectionDemo")
        .join("mercury-history.jsonl")
}
pub fn history(
    root: &std::path::Path,
    name: &str,
    size: u64,
    remote: &str,
    direction: &str,
    result: &str,
) {
    use std::io::Write;
    let _guard = HISTORY_LOCK.lock().unwrap();
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join("mercury-history.jsonl"))
    {
        let _ = writeln!(
            file,
            "{}",
            serde_json::json!({"name":name,"size":size,"remote":remote,"direction":direction,"time":timestamp,"result":result})
        );
    }
}
unsafe extern "system" fn history_wndproc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    // SAFETY: The history window receives a live String pointer from show_history only during synchronous WM_CREATE. Its edit control copies the text.
    unsafe {
        match msg {
            WM_CREATE => {
                let source = (*(l as *const CREATESTRUCTW)).lpCreateParams as *const String;
                let edit = control(
                    hwnd,
                    "EDIT",
                    &*source,
                    WS_BORDER
                        | WS_VSCROLL
                        | ES_MULTILINE as u32
                        | ES_READONLY as u32
                        | ES_AUTOVSCROLL as u32,
                    1,
                    (10, 10, 600, 410),
                );
                SendMessageW(edit, EM_SETSEL, 0, 0);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, edit as isize);
                let clear = control(
                    hwnd,
                    "BUTTON",
                    "清空",
                    WS_TABSTOP | BS_OWNERDRAW as u32,
                    CLEAR,
                    (480, 418, 120, 34),
                );
                if &*source == "暂无记录" {
                    ShowWindow(clear, SW_HIDE);
                }
                0
            }
            WM_DRAWITEM => {
                draw_button(&*(l as *const DRAWITEMSTRUCT));
                1
            }
            WM_COMMAND if (w & 0xffff) as isize == CLEAR => {
                if MessageBoxW(
                    hwnd,
                    wide("清空传输历史？").as_ptr(),
                    wide("Mercury").as_ptr(),
                    MB_YESNO | MB_ICONQUESTION,
                ) == IDYES
                {
                    let _guard = HISTORY_LOCK.lock().unwrap();
                    let _ = std::fs::remove_file(history_path());
                    let edit = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
                    set(edit, "暂无记录");
                    ShowWindow(GetDlgItem(hwnd, CLEAR as i32), SW_HIDE);
                }
                0
            }
            WM_SIZE => {
                let edit = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as HWND;
                if !edit.is_null() {
                    MoveWindow(
                        edit,
                        18,
                        18,
                        (l as i32 & 0xffff) - 36,
                        ((l as i32 >> 16) & 0xffff) - 78,
                        1,
                    );
                }
                MoveWindow(
                    GetDlgItem(hwnd, CLEAR as i32),
                    (l as i32 & 0xffff) - 138,
                    ((l as i32 >> 16) & 0xffff) - 50,
                    120,
                    34,
                    1,
                );
                0
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                0
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }
}
fn result_text(result: &str) -> &str {
    match result {
        "Saved" => "已保存",
        "rejected" => "拒绝",
        "cancelled" => "取消",
        "outcome_unknown" => "待核实",
        _ => "未完成",
    }
}
fn format_time(timestamp: u64) -> String {
    let ticks = timestamp
        .saturating_add(11_644_473_600)
        .saturating_mul(10_000_000);
    let file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: All FILETIME and SYSTEMTIME pointers refer to local values of the required layout.
    unsafe {
        if FileTimeToSystemTime(&file, &mut utc) == 0 {
            return timestamp.to_string();
        }
        if SystemTimeToTzSpecificLocalTime(null_mut(), &utc, &mut local) == 0 {
            local = utc;
        }
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute
    )
}
unsafe fn show_history(hwnd: HWND) {
    let data = {
        let _guard = HISTORY_LOCK.lock().unwrap();
        std::fs::read_to_string(history_path()).unwrap_or_default()
    };
    let lines: Vec<_> = data
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .map(|v| {
            format!(
                "{}   {}   {}\r\n{} 字节 · {} · {}",
                v["name"].as_str().unwrap_or(""),
                if v["direction"] == "Sent" {
                    "发出"
                } else {
                    "收到"
                },
                result_text(v["result"].as_str().unwrap_or("")),
                v["size"],
                v["remote"].as_str().unwrap_or(""),
                format_time(v["time"].as_u64().unwrap_or_default())
            )
        })
        .collect();
    let content = if lines.is_empty() {
        "暂无记录".to_owned()
    } else {
        lines.join("\r\n\r\n")
    };
    // SAFETY: The class and content strings outlive creation. WM_CREATE copies the content immediately.
    unsafe {
        let class = wide("MercuryHistory");
        let instance = GetModuleHandleW(null_mut());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(history_wndproc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hIcon: mercury_icon(),
            hbrBackground: (COLOR_WINDOW + 1) as HBRUSH,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let view = CreateWindowExW(
            0,
            class.as_ptr(),
            wide("历史").as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            640,
            480,
            hwnd,
            null_mut(),
            instance,
            (&content as *const String).cast(),
        );
        if !view.is_null() {
            ShowWindow(view, SW_SHOW);
        }
    }
}
fn mercury_icon() -> HICON {
    let icon = include_bytes!("mercury.ico");
    let size = u32::from_le_bytes(icon[14..18].try_into().unwrap());
    let offset = u32::from_le_bytes(icon[18..22].try_into().unwrap()) as usize;
    let Some(data) = icon
        .get(offset..)
        .and_then(|remaining| remaining.get(..size as usize))
    else {
        return null_mut();
    };
    // SAFETY: The bounds-checked resource is embedded for the process lifetime.
    unsafe { CreateIconFromResourceEx(data.as_ptr(), size, 1, 0x00030000, 32, 32, 0) }
}
pub fn run() -> ExitCode {
    // SAFETY: The main thread owns the registered class, window and message loop. Creation arguments remain live until the calls return.
    unsafe {
        let instance = GetModuleHandleW(null_mut());
        InitCommonControls();
        let class = wide("MercuryWindow");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hIcon: mercury_icon(),
            hbrBackground: (COLOR_WINDOW + 1) as HBRUSH,
            ..Default::default()
        };
        if RegisterClassW(&wc) == 0 {
            return ExitCode::FAILURE;
        }
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            wide("Mercury").as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            780,
            574,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if hwnd.is_null() {
            return ExitCode::FAILURE;
        }
        ShowWindow(hwnd, SW_SHOW);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if msg.message == WM_KEYDOWN {
                let ui = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Ui;
                if !ui.is_null() {
                    let state = &*ui;
                    let focus = GetFocus();
                    let visible =
                        |handle| GetWindowLongPtrW(handle, GWL_STYLE) as u32 & WS_VISIBLE != 0;
                    let command = match msg.wParam as u16 {
                        VK_RETURN if focus == state.input && visible(state.confirm) => {
                            Some(CONFIRM)
                        }
                        VK_RETURN if focus == state.devices && visible(state.select) => {
                            Some(SELECT)
                        }
                        VK_ESCAPE if visible(state.cancel) => Some(CANCEL),
                        0x4f if GetKeyState(VK_CONTROL as i32) < 0 && visible(state.file) => {
                            Some(FILE)
                        }
                        0x48 if GetKeyState(VK_CONTROL as i32) < 0
                            && visible(state.history_button) =>
                        {
                            Some(HISTORY)
                        }
                        _ => None,
                    };
                    if let Some(command) = command {
                        PostMessageW(hwnd, WM_COMMAND, command as usize, 0);
                        continue;
                    }
                }
            }
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    ExitCode::SUCCESS
}
