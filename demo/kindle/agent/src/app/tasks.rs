use super::{App, HOME, TRANSFER_BUDGET, aliases, export, store};
use demo_core::Command;
use serde_json::json;
use std::{
    fs::File,
    io,
    path::Path,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::task::JoinHandle;

pub(super) struct Tasks {
    pub worker: Option<JoinHandle<Result<export::Product, &'static str>>>,
    worker_name: Option<String>,
    stop: Arc<AtomicBool>,
    source: Option<export::Source>,
    pub warning: Option<export::Product>,
    sending: Option<export::Product>,
    pub active: Option<store::Transfer>,
    pub lease_started: Instant,
    pub share_check: Instant,
    pub progress: u64,
    pub recent_dirty: bool,
    // A rejected incoming offer still owns the core's single transfer slot
    // until its terminal update. Keep it separate from the conversion lease.
    pub busy_offer: Option<store::Transfer>,
    pub confirmed: bool,
}
impl Default for Tasks {
    fn default() -> Self {
        Self {
            worker: None,
            worker_name: None,
            stop: Arc::default(),
            source: None,
            warning: None,
            sending: None,
            active: None,
            lease_started: Instant::now(),
            share_check: Instant::now(),
            progress: 0,
            recent_dirty: false,
            busy_offer: None,
            confirmed: false,
        }
    }
}
impl Tasks {
    pub fn detach(&mut self) {
        // Only the worker and the warning dialog keep confirmed documents alive.
        self.source = None;
    }
    pub fn cancel_worker(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
pub(super) fn show_window() {
    // KPM coalesces this with an already running UI. Never grant consent here.
    tokio::task::spawn_blocking(|| {
        let _ = std::process::Command::new("/var/local/kmc/bin/kpm")
            .args(["launch", "peer-transfer-demo"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    });
}
impl App {
    pub(super) fn identity(&self) -> io::Result<(String, String)> {
        let peer = self
            .live
            .as_ref()
            .ok_or(io::ErrorKind::NotConnected)?
            .live
            .info()
            .peer_id;
        Ok((aliases::format(peer), self.aliases.name(peer)))
    }
    pub(super) fn record(&mut self, result: &str) {
        if let Some(mut t) = self.tasks.active.take() {
            if let Some(pdf) = self.tasks.sending.take() {
                t.name = pdf.source.name;
            }
            self.tasks.recent_dirty = true;
            if store::append(t, result).is_err() {
                eprintln!("Mercury history write failed")
            }
        }
        self.tasks.progress = 0;
    }
    pub(super) fn send_file(&mut self, name: String, file: File) -> io::Result<()> {
        if self.tasks.active.is_some()
            || self.tasks.worker.is_some()
            || self.tasks.warning.is_some()
            || self.tasks.busy_offer.is_some()
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let (_, peer) = self.identity()?;
        let pending = store::Transfer {
            size: file.metadata()?.len(),
            name: name.clone(),
            peer,
            received: false,
        };
        self.file_command(Command::Handle(name, file))?;
        self.tasks.active = Some(pending);
        Ok(())
    }
    pub(super) async fn history(&self, page: usize) -> io::Result<()> {
        let rows = store::page(page)?;
        self.event("history", json!({"page":page,"more":rows.len()>8}))
            .await?;
        for row in rows.into_iter().take(8) {
            self.event("history_row", row).await?;
        }
        Ok(())
    }
    // A short, read-only summary. Never navigate the UI or change history
    // pagination when a new result arrives. Do no SQLite work while detached.
    pub(super) async fn recent(&mut self) -> io::Result<()> {
        self.tasks.recent_dirty = false;
        let (total, free) = rustix::fs::statvfs(super::DOCUMENTS)
            .map(|s| {
                (
                    s.f_blocks.saturating_mul(s.f_frsize),
                    s.f_bavail.saturating_mul(s.f_frsize),
                )
            })
            .unwrap_or_default();
        let rows = store::page(0);
        self.event(
            "recent",
            json!({"total":total, "free":free, "available":rows.is_ok()}),
        )
        .await?;
        for row in rows.unwrap_or_default().into_iter().take(3) {
            self.event("recent_row", row).await?;
        }
        Ok(())
    }
    pub(super) async fn snapshot(&mut self) -> io::Result<()> {
        self.event("hello", json!({})).await?;
        self.tasks.recent_dirty = true;
        if let Some(link) = &self.live {
            let (peer, name) = self.identity()?;
            self.event(
                "session",
                json!({"peer":peer,"name":name,"network":link.network.name()}),
            )
            .await?;
        } else if self.connecting.is_none() {
            self.event("idle", json!({})).await?;
        }
        if let Some(t) = &self.tasks.active {
            if let Some(id) = &self.pending_offer {
                self.event(
                    "file_offer",
                    json!({"transfer":id,"name":t.name,"size":t.size}),
                )
                .await?;
            } else {
                self.event(
                    "file_progress",
                    json!({"name":t.name,"size":t.size,"bytes":self.tasks.progress}),
                )
                .await?;
            }
        } else if self.tasks.worker.is_some() || self.tasks.confirmed {
            let name = self
                .tasks
                .worker_name
                .as_deref()
                .or_else(|| self.tasks.warning.as_ref().map(|w| w.source.name.as_str()));
            self.event("exporting", json!({"name":name})).await?;
        } else if let Some(p) = &self.tasks.warning {
            self.warning(p).await?;
        } else {
            self.handoff().await?;
        }
        Ok(())
    }
    pub(super) async fn handoff(&mut self) -> io::Result<()> {
        if self.tasks.worker.is_some()
            || self.tasks.active.is_some()
            || self.tasks.warning.is_some()
            || self.tasks.busy_offer.is_some()
        {
            return Ok(());
        }
        if Path::new(HOME).join("share.json").exists() {
            self.tasks.source = None;
            match tokio::task::spawn_blocking(export::take)
                .await
                .unwrap_or(Err("读取失败"))
            {
                Ok(source) => self.tasks.source = source,
                Err(reason) => {
                    return self
                        .event("export_error", json!({"message":reason,"reset":true}))
                        .await;
                }
            }
        }
        if let Some(doc) = &self.tasks.source {
            self.event(
                "export",
                json!({"name":doc.name,"pages":doc.pages,"mode":doc.mode}),
            )
            .await?;
        }
        Ok(())
    }
    pub(super) async fn convert(&mut self, mode: Option<String>) -> io::Result<()> {
        if self.tasks.active.is_some()
            || self.tasks.worker.is_some()
            || self.tasks.warning.is_some()
            || self.tasks.busy_offer.is_some()
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let (peer, _) = self.identity()?;
        let src = self
            .tasks
            .source
            .as_ref()
            .ok_or(io::ErrorKind::NotFound)?
            .clone();
        self.transfer = Some(self.power.acquire_transfer(TRANSFER_BUDGET)?);
        self.tasks.lease_started = Instant::now();
        let stop = Arc::new(AtomicBool::new(false));
        self.tasks.stop = stop.clone();
        self.tasks.worker_name = Some(src.name.clone());
        self.tasks.worker = Some(tokio::task::spawn_blocking(move || {
            src.convert(peer, stop, mode)
        }));
        self.event("exporting", json!({"name":self.tasks.worker_name}))
            .await
    }
    async fn warning(&self, p: &export::Product) -> io::Result<()> {
        self.event(
            "export_warning",
            json!({"name":p.source.name,"pages":p.damaged,"unlocated":p.unlocated}),
        )
        .await
    }
    pub(super) async fn finish_export(
        &mut self,
        result: Result<export::Product, &'static str>,
    ) -> io::Result<()> {
        self.tasks.worker = None;
        self.tasks.worker_name = None;
        self.transfer = None;
        let result = if self.tasks.stop.load(Ordering::Relaxed) {
            Err("已取消导出")
        } else {
            result
        };
        match result {
            Ok(p) => {
                let warn = !p.damaged.is_empty() || p.unlocated != 0;
                if warn {
                    self.warning(&p).await?;
                }
                self.tasks.warning = Some(p);
                if !warn {
                    self.confirm(true).await?;
                }
            }
            Err(message) => {
                self.event("export_error", json!({"message":message}))
                    .await?
            }
        }
        Ok(())
    }
    pub(super) async fn confirm(&mut self, allow: bool) -> io::Result<()> {
        if self.tasks.confirmed && !allow {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if allow && self.tasks.warning.is_some() && self.tasks.busy_offer.is_some() {
            self.tasks.confirmed = true;
            return Ok(());
        }
        self.tasks.confirmed = false;
        let product = self.tasks.warning.take().ok_or(io::ErrorKind::NotFound)?;
        if !allow {
            self.tasks.source = None;
            return self
                .event("export_error", json!({"message":"已取消发送","reset":true}))
                .await;
        }
        let send = (|| {
            let (peer, _) = self.identity()?;
            let file = product.open(&peer)?;
            self.send_file(product.source.name.clone(), file)
        })();
        if send.is_err() {
            self.tasks.source = None;
            return self
                .event(
                    "export_error",
                    json!({"message":"文档或设备已变化，请重新分享","reset":true}),
                )
                .await;
        }
        self.tasks.source = None;
        self.tasks.sending = Some(product);
        let name = self.tasks.active.as_ref().map(|t| t.name.as_str());
        self.event("export_queued", json!({"name":name})).await
    }
}
