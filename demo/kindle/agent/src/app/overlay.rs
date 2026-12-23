//! One share-panel watcher per service. UI clients may detach while it runs.
//! No boot job, independent PID registry or polling timer is needed.
use super::{App, store};
use serde_json::json;
use std::{future::pending, io, process::Stdio, time::Duration};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    time::{Instant, timeout_at},
};

#[cfg(not(test))]
const PROGRAM: &str = "/pdata/.peer-transfer-demo/ks-share";
#[cfg(test)]
const PROGRAM: &str = "./mock-overlay";

#[derive(Default)]
pub(super) struct Overlay {
    child: Option<Child>,
    deadline: Option<Instant>,
}

impl Overlay {
    fn start(&mut self, program: &str) -> io::Result<()> {
        if self.child.is_some() {
            return Ok(());
        }
        let parent = std::process::id() as libc::pid_t;
        let mut cmd = Command::new(program);
        cmd.arg("--managed")
            .env("DISPLAY", ":0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // This is called from the persistent main thread. If it dies even
        // during startup, the watcher must not survive as a second launcher.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        self.child = Some(cmd.spawn()?);
        self.deadline = Some(Instant::now() + Duration::from_secs(4));
        Ok(())
    }

    // Both read_u8 and Child::wait are cancellation-safe in the agent's select.
    // The helper sends exactly one byte after subscribing to the X11 events.
    pub(super) async fn next(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return pending().await;
        };
        if let Some(until) = self.deadline {
            let Some(out) = child.stdout.as_mut() else {
                return false;
            };
            matches!(timeout_at(until, out.read_u8()).await, Ok(Ok(b'1')))
        } else {
            let _ = child.wait().await;
            false
        }
    }

    fn mark_ready(&mut self) {
        self.deadline = None;
        if let Some(child) = &mut self.child {
            child.stdout.take();
        }
    }

    pub(super) async fn stop(&mut self) {
        self.deadline = None;
        if let Some(mut child) = self.child.take() {
            // We own this unreaped child. Never signal a PID read from a file.
            if let Some(pid) = child.id() {
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                }
                if tokio::time::timeout(Duration::from_secs(1), child.wait())
                    .await
                    .is_err()
                {
                    let _ = child.kill().await;
                }
            }
        }
    }
}

impl App {
    async fn overlay_state(&self, failure: Option<&str>) -> io::Result<()> {
        let active = self.overlay.child.is_some();
        let starting = self.overlay.deadline.is_some();
        self.event(
            "overlay",
            json!({"enabled":active && !starting, "starting":starting, "message":failure}),
        )
        .await
    }

    // None means a new UI attach. An unavailable share panel must never
    // prevent normal file transfer or change the saved preference.
    pub(super) async fn configure_overlay(&mut self, preference: Option<bool>) -> io::Result<()> {
        let enable = match preference {
            Some(value) => value,
            None => match store::overlay_enabled() {
                Ok(value) => value,
                Err(_) => return self.overlay_state(Some("无法读取悬浮按钮设置")).await,
            },
        };
        if enable && self.overlay.start(PROGRAM).is_err() {
            return self.overlay_state(Some("悬浮按钮启动失败")).await;
        }
        if preference.is_some() && store::set_overlay(enable).is_err() {
            if enable && self.overlay.deadline.is_some() {
                self.overlay.stop().await;
            }
            return self.overlay_state(Some("无法保存悬浮按钮设置")).await;
        }
        if !enable {
            self.overlay.stop().await;
        }
        self.overlay_state(None).await
    }

    pub(super) async fn overlay_transition(&mut self, ready: bool) -> io::Result<()> {
        if ready {
            self.overlay.mark_ready();
            self.overlay_state(None).await
        } else {
            self.overlay.stop().await;
            self.overlay_state(Some("悬浮按钮已停止")).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[tokio::test]
    async fn watcher_is_singleton_and_requires_readiness() {
        let tmp = tempfile::tempdir().unwrap();
        let mock = tmp.path().join("watch");
        fs::write(
            &mock,
            "#!/bin/sh\n[ \"$1\" = --managed ] || exit 1\nprintf 1\nexec sleep 60\n",
        )
        .unwrap();
        fs::set_permissions(&mock, fs::Permissions::from_mode(0o700)).unwrap();
        let mut overlay = Overlay::default();
        let exe = mock.to_str().unwrap();
        overlay.start(exe).unwrap();
        assert!(overlay.next().await);
        overlay.mark_ready();
        let id = overlay.child.as_ref().unwrap().id().unwrap();
        overlay.start(exe).unwrap();
        assert_eq!(overlay.child.as_ref().unwrap().id(), Some(id));
        overlay.stop().await;
        assert!(overlay.child.is_none() && overlay.deadline.is_none());
        assert!(!std::path::Path::new(&format!("/proc/{id}")).exists());
        fs::write(&mock, "#!/bin/sh\nexit 3\n").unwrap();
        overlay.start(exe).unwrap();
        assert!(!overlay.next().await);
        overlay.stop().await;
        fs::remove_file(&mock).unwrap();
        assert!(overlay.start(exe).is_err());
    }
}
