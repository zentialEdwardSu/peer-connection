use std::io;

use std::time::Duration;
#[cfg(any(target_os = "linux", test))]
use std::{
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle, Thread},
};

use serde::Serialize;

#[cfg(any(target_os = "linux", test))]
const POLL_INTERVAL: Duration = Duration::from_millis(250);
#[cfg(any(target_os = "linux", test))]
const RETRY_CLEANUP: Duration = Duration::from_secs(1);
#[cfg(any(target_os = "linux", test))]
const MAX_LEASE: Duration = Duration::from_mins(30);
#[cfg(any(target_os = "linux", test))]
const MAX_TRANSFERS: usize = 64;
#[cfg(any(target_os = "linux", test))]
const MAX_DEFER_SECONDS: u32 = 10;

/// Snapshot of the Kindle power worker's last observations.
#[derive(Debug, Default, Clone, Copy, Serialize)]
#[allow(clippy::struct_excessive_bools)] // Independent diagnostic observations.
pub struct KindlePowerSnapshot {
    /// Number of active leases at the most recent worker update.
    pub active_transfers: usize,
    /// The transfer worker holds the screen saver inhibit.
    pub screen_saver_inhibited: bool,
    /// A powerd event helper is running.
    pub listener_running: bool,
    /// A previous write may still be in effect and needs to be restored.
    pub cleanup_pending: bool,
    /// The most recent suspend deferral failed during an active transfer.
    pub suspend_deferral_failed: bool,
}

/// Manages the stock power service for active data transfers.
pub struct KindlePowerManager {
    #[cfg(any(target_os = "linux", test))]
    shared: Arc<Shared>,
    #[cfg(any(target_os = "linux", test))]
    worker: Option<JoinHandle<()>>,
}

/// Holds power protection until dropped or its finite deadline is reached.
#[must_use]
pub struct KindleTransferGuard {
    #[cfg(any(target_os = "linux", test))]
    released: Arc<AtomicBool>,
    #[cfg(any(target_os = "linux", test))]
    worker: Thread,
}

impl KindlePowerManager {
    /// Connects to the stock power service and starts the event worker.
    ///
    /// # Errors
    ///
    /// Returns an error when the power service or event helper is unavailable.
    pub fn start() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        return Self::with_backend(crate::lipc::LipcPower::start()?);
        #[cfg(not(target_os = "linux"))]
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Acquires a lease with a duration between zero and 30 minutes, exclusive of zero.
    ///
    /// On Linux, the lease clock advances while the device is suspended.
    ///
    /// # Errors
    ///
    /// Returns an error when the deadline is invalid or the power service fails.
    pub fn acquire_transfer(&self, duration: Duration) -> io::Result<KindleTransferGuard> {
        #[cfg(not(any(target_os = "linux", test)))]
        {
            let _ = duration;
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
        #[cfg(any(target_os = "linux", test))]
        {
            if duration.is_zero() || duration > MAX_LEASE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Kindle transfer lease must be positive and at most 30 minutes",
                ));
            }
            let worker = self
                .worker
                .as_ref()
                .filter(|worker| !worker.is_finished())
                .ok_or_else(|| io::Error::other("Kindle power worker stopped"))?
                .thread();
            let mut state = lock(&self.shared.state);
            let result = state.acquire(duration);
            self.shared.publish(&state);
            worker.unpark();
            result.map(|released| KindleTransferGuard {
                released,
                worker: worker.clone(),
            })
        }
    }

    /// Returns the worker's cached state without performing external I/O.
    #[must_use]
    pub fn snapshot(&self) -> KindlePowerSnapshot {
        #[cfg(any(target_os = "linux", test))]
        return *lock(&self.shared.snapshot);
        #[cfg(not(any(target_os = "linux", test)))]
        KindlePowerSnapshot::default()
    }

    #[cfg(any(target_os = "linux", test))]
    fn with_backend(backend: impl PowerBackend + 'static) -> io::Result<Self> {
        let state = State::new(backend);
        let shared = Arc::new(Shared {
            snapshot: Mutex::new(state.snapshot()),
            state: Mutex::new(state),
            stop: AtomicBool::new(false),
        });
        let worker = thread::Builder::new().name("kindle-powerd".into()).spawn({
            let shared = Arc::clone(&shared);
            move || shared.run()
        })?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for KindlePowerManager {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

#[cfg(any(target_os = "linux", test))]
impl Drop for KindleTransferGuard {
    fn drop(&mut self) {
        self.released.store(true, Ordering::Release);
        self.worker.unpark();
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) trait PowerBackend: Send {
    fn now(&self) -> Duration;
    fn read_screen_saver_inhibited(&self) -> io::Result<bool>;
    fn suspend_pending(&self) -> io::Result<bool>;
    fn inhibit_screen_saver(&self, inhibit: bool) -> io::Result<()>;
    fn defer_suspend(&self, seconds: u32) -> io::Result<()>;
    fn poll_suspend(&mut self) -> bool;
    fn listener_running(&self) -> bool;
    fn stop_listener(&mut self);
}

#[cfg(any(target_os = "linux", test))]
struct Shared {
    state: Mutex<State>,
    snapshot: Mutex<KindlePowerSnapshot>,
    stop: AtomicBool,
}

#[cfg(any(target_os = "linux", test))]
impl Shared {
    fn publish(&self, state: &State) {
        *lock(&self.snapshot) = state.snapshot();
    }

    fn run(&self) {
        while !self.stop.load(Ordering::Acquire) {
            {
                let mut state = lock(&self.state);
                state.tick();
                self.publish(&state);
            }
            thread::park_timeout(POLL_INTERVAL);
        }
        let mut state = lock(&self.state);
        state.transfers.clear();
        state.backend.stop_listener();
        // One bounded retry covers transient service failure during shutdown.
        if state.restore_screen_saver().is_err() {
            let _ = state.restore_screen_saver();
        }
        self.publish(&state);
    }
}

#[cfg(any(target_os = "linux", test))]
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(any(target_os = "linux", test))]
struct Transfer {
    deadline: Duration,
    released: Arc<AtomicBool>,
}

#[cfg(any(target_os = "linux", test))]
struct State {
    backend: Box<dyn PowerBackend>,
    transfers: Vec<Transfer>,
    restore_needed: bool,
    retry_cleanup_at: Duration,
    suspend_deferral_failed: bool,
}

#[cfg(any(target_os = "linux", test))]
impl State {
    fn new(backend: impl PowerBackend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
            transfers: Vec::new(),
            restore_needed: false,
            retry_cleanup_at: Duration::ZERO,
            suspend_deferral_failed: false,
        }
    }

    fn snapshot(&self) -> KindlePowerSnapshot {
        KindlePowerSnapshot {
            active_transfers: self.transfers.len(),
            screen_saver_inhibited: !self.transfers.is_empty() && self.restore_needed,
            cleanup_pending: self.transfers.is_empty() && self.restore_needed,
            listener_running: self.backend.listener_running(),
            suspend_deferral_failed: self.suspend_deferral_failed,
        }
    }

    fn expire(&mut self) {
        let now = self.backend.now();
        self.transfers.retain(|transfer| {
            transfer.deadline > now && !transfer.released.load(Ordering::Acquire)
        });
    }

    fn restore_screen_saver(&mut self) -> io::Result<()> {
        if self.restore_needed {
            self.retry_cleanup_at = self.backend.now() + RETRY_CLEANUP;
            self.backend.inhibit_screen_saver(false)?;
            self.restore_needed = false;
        }
        Ok(())
    }

    fn acquire(&mut self, duration: Duration) -> io::Result<Arc<AtomicBool>> {
        let deadline = self.backend.now() + duration;
        self.expire();
        if self.transfers.len() >= MAX_TRANSFERS {
            return Err(io::Error::other("Too many active Kindle transfer leases"));
        }
        if self.transfers.is_empty() {
            self.restore_screen_saver()?;
            self.suspend_deferral_failed = false;
            if let Err(err) = self.begin(deadline) {
                let _ = self.restore_screen_saver();
                return Err(err);
            }
        }
        if self.backend.now() >= deadline {
            if self.transfers.is_empty() {
                let _ = self.restore_screen_saver();
            }
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let released = Arc::new(AtomicBool::new(false));
        self.transfers.push(Transfer {
            deadline,
            released: Arc::clone(&released),
        });
        Ok(released)
    }

    fn begin(&mut self, deadline: Duration) -> io::Result<()> {
        let pending = self.backend.suspend_pending()?;
        let already_inhibited = self.backend.read_screen_saver_inhibited()?;
        if self.backend.now() >= deadline {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        if !already_inhibited {
            // A failed or timed-out write may already have reached powerd.
            self.restore_needed = true;
            self.backend.inhibit_screen_saver(true)?;
        }
        if pending {
            self.defer(deadline)?;
        }
        Ok(())
    }

    fn defer(&self, deadline: Duration) -> io::Result<()> {
        let remaining = deadline.saturating_sub(self.backend.now()).as_secs();
        let seconds = u32::try_from(remaining)
            .unwrap_or(u32::MAX)
            .min(MAX_DEFER_SECONDS);
        // Firmware resets the one-shot deferral; cap residual delay if a guard drops.
        if seconds > 0 {
            self.backend.defer_suspend(seconds)?;
        }
        Ok(())
    }

    fn tick(&mut self) {
        let ready = self.backend.poll_suspend();
        self.expire();
        if let Some(deadline) = self
            .transfers
            .iter()
            .map(|transfer| transfer.deadline)
            .max()
        {
            if ready {
                self.suspend_deferral_failed = self.defer(deadline).is_err();
            }
        } else if self.backend.now() >= self.retry_cleanup_at {
            let _ = self.restore_screen_saver();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[derive(Default)]
    #[allow(clippy::struct_excessive_bools)] // Independently injected device and helper states.
    struct MockState {
        time: Duration,
        events: Vec<Write>,
        inhibited: bool,
        pending: bool,
        callback: bool,
        fail_enable: bool,
        fail_deferral: bool,
        fail_restore: bool,
        suspend_on_enable: Duration,
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Write {
        Inhibit(bool),
        Defer(u32),
        ListenerStopped,
    }

    #[derive(Default, Clone)]
    struct Mock(Arc<Mutex<MockState>>);

    impl Mock {
        fn state(&self) -> MutexGuard<'_, MockState> {
            lock(&self.0)
        }
    }

    impl PowerBackend for Mock {
        fn now(&self) -> Duration {
            self.state().time
        }

        fn read_screen_saver_inhibited(&self) -> io::Result<bool> {
            Ok(self.state().inhibited)
        }

        fn suspend_pending(&self) -> io::Result<bool> {
            Ok(self.state().pending)
        }

        fn inhibit_screen_saver(&self, inhibit: bool) -> io::Result<()> {
            let mut state = self.state();
            state.events.push(Write::Inhibit(inhibit));
            if !inhibit && state.fail_restore {
                return Err(io::Error::other("mock restore failure"));
            }
            state.inhibited = inhibit;
            if inhibit {
                let suspend = state.suspend_on_enable;
                state.time += suspend;
                if state.fail_enable {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "mock timeout"));
                }
            }
            Ok(())
        }

        fn defer_suspend(&self, seconds: u32) -> io::Result<()> {
            let mut state = self.state();
            state.events.push(Write::Defer(seconds));
            if state.fail_deferral {
                return Err(io::Error::other("mock deferral failure"));
            }
            Ok(())
        }

        fn poll_suspend(&mut self) -> bool {
            std::mem::take(&mut self.state().callback)
        }

        fn listener_running(&self) -> bool {
            true
        }

        fn stop_listener(&mut self) {
            self.state().events.push(Write::ListenerStopped);
        }
    }

    #[test]
    fn callbacks_only_defer_for_active_leases_and_use_boottime_deadlines() {
        let mock = Mock::default();
        let mut state = State::new(mock.clone());
        mock.state().callback = true;
        state.tick();
        assert_eq!(mock.state().events, []);

        let _ = state.acquire(Duration::from_secs(80)).unwrap();
        let _ = state.acquire(Duration::from_secs(10)).unwrap();
        mock.state().callback = true;
        state.tick();
        mock.state().time = Duration::from_secs(77);
        mock.state().callback = true;
        state.tick();
        assert_eq!(state.snapshot().active_transfers, 1);
        mock.state().time = Duration::from_secs(80);
        mock.state().callback = true;
        state.tick();
        assert_eq!(state.snapshot().active_transfers, 0);
        assert_eq!(
            mock.state().events,
            [
                Write::Inhibit(true),
                Write::Defer(10),
                Write::Defer(3),
                Write::Inhibit(false)
            ]
        );
    }

    #[test]
    fn failed_partial_acquisition_and_suspend_during_acquisition_restore_power() {
        let mock = Mock::default();
        let mut state = State::new(mock.clone());
        mock.state().fail_enable = true;
        assert!(state.acquire(Duration::from_secs(30)).is_err());
        assert!(!mock.state().inhibited);
        assert_eq!(state.snapshot().active_transfers, 0);
        mock.state().fail_enable = false;
        mock.state().pending = true;
        mock.state().fail_deferral = true;
        assert!(state.acquire(Duration::from_secs(30)).is_err());
        assert!(!mock.state().inhibited);
        assert_eq!(state.snapshot().active_transfers, 0);
        mock.state().pending = false;
        mock.state().suspend_on_enable = Duration::from_secs(60);
        let result = state.acquire(Duration::from_secs(30));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(!mock.state().inhibited);
        assert_eq!(state.snapshot().active_transfers, 0);
    }

    #[test]
    fn cleanup_failure_is_retried_and_external_power_state_is_preserved() {
        let mock = Mock::default();
        let mut state = State::new(mock.clone());
        let released = state.acquire(Duration::from_secs(30)).unwrap();
        mock.state().fail_restore = true;
        released.store(true, Ordering::Release);
        state.tick();
        assert!(state.snapshot().cleanup_pending);
        mock.state().fail_restore = false;
        mock.state().time = Duration::from_secs(2);
        state.tick();
        assert!(!state.snapshot().cleanup_pending);
        assert!(!mock.state().inhibited);

        mock.state().inhibited = true;
        mock.state().events.clear();
        let released = state.acquire(Duration::from_secs(30)).unwrap();
        released.store(true, Ordering::Release);
        state.tick();
        assert!(mock.state().inhibited);
        assert_eq!(mock.state().events, []);
    }

    #[test]
    fn guard_drop_releases_last_transfer_and_manager_drop_stops_listener() {
        let mock = Mock::default();
        let manager = KindlePowerManager::with_backend(mock.clone()).unwrap();
        assert!(manager.acquire_transfer(Duration::ZERO).is_err());
        let first = manager.acquire_transfer(Duration::from_secs(60)).unwrap();
        let last = manager.acquire_transfer(Duration::from_secs(60)).unwrap();
        drop(first);
        let deadline = Instant::now() + Duration::from_secs(2);
        while manager.snapshot().active_transfers != 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(manager.snapshot().active_transfers, 1);
        assert!(mock.state().inhibited);
        drop(last);
        let deadline = Instant::now() + Duration::from_secs(2);
        while manager.snapshot().active_transfers != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(manager.snapshot().active_transfers, 0);
        assert!(!mock.state().inhibited);

        let outlives_manager = manager.acquire_transfer(Duration::from_secs(60)).unwrap();
        drop(manager);
        drop(outlives_manager);
        assert!(!mock.state().inhibited);
        assert!(mock.state().events.contains(&Write::ListenerStopped));
    }
}
