use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use peer_platform::KeyProtection;
use peer_runtime::{Error, PeerRuntime};

use super::lock;

const CLOSE_GRACE: Duration = Duration::from_secs(1);
const CHECK_INTERVAL: Duration = Duration::from_millis(10);
type Pending = Arc<dyn Fn() -> bool + Send + Sync>;

pub(super) struct StoreCleanup {
    directory: PathBuf,
    pending: Pending,
}

#[derive(Clone)]
struct Closing {
    deadline: Instant,
    pending: Pending,
}

static CLOSING: LazyLock<Mutex<HashMap<PathBuf, Closing>>> = LazyLock::new(Mutex::default);

impl StoreCleanup {
    pub(super) fn opened(directory: &Path, runtime: &PeerRuntime) -> Option<Self> {
        let directory = directory.canonicalize().ok()?;
        lock(&CLOSING).remove(&directory);
        Some(Self {
            directory,
            pending: Arc::new(runtime.store_cleanup_pending()),
        })
    }

    pub(super) fn begin_close(&self) {
        let now = Instant::now();
        let mut closing = lock(&CLOSING);
        closing.retain(|_, entry| now < entry.deadline && (entry.pending)());
        closing.insert(
            self.directory.clone(),
            Closing {
                deadline: now + CLOSE_GRACE,
                pending: self.pending.clone(),
            },
        );
    }
}

pub(super) fn open(directory: &Path, protection: &dyn KeyProtection) -> Result<PeerRuntime, Error> {
    let error = match PeerRuntime::open_protected(directory, protection) {
        Err(error) if error.is_store_in_use() => error,
        result => return result,
    };
    let Some(closing) = closing_store(directory) else {
        return Err(error);
    };
    // The observer tracks the file lock, not just JNI handles. Wait outside the
    // registry and avoid repeatedly reopening the Android Keystore during close.
    if !wait_for_release(&closing) {
        return Err(error);
    }
    // Still take the actual OS lock. A new owner can legitimately win this race.
    PeerRuntime::open_protected(directory, protection)
}

fn closing_store(directory: &Path) -> Option<Closing> {
    let directory = directory.canonicalize().ok()?;
    let now = Instant::now();
    let mut closing = lock(&CLOSING);
    closing.retain(|_, entry| now < entry.deadline);
    closing.get(&directory).cloned()
}

fn wait_for_release(closing: &Closing) -> bool {
    while (closing.pending)() {
        let remaining = closing.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(CHECK_INTERVAL));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expired_wait_still_observes_release_without_waiting() {
        let deadline = Instant::now();
        let locked = Closing {
            deadline,
            pending: Arc::new(|| true),
        };
        assert!(!wait_for_release(&locked));
        let released = Closing {
            deadline,
            pending: Arc::new(|| false),
        };
        assert!(wait_for_release(&released));
    }
}
