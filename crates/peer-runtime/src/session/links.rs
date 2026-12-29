use std::{future::Future, time::Duration};

use tokio::sync::{mpsc, oneshot, watch};

use crate::{ConnectedPeer, Error, LinkSelection, SessionPaths, continuity::BudgetClock};

pub(super) struct Mobility {
    clock: watch::Receiver<BudgetClock>,
    links: Option<LinkControl>,
}

pub(crate) struct LinkControl {
    pub(crate) commands: mpsc::Sender<LinkCommand>,
    pub(crate) candidates: watch::Receiver<Vec<LinkSelection>>,
}

pub(crate) enum LinkCommand {
    Upgrade(LinkSelection, oneshot::Sender<Result<(), Error>>),
    Update(SessionPaths, oneshot::Sender<Result<(), Error>>),
}

impl ConnectedPeer {
    pub(crate) fn track_mobility(
        &self,
        clock: watch::Receiver<BudgetClock>,
        links: Option<LinkControl>,
    ) {
        assert!(
            self.events
                .mobility
                .set(Box::new(Mobility { clock, links }))
                .is_ok(),
            "a session has only one mobility controller"
        );
    }

    fn link_control(&self) -> Option<&LinkControl> {
        self.events
            .mobility
            .get()?
            .links
            .as_ref()
            .filter(|control| !control.commands.is_closed() && self.is_live())
    }

    /// Observe authorized session routes, including withdrawals. This does not
    /// start discovery. Physical and legacy sessions have no update channel.
    #[must_use]
    pub fn subscribe_candidates(&self) -> Option<watch::Receiver<Vec<LinkSelection>>> {
        self.link_control().map(|c| c.candidates.clone())
    }

    /// Explicitly request a replacement path for this live logical session.
    /// # Errors
    /// Fails for unavailable or unauthorized paths, old peers, or failed joins.
    pub async fn upgrade(&self, target: LinkSelection) -> Result<(), Error> {
        self.link_command(|reply| LinkCommand::Upgrade(target, reply))
            .await
    }

    /// Replace the authorized auxiliary interfaces, radio and fallback list.
    /// The initial IP listener, negotiated timing and Bluetooth-only ceiling remain fixed.
    /// For the same Classic service, an omitted remote keeps the previously
    /// authorized endpoint. Use [`SessionPaths::without_bluetooth`] to withdraw it.
    /// # Errors
    /// Fails if dynamic updates were not negotiated or the session is closed.
    pub async fn update_session_paths(&self, paths: SessionPaths) -> Result<(), Error> {
        self.link_command(|reply| LinkCommand::Update(paths, reply))
            .await
    }

    async fn link_command(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<(), Error>>) -> LinkCommand,
    ) -> Result<(), Error> {
        let control = self
            .link_control()
            .ok_or(Error::Protocol("session route updates unavailable"))?;
        let (reply, result) = oneshot::channel();
        control
            .commands
            .send(build(reply))
            .await
            .map_err(|_| Error::Disconnected)?;
        result.await.map_err(|_| Error::Disconnected)?
    }

    /// Run an SDK-default timeout, charging only time outside recovery.
    /// Explicit user deadlines should use Tokio's ordinary timeout instead.
    /// Dropping the returned future cancels the operation even while suspended.
    /// # Errors
    /// Returns elapsed when the active-time budget expires.
    pub async fn with_default_timeout<F: Future>(
        &self,
        duration: Duration,
        operation: F,
    ) -> Result<F::Output, tokio::time::error::Elapsed> {
        if let Some(mobility) = self.events.mobility.get() {
            BudgetClock::run(mobility.clock.clone(), duration, operation).await
        } else {
            tokio::time::timeout(duration, operation).await
        }
    }
}
