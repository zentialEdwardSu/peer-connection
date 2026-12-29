//! Both ends may dial. The original logical client arbitrates simultaneous
//! authenticated proposals, independently of who owns the new listener.
use super::{
    Arc, AsyncReadExt, AsyncWriteExt, ConnectedPeer, Dial, Error, HANDSHAKE, LinkSelection, Mutex,
    PathKind, PathState, Policy, Role, Supervisor, Tunnel, authentication_failed, bit, can_recover,
    confirm, dial_budgets, links, matches, recovery_dials, timeout,
};
use std::collections::HashMap;

type Requests = Arc<std::sync::Mutex<HashMap<u64, (u64, u16)>>>;

pub(super) struct Permit(Requests, u64);
impl Drop for Permit {
    fn drop(&mut self) {
        crate::lock(&self.0).remove(&self.1);
    }
}

#[derive(Clone)]
pub(super) struct Manager {
    pub(super) supervisor: Supervisor,
    pub(super) coordinator: bool,
    pub(super) gate: Arc<Mutex<()>>,
    pub(super) requests: Requests,
}

const MAGIC2: &[u8; 4] = b"PCJ2";

impl Manager {
    pub(super) fn permit(&self, id: u64, base: u64, mask: u16) -> Permit {
        crate::lock(&self.requests).insert(id, (base, mask));
        Permit(self.requests.clone(), id)
    }

    pub(super) async fn recover(&self, policy: Policy, base: u64) -> Result<(), Error> {
        let route = *self.supervisor.route.borrow();
        let mut allowed = policy.paths.clone();
        // A medium-only permission can be narrower on the other endpoint.
        // Reconstruct the intersection before making any connection attempt.
        allowed.fallbacks = allowed
            .fallbacks
            .iter()
            .filter_map(|&selection| {
                let mut permitted = links()
                    .filter(|&s| matches(selection, s) && bit(s) & policy.peer_fallbacks != 0);
                let first = permitted.next()?;
                Some(if permitted.next().is_some() {
                    selection
                } else {
                    first
                })
            })
            .collect();
        let recovery = recovery_dials(&policy.dials, &allowed, route);
        for (dial, budget) in dial_budgets(recovery, allowed.recovery) {
            if *self.supervisor.controller.subscribe().borrow() != PathState::Recovering(base) {
                break;
            }
            match timeout(budget, self.dial(&policy, dial, base, false, 0)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) if authentication_failed(&e) => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    pub(super) async fn upgrade(
        &self,
        policy: &Policy,
        base: u64,
        mask: u16,
        id: u64,
    ) -> Result<(), Error> {
        if *self.supervisor.controller.subscribe().borrow() != PathState::Active(base) {
            return Err(Error::Disconnected);
        }
        let mut last_error = Error::Protocol("requested session route unavailable");
        let dials = policy
            .dials
            .iter()
            .filter_map(|candidate| {
                let mut targets = links()
                    .filter(|&link| mask & bit(link) != 0 && candidate.select(link).is_some());
                let mut target = targets.next()?;
                if targets.next().is_some() {
                    target.carrier = None;
                }
                candidate.select(target)
            })
            .collect();
        for (dial, budget) in dial_budgets(dials, HANDSHAKE) {
            match timeout(budget, self.dial(policy, dial, base, true, id)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(error)) if authentication_failed(&error) => return Err(error),
                Ok(Err(error)) => last_error = error,
                Err(_) => last_error = Error::Timeout,
            }
        }
        Err(last_error)
    }

    async fn dial(
        &self,
        policy: &Policy,
        dial: Dial,
        base: u64,
        manual: bool,
        id: u64,
    ) -> Result<(), Error> {
        let mut state = self.supervisor.controller.subscribe();
        let expected = if manual {
            PathState::Active(base)
        } else {
            PathState::Recovering(base)
        };
        let peer = tokio::select! {
            biased;
            _ = state.wait_for(|s| *s != expected) => return Err(Error::Disconnected),
            peer = dial.connect(self.supervisor.id, !manual) => peer?,
        };
        self.join(peer, policy, Some((base, manual, id))).await
    }

    pub(super) async fn join(
        &self,
        peer: ConnectedPeer,
        policy: &Policy,
        proposal: Option<(u64, bool, u64)>,
    ) -> Result<(), Error> {
        let session = &self.supervisor;
        if peer.peer_id() != session.id {
            return Err(Error::UntrustedPeer);
        }
        let binding = *peer.binding.as_ref().ok_or(Error::UntrustedPeer)?.0;
        let route = peer.control_route();
        let kind = peer.path_kind();
        let actual = LinkSelection::exact(kind, route.carrier);
        let role = if proposal.is_some() {
            Role::Client
        } else {
            Role::Server
        };
        let mut tunnel = Tunnel::open(peer, role).await?;
        let pipe = &mut tunnel.pipe;
        let mut header = [0_u8; 39];
        if let Some((base, manual, id)) = proposal {
            header[..4].copy_from_slice(MAGIC2);
            header[4..12].copy_from_slice(&base.to_be_bytes());
            header[12..20].copy_from_slice(&policy.remote.to_be_bytes());
            header[20..28].copy_from_slice(&policy.local.to_be_bytes());
            header[28] = u8::from(manual);
            header[29..31].copy_from_slice(&bit(actual).to_be_bytes());
            header[31..].copy_from_slice(&id.to_be_bytes());
            pipe.write_all(&header).await?;
            pipe.flush().await?;
        } else {
            pipe.read_exact(&mut header).await?;
            if header[..4] != *MAGIC2
                // During failure either end can lose an auxiliary interface.
                // A recovery cannot rely on the lost transport to carry that
                // revision. Both ends re-check their current fallback policy.
                || header[28] == 1 && (header[12..20] != policy.local.to_be_bytes()
                || header[20..28] != policy.remote.to_be_bytes())
                || header[28] > 1
                || header[29..31] != bit(actual).to_be_bytes()
            {
                return Err(Error::Protocol("invalid or superseded path proposal"));
            }
        }
        let message = |dir| [&header[..], &[dir], &binding].concat();
        let client = u8::from(proposal.is_some());
        confirm(pipe, &session.key, &message(client), &message(1 - client)).await?;
        let base = u64::from_be_bytes(header[4..12].try_into().unwrap());
        let generation = base
            .checked_add(1)
            .ok_or(Error::Protocol("session generation exhausted"))?;
        let manual = header[28] == 1;
        let expected = if manual {
            PathState::Active(base)
        } else {
            PathState::Recovering(base)
        };
        let request = u64::from_be_bytes(header[31..].try_into().unwrap());
        let allowed = || {
            *session.controller.subscribe().borrow() == expected
                && (proposal.is_some()
                    || request == 0
                    || (manual
                        && crate::lock(&self.requests).get(&request).is_some_and(
                            |&(prior, mask)| prior == base && mask & bit(actual) != 0,
                        )))
                && (!policy.paths.bluetooth_only || kind == PathKind::Bluetooth)
                && (manual || can_recover(&policy.paths, *session.route.borrow(), actual))
        };
        if !allowed() {
            return Err(Error::Protocol("session path change not permitted"));
        }
        // No two authenticated joins can pass this point for the same base.
        // Reserve only after confirmation, so an untrusted listener cannot
        // starve the other direction by leaving its handshake unfinished.
        let _reservation = if self.coordinator {
            let guard = self
                .gate
                .try_lock()
                .map_err(|_| Error::Protocol("another join is committing"))?;
            pipe.write_u8(1).await?;
            pipe.flush().await?;
            Some(guard)
        } else {
            if pipe.read_u8().await? != 1 {
                return Err(Error::Protocol("join not confirmed"));
            }
            None
        };
        if !allowed() {
            return Err(Error::Protocol("superseded session path"));
        }
        session.commit(generation, tunnel).await
    }
}
