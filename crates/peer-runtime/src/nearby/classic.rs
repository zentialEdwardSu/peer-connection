//! Caller-controlled Inquiry/SDP and Classic-only connects.
use super::{
    BleRole, Connection, DiscoveryName, Error, Instant, Notice, Path, PeerId, PeerRuntime, PeerSdk,
    RfcommEndpoint, Source, SourceEvents, lan,
};
use std::{io, time::Duration};

pub(super) fn inquire(runtime: PeerRuntime, events: SourceEvents) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some((provider, service)) = runtime.rfcomm_settings() else {
            events.notify(Notice::Failed(
                Source::Classic,
                "no Classic Bluetooth provider".into(),
            ));
            return;
        };
        let mut ready = false;
        let _ = tokio::time::timeout_at(events.expires.into(), async {
            while !events.cancelled() {
                let result = async {
                    provider.pairing_mode().validate_service(service)?;
                    let mut inquiry = provider.inquire(service).await?;
                    if !ready {
                        events.notify(Notice::Ready(Source::Classic));
                        ready = true;
                    }
                    while let Some(found) = inquiry.next().await? {
                        if events.cancelled() {
                            break;
                        }
                        if found.endpoint.service != service
                            || runtime
                                .approved_rfcomm_endpoint()
                                .is_some_and(|allowed| allowed != found.endpoint)
                        {
                            continue;
                        }
                        events.notify(Notice::Path(Path::Classic {
                            endpoint: found.endpoint,
                            name: found
                                .name
                                .as_deref()
                                .and_then(|s| DiscoveryName::new(s.as_bytes()).ok()),
                        }));
                    }
                    Ok::<(), io::Error>(())
                }
                .await;
                if let Err(error) = result {
                    ready = false;
                    events.notify(Notice::Failed(Source::Classic, format!("Classic: {error}")));
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
                    ) {
                        break;
                    }
                }
                // The adapter may finish immediately from cache, or become
                // available again after a temporary OS discovery conflict.
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
        .await;
    })
}

impl PeerSdk {
    pub(super) fn runtime_with_picker_lan(&self) -> PeerRuntime {
        match &self.route {
            super::ConnectionRoute::Lan { interface, prefix } => {
                self.runtime.with_picker_lan(interface.clone(), *prefix)
            }
            _ => self.runtime.clone(),
        }
    }

    /// Publish the configured secure Classic service. Making the local radio
    /// discoverable remains an explicit OS operation. Keep the returned host
    /// alive until it is passed to `accept_classic` or dropped.
    ///
    /// # Errors
    /// Returns an error if listening is unsupported, disabled or forbidden.
    pub async fn publish_classic(&self) -> Result<crate::BluetoothHost, Error> {
        let (provider, service) = self.runtime.rfcomm_settings().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "no Classic Bluetooth provider")
        })?;
        self.runtime.host_bluetooth(&*provider, service).await
    }

    /// Accept on a published Classic service, optionally after the caller
    /// shared the private code from `BluetoothHost::open_invitation`.
    ///
    /// # Errors
    /// Reports socket, authentication, deadline and session negotiation failures.
    pub async fn accept_classic(
        &self,
        mut host: crate::BluetoothHost,
    ) -> Result<Connection, Error> {
        if !host.belongs_to(&self.runtime) {
            return Err(Error::Protocol(
                "Classic listener belongs to a different runtime or provider",
            ));
        }
        tokio::time::timeout(self.timeout, async {
            let peer = host
                .accept_until(tokio::time::Instant::now() + self.timeout, None)
                .await?;
            self.runtime_with_picker_lan()
                .accept_session(peer, None, Some(host))
                .await
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Reconnect a Classic-only row to an explicitly selected stored identity.
    /// A service UUID and a friendly name are never treated as a pin.
    ///
    /// # Errors
    /// Returns an error if the endpoint expired or the peer cannot be authenticated.
    pub async fn connect_classic_pinned(
        &mut self,
        device: super::Device,
        peer: PeerId,
    ) -> Result<Connection, Error> {
        if !device.has_classic() || !self.runtime.is_pinned(peer) {
            return Err(Error::UntrustedPeer);
        }
        self.connect_classic_pinned_by_id(device.id(), peer).await
    }

    /// Reconnect a Classic SDP row using the caller's selected pin.
    ///
    /// # Errors
    /// Rejects unknown identities, stale rows and non-Classic observations.
    pub async fn connect_classic_pinned_by_id(
        &mut self,
        id: (u64, u64),
        peer: PeerId,
    ) -> Result<Connection, Error> {
        if !self.runtime.is_pinned(peer) {
            return Err(Error::UntrustedPeer);
        }
        self.connect_selected(
            id,
            None,
            Some(super::LinkSelection::new(crate::PathKind::Bluetooth)),
            Some(peer),
        )
        .await
    }

    pub(super) async fn dial_classic(
        &self,
        endpoint: RfcommEndpoint,
        pinned: Option<PeerId>,
        deadline: Instant,
    ) -> Result<Connection, Error> {
        let runtime = self
            .runtime_with_picker_lan()
            .with_rfcomm_endpoint(endpoint);
        let (provider, service) = runtime.rfcomm_settings().ok_or(Error::Disconnected)?;
        if endpoint.service != service
            || self
                .runtime
                .approved_rfcomm_endpoint()
                .is_some_and(|e| e != endpoint)
        {
            return Err(Error::UntrustedPeer);
        }
        let client = runtime.client();
        let peer = if let Some(id) = pinned {
            client
                .connect_bluetooth_until(&*provider, endpoint, id, deadline.into())
                .await?
        } else {
            if !self.foreground {
                return Err(Error::InvitationUnavailable);
            }
            let invitation =
                lan::prompt_code(self.prompt.clone(), BleRole::Central, deadline).await?;
            client
                .pair_bluetooth_until(
                    &*provider,
                    endpoint,
                    lan::invitation_code(&invitation)?,
                    deadline.min(invitation.deadline()).into(),
                )
                .await?
        };
        runtime.start_session(peer, None).await
    }
}
