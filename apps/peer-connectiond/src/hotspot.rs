//! Additional listener on the private side of Windows Mobile Hotspot.
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::State;

#[cfg(not(windows))]
#[derive(Default)]
pub(crate) struct State {}

#[cfg(not(windows))]
#[expect(
    clippy::unused_self,
    reason = "matches the stateful Windows implementation"
)]
impl State {
    pub(crate) fn invitation(
        &self,
    ) -> impl Future<Output = Option<(peer_runtime::InvitationIssuer, std::net::SocketAddr)>> {
        std::future::ready(None)
    }

    pub(crate) fn command(
        &self,
        _: &std::sync::Arc<crate::App>,
        _: peer_ipc::Command,
    ) -> impl Future<Output = Result<Vec<u8>, crate::Failure>> {
        std::future::ready(Err(crate::Failure::Unsupported))
    }

    pub(crate) fn shutdown(&self) -> impl Future<Output = ()> {
        std::future::ready(())
    }
}
