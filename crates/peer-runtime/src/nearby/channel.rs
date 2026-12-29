//! Opt-in owner selection before the GATT role and consent are fixed.
use super::{ConnectionRoute, Error, PeerSdk, WifiDirectOptions};
use crate::bootstrap::P2pClientMode;
use peer_platform::{D1Hint, WifiCapabilities, WifiRole};
use peer_proto::bootstrap::WifiBand;

#[derive(Clone)]
pub(super) struct Channels {
    pub(super) uplink_mhz: Option<u16>,
    pub(super) can_join: bool,
    pub(super) can_own: bool,
    selectable: Vec<u32>,
}

impl PeerSdk {
    /// Enable D3 channel planning for a static Wi-Fi Direct route, including
    /// a direct route in a picker that also offers LAN.
    /// Supply the current WLAN frequency and the adapter's locally permitted,
    /// precisely selectable GO frequencies (empty for system-managed selection).
    /// Only the selected D3 advertiser receives the client's frequency hint.
    /// Recreate the picker configuration after a change of WLAN or permissions.
    /// D2 scanners cannot see D3 owners. A D3 client may still dial a D2 owner.
    ///
    /// # Errors
    /// Rejects an active round, non-direct routes, invalid frequencies and roles
    /// that cannot maintain the existing WLAN.
    pub fn with_channel_planning(
        mut self,
        uplink_mhz: Option<u32>,
        selectable_go_mhz: &[u32],
    ) -> Result<Self, Error> {
        let ((ConnectionRoute::WifiDirect(options), None)
        | (ConnectionRoute::Lan { .. }, Some(options))) = (&self.route, &self.direct)
        else {
            return Err(Error::Protocol(
                "channel planning requires one Wi-Fi Direct route",
            ));
        };
        if self.round.is_some() || self.authorize.is_some() {
            return Err(Error::Protocol("configure a static route before discovery"));
        }
        self.channels = Some(Channels::new(
            &options.driver.capabilities(),
            options.client_mode,
            uplink_mhz,
            selectable_go_mhz,
        )?);
        Ok(self)
    }
}

impl Channels {
    fn new(
        caps: &WifiCapabilities,
        mode: Option<P2pClientMode>,
        uplink: Option<u32>,
        selectable: &[u32],
    ) -> Result<Self, Error> {
        let has = |role| caps.roles.contains(&role);
        let can_own = has(WifiRole::P2pGo);
        let can_join = match mode {
            Some(P2pClientMode::NativeGc) => has(WifiRole::P2pClient),
            Some(P2pClientMode::LegacySta {
                allow_uplink_change: true,
            }) => {
                return Err(Error::Protocol("channel planning must preserve the WLAN"));
            }
            Some(P2pClientMode::LegacySta { .. }) => has(WifiRole::LegacySta),
            None => has(WifiRole::P2pClient) || has(WifiRole::LegacySta),
        };
        if !caps.can_keep_uplink || !(can_own || can_join) || (!can_own && !selectable.is_empty()) {
            return Err(Error::Protocol("unsupported channel planning roles"));
        }
        if uplink
            .iter()
            .chain(selectable)
            .any(|&mhz| WifiBand::from_frequency_mhz(mhz).is_none())
        {
            return Err(Error::Protocol("invalid WLAN frequency"));
        }
        Ok(Self {
            uplink_mhz: uplink
                .map(u16::try_from)
                .transpose()
                .map_err(|_| Error::Protocol("WLAN frequency out of range"))?,
            can_join,
            can_own,
            selectable: selectable.to_vec(),
        })
    }

    pub(super) fn selectable(&self) -> bool {
        !self.selectable.is_empty()
    }

    pub(super) fn preference(&self, peer: Option<u16>) -> Option<u32> {
        [peer, self.uplink_mhz]
            .into_iter()
            .flatten()
            .map(u32::from)
            .find(|mhz| self.selectable.contains(mhz))
    }

    pub(super) fn apply(&self, options: &mut WifiDirectOptions, peer: Option<u16>) {
        if options.preferred_frequency_mhz.is_none() {
            options.preferred_frequency_mhz = self.preference(peer);
        }
    }
}

// A peripheral owns the group. Yield to an incoming connection only if
// the other side can actually initiate and this side is already advertising.
// Equal owners retain the picker's normal user-directed behavior.
pub(super) fn should_dial(local: Option<D1Hint>, remote: D1Hint, enabled: bool) -> bool {
    let Some((other_selects, other_joins)) = remote.group_owner() else {
        return true;
    };
    enabled
        && !(other_joins
            && !other_selects
            && matches!(local.and_then(|h| h.group_owner()), Some((true, _))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use WifiRole::{LegacySta, P2pClient, P2pGo};

    fn caps(roles: &[WifiRole]) -> WifiCapabilities {
        WifiCapabilities {
            roles: roles.to_vec(),
            can_keep_uplink: true,
            ..Default::default()
        }
    }

    fn owner(selects: bool, joins: bool) -> D1Hint {
        D1Hint::decode([0xd2, 0x1e, 1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap()
            .with_group_owner(selects, joins)
            .unwrap()
    }

    #[test]
    fn selectable_owner_waits_only_when_peer_can_be_the_client() {
        let fixed = owner(false, true);
        let selectable = owner(true, true);
        assert!(should_dial(Some(fixed), selectable, true));
        assert!(!should_dial(Some(selectable), fixed, true));
        assert!(should_dial(Some(selectable), owner(false, false), true));
        assert!(should_dial(None, fixed, true));
        assert!(should_dial(Some(selectable), selectable, true));
        assert!(!should_dial(None, selectable, false));
    }

    #[test]
    fn peer_uplink_precedes_own_and_never_overrides_local_limits() {
        let phone =
            Channels::new(&caps(&[P2pGo, P2pClient]), None, Some(5745), &[5220, 5745]).unwrap();
        assert_eq!(phone.preference(Some(5220)), Some(5220));
        for hint in [None, Some(0), Some(1), Some(2437), Some(65535)] {
            assert_eq!(phone.preference(hint), Some(5745));
        }
        let pc = Channels::new(&caps(&[P2pGo]), None, Some(5220), &[]).unwrap();
        assert!(pc.can_own && !pc.can_join);
        assert_eq!(pc.preference(Some(5220)), None);
        let reader = Channels::new(&caps(&[LegacySta]), None, Some(5220), &[]).unwrap();
        assert!(reader.can_join && !reader.can_own);
    }

    #[test]
    fn rejects_disruptive_and_invalid_configuration() {
        let mut unsupported = caps(&[P2pGo]);
        unsupported.can_keep_uplink = false;
        assert!(Channels::new(&unsupported, None, None, &[]).is_err());
        assert!(Channels::new(&caps(&[LegacySta]), None, None, &[5220]).is_err());
        assert!(Channels::new(&caps(&[P2pGo]), None, Some(5221), &[]).is_err());
        assert!(Channels::new(&caps(&[P2pGo]), None, None, &[65535]).is_err());
        assert!(
            Channels::new(
                &caps(&[LegacySta]),
                Some(P2pClientMode::LegacySta {
                    allow_uplink_change: true
                }),
                None,
                &[]
            )
            .is_err()
        );
    }
}
