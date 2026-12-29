use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use peer_platform::{
    WifiBand, WifiCapabilities, WifiRole, WirelessAttempt, WirelessDriver, WirelessImpact,
    WirelessLease, WirelessPlan,
};

use super::{
    GroupChannel,
    lease::KindleGroupLease,
    shell,
    supervisor::{GroupSupervisor, Heartbeat},
};

/// Joins an existing Wi-Fi Direct GO with its WPA credentials on a dedicated p2p0.
/// The original WLAN remains under the system networking service.
pub struct KindleGroupDriver {
    channel: GroupChannel,
    heartbeat: Option<Heartbeat>,
    standalone: bool,
}

impl Default for KindleGroupDriver {
    fn default() -> Self {
        Self {
            channel: GroupChannel::Same,
            heartbeat: None,
            standalone: false,
        }
    }
}

impl KindleGroupDriver {
    /// Select a restricted channel or search eligible frequencies.
    #[must_use]
    pub const fn new(channel: GroupChannel) -> Self {
        Self {
            channel,
            heartbeat: None,
            standalone: false,
        }
    }

    /// Join a peer's group only while the system station is unassociated.
    /// Recheck the station before every radio change. Never fall back to
    /// this mode when supervision of a connected station fails.
    #[must_use]
    pub const fn standalone() -> Self {
        Self {
            channel: GroupChannel::Auto,
            heartbeat: None,
            standalone: true,
        }
    }

    /// Authorize cross-channel operation with one live heartbeat on the original WLAN.
    /// The callback must return promptly and only return true while that channel is live.
    #[must_use]
    pub fn with_original_heartbeat(
        mut self,
        live: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Self {
        self.heartbeat = Some(Arc::new(live));
        self
    }

    fn target<'a>(&self, plan: &'a WirelessPlan) -> io::Result<Target<'a>> {
        let (Some(IpAddr::V4(owner)), Some(ssid), Some(psk)) = (
            plan.remote,
            plan.ssid.as_deref(),
            plan.passphrase.as_deref(),
        ) else {
            return Err(invalid());
        };
        if plan.role != WifiRole::LegacySta
            || plan.target.is_some()
            || !owner.is_private()
            || !ssid.starts_with(b"DIRECT-")
            || ssid.len() > 32
            || !ssid.iter().copied().all(is_printable)
            || !valid_psk(psk)
        {
            return Err(invalid());
        }
        let channel = if let Some(mhz) = plan.frequency_mhz {
            let frequency = u16::try_from(mhz).map_err(|_| invalid())?;
            if let GroupChannel::Frequency(requested) = self.channel
                && requested != frequency
            {
                return Err(invalid());
            }
            GroupChannel::Frequency(frequency)
        } else {
            self.channel
        };
        if let Some(band) = plan.band {
            let GroupChannel::Frequency(mhz) = channel else {
                return Err(invalid());
            };
            let selected = match mhz {
                2412..=2472 => WifiBand::Ghz2_4,
                5000..=5924 => WifiBand::Ghz5,
                _ => return Err(invalid()),
            };
            if selected != band {
                return Err(invalid());
            }
        }
        Ok(Target {
            owner,
            channel,
            ssid,
            psk,
        })
    }

    fn command(&self, mode: &str, target: &Target<'_>, generation: u64) -> Command {
        let mut command = shell();
        command
            .arg(mode)
            .arg(target.owner.to_string())
            .arg(target.channel.argument())
            .arg(if self.standalone {
                "standalone"
            } else if self.heartbeat.is_some() {
                "heartbeat"
            } else {
                "local"
            })
            .arg(generation.to_string())
            .stderr(Stdio::null());
        command
    }
}

struct Target<'a> {
    owner: Ipv4Addr,
    channel: GroupChannel,
    ssid: &'a [u8],
    psk: &'a [u8],
}

impl WirelessDriver for KindleGroupDriver {
    fn capabilities(&self) -> WifiCapabilities {
        WifiCapabilities {
            roles: vec![WifiRole::LegacySta],
            bands: vec![WifiBand::Ghz2_4, WifiBand::Ghz5],
            can_keep_uplink: true,
            can_discover_p2p: false,
        }
    }

    fn preflight(&self, plan: &WirelessPlan) -> io::Result<WirelessImpact> {
        self.preflight_attempt(
            &WirelessAttempt::new(0, 0, Instant::now() + Duration::from_secs(5)),
            plan,
        )
    }

    fn preflight_attempt(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<WirelessImpact> {
        attempt.check()?;
        let target = self.target(plan)?;
        let authorized = self.heartbeat.as_ref().is_none_or(|beat| beat())
            && run_probe(self.command("--preflight", &target, 0), attempt)?;
        Ok(WirelessImpact {
            may_interrupt_uplink: false,
            credentials_ready: true,
            authorized,
        })
    }

    fn prepare(
        &self,
        attempt: &WirelessAttempt,
        plan: &WirelessPlan,
    ) -> io::Result<Arc<dyn WirelessLease>> {
        attempt.check()?;
        let target = self.target(plan)?;
        if !self.preflight_attempt(attempt, plan)?.authorized {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Kindle group preflight rejected",
            ));
        }
        attempt.authorize_side_effect()?;
        let (supervisor, ready) = GroupSupervisor::start(
            self.command("--lease-only", &target, attempt.generation()),
            attempt,
            target.ssid,
            target.psk,
            self.heartbeat.clone(),
        )?;
        let lease = KindleGroupLease::new(target.owner, supervisor, ready)?;
        attempt.check()?;
        Ok(Arc::new(lease))
    }
}

fn run_probe(mut command: Command, attempt: &WirelessAttempt) -> io::Result<bool> {
    attempt.check()?;
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::null()).spawn()?;
    loop {
        match attempt.check().and_then(|()| child.try_wait()) {
            Ok(Some(status)) => return Ok(status.success()),
            Ok(None) => std::thread::sleep(
                Duration::from_millis(20)
                    .min(attempt.deadline().saturating_duration_since(Instant::now())),
            ),
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn preflight_reaps_a_stalled_helper_at_the_deadline() {
    let mut command = Command::new("sleep");
    command.arg("10");
    let attempt = WirelessAttempt::new(1, 1, Instant::now() + Duration::from_millis(50));
    let start = Instant::now();
    assert_eq!(
        run_probe(command, &attempt).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert!(start.elapsed() < Duration::from_secs(2));
}

fn is_printable(byte: u8) -> bool {
    (b' '..=b'~').contains(&byte)
}

fn valid_psk(psk: &[u8]) -> bool {
    if psk.len() == 64 {
        return psk.iter().all(u8::is_ascii_hexdigit);
    }
    (8..=63).contains(&psk.len())
        && psk
            .iter()
            .copied()
            .all(|byte| is_printable(byte) && !matches!(byte, b'"' | b'\\'))
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid Kindle group plan")
}
