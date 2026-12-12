use std::{io, net::Ipv4Addr, path::Path, process::Command};

/// Frequency choice for the secondary group interface.
#[derive(Clone, Copy, Debug)]
pub enum GroupChannel {
    /// Search the original channel first, then the eligible channels on this PHY.
    Auto,
    /// Require the original WLAN frequency.
    Same,
    /// Require this group frequency in MHz.
    Frequency(u16),
}

impl From<u16> for GroupChannel {
    fn from(value: u16) -> Self {
        Self::Frequency(value)
    }
}

impl From<Option<u16>> for GroupChannel {
    fn from(value: Option<u16>) -> Self {
        value.map_or(Self::Same, Self::Frequency)
    }
}

/// Builds the foreground supervisor for a credential-based group on Scribe 2024.
/// Supply the group SSID and passphrase as two lines on private stdin. The
/// supervisor owns the secondary role and runs the daemon bound to its address.
///
/// # Errors
/// Returns an error for an unsuitable owner address or daemon path. Pass
/// `None` to follow the original station's frequency. The supervisor checks
/// the selected channel against the device's current PHY before changing it.
pub fn group_command(
    daemon: &Path,
    owner: Ipv4Addr,
    mhz: impl Into<GroupChannel>,
    heartbeat: bool,
) -> io::Result<Command> {
    if !owner.is_private() || !daemon.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a private group-owner IPv4 address and absolute daemon path",
        ));
    }
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", include_str!("group.sh"), "kindle-group"])
        .arg(daemon)
        .arg(owner.to_string())
        .arg(match mhz.into() {
            GroupChannel::Auto => "auto".into(),
            GroupChannel::Same => "same".into(),
            GroupChannel::Frequency(f) => f.to_string(),
        })
        .arg(if heartbeat { "heartbeat" } else { "local" });
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_group_selection_to_the_device() {
        let daemon = Path::new("/bin/peer-connectiond");
        let owner = Ipv4Addr::new(192, 168, 49, 1);
        for (mhz, arg) in [(None, "same"), (Some(2437), "2437"), (Some(5200), "5200")] {
            let cmd = group_command(daemon, owner, mhz, true).unwrap();
            assert!(cmd.get_args().any(|value| value == arg));
        }
        assert!(group_command(daemon, Ipv4Addr::LOCALHOST, 5220, false).is_err());
    }
}
