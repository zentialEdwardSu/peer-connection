use std::{io, net::Ipv4Addr, path::Path, process::Command};

mod driver;
mod lease;
mod supervisor;
#[cfg(test)]
#[path = "group/tests.rs"]
mod tests;

pub use driver::KindleGroupDriver;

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

impl GroupChannel {
    fn argument(self) -> String {
        match self {
            Self::Auto => "auto".into(),
            Self::Same => "same".into(),
            Self::Frequency(frequency) => frequency.to_string(),
        }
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
    let mut cmd = shell();
    cmd.arg(daemon)
        .arg(owner.to_string())
        .arg(mhz.into().argument())
        .arg(if heartbeat { "heartbeat" } else { "local" });
    Ok(cmd)
}

fn shell() -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", include_str!("group.sh"), "kindle-group"]);
    command
}
