//! Application payloads shared by the daemon and its local CLI.

use std::{
    fmt::{self, Write},
    net::SocketAddr,
    str::FromStr,
};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Maximum bytes sent or received during a local pipe transaction.
pub const PIPE_LIMIT: usize = 256 * 1024;
/// Default service exposed by both ends of an authenticated daemon connection.
pub const PIPE_SERVICE: &str = "echo";
/// Default UDP listen port for LAN discovery.
pub const DISCOVERY_PORT: u16 = 44195;

/// Stable public identity encoded as 64 lowercase hexadecimal characters.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PeerId(pub [u8; 32]);

impl fmt::Display for PeerId {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(output, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for PeerId {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let mut id = [0; 32];
        if value.len() != 2 * id.len() || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("invalid peer ID");
        }
        for (index, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .map_err(|_| "invalid peer ID")?;
        }
        Ok(Self(id))
    }
}

impl TryFrom<String> for PeerId {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<PeerId> for String {
    fn from(value: PeerId) -> Self {
        let mut result = Self::with_capacity(64);
        write!(&mut result, "{value}").expect("writing to a string cannot fail");
        result
    }
}

/// Address selected by the user and the confidential code read from stdin.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRequest {
    /// Address of the invitation host.
    pub endpoint: SocketAddr,
    /// Single-use pairing code.
    pub code: String,
}

impl Drop for PairRequest {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

/// Discovery target supplied by the local caller.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoverRequest {
    /// Optional numeric address of the UDP responder.
    pub target: Option<SocketAddr>,
}

/// Short-lived invitation delivered through a protected file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    /// Stable identity of the inviting host.
    pub peer_id: PeerId,
    /// TCP address of the inviting host.
    pub tcp: SocketAddr,
    /// Single-use pairing code.
    pub code: String,
}

impl Drop for Invitation {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

/// Checks the format of the short code without displaying its contents.
#[must_use]
pub fn valid_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit())
}

/// Selects transport attachment or a policy-approved physical network.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectRequest {
    /// Authenticated, pinned peer.
    pub peer_id: PeerId,
    /// Request physical wireless setup.
    pub wifi: bool,
}

/// Private persistent state directory for the Kindle deployment profile.
pub const KINDLE_STATE_DIR: &str = "/pdata/peer-connection";
