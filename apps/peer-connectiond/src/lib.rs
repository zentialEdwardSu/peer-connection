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
    /// Address of the invitation host, or None for gateway discovery.
    pub endpoint: Option<SocketAddr>,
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
    /// Query the current interface's default gateway on the V5 discovery port.
    #[serde(default)]
    pub gateway: bool,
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

/// Parameters for first contact over a Windows Wi-Fi Direct group.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pJoin {
    /// Windows-local association endpoint selected from p2p list.
    pub endpoint_id: String,
    /// V5 TCP port shown on the group owner's invitation.
    pub port: std::num::NonZeroU16,
    /// First contact or an already pinned peer.
    pub auth: P2pAuth,
}

/// V5 authentication performed after native system pairing.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum P2pAuth {
    /// Single-use invitation. Sent only on management IPC.
    Pair(String),
    /// Require proof of possession for this pinned identity.
    Connect(PeerId),
}

impl Drop for P2pAuth {
    fn drop(&mut self) {
        if let Self::Pair(code) = self {
            code.zeroize();
        }
    }
}

/// Private persistent state directory for the Kindle deployment profile.
pub const KINDLE_STATE_DIR: &str = "/pdata/peer-connection";
