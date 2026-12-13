use std::{net::Ipv4Addr, path::PathBuf, time::Duration};

pub const USAGE: &str = "Usage:\n  peer-demo devices\n  peer-demo peers [show|forget --peer <64-hex-id>]\n  peer-demo connect --network lan|p2p [--interface IPv4/prefix] [--adapter GUID]\n                    [--port 0..65535] [--allow-uplink-change true|false] [--timeout-ms 5000..120000]\n  peer-demo recover --adapter GUID\n  peer-demo connect --network p2p --mode recover --adapter GUID\n  Add --state-dir <path> to select a different private state directory.";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    Lan,
    P2p,
}

impl Network {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::P2p => "p2p",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Connect {
    pub network: Network,
    pub interface: Option<(Ipv4Addr, u8)>,
    pub adapter: Option<[u8; 16]>,
    pub port: u16,
    pub allow_uplink_change: Option<bool>,
    pub timeout: Duration,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Peers {
    List,
    Show([u8; 32]),
    Forget([u8; 32]),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Command {
    Help,
    Devices,
    Peers(Peers),
    Connect(Connect),
    Recover([u8; 16]),
}

#[derive(Debug, Eq, PartialEq)]
pub struct Args {
    pub command: Command,
    pub state_dir: Option<PathBuf>,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Args, &'static str> {
    let mut state_dir = None;
    let mut fields = Vec::new();
    let mut input = args.into_iter();
    while let Some(value) = input.next() {
        if value == "--state-dir" {
            let path = input
                .next()
                .filter(|v| !v.is_empty() && !v.starts_with("--"));
            if state_dir.is_some() || path.is_none() {
                return Err("--state-dir requires one path");
            }
            state_dir = path.map(PathBuf::from);
        } else {
            fields.push(value);
        }
    }
    let words: Vec<_> = fields.iter().map(String::as_str).collect();
    let command = match words.as_slice() {
        [] | ["--help" | "-h" | "help"] => Command::Help,
        ["devices"] if state_dir.is_none() => Command::Devices,
        ["peers"] => Command::Peers(Peers::List),
        ["peers", "show", "--peer", id] => Command::Peers(Peers::Show(peer_id(id)?)),
        ["peers", "forget", "--peer", id] => Command::Peers(Peers::Forget(peer_id(id)?)),
        ["recover", "--adapter", id] => Command::Recover(guid(id)?),
        ["connect", flags @ ..] => connect(flags)?,
        _ => return Err("unrecognized command or arguments"),
    };
    Ok(Args { command, state_dir })
}

fn connect(flags: &[&str]) -> Result<Command, &'static str> {
    let mut network = None;
    let mut interface = None;
    let mut adapter = None;
    let mut port = None;
    let mut allow_uplink_change = None;
    let mut timeout = None;
    let mut recover = false;
    let (pairs, remainder) = flags.as_chunks::<2>();
    for [flag, value] in pairs {
        match *flag {
            "--network" if network.is_none() => {
                network = Some(match *value {
                    "lan" => Network::Lan,
                    "p2p" => Network::P2p,
                    _ => return Err("--network requires lan or p2p"),
                });
            }
            "--interface" if interface.is_none() => {
                let (ip, prefix) = value
                    .split_once('/')
                    .ok_or("--interface requires IPv4/prefix")?;
                let ip = ip.parse().map_err(|_| "invalid IPv4 address")?;
                let prefix = decimal::<u8>(prefix)
                    .filter(|p| *p <= 32)
                    .ok_or("invalid IPv4 prefix")?;
                interface = Some((ip, prefix));
            }
            "--adapter" if adapter.is_none() => adapter = Some(guid(value)?),
            "--port" if port.is_none() => port = Some(decimal::<u16>(value).ok_or("invalid port")?),
            "--allow-uplink-change" if allow_uplink_change.is_none() => {
                allow_uplink_change = Some(match *value {
                    "true" => true,
                    "false" => false,
                    _ => return Err("--allow-uplink-change requires true or false"),
                });
            }
            "--timeout-ms" if timeout.is_none() => {
                timeout = Some(
                    decimal::<u64>(value)
                        .filter(|v| (5_000..=120_000).contains(v))
                        .ok_or("timeout must be between 5000 and 120000 ms")?,
                );
            }
            "--mode" if !recover && *value == "recover" => recover = true,
            _ => return Err("unrecognized, repeated or invalid option"),
        }
    }
    if !remainder.is_empty() {
        return Err("missing option value");
    }
    let network = network.ok_or("connect requires --network lan or p2p")?;
    if recover {
        return match (
            network,
            adapter,
            interface,
            port,
            allow_uplink_change,
            timeout,
        ) {
            (Network::P2p, Some(adapter), None, None, None, None) => Ok(Command::Recover(adapter)),
            _ => Err("recovery mode requires --network p2p --adapter GUID"),
        };
    }
    if (network == Network::Lan && (adapter.is_some() || allow_uplink_change.is_some()))
        || (network == Network::P2p && interface.is_some())
    {
        return Err("--interface is for LAN, --adapter and uplink consent are for P2P");
    }
    Ok(Command::Connect(Connect {
        network,
        interface,
        adapter,
        port: port.unwrap_or(0),
        allow_uplink_change,
        timeout: Duration::from_millis(timeout.unwrap_or(120_000)),
    }))
}

pub fn decimal<T: std::str::FromStr>(value: &str) -> Option<T> {
    (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

fn unhex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != 2 * N || !value.bytes().all(|v| v.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(bytes)
}

fn peer_id(value: &str) -> Result<[u8; 32], &'static str> {
    unhex(value).ok_or("--peer requires the full 64-hex public ID")
}

pub fn guid(value: &str) -> Result<[u8; 16], &'static str> {
    let value = value
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(value);
    if value.len() != 36
        || !value.is_ascii()
        || ![8, 13, 18, 23]
            .into_iter()
            .all(|i| value.as_bytes()[i] == b'-')
    {
        return Err("--adapter requires an 8-4-4-4-12 GUID");
    }
    unhex(&value.replace('-', ""))
        .filter(|id| *id != [0; 16])
        .ok_or("invalid adapter GUID")
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

pub fn guid_string(id: [u8; 16]) -> String {
    let hex = hex(&id);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(words: &str) -> Result<Args, &'static str> {
        parse(words.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn parses_network_scope_and_never_accepts_platform_or_pin_arguments() {
        assert!(USAGE.contains("--network lan|p2p"));
        let args =
            parse_words("connect --network lan --interface 192.0.2.7/27 --port 18080").unwrap();
        let Command::Connect(config) = args.command else {
            panic!("connect")
        };
        assert_eq!(config.interface, Some((Ipv4Addr::new(192, 0, 2, 7), 27)));
        assert_eq!(config.port, 18080);
        assert_eq!(config.network.as_str(), "lan");
        assert_eq!(config.timeout, Duration::from_secs(120));
        for bad in [
            "connect --network lan --to android",
            "connect --network lan --code 000001",
            "connect --network lan --timeout-ms 4999",
            "connect --network p2p --interface 192.0.2.7/24",
            "connect --network lan --network p2p",
            "connect --network lan --interface 192.0.2.7/33",
            "connect --network p2p --port -1",
            "connect --network p2p --allow-uplink-change yes",
        ] {
            assert!(parse_words(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn recover_forms_use_the_same_adapter_and_no_discovery_options() {
        let adapter = "{b6e4f100-77b7-4d35-9f52-3b4be45c3010}";
        let direct = parse_words(&format!("recover --adapter {adapter}")).unwrap();
        assert_eq!(
            direct,
            parse_words(&format!(
                "connect --network p2p --mode recover --adapter {adapter}"
            ))
            .unwrap()
        );
        assert!(
            parse_words(&format!(
                "connect --network p2p --mode recover --adapter {adapter} --port 1"
            ))
            .is_err()
        );
        assert_eq!(guid_string(guid(adapter).unwrap()), &adapter[1..37]);
    }
}
