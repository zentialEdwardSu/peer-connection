use hex::FromHex;
pub use hex::encode as hex;
use std::{collections::BTreeMap, net::Ipv4Addr, path::PathBuf, time::Duration};

pub const USAGE: &str = "Usage:\n  peer-demo devices\n  peer-demo peers [show|forget --peer <64-hex-id>]\n  peer-demo connect --network auto [--pairing system|application] [--discovery ble,udp,classic] [--fallback bluetooth,lan]\n  peer-demo connect --network bluetooth [--pairing system|application] [--discovery ble|classic|ble,classic] [--peer <64-hex-id>]\n  peer-demo connect --network bluetooth --mode listen [--pairing system|application]\n  peer-demo connect --network lan|p2p [--interface IPv4/prefix] [--adapter GUID] [--discovery d3|d1]\n                    [--port 0..65535] [--allow-uplink-change true|false] [--timeout-ms 5000..120000]\n  peer-demo recover --adapter GUID\n  peer-demo connect --network p2p --mode recover --adapter GUID\n  Add --state-dir <path> to select a different private state directory.";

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
    pub d3: bool,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Picker {
    pub bluetooth_only: bool,
    pub pairing: Pairing,
    pub discovery: Vec<String>,
    pub fallback: Vec<String>,
    pub peer: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Pairing {
    #[default]
    System,
    Application,
}

#[cfg(windows)]
impl From<Pairing> for peer_platform::bluetooth::BluetoothPairingMode {
    fn from(mode: Pairing) -> Self {
        match mode {
            Pairing::System => Self::System,
            Pairing::Application => Self::Application,
        }
    }
}

impl Default for Picker {
    fn default() -> Self {
        Self {
            bluetooth_only: false,
            pairing: Pairing::System,
            discovery: vec!["ble".into(), "udp".into()],
            fallback: Vec::new(),
            peer: None,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Command {
    Help,
    Devices,
    Peers(Peers),
    Connect(Connect),
    Automatic,
    Nearby(Picker),
    ClassicListener(Pairing),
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
        ["connect", "--network", "auto"] => Command::Automatic,
        ["connect", flags @ ..] => connect(flags)?,
        _ => return Err("unrecognized command or arguments"),
    };
    Ok(Args { command, state_dir })
}

fn connect(flags: &[&str]) -> Result<Command, &'static str> {
    let (pairs, rest) = flags.as_chunks::<2>();
    let mut opts: BTreeMap<_, _> = pairs.iter().map(|&[k, v]| (k, v)).collect();
    if !rest.is_empty() || opts.len() != pairs.len() {
        return Err("missing option value or repeated option");
    }
    let network = match opts.remove("--network") {
        Some(mode @ ("auto" | "bluetooth")) => return nearby(mode == "bluetooth", opts),
        Some("lan") => Network::Lan,
        Some("p2p") => Network::P2p,
        _ => return Err("connect requires --network auto, bluetooth, lan or p2p"),
    };
    let adapter = opts.remove("--adapter").map(guid).transpose()?;
    if let Some(mode) = opts.remove("--mode") {
        return match (mode, network, adapter) {
            ("recover", Network::P2p, Some(id)) if opts.is_empty() => Ok(Command::Recover(id)),
            _ => Err("recovery mode requires --network p2p --adapter GUID"),
        };
    }
    let d3 = match (network, opts.remove("--discovery")) {
        (Network::P2p, None | Some("d3")) => true,
        (_, None) | (Network::P2p, Some("d1")) => false,
        _ => return Err("--discovery d3|d1 requires --network p2p"),
    };
    let interface = opts.remove("--interface").map(subnet).transpose()?;
    let allow_uplink_change = opts
        .remove("--allow-uplink-change")
        .map(str::parse)
        .transpose()
        .map_err(|_| "--allow-uplink-change requires true or false")?;
    let port = decimal(opts.remove("--port").unwrap_or("0")).ok_or("invalid port")?;
    let timeout = decimal(opts.remove("--timeout-ms").unwrap_or("120000"))
        .filter(|v| (5_000..=120_000).contains(v))
        .ok_or("timeout must be between 5000 and 120000 ms")?;
    if !opts.is_empty() {
        return Err("unrecognized option");
    }
    if (network == Network::Lan && (adapter.is_some() || allow_uplink_change.is_some()))
        || (network == Network::P2p && interface.is_some())
    {
        return Err("--interface is for LAN, --adapter and uplink consent are for P2P");
    }
    Ok(Command::Connect(Connect {
        network,
        d3,
        interface,
        adapter,
        port,
        allow_uplink_change,
        timeout: Duration::from_millis(timeout),
    }))
}

fn nearby(only: bool, mut options: BTreeMap<&str, &str>) -> Result<Command, &'static str> {
    let pairing = match options.remove("--pairing") {
        None | Some("system") => Pairing::System,
        Some("application") => Pairing::Application,
        _ => return Err("--pairing requires system or application"),
    };
    if only && options.get("--mode") == Some(&"listen") {
        options.remove("--mode");
        return if options.is_empty() {
            Ok(Command::ClassicListener(pairing))
        } else {
            Err("Classic listening takes no other options")
        };
    }
    let discovery = options
        .remove("--discovery")
        .unwrap_or(if only { "ble" } else { "ble,udp" });
    let mut picker = Picker {
        bluetooth_only: only,
        pairing,
        discovery: Vec::new(),
        ..Picker::default()
    };
    for source in discovery.split(',') {
        if !(matches!(source, "ble" | "classic") || !only && source == "udp")
            || picker.discovery.iter().any(|s| s == source)
        {
            return Err("invalid discovery source list for this network");
        }
        picker.discovery.push(source.to_owned());
    }
    if let Some(paths) = options.remove("--fallback") {
        for path in paths.split(',') {
            if only
                || !matches!(path, "bluetooth" | "lan" | "p2p" | "hotspot" | "usb")
                || picker.fallback.iter().any(|p| p == path)
            {
                return Err("invalid fallback list for this network");
            }
            picker.fallback.push(path.to_owned());
        }
    }
    if let Some(peer) = options.remove("--peer") {
        if !only || picker.discovery != ["classic"] {
            return Err("an explicit pin requires Bluetooth with Classic inquiry only");
        }
        picker.peer = Some(peer_id(peer)?);
    }
    if !options.is_empty() {
        return Err("unrecognized nearby option");
    }
    Ok(Command::Nearby(picker))
}

fn subnet(value: &str) -> Result<(Ipv4Addr, u8), &'static str> {
    let (ip, prefix) = value
        .split_once('/')
        .ok_or("--interface requires IPv4/prefix")?;
    let prefix = decimal(prefix)
        .filter(|p| *p <= 32)
        .ok_or("invalid IPv4 prefix")?;
    Ok((ip.parse().map_err(|_| "invalid IPv4 address")?, prefix))
}

pub fn decimal<T: std::str::FromStr>(value: &str) -> Option<T> {
    value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse().ok())?
}

fn peer_id(value: &str) -> Result<[u8; 32], &'static str> {
    FromHex::from_hex(value).map_err(|_| "--peer requires the full 64-hex public ID")
}

fn guid(value: &str) -> Result<[u8; 16], &'static str> {
    let value = value
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(value);
    if value.len() != 36
        || [8, 13, 18, 23]
            .into_iter()
            .any(|i| value.as_bytes()[i] != b'-')
    {
        return Err("--adapter requires an 8-4-4-4-12 GUID");
    }
    <[u8; 16]>::from_hex(value.replace('-', ""))
        .ok()
        .filter(|id| *id != [0; 16])
        .ok_or("invalid adapter GUID")
}

pub fn guid_string(id: [u8; 16]) -> String {
    let mut text = hex(id);
    for i in [8, 13, 18, 23] {
        text.insert(i, '-');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(words: &str) -> Result<Args, &'static str> {
        parse(words.split_whitespace().map(str::to_owned))
    }

    #[test]
    fn automatic_network_preserves_forced_diagnostic_routes() {
        assert_eq!(
            parse_words("connect --network auto").unwrap().command,
            Command::Automatic
        );
        assert!(parse_words("connect --network auto --allow-uplink-change true").is_err());
        assert!(matches!(
            parse_words("connect --network lan").unwrap().command,
            Command::Connect(Connect {
                network: Network::Lan,
                ..
            })
        ));
        assert!(matches!(
            parse_words("connect --network p2p").unwrap().command,
            Command::Connect(Connect {
                network: Network::P2p,
                ..
            })
        ));
    }

    #[test]
    fn bluetooth_discovery_cannot_enable_ip_or_silently_change_routes() {
        let Command::Nearby(default) = parse_words("connect --network bluetooth").unwrap().command
        else {
            panic!("Bluetooth picker")
        };
        assert!(default.bluetooth_only);
        assert_eq!(default.discovery, ["ble"]);
        assert!(default.fallback.is_empty());
        assert_eq!(
            parse_words("connect --network bluetooth --mode listen")
                .unwrap()
                .command,
            Command::ClassicListener(Pairing::System)
        );
        for suffix in [
            "--mode invalid",
            "--discovery udp",
            "--fallback lan",
            "--discovery ble,ble",
            "--discovery gatt",
        ] {
            assert!(parse_words(&format!("connect --network bluetooth {suffix}")).is_err());
        }
        let Command::Nearby(picker) =
            parse_words("connect --network auto --discovery ble,classic --fallback bluetooth,lan")
                .unwrap()
                .command
        else {
            panic!("mixed picker")
        };
        assert_eq!(picker.discovery, ["ble", "classic"]);
        assert_eq!(picker.fallback, ["bluetooth", "lan"]);
    }

    #[test]
    fn bluetooth_pairing_mode_is_local_and_explicit() {
        for network in ["auto", "bluetooth"] {
            for (flag, expected) in [
                ("system", Pairing::System),
                ("application", Pairing::Application),
            ] {
                let cmd = format!("connect --network {network} --pairing {flag}");
                let Command::Nearby(picker) = parse_words(&cmd).unwrap().command else {
                    panic!("Bluetooth-capable picker")
                };
                assert_eq!(picker.pairing, expected);
                assert!(picker.fallback.is_empty());
            }
        }
        assert_eq!(
            parse_words("connect --network bluetooth --pairing application --mode listen")
                .unwrap()
                .command,
            Command::ClassicListener(Pairing::Application)
        );
        for invalid in [
            "connect --network lan --pairing application",
            "connect --network bluetooth --pairing auto",
            "connect --network bluetooth --pairing application --pairing system",
        ] {
            assert!(parse_words(invalid).is_err());
        }
    }

    #[test]
    fn p2p_defaults_to_d3_and_retains_legacy_discovery() {
        for (suffix, expected) in [
            ("", true),
            (" --discovery d3", true),
            (" --discovery d1", false),
        ] {
            let Command::Connect(options) = parse_words(&format!("connect --network p2p{suffix}"))
                .unwrap()
                .command
            else {
                panic!()
            };
            assert_eq!(options.d3, expected);
        }
        assert!(parse_words("connect --network lan --discovery d3").is_err());
        assert!(parse_words("connect --network p2p --discovery d2").is_err());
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
            "connect --network lan --port",
            "connect --network lan --port +1",
            "connect --network lan --port 0 --port 0",
            "connect --network lan --allow-uplink-change false",
            "connect --network lan --state-dir a --state-dir b",
            "recover --adapter 00000000-0000-0000-0000-000000000000",
            "recover --adapter 01234567-89ab-cdef-0123-456789abcdé",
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
