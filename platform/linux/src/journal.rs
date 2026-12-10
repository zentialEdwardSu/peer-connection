use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        linux::net::SocketAddrExt,
        unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::{Path, PathBuf},
};

use crate::network::valid_name;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    boot: String,
    index: u32,
    dev: u64,
    ino: u64,
    change: i64,
    nanos: i64,
}

impl Identity {
    pub fn new(index: u32, endpoint: &Path) -> io::Result<Self> {
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_owned();
        let info = fs::symlink_metadata(endpoint)?;
        if !info.file_type().is_socket() || !valid_token(&boot) {
            return Err(invalid());
        }
        Ok(Self {
            boot,
            index,
            dev: info.dev(),
            ino: info.ino(),
            change: info.ctime(),
            nanos: info.ctime_nsec(),
        })
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn same_boot(&self, other: &Self) -> bool {
        self.boot == other.boot
    }

    fn encode(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.boot, self.index, self.dev, self.ino, self.change, self.nanos
        )
    }

    fn decode(line: &str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let boot = fields.next()?.to_owned();
        let identity = Self {
            boot,
            index: fields.next()?.parse().ok()?,
            dev: fields.next()?.parse().ok()?,
            ino: fields.next()?.parse().ok()?,
            change: fields.next()?.parse().ok()?,
            nanos: fields.next()?.parse().ok()?,
        };
        (valid_token(&identity.boot) && fields.next().is_none()).then_some(identity)
    }
}

pub(crate) enum Pending {
    Sta {
        marker: String,
        disconnected: bool,
        selected: bool,
        id: Option<u32>,
        networks: BTreeMap<u32, u8>,
    },
    Group {
        owned: Option<(String, u32)>,
    },
    Discovery,
}

impl Pending {
    fn encode(&self) -> String {
        match self {
            Self::Sta {
                marker,
                disconnected,
                selected,
                id,
                networks,
            } => {
                use std::fmt::Write as _;
                let id = id.map_or_else(|| "-".into(), |id| id.to_string());
                let mut result = format!("sta {marker} {disconnected} {selected} {id}\n");
                for (id, disabled) in networks {
                    let _ = writeln!(result, "{id} {disabled}");
                }
                result
            }
            Self::Group { owned: None } => "group\n".into(),
            Self::Group {
                owned: Some((name, index)),
            } => format!("group {name} {index}\n"),
            Self::Discovery => "discovery\n".into(),
        }
    }

    fn decode<'a>(mut lines: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut fields = lines.next()?.split_whitespace();
        match fields.next()? {
            "sta" => {
                let marker = fields.next()?.to_owned();
                let disconnected = fields.next()?.parse().ok()?;
                let selected = fields.next()?.parse().ok()?;
                let id = match fields.next()? {
                    "-" => None,
                    id => Some(id.parse().ok()?),
                };
                if !valid_token(&marker) || fields.next().is_some() {
                    return None;
                }
                let mut networks = BTreeMap::new();
                for line in lines {
                    let (id, disabled) = line.split_once(' ')?;
                    let disabled = disabled.parse().ok()?;
                    if networks.len() >= 24
                        || disabled > 2
                        || networks.insert(id.parse().ok()?, disabled).is_some()
                    {
                        return None;
                    }
                }
                if id.is_some_and(|id| networks.contains_key(&id)) {
                    return None;
                }
                Some(Self::Sta {
                    marker,
                    disconnected,
                    selected,
                    id,
                    networks,
                })
            }
            "group" if lines.next().is_none() => {
                let owned = if let Some(name) = fields.next() {
                    let index = fields.next()?.parse().ok()?;
                    if !valid_name(name) || index == 0 || fields.next().is_some() {
                        return None;
                    }
                    Some((name.to_owned(), index))
                } else {
                    None
                };
                Some(Self::Group { owned })
            }
            "discovery" if fields.next().is_none() && lines.next().is_none() => {
                Some(Self::Discovery)
            }
            _ => None,
        }
    }
}

fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid wireless recovery journal or identity",
    )
}

#[allow(unsafe_code)]
fn uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not access Rust memory.
    unsafe { libc::geteuid() }
}

pub(crate) struct Store {
    path: PathBuf,
}

impl Store {
    pub fn open(path: &Path, name: &str) -> io::Result<Self> {
        if !valid_name(name) {
            return Err(invalid());
        }
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {
                // Persist the new directory before relying on a journal in it.
                if let Some(parent) = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                {
                    File::open(parent)?.sync_all()?;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.mode() & 0o7777 != 0o700 || meta.uid() != uid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wireless state directory must be owned and mode 0700",
            ));
        }
        Ok(Self {
            path: path.join(format!("{name}.journal")),
        })
    }

    pub fn read(&self) -> io::Result<Option<(Identity, Pending)>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.mode() & 0o7777 != 0o600
            || meta.uid() != uid()
            || meta.len() > 64 * 1024
        {
            return Err(invalid());
        }
        let mut content = String::new();
        file.take(64 * 1024 + 1).read_to_string(&mut content)?;
        let mut lines = content.lines();
        if lines.next() != Some("peer-connection-wireless-1") {
            return Err(invalid());
        }
        let identity = lines
            .next()
            .and_then(Identity::decode)
            .ok_or_else(invalid)?;
        let pending = Pending::decode(lines).ok_or_else(invalid)?;
        Ok(Some((identity, pending)))
    }

    pub fn write(&self, identity: &Identity, pending: &Pending) -> io::Result<()> {
        let tmp = self.path.with_extension("tmp");
        match fs::remove_file(&tmp) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .mode(0o600)
            .create_new(true)
            .open(&tmp)?;
        writeln!(file, "peer-connection-wireless-1\n{}", identity.encode())?;
        file.write_all(pending.encode().as_bytes())?;
        file.sync_all()?;
        fs::rename(tmp, &self.path)?;
        self.sync_directory()
    }

    pub fn clear(&self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => self.sync_directory(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn sync_directory(&self) -> io::Result<()> {
        File::open(self.path.parent().expect("journal has parent"))?.sync_all()
    }
}

pub(crate) fn lock(index: u32) -> io::Result<UnixDatagram> {
    // Held for preparation, lease use and rollback. The kernel releases it on
    // process exit, and aliases of a state directory or socket path can't
    // bypass it for the same interface in this network namespace.
    let name = format!("peer-connection.wireless.ifindex.{index}");
    let addr = SocketAddr::from_abstract_name(name.as_bytes())?;
    UnixDatagram::bind_addr(&addr)
}
