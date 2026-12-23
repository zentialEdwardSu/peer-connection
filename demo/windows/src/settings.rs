use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::Path,
};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Device {
    pub alias: String,
    pub platform: String,
    pub automatic: bool,
}
impl Device {
    pub fn name(&self, id: &str) -> String {
        if !self.alias.is_empty() {
            return self.alias.clone();
        }
        match self.platform.as_str() {
            "windows" => "Windows".into(),
            "android" => "Android".into(),
            "kindle" => "Kindle".into(),
            _ => format!("Device {}", &id[..8]),
        }
    }
}
#[derive(Default, Serialize, Deserialize)]
pub struct Devices(pub BTreeMap<String, Device>);
impl Devices {
    pub fn load(root: &Path) -> io::Result<Self> {
        match fs::read(root.join("mercury-devices.json")) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error),
        }
    }
    pub fn save(&self, root: &Path) -> io::Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(root)?;
        serde_json::to_writer(&mut file, self).map_err(io::Error::other)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(root.join("mercury-devices.json"))
            .map_err(|error| error.error)?;
        Ok(())
    }
}
