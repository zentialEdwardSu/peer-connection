//! GATT obtains the endpoint from the peer. Only the explicit Classic dial
//! test also uses the supplied address as the target of its SDP lookup.
use super::{BluetoothPairingMode, Path, Result, RfcommProvider, WindowsRfcomm, fs, private_file};
use peer_platform::bluetooth::BluetoothAddress;
use tempfile::TempPath;

pub(super) struct Radio {
    pub(super) provider: WindowsRfcomm,
    pub(super) phone: Option<BluetoothAddress>,
    _address: Option<TempPath>,
}

impl Radio {
    pub(super) fn open(directory: &Path, mode: BluetoothPairingMode) -> Result<Self> {
        let provider = WindowsRfcomm::default().with_pairing_mode(mode);
        let (phone, address) = if mode == BluetoothPairingMode::Application {
            let path = directory.join("phone-address");
            let phone = parse_address(&fs::read_to_string(&path)?)?;
            fs::remove_file(path)?;
            let address = provider.radio_address()?;
            (
                Some(phone),
                Some(private_file(
                    directory,
                    "address",
                    address.to_string().as_bytes(),
                )?),
            )
        } else {
            (None, None)
        };
        println!("POLICY {mode:?}");
        Ok(Self {
            provider,
            phone,
            _address: address,
        })
    }

    pub(super) async fn check(&self, stage: &str) -> Result {
        if let Some(phone) = self.phone {
            if self.provider.is_bonded(phone).await? {
                println!("SYSTEM_BOND stage={stage} state=bonded");
                return Err("application test requires an unbonded peer".into());
            }
            println!("SYSTEM_BOND stage={stage} state=unbonded");
        }
        Ok(())
    }
}

fn parse_address(value: &str) -> Result<BluetoothAddress> {
    let digits = value.trim().replace(':', "");
    if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected a Classic phone address".into());
    }
    let mut bytes = [0; 6];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16)?;
    }
    Ok(BluetoothAddress::new(bytes)?)
}

#[cfg(test)]
#[test]
fn observation_refuses_missing_or_placeholder_addresses() {
    assert!(parse_address("02:00:00:00:00:00").is_err());
    assert!(parse_address("bad").is_err());
    assert!(parse_address("1200345600ZX").is_err());
    assert_eq!(
        parse_address("10:20:30:40:50:60").unwrap().bytes(),
        [16, 32, 48, 64, 80, 96]
    );
}
