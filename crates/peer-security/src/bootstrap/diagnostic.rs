//! Local credentials and virtual peers for BLE bootstrap diagnostics.
//!
//! Diagnostic exchanges reuse the bootstrap framing and encryption with separate
//! handshake domains. The completed handoff exposes metadata and cannot establish TLS.

use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
    time::Duration,
};

use zeroize::{Zeroize, Zeroizing};

use super::{
    BootstrapError, BootstrapHello, BootstrapRole, Purpose, SpakeExchange, SpakeInvitation,
};
use crate::{
    PeerId,
    noise::{HANDSHAKE_LEN, NoiseError, NoiseInitiator, NoiseResponder},
};

/// Maximum number of rounds in one diagnostic run.
pub const MAX_ROUNDS: u8 = 30;

/// Fixed trust epoch for both virtual peers.
pub const REVOCATION_EPOCH: u64 = 0;

const MAX_SECRET_BYTES: usize = MAX_ROUNDS as usize * 8;
const INVITATION_LIFETIME: Duration = Duration::from_secs(30);

/// Role-specific virtual peer identifier for the isolated diagnostic.
#[must_use]
pub const fn peer_id(role: BootstrapRole) -> PeerId {
    match role {
        BootstrapRole::Initiator => [0xA4; 32],
        BootstrapRole::Responder => [0xB4; 32],
    }
}

/// Which handshake the diagnostic performs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// First pairing using a six-digit SPAKE2 code.
    Pair,
    /// Resumption using a separately provisioned diagnostic PSK.
    Resume,
}

/// The credentials loaded before a diagnostic touches the transport.
pub struct Secrets {
    stored: Stored,
    rounds: u8,
    consumed: u32,
}

enum Stored {
    Pair(Zeroizing<Vec<[u8; 6]>>),
    Resume(Zeroizing<[u8; 32]>),
}

/// The local credential for one diagnostic round.
pub enum Credential {
    /// A fresh, short-lived SPAKE2 invitation for this round.
    Pair(SpakeInvitation),
    /// An in-memory virtual-peer resumption key for this round.
    Resume(DiagnosticPsk),
}

/// An in-memory PSK usable only within the diagnostic Noise domain.
pub struct DiagnosticPsk(Zeroizing<[u8; 32]>);

impl DiagnosticPsk {
    /// Start a Noise exchange as the fixed virtual initiator.
    ///
    /// # Errors
    /// Returns an error if the ephemeral handshake cannot be generated.
    pub fn start(&self) -> Result<(NoiseInitiator, [u8; HANDSHAKE_LEN]), NoiseError> {
        NoiseInitiator::start_diagnostic(&self.0)
    }

    /// Authenticate Init and reply as the fixed virtual responder.
    ///
    /// # Errors
    /// Returns an error if Init is invalid or the ephemeral handshake cannot be generated.
    pub fn reply(&self, init: &[u8]) -> Result<(NoiseResponder, [u8; HANDSHAKE_LEN]), NoiseError> {
        NoiseResponder::reply_diagnostic(&self.0, init)
    }
}

/// Start a domain-separated SPAKE2 exchange as the selected virtual peer.
///
/// # Errors
/// Returns an error for expired codes, invalid hellos, or cryptographic failures.
pub fn start_pair(
    role: BootstrapRole,
    local_hello: BootstrapHello,
    remote_hello: BootstrapHello,
    invitation: SpakeInvitation,
) -> Result<SpakeExchange, BootstrapError> {
    SpakeExchange::start_with_purpose(
        role,
        local_hello,
        remote_hello,
        invitation,
        peer_id(role),
        REVOCATION_EPOCH,
        Purpose::Diagnostic,
    )
}

impl Secrets {
    /// Read and validate an absolute local secret file for the full run.
    ///
    /// Pairing accepts one six-digit line or one per round. Resumption accepts one
    /// 64-hex-digit line. Lines may have LF or CRLF endings or end at EOF.
    ///
    /// # Errors
    /// Returns an error for an invalid path, round count, file contents, or unreadable file.
    pub fn read(path: &Path, mode: Mode, rounds: u8) -> io::Result<Self> {
        if !path.is_absolute() || !(1..=MAX_ROUNDS).contains(&rounds) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid BLE diagnostic secret file path or round count",
            ));
        }
        if !fs::metadata(path)
            .map_err(|error| read_error(&error))?
            .is_file()
        {
            return Err(invalid_file());
        }
        let mut file = File::open(path).map_err(|error| read_error(&error))?;
        let mut bytes = Zeroizing::new([0; MAX_SECRET_BYTES + 1]);
        let mut length = 0;
        while length < bytes.len() {
            match file.read(&mut bytes[length..]) {
                Ok(0) => break,
                Ok(count) => length += count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(read_error(&error)),
            }
        }
        if length > MAX_SECRET_BYTES {
            return Err(invalid_file());
        }
        let lines = bytes[..length]
            .split_inclusive(|&byte| byte == b'\n')
            .map(|line| {
                line.strip_suffix(b"\n")
                    .map_or(line, |line| line.strip_suffix(b"\r").unwrap_or(line))
            });
        let stored = match mode {
            Mode::Pair => read_codes(lines, rounds)?,
            Mode::Resume => read_psk(lines)?,
        };
        Ok(Self {
            stored,
            rounds,
            consumed: 0,
        })
    }

    /// Which handshake each round performs.
    #[must_use]
    pub const fn mode(&self) -> Mode {
        match self.stored {
            Stored::Pair(_) => Mode::Pair,
            Stored::Resume(_) => Mode::Resume,
        }
    }

    /// The number of rounds configured for this run.
    #[must_use]
    pub const fn rounds(&self) -> u8 {
        self.rounds
    }

    /// Consume the credential for this one-based round number.
    ///
    /// # Errors
    /// Returns an error if the round is outside the run or was already consumed.
    pub fn take(&mut self, round: u8) -> io::Result<Credential> {
        let slot = round
            .checked_sub(1)
            .filter(|&slot| slot < self.rounds)
            .ok_or_else(invalid_round)?;
        let bit = 1_u32 << slot;
        if self.consumed & bit != 0 {
            return Err(invalid_round());
        }
        let finished = (self.consumed | bit).count_ones() == u32::from(self.rounds);
        let credential = match &mut self.stored {
            Stored::Pair(codes) => {
                let repeated = codes.len() == 1;
                let code = &mut codes[if repeated { 0 } else { usize::from(slot) }];
                let invitation = SpakeInvitation::new(
                    std::str::from_utf8(code).map_err(|_| invalid_file())?,
                    INVITATION_LIFETIME,
                )
                .map_err(io::Error::other)?;
                if finished || !repeated {
                    code.zeroize();
                }
                Credential::Pair(invitation)
            }
            Stored::Resume(psk) => {
                let mut round_psk = Zeroizing::new([0; 32]);
                round_psk.copy_from_slice(psk.as_slice());
                if finished {
                    psk.zeroize();
                }
                Credential::Resume(DiagnosticPsk(round_psk))
            }
        };
        self.consumed |= bit;
        Ok(credential)
    }
}

fn read_codes<'a>(lines: impl Iterator<Item = &'a [u8]>, rounds: u8) -> io::Result<Stored> {
    let rounds = usize::from(rounds);
    let mut codes = Zeroizing::new(Vec::<[u8; 6]>::with_capacity(rounds));
    for line in lines {
        if codes.len() == rounds || line.len() != 6 || !line.iter().all(u8::is_ascii_digit) {
            return Err(invalid_file());
        }
        codes.push([0; 6]);
        codes
            .last_mut()
            .expect("just pushed a slot")
            .copy_from_slice(line);
    }
    if codes.len() != 1 && codes.len() != rounds {
        return Err(invalid_file());
    }
    Ok(Stored::Pair(codes))
}

fn read_psk<'a>(mut lines: impl Iterator<Item = &'a [u8]>) -> io::Result<Stored> {
    let line = lines
        .next()
        .filter(|line| line.len() == 64)
        .ok_or_else(invalid_file)?;
    if lines.next().is_some() {
        return Err(invalid_file());
    }
    let mut psk = Zeroizing::new([0; 32]);
    for (output, [hi, lo]) in psk.iter_mut().zip(line.as_chunks::<2>().0) {
        *output = (hex_digit(*hi)? << 4) | hex_digit(*lo)?;
    }
    Ok(Stored::Resume(psk))
}

fn hex_digit(digit: u8) -> io::Result<u8> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        b'A'..=b'F' => Ok(digit - b'A' + 10),
        _ => Err(invalid_file()),
    }
}

fn invalid_file() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid BLE diagnostic secret file",
    )
}

fn invalid_round() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "unavailable BLE diagnostic round credential",
    )
}

fn read_error(error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), "unable to read BLE diagnostic secret file")
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;
    use crate::bootstrap::SpakeConfirmation;

    fn read(bytes: &[u8], mode: Mode, rounds: u8) -> io::Result<Secrets> {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(bytes).unwrap();
        Secrets::read(file.path(), mode, rounds)
    }

    #[test]
    fn pairing_codes_are_available_once_per_round() {
        for file in [b"012345".as_slice(), b"012345\r\n987654\n123456"] {
            let mut secrets = read(file, Mode::Pair, 3).unwrap();
            assert_eq!(secrets.mode(), Mode::Pair);
            assert_eq!(secrets.rounds(), 3);
            for round in [2, 1, 3] {
                assert!(matches!(secrets.take(round), Ok(Credential::Pair(_))));
                assert!(secrets.take(round).is_err());
            }
            assert!(secrets.take(0).is_err());
            assert!(secrets.take(4).is_err());
        }
        let file = b"000000\r\n".repeat(usize::from(MAX_ROUNDS));
        assert!(read(&file, Mode::Pair, MAX_ROUNDS).is_ok());
    }

    #[test]
    fn rejects_malformed_files_before_round_one() {
        for file in [
            b"".as_slice(),
            b"012345\r",
            b" 12345\n",
            b"\xef\xbb\xbf012345\n",
            b"012345\n\n",
            b"012345\n123456\n",
            b"012345\n123456\n12345\n",
        ] {
            let result = read(file, Mode::Pair, 3);
            assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        }
        assert!(read(&[b'0'; MAX_SECRET_BYTES + 1], Mode::Pair, MAX_ROUNDS).is_err());
        assert!(read(b"012345", Mode::Pair, 0).is_err());
        assert!(read(b"012345", Mode::Pair, MAX_ROUNDS + 1).is_err());
    }

    #[test]
    fn resumption_loads_one_hex_line_and_authenticates_the_same_psk() {
        let key = "01aB".repeat(16);
        let mut a = read(key.as_bytes(), Mode::Resume, 2).unwrap();
        let windows_file = format!("{key}\r\n");
        let mut b = read(windows_file.as_bytes(), Mode::Resume, 2).unwrap();
        let mut c = read("FF".repeat(32).as_bytes(), Mode::Resume, 1).unwrap();
        let (Credential::Resume(a), Credential::Resume(b), Credential::Resume(c)) =
            (a.take(1).unwrap(), b.take(1).unwrap(), c.take(1).unwrap())
        else {
            panic!("expected diagnostic PSKs");
        };
        let (initiator, init) = a.start().unwrap();
        assert!(matches!(c.reply(&init), Err(NoiseError::Authentication)));
        let (_, reply) = b.reply(&init).unwrap();
        assert!(initiator.finish(&reply).is_ok());

        for file in [
            format!("{key}\n{key}\n"),
            format!("{key}\r"),
            format!("{key}\n\n"),
            "7".repeat(63),
            "g".repeat(64),
        ] {
            assert!(read(file.as_bytes(), Mode::Resume, 1).is_err());
        }
    }

    #[test]
    fn diagnostic_pairing_cannot_confirm_against_the_production_domain() {
        let a = BootstrapHello::generate(1).unwrap();
        let b = BootstrapHello::generate(1).unwrap();
        let invitation = || SpakeInvitation::new("012345", INVITATION_LIFETIME).unwrap();
        let initiator = start_pair(BootstrapRole::Initiator, a, b, invitation()).unwrap();
        let responder = SpakeExchange::start(
            BootstrapRole::Responder,
            b,
            a,
            invitation(),
            peer_id(BootstrapRole::Responder),
            REVOCATION_EPOCH,
        )
        .unwrap();
        let a_point = *initiator.point().unwrap();
        let b_point = *responder.point().unwrap();
        let SpakeConfirmation::Initiator(initiator) = initiator.receive(&b_point).unwrap() else {
            panic!("expected diagnostic initiator");
        };
        let SpakeConfirmation::Responder(responder) = responder.receive(&a_point).unwrap() else {
            panic!("expected production responder");
        };
        let (tag, _) = initiator.send().unwrap();
        assert!(matches!(
            responder.receive(&tag),
            Err(BootstrapError::Authentication)
        ));
    }
}
