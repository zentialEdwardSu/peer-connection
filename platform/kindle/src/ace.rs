//! Inspect an ARM ELF32 ACE Bluetooth library without loading it.

use std::{
    fs::{self, File},
    io::Read,
    path::Path,
};

use sha2::{Digest, Sha256};

use crate::{KindleAceIdentity, KindleBluetoothProbe};

#[cfg(target_os = "linux")]
pub(crate) const LIBRARIES: [&str; 2] = ["/usr/lib/libace_bt.so.1", "/usr/lib/libace_bt.so.1.0"];
const MAX_LIBRARY: u64 = 16 * 1024 * 1024;
const SECTION_SIZE: usize = 40;
const SYMBOL_SIZE: usize = 16;
const SCAN: &[&[&[u8]]] = &[
    &[b"RegisterBeaconClient"],
    &[b"startBeaconScan", b"startBeaconScanWithDefaultParams"],
    &[b"stopBeaconScan"],
];
const CLIENT: &[&[&[u8]]] = &[
    &[b"bleRegisterGattClient"],
    &[b"bleConnect"],
    &[b"bleDiscoverPrimaryServicesByUuid"],
    &[b"bleReadCharacteristics"],
    &[b"bleWriteCharacteristics"],
    &[b"bleSetNotification"],
];
const SERVER: &[&[&[u8]]] = &[
    &[b"bleRegisterGattServer"],
    &[b"bleCreateGattService"],
    &[b"bleAddGattService"],
    &[b"bleGattSendResponse"],
    &[b"bleGattNotifyCharacteristicsChanged"],
];
const BEACON: &[&[&[u8]]] = &[
    &[b"initBeaconData"],
    &[b"appendServiceUUIDs"],
    &[b"startBeacon", b"startBeaconWithScanResponse"],
    &[b"stopBeacon"],
];

pub(crate) fn probe(paths: &[impl AsRef<Path>; 2]) -> KindleBluetoothProbe {
    let mut observation = KindleBluetoothProbe::default();
    let canonical = paths.each_ref().map(|path| fs::canonicalize(path).ok());
    let stock_names_share_target = canonical[0]
        .as_ref()
        .zip(canonical[1].as_ref())
        .map(|(first, second)| first == second);
    let Some((index, file)) = paths.iter().enumerate().find_map(|(index, path)| {
        let path = canonical[index].as_deref().unwrap_or_else(|| path.as_ref());
        if !path.is_file() {
            return None;
        }
        File::open(path).ok().map(|file| (index, file))
    }) else {
        return observation;
    };
    observation.ace_library_present = true;
    let mut bytes = Vec::new();
    if file.take(MAX_LIBRARY + 1).read_to_end(&mut bytes).is_err()
        || bytes.len() as u64 > MAX_LIBRARY
    {
        return observation;
    }
    let elf = Elf::parse(&bytes);
    observation.ace_library_identity = Some(KindleAceIdentity {
        canonical_path: canonical.into_iter().nth(index).flatten(),
        stock_names_share_target,
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        build_id: elf.as_ref().and_then(Elf::build_id),
    });
    if let Some([scan, client, server, beacon]) = elf.and_then(|elf| elf.exports()) {
        observation.ace_scan_exports = Some(scan);
        observation.ace_gatt_client_exports = Some(client);
        observation.ace_gatt_server_exports = Some(server);
        observation.ace_beacon_exports = Some(beacon);
    }
    observation
}

fn u16_at(record: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        record.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn u32_at(record: &[u8], offset: usize) -> Option<usize> {
    Some(u32::from_le_bytes(record.get(offset..offset + 4)?.try_into().ok()?) as usize)
}

fn slice(bytes: &[u8], start: usize, length: usize) -> Option<&[u8]> {
    bytes.get(start..start.checked_add(length)?)
}

struct Elf<'a> {
    bytes: &'a [u8],
    sections: &'a [[u8; SECTION_SIZE]],
}

impl<'a> Elf<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        if bytes.get(..7)? != b"\x7fELF\x01\x01\x01"
            || u16_at(bytes, 16)? != 3 // ET_DYN
            || u16_at(bytes, 18)? != 40 // EM_ARM
            || u32_at(bytes, 20)? != 1
            || u16_at(bytes, 40)? != 52
        {
            return None;
        }
        let count = usize::from(u16_at(bytes, 48)?);
        let sections = if count == 0 && u32_at(bytes, 32)? == 0 {
            &[]
        } else {
            if count == 0 || usize::from(u16_at(bytes, 46)?) != SECTION_SIZE {
                return None;
            }
            slice(bytes, u32_at(bytes, 32)?, count * SECTION_SIZE)?
        };
        Some(Self {
            bytes,
            sections: sections.as_chunks().0,
        })
    }

    fn section(&self, header: &[u8]) -> Option<&'a [u8]> {
        slice(self.bytes, u32_at(header, 16)?, u32_at(header, 20)?)
    }

    fn exports(&self) -> Option<[bool; 4]> {
        let header = self
            .sections
            .iter()
            .find(|section| u32_at(*section, 4) == Some(11))?;
        if u32_at(header, 36)? != SYMBOL_SIZE {
            return None;
        }
        let strings_header = self.sections.get(u32_at(header, 24)?)?;
        if u32_at(strings_header, 4)? != 3 {
            return None;
        }
        let strings = self.section(strings_header)?;
        let (entries, remainder) = self.section(header)?.as_chunks::<SYMBOL_SIZE>();
        if !remainder.is_empty()
            || entries.is_empty()
            || strings.first() != Some(&0)
            || strings.last() != Some(&0)
        {
            return None;
        }
        let groups = [SCAN, CLIENT, SERVER, BEACON];
        let max_suffix = groups
            .iter()
            .flat_map(|required| required.iter().flat_map(|alternatives| alternatives.iter()))
            .map(|suffix| suffix.len())
            .max()?;
        let mut found = [0_u16; 4];
        for entry in entries {
            let name = strings.get(u32_at(entry, 0)?..)?;
            if name.is_empty() {
                return None;
            }
            let info = entry[12];
            let visibility = entry[13] & 3;
            let section = usize::from(u16_at(entry, 14)?);
            if info & 15 != 2
                || !matches!(info >> 4, 1 | 2)
                || !matches!(visibility, 0 | 3)
                || section == 0
                || section >= self.sections.len()
            {
                continue;
            }
            let Some(suffix) = name
                .strip_prefix(b"aceBT_")
                .or_else(|| name.strip_prefix(b"aceBt_"))
            else {
                continue;
            };
            let Some(end) = suffix
                .iter()
                .take(max_suffix + 1)
                .position(|byte| *byte == 0)
            else {
                continue;
            };
            let suffix = &suffix[..end];
            for (group, required) in groups.iter().enumerate() {
                for (bit, alternatives) in required.iter().enumerate() {
                    if alternatives.contains(&suffix) {
                        found[group] |= 1 << bit;
                    }
                }
            }
        }
        Some(std::array::from_fn(|group| {
            found[group] == (1 << groups[group].len()) - 1
        }))
    }

    fn build_id(&self) -> Option<String> {
        self.sections
            .iter()
            .filter(|section| u32_at(*section, 4) == Some(7)) // SHT_NOTE
            .find_map(|section| self.section(section).and_then(build_id_note))
            .or_else(|| self.segment_build_id())
    }

    fn segment_build_id(&self) -> Option<String> {
        const PROGRAM_HEADER: usize = 32;
        if usize::from(u16_at(self.bytes, 42)?) != PROGRAM_HEADER {
            return None;
        }
        let count = usize::from(u16_at(self.bytes, 44)?);
        let headers = slice(self.bytes, u32_at(self.bytes, 28)?, count * PROGRAM_HEADER)?;
        headers
            .as_chunks::<PROGRAM_HEADER>()
            .0
            .iter()
            .filter(|header| u32_at(*header, 0) == Some(4)) // PT_NOTE
            .find_map(|header| {
                build_id_note(slice(self.bytes, u32_at(header, 4)?, u32_at(header, 16)?)?)
            })
    }
}

fn build_id_note(mut bytes: &[u8]) -> Option<String> {
    while !bytes.is_empty() {
        let namesz = u32_at(bytes, 0)?;
        let descsz = u32_at(bytes, 4)?;
        let kind = u32_at(bytes, 8)?;
        let name = slice(bytes, 12, namesz)?;
        let desc_offset = 12_usize.checked_add(namesz.checked_next_multiple_of(4)?)?;
        let desc = slice(bytes, desc_offset, descsz)?;
        bytes = bytes.get(desc_offset.checked_add(descsz.checked_next_multiple_of(4)?)?..)?;
        if kind == 3 && name == b"GNU\0" && (1..=64).contains(&descsz) {
            use std::fmt::Write;
            let mut hex = String::with_capacity(descsz * 2);
            for byte in desc {
                write!(hex, "{byte:02x}").ok()?;
            }
            return Some(hex);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: usize = 52;
    const NOTE: [u8; 20] = [
        4, 0, 0, 0, 3, 0, 0, 0, 3, 0, 0, 0, b'G', b'N', b'U', 0, 0x01, 0x23, 0xab, 0,
    ];

    fn set_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u32(bytes: &mut [u8], offset: usize, value: usize) {
        bytes[offset..offset + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
    }

    fn fixture() -> (Vec<u8>, usize, usize) {
        let sections = 5;
        let start = HEADER + sections * SECTION_SIZE;
        let note = start;
        let symbols = note + NOTE.len();
        let names = [SCAN, CLIENT, SERVER, BEACON].into_iter().flatten();
        let entry_count = 1 + names.clone().count();
        let strings = symbols + entry_count * SYMBOL_SIZE;
        let mut bytes = vec![0; strings + 1];
        bytes[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        set_u16(&mut bytes, 16, 3);
        set_u16(&mut bytes, 18, 40);
        set_u32(&mut bytes, 20, 1);
        set_u32(&mut bytes, 32, HEADER);
        set_u16(&mut bytes, 40, 52);
        set_u16(&mut bytes, 46, 40);
        set_u16(&mut bytes, 48, u16::try_from(sections).unwrap());
        let text_header = HEADER + SECTION_SIZE;
        set_u32(&mut bytes, text_header + 4, 1);
        let symbols_header = text_header + SECTION_SIZE;
        set_u32(&mut bytes, symbols_header + 4, 11);
        set_u32(&mut bytes, symbols_header + 16, symbols);
        set_u32(&mut bytes, symbols_header + 20, entry_count * SYMBOL_SIZE);
        set_u32(&mut bytes, symbols_header + 24, 3);
        set_u32(&mut bytes, symbols_header + 36, SYMBOL_SIZE);
        let strings_header = symbols_header + SECTION_SIZE;
        set_u32(&mut bytes, strings_header + 4, 3);
        set_u32(&mut bytes, strings_header + 16, strings);
        let note_header = strings_header + SECTION_SIZE;
        set_u32(&mut bytes, note_header + 4, 7);
        set_u32(&mut bytes, note_header + 16, note);
        set_u32(&mut bytes, note_header + 20, NOTE.len());
        bytes[note..symbols].copy_from_slice(&NOTE);
        for (index, alternatives) in names.enumerate() {
            let entry = symbols + (index + 1) * SYMBOL_SIZE;
            let name_offset = bytes.len() - strings;
            set_u32(&mut bytes, entry, name_offset);
            bytes[entry + 12] = if index % 2 == 0 { 0x12 } else { 0x22 };
            bytes[entry + 13] = if index % 2 == 0 { 0 } else { 3 };
            set_u16(&mut bytes, entry + 14, 1);
            bytes.extend(if index % 2 == 0 { b"aceBT_" } else { b"aceBt_" });
            bytes.extend_from_slice(alternatives.last().unwrap());
            bytes.push(0);
        }
        let string_size = bytes.len() - strings;
        set_u32(&mut bytes, strings_header + 20, string_size);
        (bytes, symbols + SYMBOL_SIZE, strings)
    }

    #[test]
    fn defined_exact_exports_are_classified_independently() {
        let (bytes, first, strings) = fixture();
        assert_eq!(Elf::parse(&bytes).unwrap().exports(), Some([true; 4]));
        for (offset, invalid) in [(12, 0x02), (12, 0x11), (13, 2), (14, 0), (14, 200)] {
            let mut modified = bytes.clone();
            modified[first + offset] = invalid;
            assert_eq!(
                Elf::parse(&modified).unwrap().exports(),
                Some([false, true, true, true])
            );
        }
        let mut wrong_name = bytes;
        let name_end = strings + 1 + b"aceBT_RegisterBeaconClient".len();
        wrong_name[name_end] = b'2';
        assert_eq!(
            Elf::parse(&wrong_name).unwrap().exports(),
            Some([false, true, true, true])
        );
    }

    #[test]
    fn malformed_elf_and_tables_are_rejected() {
        let (bytes, first, _) = fixture();
        for length in [0, HEADER - 1, HEADER, HEADER + 100] {
            assert!(Elf::parse(&bytes[..length]).is_none());
        }
        assert_eq!(
            Elf::parse(&bytes[..bytes.len() - 1]).unwrap().exports(),
            None
        );
        let mut invalid_offset = bytes;
        set_u32(&mut invalid_offset, first, 0xffff_ffff);
        assert_eq!(Elf::parse(&invalid_offset).unwrap().exports(), None);
        assert!(build_id_note(&NOTE[..NOTE.len() - 1]).is_none());
    }

    #[test]
    fn finds_the_build_id_without_section_headers() {
        let (mut bytes, _, _) = fixture();
        set_u32(&mut bytes, 32, 0);
        set_u16(&mut bytes, 48, 0);
        set_u16(&mut bytes, 42, 32);
        set_u16(&mut bytes, 44, 1);
        set_u32(&mut bytes, 28, HEADER);
        set_u32(&mut bytes, HEADER, 4);
        let note_offset = HEADER + 5 * SECTION_SIZE;
        set_u32(&mut bytes, HEADER + 4, note_offset);
        set_u32(&mut bytes, HEADER + 16, NOTE.len());
        let elf = Elf::parse(&bytes).unwrap();
        assert_eq!(elf.build_id().as_deref(), Some("0123ab"));
        assert_eq!(elf.exports(), None);
    }

    #[test]
    fn hashes_the_same_bytes_used_for_build_id_and_exports() {
        let (bytes, _, _) = fixture();
        let path = std::env::temp_dir().join(format!("peer-ace-elf-{}", std::process::id()));
        std::fs::write(&path, &bytes).unwrap();
        let other = path.with_extension("other");
        std::fs::write(&other, b"invalid").unwrap();
        let observation = probe(&[path.with_extension("absent"), path.clone()]);
        let aliases = probe(&[
            path.clone(),
            path.with_file_name(".").join(path.file_name().unwrap()),
        ]);
        let distinct = probe(&[path.clone(), other.clone()]);
        let malformed = probe(&[other.clone(), path.clone()]);
        let canonical = fs::canonicalize(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(other).unwrap();
        let identity = observation.ace_library_identity.unwrap();
        assert!(observation.ace_library_present);
        assert_eq!(observation.ace_scan_exports, Some(true));
        assert_eq!(identity.canonical_path, Some(canonical));
        assert_eq!(identity.stock_names_share_target, None);
        assert_eq!(identity.build_id.as_deref(), Some("0123ab"));
        assert_eq!(identity.sha256, format!("{:x}", Sha256::digest(bytes)));
        assert_eq!(
            aliases
                .ace_library_identity
                .unwrap()
                .stock_names_share_target,
            Some(true)
        );
        let distinct = distinct.ace_library_identity.unwrap();
        assert_eq!(distinct.stock_names_share_target, Some(false));
        assert_eq!(distinct.sha256, identity.sha256);
        assert!(malformed.ace_library_present);
        assert_eq!(malformed.ace_scan_exports, None);
        assert!(malformed.ace_library_identity.unwrap().build_id.is_none());
        assert!(!observation.verified);
    }
}
