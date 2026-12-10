//! Read the stock `ARMv7` ACE Bluetooth ELF's dynamic exports without loading it.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const ARM: u16 = 40;
const SHARED_OBJECT: u16 = 3;
const STRING_TABLE: u32 = 3;
const DYNAMIC_SYMBOLS: u32 = 11;
const SECTION_SIZE: usize = 40;
const SYMBOL_SIZE: usize = 16;
const MAX_TABLE_SIZE: usize = 1024 * 1024;
const REQUIRED: [&[u8]; 4] = [
    b"aceBt_bleRegisterGattClient",
    b"aceBt_bleConnect",
    b"aceBt_bleReadDescriptor",
    b"aceBt_bleWriteDescriptor",
];

pub(crate) fn exports(mut file: File) -> Option<bool> {
    parse(&mut file)
}

fn u16_at(record: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        record.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn u32_at(record: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        record.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_table(file: &mut (impl Read + Seek), offset: u32, length: usize) -> Option<Vec<u8>> {
    if length > MAX_TABLE_SIZE {
        return None;
    }
    let mut table = vec![0; length];
    file.seek(SeekFrom::Start(u64::from(offset))).ok()?;
    file.read_exact(&mut table).ok()?;
    Some(table)
}

fn read_section(file: &mut (impl Read + Seek), section: &[u8]) -> Option<Vec<u8>> {
    read_table(file, u32_at(section, 16)?, u32_at(section, 20)? as usize)
}

fn parse(file: &mut (impl Read + Seek)) -> Option<bool> {
    let mut header = [0; 52];
    file.read_exact(&mut header).ok()?;
    if &header[..7] != b"\x7fELF\x01\x01\x01"
        || u16_at(&header, 16)? != SHARED_OBJECT
        || u16_at(&header, 18)? != ARM
        || usize::from(u16_at(&header, 46)?) != SECTION_SIZE
    {
        return None;
    }
    let section_count = usize::from(u16_at(&header, 48)?);
    let sections = read_table(file, u32_at(&header, 32)?, section_count * SECTION_SIZE)?;
    let (sections, _) = sections.as_chunks::<SECTION_SIZE>();
    let symbols_header = sections
        .iter()
        .find(|section| u32_at(*section, 4) == Some(DYNAMIC_SYMBOLS))?;
    if u32_at(symbols_header, 36)? as usize != SYMBOL_SIZE {
        return None;
    }
    let strings_index = u32_at(symbols_header, 24)? as usize;
    let strings_header = sections.get(strings_index)?;
    if u32_at(strings_header, 4)? != STRING_TABLE {
        return None;
    }
    let strings = read_section(file, strings_header)?;
    let symbols = read_section(file, symbols_header)?;
    let (symbols, remainder) = symbols.as_chunks::<SYMBOL_SIZE>();
    if !remainder.is_empty() {
        return None;
    }
    let mut found = [false; REQUIRED.len()];
    for entry in symbols {
        let info = entry[12];
        let visibility = entry[13] & 3;
        if info & 15 != 2 || !matches!(info >> 4, 1 | 2) || !matches!(visibility, 0 | 3) {
            continue;
        }
        if u16_at(entry, 14)? == 0 {
            continue;
        }
        let name = strings.get(u32_at(entry, 0)? as usize..)?;
        for (index, expected) in REQUIRED.iter().enumerate() {
            if name
                .strip_prefix(*expected)
                .is_some_and(|suffix| suffix.first() == Some(&0))
            {
                found[index] = true;
            }
        }
    }
    Some(found.into_iter().all(|symbol| symbol))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn probe_requires_defined_gatt_functions_in_the_dynamic_export_table() {
        let mut fixture = vec![0; 512];
        fixture[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        put_u16(&mut fixture, 16, SHARED_OBJECT);
        put_u16(&mut fixture, 18, ARM);
        put_u32(&mut fixture, 32, 52);
        put_u16(&mut fixture, 46, 40);
        put_u16(&mut fixture, 48, 3);
        let symbols_header = 92;
        let strings_header = 132;
        let symbols = 172;
        let strings = 236;
        put_u32(&mut fixture, symbols_header + 4, DYNAMIC_SYMBOLS);
        put_u32(&mut fixture, symbols_header + 16, 172);
        put_u32(&mut fixture, symbols_header + 20, 64);
        put_u32(&mut fixture, symbols_header + 24, 2);
        put_u32(&mut fixture, symbols_header + 36, 16);
        put_u32(&mut fixture, strings_header + 4, STRING_TABLE);
        put_u32(&mut fixture, strings_header + 16, 236);
        put_u32(&mut fixture, strings_header + 20, 276);
        let mut name_offset = 1;
        for (index, name) in REQUIRED.iter().enumerate() {
            let entry = symbols + index * 16;
            put_u32(&mut fixture, entry, u32::try_from(name_offset).unwrap());
            fixture[entry + 12] = 0x12;
            put_u16(&mut fixture, entry + 14, 1);
            let start = strings + name_offset;
            fixture[start..start + name.len()].copy_from_slice(name);
            name_offset += name.len() + 1;
        }
        assert_eq!(parse(&mut Cursor::new(&fixture)), Some(true));
        put_u16(&mut fixture, symbols + 14, 0);
        assert_eq!(parse(&mut Cursor::new(&fixture)), Some(false));
        assert_eq!(parse(&mut Cursor::new(&fixture[..300])), None);
    }
}
