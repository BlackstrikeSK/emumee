//! Windows national-language data measured on the installed Windows: code page
//! decoding, character types and case mappings. Nothing here consults the host.
include!("nls_tables.rs");

/// The single-byte code pages whose MultiByteToWideChar tables are measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SingleByte {
    Ansi1252,
    Oem437,
    Oem850,
}
impl SingleByte {
    pub fn table(self) -> &'static [u16; 256] {
        match self {
            Self::Ansi1252 => &CP1252,
            Self::Oem437 => &CP437,
            Self::Oem850 => &CP850,
        }
    }
}

/// LCMapStringW(LCMAP_UPPERCASE) of one UTF-16 unit.
pub fn upper(unit: u16) -> u16 {
    mapped(&UPPER, unit)
}

/// LCMapStringW(LCMAP_LOWERCASE) of one UTF-16 unit.
pub fn lower(unit: u16) -> u16 {
    mapped(&LOWER, unit)
}

/// LCMapStringW case mapping of a UTF-16 string. A surrogate pair is one
/// character: Windows maps only the Deseret letters (U+10400 to U+1044F)
/// outside the basic plane. A lone surrogate is left alone.
pub fn map_case(units: &[u16], to_upper: bool) -> Vec<u16> {
    let mut out = Vec::with_capacity(units.len());
    let mut index = 0;
    while index < units.len() {
        let unit = units[index];
        let low = units.get(index + 1).copied();
        if (0xd800..0xdc00).contains(&unit)
            && low.is_some_and(|low| (0xdc00..0xe000).contains(&low))
        {
            let low = low.unwrap_or_default();
            let scalar = 0x10000 + ((u32::from(unit) - 0xd800) << 10) + (u32::from(low) - 0xdc00);
            let scalar = match scalar {
                0x10400..=0x10427 if !to_upper => scalar + 0x28,
                0x10428..=0x1044f if to_upper => scalar - 0x28,
                _ => scalar,
            } - 0x10000;
            out.extend([
                0xd800 | (scalar >> 10) as u16,
                0xdc00 | (scalar & 0x3ff) as u16,
            ]);
            index += 2;
            continue;
        }
        out.push(if to_upper { upper(unit) } else { lower(unit) });
        index += 1;
    }
    out
}

fn mapped(table: &[(u16, u16)], unit: u16) -> u16 {
    table
        .binary_search_by_key(&unit, |&(from, _)| from)
        .map_or(unit, |index| table[index].1)
}

/// MultiByteToWideChar(CP_UTF8) as Windows decodes it. The flag is set when
/// any byte was replaced with U+FFFD.
///
/// A lead byte without a continuation byte, or an invalid lead byte, is one
/// error. When the second byte is a continuation byte outside the range the
/// lead allows (an overlong form, a surrogate or a value above U+10FFFF), the
/// lead and that byte form one error. A sequence cut short by any other byte
/// or by the end is one error.
pub fn utf8_to_utf16(bytes: &[u8]) -> (Vec<u16>, bool) {
    let continuation = |byte: u8| (0x80..=0xbf).contains(&byte);
    let mut units = Vec::with_capacity(bytes.len());
    let mut invalid = false;
    let mut index = 0;
    while index < bytes.len() {
        let lead = bytes[index];
        if lead < 0x80 {
            units.push(u16::from(lead));
            index += 1;
            continue;
        }
        let (need, low, high) = match lead {
            0xc2..=0xdf => (1, 0x80, 0xbf),
            0xe0 => (2, 0xa0, 0xbf),
            0xed => (2, 0x80, 0x9f),
            0xe1..=0xef => (2, 0x80, 0xbf),
            0xf0 => (3, 0x90, 0xbf),
            0xf1..=0xf3 => (3, 0x80, 0xbf),
            0xf4 => (3, 0x80, 0x8f),
            _ => (0, 0, 0),
        };
        let second = bytes.get(index + 1).copied();
        if need == 0 || !second.is_some_and(continuation) {
            units.push(0xfffd);
            invalid = true;
            index += 1;
            continue;
        }
        if !second.is_some_and(|byte| (low..=high).contains(&byte)) {
            units.push(0xfffd);
            invalid = true;
            index += 2;
            continue;
        }
        let end = index + 1 + need;
        let mut next = index + 2;
        while next < end && bytes.get(next).copied().is_some_and(continuation) {
            next += 1;
        }
        if next < end {
            units.push(0xfffd);
            invalid = true;
            index = next;
            continue;
        }
        let mut value = u32::from(lead) & (0x7f >> (need + 1));
        for &byte in &bytes[index + 1..end] {
            value = value << 6 | u32::from(byte & 0x3f);
        }
        if value >= 0x10000 {
            let value = value - 0x10000;
            units.push(0xd800 | (value >> 10) as u16);
            units.push(0xdc00 | (value & 0x3ff) as u16);
        } else {
            units.push(value as u16);
        }
        index = end;
    }
    (units, invalid)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Windows' own results for the probe's sequences.
    #[test]
    fn utf8_decoding_matches_windows_replacement_units() {
        let cases: &[(&[u8], &[u16], bool)] = &[
            (
                b"a\xc3\xa9\xe4\xb8\xad\xf0\x9f\x98\x80",
                &[0x61, 0xe9, 0x4e2d, 0xd83d, 0xde00],
                false,
            ),
            (b"\x80", &[0xfffd], true),
            (b"\xc0\x80", &[0xfffd, 0xfffd], true),
            (b"\xc2\x41", &[0xfffd, 0x41], true),
            (b"\xe0\x80\x80", &[0xfffd, 0xfffd], true),
            (b"\xe0\xa0", &[0xfffd], true),
            (b"\xe0\xa0\x80", &[0x800], false),
            (b"\xed\xa0\x80", &[0xfffd, 0xfffd], true),
            (b"\xed\xa0", &[0xfffd], true),
            (b"\xf0\x80\x80\x80", &[0xfffd, 0xfffd, 0xfffd], true),
            (b"\xf0\x90\x80\x41", &[0xfffd, 0x41], true),
            (b"\xf4\x8f\xbf\xbf", &[0xdbff, 0xdfff], false),
            (b"\xf4\x90\x80\x80", &[0xfffd, 0xfffd, 0xfffd], true),
            (b"\xf8\x88\x80\x80\x80", &[0xfffd; 5], true),
            (b"\xe1\x80\xc2\xa9", &[0xfffd, 0xa9], true),
            (b"\xed\xa0\x80\xed\xb0\x80", &[0xfffd; 4], true),
            (b"\xc3\xa9\x80", &[0xe9, 0xfffd], true),
            (b"\xef\xbf\xbf", &[0xffff], false),
        ];
        for (bytes, units, invalid) in cases {
            assert_eq!(
                utf8_to_utf16(bytes),
                (units.to_vec(), *invalid),
                "{bytes:x?}"
            );
        }
    }

    #[test]
    fn case_tables_keep_windows_exceptions() {
        assert_eq!(upper(u16::from(b'a')), u16::from(b'A'));
        assert_eq!(upper(0x00e9), 0x00c9);
        // Windows leaves the dotless i, the long s, the sharp s and the micro
        // sign alone, and maps a capital with a lowercase part nowhere.
        for unit in [0x0131, 0x017f, 0x00df, 0x00b5, 0x01c5] {
            assert_eq!(upper(unit), unit);
        }
        assert_eq!(upper(0x01c6), 0x01c4);
        assert_eq!(lower(0x0130), 0x0130);
        assert_eq!(lower(0x212a), 0x212a);
        assert_eq!(lower(0x01c4), 0x01c6);
        assert_eq!(UPPER_1252[0xff], 0x9f);
        assert_eq!(LOWER_1252[0x9f], 0xff);
        assert_eq!(UPPER_1252[0xb5], 0xb5);
        assert_eq!(CP1252[0x81], 0x81);
        assert_eq!(CP1252[0x80], 0x20ac);
        assert_eq!(CTYPE1_1252[usize::from(b'a')], 0x382);
    }

    /// Windows' own results: only the Deseret pairs change case outside the
    /// basic plane, and lone surrogates stay.
    #[test]
    fn case_mapping_keeps_windows_supplementary_rules() {
        assert_eq!(map_case(&[0xd801, 0xdc00], false), [0xd801, 0xdc28]);
        assert_eq!(map_case(&[0xd801, 0xdc28], true), [0xd801, 0xdc00]);
        assert_eq!(map_case(&[0xd801, 0xdc00], true), [0xd801, 0xdc00]);
        assert_eq!(map_case(&[0xd801, 0xdc4f], true), [0xd801, 0xdc27]);
        assert_eq!(map_case(&[0xd801, 0xdc50], true), [0xd801, 0xdc50]);
        assert_eq!(map_case(&[0xd83a, 0xdd22], true), [0xd83a, 0xdd22]);
        assert_eq!(
            map_case(&[0xdc00, 0x61, 0xd801], true),
            [0xdc00, 0x41, 0xd801]
        );
    }
}
