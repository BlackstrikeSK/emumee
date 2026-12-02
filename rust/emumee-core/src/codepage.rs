//! Fixed guest code pages. Tables and conversions never consult the host locale.
use crate::persona::Encoding;

/// Apply a case mapping only when it fits in one UTF-16 code unit.
pub fn map_case_unit(unit: u16, upper: bool) -> u16 {
    fn single(mut mapped: impl Iterator<Item = char>, original: u16) -> u16 {
        match (mapped.next(), mapped.next()) {
            (Some(character), None) => u32::from(character).try_into().unwrap_or(original),
            _ => original,
        }
    }
    let Some(character) = char::from_u32(u32::from(unit)) else {
        return unit;
    };
    if upper {
        single(character.to_uppercase(), unit)
    } else {
        single(character.to_lowercase(), unit)
    }
}

/// Preserve a CP1252 byte if its mapped form cannot fit in that code page.
pub fn map_case_ansi_byte(unit: u8, upper: bool) -> u8 {
    if unit.is_ascii() {
        return if upper {
            unit.to_ascii_uppercase()
        } else {
            unit.to_ascii_lowercase()
        };
    }
    let page = CodePage::Ansi1252;
    let Some(source) = page.decode(&[unit]) else {
        return unit;
    };
    let scalar = source
        .chars()
        .next()
        .expect("one decoded single-byte character");
    let mapped = char::from_u32(u32::from(map_case_unit(scalar as u16, upper)))
        .expect("case mapping of a valid character");
    let (encoded, replaced) = page.encode(mapped.encode_utf8(&mut [0; 4]), unit);
    match (replaced, encoded.as_slice()) {
        (false, [byte]) => *byte,
        _ => unit,
    }
}

#[derive(Clone, Copy, Debug)]
pub enum CodePage {
    Oem437,
    Oem850,
    Ansi1252,
    Utf8,
}
impl CodePage {
    pub fn resolve(page: u32, oem: u32) -> Option<Self> {
        Some(match page {
            0 | 1252 => Self::Ansi1252,
            1 => match oem {
                437 => Self::Oem437,
                850 => Self::Oem850,
                _ => return None,
            },
            437 => Self::Oem437,
            850 => Self::Oem850,
            65001 => Self::Utf8,
            _ => return None,
        })
    }
    pub fn utf8(self) -> bool {
        matches!(self, Self::Utf8)
    }
    pub fn encode(self, text: &str, replacement: u8) -> (Vec<u8>, bool) {
        if self.utf8() {
            return (text.as_bytes().to_vec(), false);
        }
        let mut used = false;
        let mut bytes = Vec::with_capacity(text.len());
        for ch in text.chars() {
            let encoded = match self {
                Self::Oem850 => {
                    if ch.is_ascii() {
                        Some(ch as u8)
                    } else {
                        CP850
                            .iter()
                            .position(|c| u32::from(*c) == ch as u32)
                            .map(|i| i as u8 + 128)
                    }
                }
                Self::Oem437 | Self::Ansi1252 => {
                    let codec = if matches!(self, Self::Oem437) {
                        Encoding::Cp437
                    } else {
                        Encoding::Cp1252
                    };
                    let b = codec.encode(&ch.to_string(), false);
                    if codec.decode(&b).ok().as_deref() == Some(ch.to_string().as_str())
                        && !(matches!(self, Self::Ansi1252)
                            && matches!(ch as u32, 0x81 | 0x8d | 0x8f | 0x90 | 0x9d))
                    {
                        Some(b[0])
                    } else {
                        None
                    }
                }
                Self::Utf8 => unreachable!(),
            };
            bytes.push(encoded.unwrap_or_else(|| {
                used = true;
                replacement
            }));
        }
        (bytes, used)
    }
    pub fn decode(self, bytes: &[u8]) -> Option<String> {
        match self {
            Self::Utf8 => String::from_utf8(bytes.to_vec()).ok(),
            Self::Oem850 => Some(
                bytes
                    .iter()
                    .map(|b| {
                        if *b < 128 {
                            char::from(*b)
                        } else {
                            char::from_u32(CP850[usize::from(*b - 128)].into()).unwrap()
                        }
                    })
                    .collect(),
            ),
            Self::Oem437 => Encoding::Cp437.decode(bytes).ok(),
            Self::Ansi1252 => {
                if bytes
                    .iter()
                    .any(|b| matches!(b, 0x81 | 0x8d | 0x8f | 0x90 | 0x9d))
                {
                    None
                } else {
                    Encoding::Cp1252.decode(bytes).ok()
                }
            }
        }
    }
}
include!("codepage850.rs");
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn case_mappings_keep_single_byte_and_unit_widths() {
        assert_eq!(map_case_ansi_byte(0xe9, true), 0xc9);
        assert_eq!(map_case_ansi_byte(0x9f, false), 0xff);
        assert_eq!(map_case_ansi_byte(0xdf, true), 0xdf);
        assert_eq!(map_case_ansi_byte(0x81, true), 0x81);
        assert_eq!(map_case_unit(0x0130, false), 0x0130);
        assert_eq!(map_case_unit(0xd800, true), 0xd800);
        assert_eq!(map_case_unit(0x00c9, false), 0x00e9);
    }
    #[test]
    fn fixed_single_byte_pages_roundtrip_and_substitute_without_best_fit() {
        for page in [CodePage::Oem437, CodePage::Oem850, CodePage::Ansi1252] {
            for byte in 0..=255u8 {
                if let Some(text) = page.decode(&[byte]) {
                    assert_eq!(page.encode(&text, b'?'), (vec![byte], false));
                }
            }
            assert_eq!(page.encode("A😀?", b'!'), (b"A!?".to_vec(), true));
        }
        assert_eq!(
            CodePage::Oem850.encode("øé", b'?'),
            (vec![0x9b, 0x82], false)
        );
        assert!(CodePage::Ansi1252.decode(&[0x81]).is_none());
        assert_eq!(
            CodePage::Utf8.encode("😀", b'?'),
            ("😀".as_bytes().to_vec(), false)
        );
    }
}
