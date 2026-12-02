//! Read the primary image's embedded Windows compatibility manifest.
use crate::pe::PeImage;
use std::borrow::Cow;

const RESOURCE_DIRECTORY: usize = 2;
const RT_MANIFEST: u32 = 24;
const CREATEPROCESS_MANIFEST_RESOURCE_ID: u32 = 1;
const DIRECTORY_FLAG: u32 = 1 << 31;
const MAX_DIRECTORY_BYTES: u32 = 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_DIRECTORY_ENTRIES: usize = 128;
const WIN10: &str = "8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a";
const WIN81: &str = "1f676c76-80e1-4239-95bb-83d0f6d0da78";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VersionCompatibility {
    #[default]
    Unspecified,
    Windows81,
    Windows10,
}

impl VersionCompatibility {
    pub fn from_image(image: &PeImage, file: &[u8]) -> Self {
        manifests(image, file).unwrap_or_default()
    }

    pub fn win32_version(self, native_build: u32) -> (u32, u32, u32) {
        match self {
            Self::Unspecified => (6, 2, 9200),
            Self::Windows81 => (6, 3, 9600),
            Self::Windows10 => (10, 0, native_build),
        }
    }
}

fn file_data<'a>(image: &PeImage, file: &'a [u8], rva: u32, size: usize) -> Option<&'a [u8]> {
    if rva < image.headers_size {
        return None;
    }
    image.rva(file, rva, size).ok()
}

fn word(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().unwrap())
}

fn dword(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn entries(directory: &[u8], offset: usize) -> Option<impl Iterator<Item = (u32, u32)> + '_> {
    let directory = directory.get(offset..)?;
    let header = directory.get(..16)?;
    let count = usize::from(word(header, 12)) + usize::from(word(header, 14));
    if count > MAX_DIRECTORY_ENTRIES {
        return None;
    }
    Some(
        directory
            .get(16..16 + count * 8)?
            .chunks_exact(8)
            .map(|entry| (dword(entry, 0), dword(entry, 4))),
    )
}

fn subdirectory(directory: &[u8], offset: usize, id: u32) -> Option<usize> {
    let mut matches = entries(directory, offset)?
        .filter(|(name, target)| *name == id && target & DIRECTORY_FLAG != 0);
    let (_, target) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some((target & !DIRECTORY_FLAG) as usize)
}

fn manifests(image: &PeImage, file: &[u8]) -> Option<VersionCompatibility> {
    let resource = image.directories[RESOURCE_DIRECTORY];
    if !(16..=MAX_DIRECTORY_BYTES).contains(&resource.size) {
        return None;
    }
    let directory = file_data(image, file, resource.rva, resource.size as usize)?;
    let manifests = subdirectory(directory, 0, RT_MANIFEST)?;
    let languages = subdirectory(directory, manifests, CREATEPROCESS_MANIFEST_RESOURCE_ID)?;
    let mut remaining_bytes = MAX_DIRECTORY_BYTES as usize;
    for (_, target) in entries(directory, languages)? {
        if target & DIRECTORY_FLAG != 0 {
            continue;
        }
        let offset = target as usize;
        let leaf = directory.get(offset..offset + 16)?;
        let size = dword(leaf, 4) as usize;
        if !(1..=MAX_MANIFEST_BYTES).contains(&size) {
            continue;
        }
        remaining_bytes = remaining_bytes.checked_sub(size)?;
        let raw = file_data(image, file, dword(leaf, 0), size)?;
        let xml = decode(raw)?;
        let xml = xml.trim_end_matches('\0');
        if [b"<!DOCTYPE".as_slice(), b"<!ENTITY"].iter().any(|token| {
            xml.as_bytes()
                .windows(token.len())
                .any(|segment| segment.eq_ignore_ascii_case(token))
        }) {
            continue;
        }
        let choice = read_manifest(xml)?;
        if choice != VersionCompatibility::Unspecified {
            return Some(choice);
        }
    }
    Some(VersionCompatibility::Unspecified)
}

fn decode(raw: &[u8]) -> Option<Cow<'_, str>> {
    let (little_endian, content) = if let Some(raw) = raw.strip_prefix(&[0xff, 0xfe]) {
        (true, raw)
    } else if let Some(raw) = raw.strip_prefix(&[0xfe, 0xff]) {
        (false, raw)
    } else if raw.starts_with(b"<\0") {
        (true, raw)
    } else {
        return std::str::from_utf8(raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(raw))
            .ok()
            .map(Cow::Borrowed);
    };
    if content.len() % 2 != 0 {
        return None;
    }
    let units = content.chunks_exact(2).map(|bytes| {
        let bytes = [bytes[0], bytes[1]];
        if little_endian {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        }
    });
    char::decode_utf16(units)
        .collect::<Result<String, _>>()
        .ok()
        .map(Cow::Owned)
}

fn read_manifest(xml: &str) -> Option<VersionCompatibility> {
    let options = roxmltree::ParsingOptions {
        nodes_limit: 4096,
        ..Default::default()
    };
    let document = roxmltree::Document::parse_with_options(xml, options).ok()?;
    let mut compatibility = VersionCompatibility::Unspecified;
    for supported in document.descendants().filter(|node| {
        node.is_element() && node.tag_name().name().eq_ignore_ascii_case("supportedOS")
    }) {
        for attribute in supported.attributes() {
            if !attribute.name().eq_ignore_ascii_case("Id") {
                continue;
            }
            let guid = attribute.value().trim_matches(['{', '}', ' ']);
            if guid.eq_ignore_ascii_case(WIN10) {
                return Some(VersionCompatibility::Windows10);
            }
            if guid.eq_ignore_ascii_case(WIN81) {
                compatibility = VersionCompatibility::Windows81;
            }
        }
    }
    Some(compatibility)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fixtures::m4_custom_probe, pe::Architecture};

    fn image(architecture: Architecture, xml: &[u8]) -> Vec<u8> {
        let mut image = m4_custom_probe(architecture, &[], &[0xc3], &[], &[]);
        let directory = 0x98
            + if architecture == Architecture::X64 {
                112
            } else {
                96
            };
        let rva: u32 = 0x3600;
        let length = 0x68 + xml.len() as u32;
        image[directory + 16..directory + 20].copy_from_slice(&rva.to_le_bytes());
        image[directory + 20..directory + 24].copy_from_slice(&length.to_le_bytes());
        let offset = rva as usize - 0xe00;
        let resource = &mut image[offset..offset + length as usize];
        for (at, value) in [
            (12, 1 << 16),
            (16, RT_MANIFEST),
            (20, DIRECTORY_FLAG | 0x18),
            (0x24, 1 << 16),
            (0x28, CREATEPROCESS_MANIFEST_RESOURCE_ID),
            (0x2c, DIRECTORY_FLAG | 0x30),
            (0x3c, 1 << 16),
            (0x40, 0x409),
            (0x44, 0x48),
            (0x48, rva + 0x68),
            (0x4c, xml.len() as u32),
        ] {
            resource[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        resource[0x68..].copy_from_slice(xml);
        image
    }

    #[test]
    fn primary_manifest_uses_validated_resource_links_and_supported_os_identifiers() {
        for architecture in [Architecture::X86, Architecture::X64] {
            let win81 =
                format!(r#"<compatibility><supportedOS Id="{{{WIN81}}}"/></compatibility>"#);
            let both = format!(
                r#"<a xmlns:c="urn:schemas-microsoft-com:compatibility.v1"><c:supportedOS Id="{{{WIN81}}}"/><c:supportedOS c:ID="{{{}}}"/></a>"#,
                WIN10.to_ascii_uppercase(),
            );
            let mut utf16 = vec![0xff, 0xfe];
            utf16.extend(both.encode_utf16().flat_map(u16::to_le_bytes));
            let fake = format!(r#"<a><!-- <supportedOS Id="{{{WIN10}}}"/> --></a>"#);
            let dtd = format!(r#"<!DOCTYPE a><a><supportedOS Id="{{{WIN10}}}"/></a>"#);
            for (xml, expected) in [
                (win81.as_bytes(), VersionCompatibility::Windows81),
                (utf16.as_slice(), VersionCompatibility::Windows10),
                (fake.as_bytes(), VersionCompatibility::Unspecified),
                (dtd.as_bytes(), VersionCompatibility::Unspecified),
                (&b"<malformed>"[..], VersionCompatibility::Unspecified),
            ] {
                let bytes = image(architecture, xml);
                let parsed = PeImage::parse(&bytes, "reference.exe").unwrap();
                assert_eq!(VersionCompatibility::from_image(&parsed, &bytes), expected);
            }

            let mut bytes = image(architecture, win81.as_bytes());
            let target = 0x3600 - 0xe00 + 20;
            bytes[target..target + 4].copy_from_slice(&(DIRECTORY_FLAG | 0x4000).to_le_bytes());
            let parsed = PeImage::parse(&bytes, "reference.exe").unwrap();
            assert_eq!(
                VersionCompatibility::from_image(&parsed, &bytes),
                VersionCompatibility::Unspecified
            );
        }
    }
}
