//! Text-address helpers with the installed ws2_32 and ntdll semantics.
//!
//! `inet_addr` keeps the classic Winsock grammar: one to four parts in
//! decimal, octal or hexadecimal, a wrapping 32-bit accumulator, and any
//! whitespace as a terminator. `inet_pton` uses the strict ntdll IPv4 parser
//! and the ntdll IPv6 parser, which writes each component into the
//! destination as it goes, so a malformed string can still leave a partial
//! address behind. `inet_ntop` formats like `RtlIpv6AddressToString`. See
//! docs/native-pe/inet-address-contracts.md for the measured behavior.
use anyhow::Result;

const HEX: &[u8] = b"0123456789abcdefABCDEF";

/// Parse an `inet_addr` string. `None` means `INADDR_NONE`; the address is
/// returned in network byte order, as `inet_addr` answers.
pub(super) fn inet_addr(at: &mut impl FnMut(usize) -> Result<u8>) -> Result<Option<u32>> {
    // A string holding one space answers INADDR_ANY.
    if at(0)? == b' ' && at(1)? == 0 {
        return Ok(Some(0));
    }
    let mut parts: Vec<u32> = Vec::with_capacity(4);
    let mut index = 0;
    loop {
        if !at(index)?.is_ascii_digit() {
            return Ok(None);
        }
        let mut base = 10u64;
        if at(index)? == b'0' {
            index += 1;
            if matches!(at(index)?, b'x' | b'X') {
                base = 16;
                index += 1;
            } else {
                base = 8;
            }
        }
        let (mut value, mut digits) = (0u64, 0usize);
        loop {
            let c = at(index)?;
            let digit = match (c as char).to_digit(if base == 16 { 16 } else { 10 }) {
                Some(digit) => digit as u64,
                None => break,
            };
            if base == 8 && digit >= 8 {
                return Ok(None);
            }
            let previous = value;
            value = value * base + digit;
            if value > 0xFFFF_FFFF {
                // The native accumulator wraps; only a step that comes out smaller fails.
                let wrapped = value & 0xFFFF_FFFF;
                if wrapped < previous {
                    return Ok(None);
                }
                value = wrapped;
            }
            digits += 1;
            index += 1;
        }
        if base == 16 && digits == 0 {
            return Ok(None);
        }
        parts.push(value as u32);
        if at(index)? == b'.' {
            if parts.len() == 4 {
                return Ok(None);
            }
            index += 1;
            continue;
        }
        break;
    }
    let end = at(index)?;
    if end != 0 && !b" \t\n\x0b\x0c\r".contains(&end) {
        return Ok(None);
    }
    let limits: &[u32] = match parts.len() {
        1 => &[u32::MAX],
        2 => &[0xFF, 0xFF_FFFF],
        3 => &[0xFF, 0xFF, 0xFFFF],
        _ => &[0xFF; 4],
    };
    if parts.iter().zip(limits).any(|(part, limit)| part > limit) {
        return Ok(None);
    }
    let last = parts.len() - 1;
    let mut value = parts[last];
    for (position, part) in parts[..last].iter().enumerate() {
        value |= part << (24 - 8 * position);
    }
    Ok(Some(value.swap_bytes()))
}

/// `RtlIpv4StringToAddressA` in strict mode: four decimal parts, no leading
/// zeros. Returns the address (if the parts parsed) and the terminator index.
pub(super) fn ipv4_strict(at: &mut impl FnMut(usize) -> Result<u8>) -> Result<(Option<[u8; 4]>, usize)> {
    let mut fields: Vec<u64> = Vec::with_capacity(4);
    let mut index = 0;
    loop {
        let c = at(index)?;
        if !c.is_ascii_digit() || (c == b'0' && (at(index + 1)?.is_ascii_digit() || matches!(at(index + 1)?, b'x' | b'X'))) {
            return Ok((None, index));
        }
        let mut value = 0u64;
        while at(index)?.is_ascii_digit() {
            value = value * 10 + (at(index)? - b'0') as u64;
            if value > 0xFFFF_FFFF {
                return Ok((None, index));
            }
            index += 1;
        }
        fields.push(value);
        if at(index)? != b'.' {
            break;
        }
        if fields.len() == 4 {
            return Ok((None, index));
        }
        index += 1;
    }
    if fields.len() < 4 || fields.iter().any(|field| *field > 255) {
        return Ok((None, index));
    }
    Ok((Some([fields[0] as u8, fields[1] as u8, fields[2] as u8, fields[3] as u8]), index))
}

/// The ntdll `strtoul` for a component that starts with a hex digit.
fn strtoul(at: &mut impl FnMut(usize) -> Result<u8>, start: usize, base: u32) -> Result<(u64, usize)> {
    let mut index = start;
    if base == 16 && at(index)? == b'0' && matches!(at(index + 1)?, b'x' | b'X') {
        index += 2;
    }
    let begin = index;
    let mut value = 0u64;
    while let Some(digit) = (at(index)? as char).to_digit(base) {
        value = value.saturating_mul(base as u64).saturating_add(digit as u64);
        index += 1;
    }
    if index == begin {
        // "0x" with no hex digit converts the leading zero only.
        return Ok((0, if index > start { start + 1 } else { start }));
    }
    Ok((value.min(0xFFFF_FFFF), index))
}

fn component(at: &mut impl FnMut(usize) -> Result<u8>, index: usize, base: u32) -> Result<Option<(u32, usize)>> {
    if !HEX.contains(&at(index)?) {
        return Ok(None);
    }
    let (value, end) = strtoul(at, index, base)?;
    if end == index {
        return Ok(None);
    }
    Ok(Some((value.min(0x7FFF_FFFF) as u32, end)))
}

/// The destination of an IPv6 parse: bytes plus which of them were written.
pub(super) struct Partial {
    pub bytes: [u8; 16],
    pub written: [bool; 16],
}

impl Partial {
    fn new() -> Self {
        Self { bytes: [0; 16], written: [false; 16] }
    }
    fn put(&mut self, at: usize, value: &[u8]) {
        self.bytes[at..at + value.len()].copy_from_slice(value);
        self.written[at..at + value.len()].iter_mut().for_each(|w| *w = true);
    }
    /// Move the words after a "::" to the end and zero the gap.
    fn fill(&mut self, n_bytes: usize, gap: Option<usize>) {
        let Some(gap) = gap else { return };
        let tail = self.bytes[gap..n_bytes].to_vec();
        self.put(16 - tail.len(), &tail);
        self.put(gap, &vec![0; 16 - n_bytes]);
    }
    /// The maximal runs of written bytes, as (offset, bytes).
    pub fn runs(&self) -> Vec<(usize, Vec<u8>)> {
        let mut runs = Vec::new();
        let mut index = 0;
        while index < 16 {
            if !self.written[index] {
                index += 1;
                continue;
            }
            let start = index;
            while index < 16 && self.written[index] {
                index += 1;
            }
            runs.push((start, self.bytes[start..index].to_vec()));
        }
        runs
    }
}

/// `RtlIpv6StringToAddressA`: the parse status, the terminator index and the
/// destination bytes the native parser would have written.
pub(super) fn ipv6_parse(at: &mut impl FnMut(usize) -> Result<u8>) -> Result<(bool, usize, Partial)> {
    let mut out = Partial::new();
    let (mut index, mut n_bytes, mut n_ipv4) = (0usize, 0usize, 0u32);
    let (mut gap, mut too_big, mut leading) = (None::<usize>, false, false);
    if at(0)? == b':' {
        if at(1)? != b':' {
            return Ok((false, 0, out));
        }
        // The leading "::" writes word 0 itself, so seven more words may follow.
        out.put(0, &[0, 0]);
        (index, n_bytes, gap, leading) = (2, 2, Some(2), true);
        if component(at, index, 16)?.is_none() {
            out.fill(n_bytes, gap);
            return Ok((true, index, out));
        }
    }
    loop {
        let previous;
        if n_ipv4 == 0 && at(index)? == b':' {
            if gap.is_some() {
                return Ok((false, index, out));
            }
            index += 1;
            previous = index;
            gap = Some(n_bytes);
            if n_bytes == 14 || component(at, index, 16)?.is_none() {
                break;
            }
        } else {
            previous = index;
        }
        let compressed = gap.is_some() && !leading;
        if n_ipv4 == 0 && n_bytes <= if compressed { 10 } else { 12 } {
            if let Some((_, end)) = component(at, index, 10)? {
                if at(end)? == b'.' {
                    n_ipv4 = 1;
                }
            }
        }
        if n_ipv4 != 0 {
            let Some((value, end)) = component(at, index, 10)? else {
                return Ok((false, index, out));
            };
            index = end;
            if index - previous > 3 || value > 255 {
                too_big = true;
            } else {
                let fails = if n_ipv4 < 4 {
                    at(index)? != b'.'
                } else {
                    n_bytes < 15 && gap.is_none()
                };
                if fails {
                    return Ok((false, index, out));
                }
                out.put(n_bytes, &[value as u8]);
                n_bytes += 1;
            }
            if n_ipv4 == 4 || at(index)? != b'.' {
                break;
            }
            n_ipv4 += 1;
        } else {
            let Some((value, end)) = component(at, index, 16)? else {
                return Ok((false, index, out));
            };
            index = end;
            if at(previous)? == b'0' && matches!(at(previous + 1)?, b'x' | b'X') {
                // A "0x" word ends the address; the native terminator is the "x".
                if n_bytes < 14 && gap.is_none() {
                    return Ok((false, index, out));
                }
                out.put(n_bytes, &(value as u16).to_be_bytes());
                n_bytes += 2;
                out.fill(n_bytes, gap);
                return Ok((true, previous + 1, out));
            }
            if at(index)? != b':' && n_bytes < 14 && gap.is_none() {
                return Ok((false, index, out));
            }
            if index - previous > 4 {
                too_big = true;
            } else {
                out.put(n_bytes, &(value as u16).to_be_bytes());
            }
            n_bytes += 2;
            if at(index)? != b':' || (gap.is_some() && at(index + 1)? == b':') {
                break;
            }
        }
        if n_bytes == if compressed { 14 } else { 16 } {
            break;
        }
        if too_big {
            return Ok((false, index, out));
        }
        index += 1;
    }
    if too_big || (gap.is_none() && n_bytes < 16) {
        return Ok((false, index, out));
    }
    out.fill(n_bytes, gap);
    Ok((true, index, out))
}

fn hex_groups(words: &[u16]) -> String {
    // The first longest run of two or more zero words is compressed.
    let (mut best, mut length, mut start) = (None, 1, None);
    for (index, word) in words.iter().copied().chain([1]).enumerate() {
        match (word, start) {
            (0, None) => start = Some(index),
            (0, Some(_)) => {}
            (_, Some(begin)) => {
                if index - begin > length {
                    (best, length) = (Some(begin), index - begin);
                }
                start = None;
            }
            _ => {}
        }
    }
    let text: Vec<String> = words.iter().map(|word| format!("{word:x}")).collect();
    match best {
        None => text.join(":"),
        Some(best) => format!("{}::{}", text[..best].join(":"), text[best + length..].join(":")),
    }
}

/// `RtlIpv6AddressToStringA`: compressed hex words with the Windows dotted
/// tails for compatible, mapped, translated and ISATAP addresses.
pub(super) fn ipv6_to_string(raw: &[u8; 16]) -> String {
    let words: Vec<u16> = raw.chunks(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])).collect();
    let zero = |range: std::ops::Range<usize>| words[range].iter().all(|word| *word == 0);
    let tail = (zero(0..5) && matches!(words[5], 0 | 0xFFFF) && words[6] != 0)
        || (zero(0..4) && words[4] == 0xFFFF && words[5] == 0 && words[6] != 0)
        || (matches!(words[4], 0 | 0x200) && words[5] == 0x5EFE);
    if !tail {
        return hex_groups(&words);
    }
    let head = hex_groups(&words[..6]);
    let dotted = format!("{}.{}.{}.{}", raw[12], raw[13], raw[14], raw[15]);
    if head.ends_with("::") {
        head + &dotted
    } else {
        format!("{head}:{dotted}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(text: &[u8]) -> impl FnMut(usize) -> Result<u8> + '_ {
        move |index| Ok(text.get(index).copied().unwrap_or(0))
    }

    fn addr(text: &str) -> Option<u32> {
        inet_addr(&mut reader(text.as_bytes())).unwrap().map(u32::swap_bytes)
    }

    #[test]
    fn inet_addr_keeps_the_classic_grammar() {
        assert_eq!(addr("1.2.3.4"), Some(0x0102_0304));
        assert_eq!(addr("1.2.3"), Some(0x0102_0003));
        assert_eq!(addr("1"), Some(1));
        assert_eq!(addr("0x7f.1"), Some(0x7F00_0001));
        assert_eq!(addr("010.0.0.1"), Some(0x0800_0001));
        assert_eq!(addr("08.0.0.1"), None);
        assert_eq!(addr("1.2.3.4 junk"), Some(0x0102_0304));
        assert_eq!(addr(" 1.2.3.4"), None);
        assert_eq!(addr(" "), Some(0));
        assert_eq!(addr(""), None);
        assert_eq!(addr("5026790689"), Some(0x2B9E_BD21));
        assert_eq!(addr("4294967296"), None);
        assert_eq!(addr("1.2.65536"), None);
    }

    fn pton6(text: &str) -> (bool, usize, String) {
        let (ok, end, out) = ipv6_parse(&mut reader(text.as_bytes())).unwrap();
        let shown = (0..16)
            .map(|i| if out.written[i] { format!("{:02x}", out.bytes[i]) } else { "..".into() })
            .collect();
        (ok, end, shown)
    }

    #[test]
    fn ipv6_parse_writes_as_it_goes() {
        assert_eq!(pton6("::1").2, "00000000000000000000000000000001");
        assert_eq!(pton6("::1:2:3:4:5:6:7"), (true, 15, "00000001000200030004000500060007".into()));
        assert_eq!(pton6("1.2.3.4").2, format!("010203{}", "..".repeat(13)));
        assert_eq!(pton6("::1:2:").2, format!("000000010002{}", "..".repeat(10)));
        assert_eq!(pton6("1::2::3"), (true, 4, "00010000000000000000000000000002".into()));
        assert_eq!(pton6("fe80::1%1").1, 7);
        assert!(pton6("::ffff:1.2.3.4").0);
    }

    #[test]
    fn ipv6_text_uses_windows_tails() {
        let text = |hex: &str| {
            let raw: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect();
            ipv6_to_string(&raw.try_into().unwrap())
        };
        assert_eq!(text("00000000000000000000000000000001"), "::1");
        assert_eq!(text("00000000000000000000ffff01020304"), "::ffff:1.2.3.4");
        assert_eq!(text("0000000000000000ffff000001020304"), "::ffff:0:1.2.3.4");
        assert_eq!(text("00000000000000000000ffff00000000"), "::ffff:0:0");
        assert_eq!(text("20010db8000000000001000000000001"), "2001:db8::1:0:0:1");
        assert_eq!(text("00010000000000020000000000000003"), "1:0:0:2::3");
    }
}
