//! The Windows printf dialects, as measured on the installed msvcrt.dll,
//! ucrtbase.dll, user32.dll and shlwapi.dll.
//!
//! The formatter works on UTF-16 code units for wide output and on bytes
//! (kept in `u16`) for narrow output. Strings of the other width are
//! converted only when they are ASCII; floating-point conversions and
//! non-ASCII code-page conversions are reported as unmodeled.
use crate::crt_format::{FormatError, Result};

pub const MAX_UNITS: usize = 65536;
const MAX_ARGUMENTS: usize = 64;
const MAX_FIELD: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// msvcrt.dll sprintf, _snprintf, _vsnprintf, _snwprintf, _vsnwprintf.
    Msvcrt,
    /// msvcrt.dll swprintf_s and _snwprintf_s: the msvcrt grammar, with
    /// invalid conversions refused.
    Secure,
    /// shlwapi.dll wnsprintf: the msvcrt grammar without %n and floats.
    Shlwapi,
    /// user32.dll wsprintf: flags '-', '#' and '0', no '*' fields, no octal.
    User32,
    /// ucrtbase.dll __stdio_common_*printf. `legacy_wide` is
    /// _CRT_INTERNAL_PRINTF_LEGACY_WIDE_SPECIFIERS.
    Ucrt { legacy_wide: bool },
}

/// Supplies variadic arguments and guest strings. No guest pointer is ever
/// dereferenced by the formatter itself.
pub trait Arguments {
    fn next(&mut self) -> Result<u64>;
    fn narrow(&self, address: u64) -> Result<Vec<u8>>;
    fn wide(&self, address: u64) -> Result<Vec<u16>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rendered {
    Complete(Vec<u16>),
    /// The CRT refused the format (%n, or an invalid conversion in a
    /// secure function) after producing this prefix.
    Refused(Vec<u16>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Length {
    None,
    Short,
    Long,
    Wide,
    Quad,
    Pointer,
}

struct Spec {
    left: bool,
    plus: bool,
    space: bool,
    alternate: bool,
    zero: bool,
    width: usize,
    precision: Option<usize>,
    length: Length,
}

fn refuse(message: &'static str) -> FormatError {
    FormatError(message)
}

fn digits(units: &[u16], cursor: &mut usize) -> Result<usize> {
    let mut value = 0usize;
    while let Some(&unit) = units.get(*cursor) {
        if !(b'0' as u16..=b'9' as u16).contains(&unit) {
            break;
        }
        value = value * 10 + (unit - b'0' as u16) as usize;
        if value > MAX_FIELD {
            return Err(refuse("format field exceeds limit"));
        }
        *cursor += 1;
    }
    Ok(value)
}

fn is(units: &[u16], cursor: usize, text: &str) -> bool {
    text.bytes()
        .enumerate()
        .all(|(offset, byte)| units.get(cursor + offset) == Some(&(byte as u16)))
}

fn signed_argument(value: u64) -> i64 {
    value as u32 as i32 as i64
}

struct Formatter<'a, A: Arguments> {
    dialect: Dialect,
    wide: bool,
    pointer_width: usize,
    arguments: &'a mut A,
    consumed: usize,
    output: Vec<u16>,
}

impl<A: Arguments> Formatter<'_, A> {
    fn next(&mut self) -> Result<u64> {
        self.consumed += 1;
        if self.consumed > MAX_ARGUMENTS {
            return Err(refuse("format argument limit exceeded"));
        }
        self.arguments.next()
    }

    fn push(&mut self, units: &[u16]) -> Result<()> {
        if self.output.len() + units.len() > MAX_UNITS {
            return Err(refuse("formatted output exceeds limit"));
        }
        self.output.extend_from_slice(units);
        Ok(())
    }

    fn user32(&self) -> bool {
        self.dialect == Dialect::User32
    }

    fn secure(&self) -> bool {
        self.dialect == Dialect::Secure
    }

    /// Reads one string argument as output units, converting ASCII only.
    fn string(&mut self, address: u64, wide: bool, precision: Option<usize>) -> Result<Vec<u16>> {
        if address == 0 {
            let text: Vec<u16> = if self.user32() {
                vec![]
            } else {
                "(null)".encode_utf16().collect()
            };
            return Ok(text.into_iter().take(precision.unwrap_or(usize::MAX)).collect());
        }
        let units: Vec<u16> = if wide {
            self.arguments.wide(address)?
        } else {
            self.arguments.narrow(address)?.into_iter().map(u16::from).collect()
        };
        let units: Vec<u16> = units.into_iter().take(precision.unwrap_or(usize::MAX)).collect();
        if wide != self.wide && units.iter().any(|unit| *unit >= 0x80) {
            return Err(refuse("non-ASCII code-page string conversion is not modeled"));
        }
        Ok(units)
    }

    fn character(&self, value: u64, wide: bool) -> Result<u16> {
        let unit = if wide { value as u16 } else { value as u8 as u16 };
        if wide != self.wide && unit >= 0x80 {
            return Err(refuse("non-ASCII code-page character conversion is not modeled"));
        }
        Ok(unit)
    }

    /// Whether a string or character conversion reads wide text.
    fn wide_text(&self, conversion: u8, length: Length) -> bool {
        match length {
            Length::Short => false,
            Length::Long | Length::Wide => true,
            _ => {
                let upper = conversion.is_ascii_uppercase();
                match self.dialect {
                    Dialect::Ucrt { legacy_wide: false } => upper,
                    _ => self.wide != upper,
                }
            }
        }
    }

    fn pad(&mut self, body: Vec<u16>, spec: &Spec, zero: bool, prefix: usize) -> Result<()> {
        let fill = spec.width.saturating_sub(body.len());
        if fill == 0 {
            return self.push(&body);
        }
        if spec.left {
            self.push(&body)?;
            return self.push(&vec![b' ' as u16; fill]);
        }
        if zero {
            self.push(&body[..prefix])?;
            self.push(&vec![b'0' as u16; fill])?;
            return self.push(&body[prefix..]);
        }
        self.push(&vec![b' ' as u16; fill])?;
        self.push(&body)
    }

    fn integer(&mut self, conversion: u8, spec: &Spec) -> Result<()> {
        let quad = spec.length == Length::Quad
            || (spec.length == Length::Pointer && self.pointer_width == 8);
        let mut value = self.next()?;
        if quad && self.pointer_width == 4 {
            value = (value & 0xffff_ffff) | (self.next()? << 32);
        }
        let signed = matches!(conversion, b'd' | b'i');
        // user32 truncates 'h' only for signed conversions.
        let short = spec.length == Length::Short && (signed || !self.user32());
        let (negative, magnitude) = if quad {
            if signed && (value as i64) < 0 {
                (true, (value as i64).unsigned_abs())
            } else {
                (false, value)
            }
        } else if short {
            if signed {
                let number = value as u16 as i16 as i64;
                (number < 0, number.unsigned_abs())
            } else {
                (false, value as u16 as u64)
            }
        } else if signed {
            let number = signed_argument(value);
            (number < 0, number.unsigned_abs())
        } else {
            (false, value as u32 as u64)
        };
        let mut text = match conversion {
            b'x' => format!("{magnitude:x}"),
            b'X' => format!("{magnitude:X}"),
            b'o' => format!("{magnitude:o}"),
            _ => magnitude.to_string(),
        };
        if let Some(precision) = spec.precision {
            if precision == 0 && magnitude == 0 && !self.user32() {
                text.clear();
            }
            if text.len() < precision {
                text = "0".repeat(precision - text.len()) + &text;
            }
        }
        let mut prefix = String::new();
        if negative {
            prefix.push('-');
        } else if signed && spec.plus {
            prefix.push('+');
        } else if signed && spec.space {
            prefix.push(' ');
        }
        if spec.alternate {
            match conversion {
                b'x' | b'X' if magnitude != 0 || self.user32() => {
                    prefix.push_str(if conversion == b'x' { "0x" } else { "0X" })
                }
                b'o' if !text.starts_with('0') => text.insert(0, '0'),
                _ => {}
            }
        }
        let zero = spec.zero && !spec.left && (spec.precision.is_none() || self.user32());
        if self.user32() && spec.alternate && matches!(conversion, b'x' | b'X') {
            // wsprintf pads the digits to the width and adds "0x" outside it.
            let digits: Vec<u16> = text.encode_utf16().collect();
            let fill = spec.width.saturating_sub(digits.len() + prefix.len() - 2);
            let pad = vec![if zero { b'0' as u16 } else { b' ' as u16 }; fill];
            let sign: Vec<u16> = prefix[..prefix.len() - 2].encode_utf16().collect();
            let marker: Vec<u16> = prefix[prefix.len() - 2..].encode_utf16().collect();
            if spec.left {
                self.push(&sign)?;
                self.push(&marker)?;
                self.push(&digits)?;
                return self.push(&pad);
            }
            if zero {
                self.push(&sign)?;
                self.push(&marker)?;
                self.push(&pad)?;
                return self.push(&digits);
            }
            self.push(&pad)?;
            self.push(&sign)?;
            self.push(&marker)?;
            return self.push(&digits);
        }
        let body: Vec<u16> = (prefix.clone() + &text).encode_utf16().collect();
        self.pad(body, spec, zero, prefix.len())
    }

    fn render(&mut self, format: &[u16]) -> Result<Rendered> {
        let mut cursor = 0;
        while cursor < format.len() {
            let unit = format[cursor];
            cursor += 1;
            if unit != b'%' as u16 {
                self.push(&[unit])?;
                continue;
            }
            let start = cursor;
            let mut spec = Spec {
                left: false,
                plus: false,
                space: false,
                alternate: false,
                zero: false,
                width: 0,
                precision: None,
                length: Length::None,
            };
            let flags: &[u8] = if self.user32() { b"-#0" } else { b"-+ #0" };
            while let Some(&flag) = format.get(cursor) {
                let Some(&flag) = flags.iter().find(|f| **f as u16 == flag) else {
                    break;
                };
                match flag {
                    b'-' => spec.left = true,
                    b'+' => spec.plus = true,
                    b' ' => spec.space = true,
                    b'#' => spec.alternate = true,
                    _ => spec.zero = true,
                }
                cursor += 1;
            }
            if !self.user32() && format.get(cursor) == Some(&(b'*' as u16)) {
                cursor += 1;
                let width = signed_argument(self.next()?);
                if width < 0 {
                    spec.left = true;
                }
                spec.width = width.unsigned_abs() as usize;
                if spec.width > MAX_FIELD {
                    return Err(refuse("format field exceeds limit"));
                }
            } else {
                spec.width = digits(format, &mut cursor)?;
            }
            if format.get(cursor) == Some(&(b'.' as u16)) {
                cursor += 1;
                if !self.user32() && format.get(cursor) == Some(&(b'*' as u16)) {
                    cursor += 1;
                    let precision = signed_argument(self.next()?);
                    spec.precision = (precision >= 0).then_some(precision as usize);
                    if spec.precision.is_some_and(|n| n > MAX_FIELD) {
                        return Err(refuse("format field exceeds limit"));
                    }
                } else {
                    spec.precision = Some(digits(format, &mut cursor)?);
                }
            }
            if is(format, cursor, "I64") {
                spec.length = Length::Quad;
                cursor += 3;
            } else if is(format, cursor, "I32") {
                spec.length = Length::Long;
                cursor += 3;
            } else if !self.user32() && is(format, cursor, "ll") {
                spec.length = Length::Quad;
                cursor += 2;
            } else if !self.user32() && is(format, cursor, "hh") {
                spec.length = Length::Short;
                cursor += 2;
            } else if let Some(&unit) = format.get(cursor) {
                let length = match unit as u8 {
                    b'h' if unit < 0x80 => Some(Length::Short),
                    b'l' if unit < 0x80 => Some(Length::Long),
                    b'w' if unit < 0x80 => Some(Length::Wide),
                    b'I' if unit < 0x80 => Some(Length::Pointer),
                    b'z' | b't' if unit < 0x80 && !self.user32() => Some(Length::Pointer),
                    b't' if unit < 0x80 => Some(Length::None),
                    b'j' | b'L' if unit < 0x80 && !self.user32() => {
                        return Err(refuse("format length modifier is not modeled"));
                    }
                    _ => None,
                };
                if let Some(length) = length {
                    spec.length = length;
                    cursor += 1;
                }
            }
            if self.user32() && spec.length == Length::Pointer {
                // wsprintf accepts a bare 'I' and formats 32-bit values.
                spec.length = Length::None;
            }
            let Some(&conversion) = format.get(cursor) else {
                // A lone trailing '%' produces nothing; the secure forms refuse it.
                if self.secure() {
                    return Ok(Rendered::Refused(std::mem::take(&mut self.output)));
                }
                break;
            };
            cursor += 1;
            let ascii = if conversion < 0x80 { conversion as u8 } else { 0 };
            let decorated = cursor - 1 != start;
            match ascii {
                b'%' => {
                    if self.secure() && decorated {
                        return Ok(Rendered::Refused(std::mem::take(&mut self.output)));
                    }
                    self.push(&[b'%' as u16])?;
                }
                b'd' | b'i' | b'u' | b'x' | b'X' => self.integer(ascii, &spec)?,
                b'o' if !self.user32() => self.integer(ascii, &spec)?,
                b'p' => {
                    let mut value = self.next()?;
                    if self.pointer_width == 4 {
                        value &= 0xffff_ffff;
                    }
                    let text = format!("{value:0width$X}", width = self.pointer_width * 2);
                    let body = text.encode_utf16().collect();
                    let plain = Spec {
                        zero: false,
                        ..spec
                    };
                    self.pad(body, &plain, false, 0)?;
                }
                b'c' | b'C' => {
                    let wide = self.wide_text(ascii, spec.length);
                    let value = self.next()?;
                    let body = vec![self.character(value, wide)?];
                    let zero = spec.zero && !spec.left;
                    self.pad(body, &spec, zero, 0)?;
                }
                b's' | b'S' => {
                    let wide = self.wide_text(ascii, spec.length);
                    let address = self.next()?;
                    let body = self.string(address, wide, spec.precision)?;
                    let zero = spec.zero && !spec.left;
                    self.pad(body, &spec, zero, 0)?;
                }
                b'n' if matches!(self.dialect, Dialect::Msvcrt | Dialect::Secure) => {
                    return Ok(Rendered::Refused(std::mem::take(&mut self.output)));
                }
                b'n' if matches!(self.dialect, Dialect::Ucrt { .. }) => {
                    return Err(refuse("%n terminates the ucrt process and is not modeled"));
                }
                b'e' | b'E' | b'f' | b'F' | b'g' | b'G' | b'a' | b'A'
                    if !matches!(self.dialect, Dialect::User32 | Dialect::Shlwapi) =>
                {
                    return Err(refuse("floating-point conversions are not modeled"));
                }
                _ => {
                    // An unknown conversion is copied and consumes nothing.
                    if self.secure() {
                        return Ok(Rendered::Refused(std::mem::take(&mut self.output)));
                    }
                    self.push(&[conversion])?;
                }
            }
        }
        Ok(Rendered::Complete(std::mem::take(&mut self.output)))
    }
}

/// Renders `format` (units of the call's width) for one dialect.
pub fn render(
    format: &[u16],
    wide: bool,
    dialect: Dialect,
    pointer_width: usize,
    arguments: &mut impl Arguments,
) -> Result<Rendered> {
    if !matches!(pointer_width, 4 | 8) {
        return Err(refuse("unsupported guest pointer width"));
    }
    let mut formatter = Formatter {
        dialect,
        wide,
        pointer_width,
        arguments,
        consumed: 0,
        output: Vec::new(),
    };
    formatter.render(format)
}

/// What a bounded formatting call writes and returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    /// Units written at the start of the buffer.
    pub units: Vec<u16>,
    /// Further units written at a unit offset (the secure forms' last unit).
    pub extra: Option<(usize, u16)>,
    pub result: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// sprintf, wsprintf: unbounded, terminated. wsprintf stops at 1024 units.
    Unbounded { limit: Option<usize> },
    /// msvcrt _snprintf family: no terminator at exact fit, -1 on overflow.
    Legacy(u64),
    /// shlwapi wnsprintf: always terminated, -1 when truncated.
    Shlwapi(i64),
    /// msvcrt swprintf_s and _snwprintf_s (size, count or None for _TRUNCATE
    /// or for swprintf_s).
    Secure { size: u64, count: Option<u64>, truncate: bool },
    /// ucrt __stdio_common_vs*printf with its option bits.
    Ucrt { count: u64, options: u64 },
}

fn terminated(mut units: Vec<u16>) -> Vec<u16> {
    units.push(0);
    units
}

/// Plans the buffer write for one rendered result. `None` as the buffer means
/// a null destination.
pub fn plan(rendered: Rendered, bound: Bound, buffer_present: bool) -> Result<Write> {
    let (text, refused) = match rendered {
        Rendered::Complete(text) => (text, false),
        Rendered::Refused(text) => (text, true),
    };
    let length = text.len();
    let none = |result| Write {
        units: vec![],
        extra: None,
        result,
    };
    Ok(match bound {
        Bound::Unbounded { limit } => {
            if refused {
                return Ok(Write {
                    units: terminated(text),
                    extra: None,
                    result: -1,
                });
            }
            let shown = limit.map_or(length, |limit| length.min(limit));
            Write {
                units: terminated(text[..shown].to_vec()),
                extra: None,
                result: shown as i64,
            }
        }
        Bound::Legacy(count) => {
            if !buffer_present {
                if count != 0 {
                    return Err(refuse("null destination with a nonzero count"));
                }
                return Ok(none(if refused { -1 } else { length as i64 }));
            }
            let count = count as usize;
            if refused {
                let mut units = text;
                units.push(0);
                units.truncate(count);
                return Ok(Write {
                    units,
                    extra: None,
                    result: -1,
                });
            }
            if length < count {
                Write {
                    units: terminated(text),
                    extra: None,
                    result: length as i64,
                }
            } else if length == count {
                Write {
                    units: text,
                    extra: None,
                    result: length as i64,
                }
            } else {
                Write {
                    units: text[..count].to_vec(),
                    extra: None,
                    result: -1,
                }
            }
        }
        Bound::Shlwapi(count) => {
            if !buffer_present {
                if count != 0 {
                    return Err(refuse("null destination with a nonzero count"));
                }
                return Ok(none(-1));
            }
            if count == 0 {
                return Ok(none(-1));
            }
            if count < 0 {
                return Ok(Write {
                    units: vec![0],
                    extra: None,
                    result: -1,
                });
            }
            let count = count as usize;
            if length < count {
                Write {
                    units: terminated(text),
                    extra: None,
                    result: length as i64,
                }
            } else {
                Write {
                    units: terminated(text[..count - 1].to_vec()),
                    extra: None,
                    result: -1,
                }
            }
        }
        Bound::Secure {
            size,
            count,
            truncate,
        } => {
            if !buffer_present || size == 0 {
                return Err(refuse("secure formatting without a destination is not modeled"));
            }
            let size = size as usize;
            // _snwprintf_s with a count below the size formats into count + 1 units
            // and reports truncation without the invalid-parameter path.
            let (capacity, counted) = match count {
                Some(count) if (count as usize) < size => (count as usize + 1, true),
                _ => (size, false),
            };
            let last = Some((capacity - 1, 0));
            if refused {
                let mut units: Vec<u16> = text.into_iter().take(capacity - 1).collect();
                if units.is_empty() {
                    units.push(0);
                } else {
                    units[0] = 0;
                }
                return Ok(Write {
                    units,
                    extra: last,
                    result: -1,
                });
            }
            if length < capacity {
                Write {
                    units: terminated(text),
                    extra: last,
                    result: length as i64,
                }
            } else {
                let mut units = text[..capacity - 1].to_vec();
                if !counted && !truncate {
                    if let Some(first) = units.first_mut() {
                        *first = 0;
                    } else {
                        units.push(0);
                    }
                }
                Write {
                    units,
                    extra: last,
                    result: -1,
                }
            }
        }
        Bound::Ucrt { count, options } => {
            if refused {
                return Err(refuse("ucrt refused format is not modeled"));
            }
            let legacy_termination = options & 1 != 0;
            let standard = options & 2 != 0;
            if legacy_termination && standard {
                return Err(refuse("ucrt option combination is not modeled"));
            }
            if !buffer_present {
                if count != 0 {
                    return Err(refuse("null destination with a nonzero count"));
                }
                return Ok(none(length as i64));
            }
            if count == 0 {
                return Ok(none(if standard { length as i64 } else { -1 }));
            }
            let count = usize::try_from(count).unwrap_or(usize::MAX);
            if length < count {
                return Ok(Write {
                    units: terminated(text),
                    extra: None,
                    result: length as i64,
                });
            }
            if legacy_termination {
                let shown = text[..count.min(length)].to_vec();
                Write {
                    units: shown,
                    extra: None,
                    result: if length == count { length as i64 } else { -1 },
                }
            } else {
                Write {
                    units: terminated(text[..count - 1].to_vec()),
                    extra: None,
                    result: if standard { length as i64 } else { -2 },
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Values {
        values: Vec<u64>,
        strings: Vec<(u64, &'static str)>,
        index: usize,
    }
    impl Arguments for Values {
        fn next(&mut self) -> Result<u64> {
            self.index += 1;
            Ok(*self.values.get(self.index - 1).unwrap_or(&0))
        }
        fn narrow(&self, address: u64) -> Result<Vec<u8>> {
            let text = self.strings.iter().find(|(a, _)| *a == address).unwrap().1;
            Ok(text.as_bytes().to_vec())
        }
        fn wide(&self, address: u64) -> Result<Vec<u16>> {
            let text = self.strings.iter().find(|(a, _)| *a == address).unwrap().1;
            Ok(text.encode_utf16().collect())
        }
    }

    fn run(dialect: Dialect, wide: bool, format: &str, values: &[u64]) -> String {
        let mut arguments = Values {
            values: values.to_vec(),
            strings: vec![(0x100, "abc"), (0x200, "na"), (0x300, "wi"), (0x400, "xyz")],
            index: 0,
        };
        let units: Vec<u16> = format.encode_utf16().collect();
        match render(&units, wide, dialect, 4, &mut arguments).unwrap() {
            Rendered::Complete(text) => String::from_utf16(&text).unwrap(),
            Rendered::Refused(text) => format!("REFUSED:{}", String::from_utf16(&text).unwrap()),
        }
    }

    #[test]
    fn msvcrt_and_user32_integer_rules_match_the_installed_windows() {
        let m = |f, v: &[u64]| run(Dialect::Msvcrt, false, f, v);
        let u = |f, v: &[u64]| run(Dialect::User32, false, f, v);
        let neg = |n: i64| n as u64;
        assert_eq!(m("%d|%i|%u|%u", &[neg(-5), 7, neg(-1), 3000000000]), "-5|7|4294967295|3000000000");
        assert_eq!(m("%x|%X|%o|%#x|%#X|%#o", &[255, 255, 8, 255, 255, 8]), "ff|FF|10|0xff|0XFF|010");
        assert_eq!(u("%x|%X|%o|%#x|%#X|%#o", &[255, 255, 8, 255, 255, 8]), "ff|FF|o|0x8|0XFF|o");
        assert_eq!(m("%5d|%-5d|%05d|%+d|% d|%.3d", &[42; 6]), "   42|42   |00042|+42| 42|042");
        assert_eq!(u("%5d|%-5d|%05d|%+d|% d|%.3d", &[42; 6]), "   42|42   |00042|+d| d|042");
        assert_eq!(
            m("%8.3d|%-08d|%05d|%+05d|% 5d", &[42, 42, neg(-42), 42, 42]),
            "     042|42      |-0042|+0042|   42"
        );
        assert_eq!(
            u("%8.3d|%-08d|%05d|%+05d|% 5d", &[42, 42, neg(-42), 42, 42]),
            "     042|42      |-0042|+05d| 5d"
        );
        assert_eq!(m("[%.0d|%5.0d|%.0x|%#.0x]", &[0; 4]), "[|     ||]");
        assert_eq!(u("[%.0d|%5.0d|%.0x|%#.0x]", &[0; 4]), "[0|    0|0|0x0]");
        assert_eq!(m("%#x|%#o|%#5x|%#05x|%#.3x", &[0, 0, 10, 10, 10]), "0|0|  0xa|0x00a|0x00a");
        assert_eq!(u("%#x|%#o|%#5x|%#05x|%#.3x", &[0, 0, 10, 10, 10]), "0x0|o|    0x0|0x0000a|0x00a");
        assert_eq!(
            m("%hd|%hu|%hx|%ld|%lx", &[0x12345, 0x1fffe, 0x12345, neg(-2), 0xabcdef]),
            "9029|65534|2345|-2|abcdef"
        );
        assert_eq!(
            u("%hd|%hu|%hx|%ld|%lx", &[0x12345, 0x1fffe, 0x12345, neg(-2), 0xabcdef]),
            "9029|131070|12345|-2|abcdef"
        );
        let big = (-1234567890123i64) as u64;
        let halves = [big & 0xffffffff, big >> 32, big & 0xffffffff, big >> 32];
        assert_eq!(m("%I64d|%I64x", &halves), "-1234567890123|fffffee08e04fb35");
        assert_eq!(u("%I64d|%I64x", &halves), "-1234567890123|fffffee08e04fb35");
        assert_eq!(m("%lld|%llu", &halves), "-1234567890123|18446742839141661493");
        assert_eq!(u("%lld|%llu", &halves), "ld|lu");
        assert_eq!(m("%p|%p", &[0x1234, 0]), "00001234|00000000");
        assert_eq!(u("%p|%p", &[0x1234, 0]), "00001234|00000000");
        assert_eq!(m("%*d|%-*d|%.*d|%*.*d", &[5, 1, 5, 2, 4, 3, 6, 2, 4]), "    1|2    |0003|    04");
        assert_eq!(u("%*d|%-*d|%.*d|%*.*d", &[5, 1, 5, 2, 4, 3, 6, 2, 4]), "*d|*d|*d|*.*d");
        assert_eq!(m("%*d|%.*d|%.*s", &[neg(-4), 7, neg(-2), 9, 1, 0x400]), "7   |9|x");
        assert_eq!(u("%u%%|%%%d|%5%|%-5%|", &[1, 2]), "1%|%2|%|%|");
        assert_eq!(m("%q|%y|%", &[1, 2]), "q|y|");
        assert_eq!(m("%X|%x", &[0xDEADBEEF, 0xDEADBEEF]), "DEADBEEF|deadbeef");
        assert_eq!(run(Dialect::Shlwapi, false, "%e|%f|%g", &[]), "e|f|g");
        assert_eq!(u("%n|%d", &[0, 1]), "n|0");
        assert_eq!(m("%n|%d", &[0, 1]), "REFUSED:");
    }

    #[test]
    fn strings_characters_and_wide_specifiers_follow_each_dialect() {
        let m = |f, v: &[u64]| run(Dialect::Msvcrt, false, f, v);
        assert_eq!(m("%s|%5s|%-5s|%.2s|%5.1s", &[0x100; 5]), "abc|  abc|abc  |ab|    a");
        assert_eq!(m("%c|%3c|%-3c|%%|%05s", &[65, 66, 67, 0x200]), "A|  B|C  |%|000na");
        assert_eq!(m("%hs|%ls|%S|%hc|%lc|%C", &[0x200, 0x300, 0x300, 104, 76, 85]), "na|wi|wi|h|L|U");
        assert_eq!(m("%s|%.3s", &[0, 0]), "(null)|(nu");
        assert_eq!(run(Dialect::User32, false, "%s|%.3s", &[0, 0]), "|");
        assert_eq!(run(Dialect::Msvcrt, true, "%s|%S", &[0x300, 0x200]), "wi|na");
        assert_eq!(run(Dialect::Ucrt { legacy_wide: false }, true, "%S|%hs|%ls", &[0x300, 0x200, 0x300]), "wi|na|wi");
        assert_eq!(run(Dialect::Ucrt { legacy_wide: true }, true, "%s", &[0x300]), "wi");
        assert_eq!(run(Dialect::Secure, true, "1%%|%5%|", &[]), "REFUSED:1%|");
        assert_eq!(run(Dialect::Secure, true, "x%qy", &[]), "REFUSED:x");
    }

    #[test]
    fn bounded_writes_match_the_installed_windows() {
        let text: Vec<u16> = "ab7c".encode_utf16().collect();
        let done = || Rendered::Complete(text.clone());
        let w = |units: &str, result| Write {
            units: units.encode_utf16().collect(),
            extra: None,
            result,
        };
        assert_eq!(plan(done(), Bound::Legacy(4), true).unwrap(), w("ab7c", 4));
        assert_eq!(plan(done(), Bound::Legacy(1), true).unwrap(), w("a", -1));
        assert_eq!(plan(done(), Bound::Legacy(5), true).unwrap(), w("ab7c\0", 4));
        assert_eq!(plan(done(), Bound::Legacy(0), false).unwrap(), w("", 4));
        assert_eq!(plan(done(), Bound::Shlwapi(4), true).unwrap(), w("ab7\0", -1));
        assert_eq!(plan(done(), Bound::Shlwapi(-1), true).unwrap(), w("\0", -1));
        assert_eq!(plan(done(), Bound::Shlwapi(0), false).unwrap(), w("", -1));
        let secure = |size, count, truncate| {
            plan(done(), Bound::Secure { size, count, truncate }, true).unwrap()
        };
        let s = |units: &str, last: usize, result| Write {
            units: units.encode_utf16().collect(),
            extra: Some((last, 0)),
            result,
        };
        assert_eq!(secure(4, None, false), s("\0b7", 3, -1));
        assert_eq!(secure(6, None, false), s("ab7c\0", 5, 4));
        assert_eq!(secure(5, Some(3), false), s("ab7", 3, -1));
        assert_eq!(secure(4, Some(4), false), s("\0b7", 3, -1));
        assert_eq!(secure(6, Some(4), false), s("ab7c\0", 4, 4));
        assert_eq!(secure(4, None, true), s("ab7", 3, -1));
        let ucrt = |count, options| plan(done(), Bound::Ucrt { count, options }, true).unwrap();
        assert_eq!(ucrt(4, 0), w("ab7\0", -2));
        assert_eq!(ucrt(1, 0), w("\0", -2));
        assert_eq!(ucrt(0, 0), w("", -1));
        assert_eq!(ucrt(4, 1), w("ab7c", 4));
        assert_eq!(ucrt(1, 1), w("a", -1));
        assert_eq!(ucrt(4, 2), w("ab7\0", 4));
        assert_eq!(ucrt(0, 2), w("", 4));
        let long: Vec<u16> = vec![b'z' as u16; 1050];
        let wsprintf = plan(Rendered::Complete(long), Bound::Unbounded { limit: Some(1024) }, true).unwrap();
        assert_eq!((wsprintf.units.len(), wsprintf.result), (1025, 1024));
    }
}
