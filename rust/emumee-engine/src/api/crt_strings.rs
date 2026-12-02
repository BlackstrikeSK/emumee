//! Legacy CRT string, case, span, tokenizer, radix and narrow/wide conversion
//! models. Byte and code-unit work only: no host libc, host locale or guest
//! pointer conversion, and every scan and write is bounded.
use super::*;
use anyhow::Context;
use emumee_core::codepage::{map_case_ansi_byte as fold_ansi_byte, map_case_unit as fold};
use emumee_core::virtual_memory as vm;

/// Characters scanned or produced by one call, as the frozen CRT extension bounds it.
const MAX_CHARS: u64 = 8192;
/// Bytes one secure copy may produce.
const MAX_OUTPUT: u64 = 65536;
/// The frozen bulk-memory hook accepts this much input in bounded chunks.
const MAX_FOLDED_BYTES: u64 = 32 * 1024 * 1024;
const EINVAL: u64 = 22;
const ERANGE: u64 = 34;
const STRUNCATE: u64 = 80;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    Concat { wide: bool, bounded: bool },
    ConcatSecure,
    CopySecure,
    Span { wide: bool, inside: bool },
    Search { wide: bool },
    Token,
    MemoryFold,
    FoldCompare { wide: bool, bounded: bool },
    FoldInPlace { wide: bool, upper: bool },
    FoldUnit { wide: bool, upper: bool },
    Digit { wide: bool },
    Integer,
    Radix { wide: bool, signed: bool },
    WideToBytes,
    BytesToWideSecure,
    ByteToWide,
    Date(bool),
    Locale(bool),
}
pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    if !matches!(
        module,
        "msvcrt"
            | "ucrtbase"
            | "api-ms-win-crt-private-l1-1-0"
            | "api-ms-win-crt-string-l1-1-0"
            | "api-ms-win-crt-convert-l1-1-0"
            | "api-ms-win-crt-locale-l1-1-0"
    ) {
        return None;
    }
    let name = name.strip_prefix("_o_").unwrap_or(name);
    Some(match name {
        "strcat" | "wcscat" => (
            Call::Concat {
                wide: name.starts_with('w'),
                bounded: false,
            },
            2,
            T::Pointer,
        ),
        "strncat" | "wcsncat" => (
            Call::Concat {
                wide: name.starts_with('w'),
                bounded: true,
            },
            3,
            T::Pointer,
        ),
        "strncat_s" => (Call::ConcatSecure, 4, T::U32),
        "strncpy_s" => (Call::CopySecure, 4, T::U32),
        "strcspn" | "wcscspn" => (
            Call::Span {
                wide: name.starts_with('w'),
                inside: false,
            },
            2,
            T::Pointer,
        ),
        "strspn" | "wcsspn" => (
            Call::Span {
                wide: name.starts_with('w'),
                inside: true,
            },
            2,
            T::Pointer,
        ),
        "strstr" | "wcsstr" => (
            Call::Search {
                wide: name.starts_with('w'),
            },
            2,
            T::Pointer,
        ),
        "wcstok" => (Call::Token, 2, T::Pointer),
        "_memicmp" => (Call::MemoryFold, 3, T::U32),
        "_stricmp" | "_strcmpi" => (
            Call::FoldCompare {
                wide: false,
                bounded: false,
            },
            2,
            T::U32,
        ),
        "_wcsicmp" => (
            Call::FoldCompare {
                wide: true,
                bounded: false,
            },
            2,
            T::U32,
        ),
        "_strnicmp" => (
            Call::FoldCompare {
                wide: false,
                bounded: true,
            },
            3,
            T::U32,
        ),
        "_wcsnicmp" => (
            Call::FoldCompare {
                wide: true,
                bounded: true,
            },
            3,
            T::U32,
        ),
        "_strlwr" => (
            Call::FoldInPlace {
                wide: false,
                upper: false,
            },
            1,
            T::Pointer,
        ),
        "_strupr" => (
            Call::FoldInPlace {
                wide: false,
                upper: true,
            },
            1,
            T::Pointer,
        ),
        "_wcsupr" => (
            Call::FoldInPlace {
                wide: true,
                upper: true,
            },
            1,
            T::Pointer,
        ),
        "tolower" => (
            Call::FoldUnit {
                wide: false,
                upper: false,
            },
            1,
            T::U32,
        ),
        "toupper" => (
            Call::FoldUnit {
                wide: false,
                upper: true,
            },
            1,
            T::U32,
        ),
        "towupper" => (
            Call::FoldUnit {
                wide: true,
                upper: true,
            },
            1,
            T::U32,
        ),
        "towlower" => (
            Call::FoldUnit {
                wide: true,
                upper: false,
            },
            1,
            T::U32,
        ),
        "isdigit" | "iswdigit" => (
            Call::Digit {
                wide: name == "iswdigit",
            },
            1,
            T::U32,
        ),
        "atoi" => (Call::Integer, 1, T::U32),
        "_itoa" | "_ltoa" => (
            Call::Radix {
                wide: false,
                signed: true,
            },
            3,
            T::Pointer,
        ),
        "_itow" => (
            Call::Radix {
                wide: true,
                signed: true,
            },
            3,
            T::Pointer,
        ),
        "_ultow" => (
            Call::Radix {
                wide: true,
                signed: false,
            },
            3,
            T::Pointer,
        ),
        "wcstombs" => (Call::WideToBytes, 3, T::Pointer),
        "mbstowcs_s" => (Call::BytesToWideSecure, 5, T::U32),
        "mbtowc" => (Call::ByteToWide, 3, T::U32),
        "_strdate" => (Call::Date(false), 1, T::Pointer),
        "_strtime" => (Call::Date(true), 1, T::Pointer),
        "setlocale" => (Call::Locale(false), 2, T::Pointer),
        "_wsetlocale" => (Call::Locale(true), 2, T::Pointer),
        _ => return None,
    })
}
#[derive(Default)]
pub(super) struct State {
    /// Per-thread wcstok continuation, as the legacy two-argument form needs.
    tokens: std::collections::BTreeMap<u64, u64>,
    /// Locale name per LC_* category, index one through five.
    categories: [Option<String>; 6],
    /// Separate owned narrow and wide buffers, shared by categories.
    locale_storage: [Option<(u64, u64)>; 2],
}
fn width(wide: bool) -> u64 {
    if wide { 2 } else { 1 }
}
/// Reads one NUL-terminated guest string as code units, bounded by MAX_CHARS.
fn units(engine: &Unicorn<Trace>, at: u64, wide: bool, limit: u64) -> Result<Vec<u16>> {
    ensure!(at != 0, "CRT string pointer is null");
    let step = width(wide);
    let mut out = Vec::new();
    for index in 0..limit.min(MAX_CHARS) {
        let address = at
            .checked_add(index * step)
            .context("CRT string pointer overflow")?;
        let bytes = read(engine, address, step)?;
        let unit = if wide {
            u16::from_le_bytes([bytes[0], bytes[1]])
        } else {
            u16::from(bytes[0])
        };
        if unit == 0 {
            return Ok(out);
        }
        out.push(unit);
    }
    if limit <= MAX_CHARS {
        return Ok(out);
    }
    bail!("CRT string exceeds the {MAX_CHARS} character bound")
}
fn encode(value: &[u16], wide: bool) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(value.len() * width(wide) as usize + 2);
    for unit in value {
        if wide {
            bytes.extend(unit.to_le_bytes());
        } else {
            bytes.push(*unit as u8);
        }
    }
    bytes.extend(std::iter::repeat_n(0, width(wide) as usize));
    bytes
}
fn put(engine: &mut Unicorn<Trace>, at: u64, bytes: &[u8]) -> Result<()> {
    require(engine, at, bytes.len() as u64, P::WRITE)?;
    crate::cpu::write(engine, at, bytes)
}
fn narrow_prefix(engine: &Unicorn<Trace>, at: u64, limit: u64) -> Result<Vec<u8>> {
    let mut prefix = Vec::new();
    for offset in 0..limit {
        let address = at
            .checked_add(offset)
            .context("CRT string pointer overflow")?;
        let unit = byte(engine, address)?;
        if unit == 0 {
            break;
        }
        prefix.push(unit);
    }
    Ok(prefix)
}

fn truncate_count(architecture: Architecture) -> u64 {
    match architecture {
        Architecture::X86 => u64::from(u32::MAX),
        Architecture::X64 => u64::MAX,
    }
}

fn secure_narrow_string(engine: &mut Unicorn<Trace>, args: &[u64], append: bool) -> u64 {
    let (destination, capacity, source, count) = (args[0], args[1], args[2], args[3]);
    let (invalid, inaccessible) = if append {
        (
            "strncat_s: invalid guest string arguments",
            "strncat_s: inaccessible guest string",
        )
    } else {
        (
            "strncpy_s: invalid guest string arguments",
            "strncpy_s: inaccessible guest string",
        )
    };
    if destination == 0 || source == 0 || !(1..=MAX_OUTPUT).contains(&capacity) {
        return winstrings::unsupported(engine, invalid, EINVAL);
    }
    let truncate = count == truncate_count(engine.get_data().architecture);
    let outcome = (|| -> Result<u64> {
        require(engine, destination, capacity, P::WRITE)?;
        let offset = if append {
            let length = narrow_prefix(engine, destination, capacity)?.len() as u64;
            if length == capacity {
                return Ok(winstrings::unsupported(engine, invalid, EINVAL));
            }
            length
        } else {
            0
        };
        let room = capacity - offset - 1;
        let limit = if truncate {
            room + 1
        } else {
            count.min(room + 1)
        };
        let mut output = narrow_prefix(engine, source, limit)?;
        let shortened = output.len() as u64 > room;
        if shortened && !truncate {
            put(engine, destination, &[0])?;
            return Ok(ERANGE);
        }
        output.truncate(room as usize);
        output.push(0);
        put(engine, destination + offset, &output)?;
        Ok(if shortened { STRUNCATE } else { 0 })
    })();
    outcome.unwrap_or_else(|_| winstrings::unsupported(engine, inaccessible, EINVAL))
}

fn secure_bytes_to_wide(engine: &mut Unicorn<Trace>, args: &[u64]) -> Result<u64> {
    let (count_out, destination, capacity, source, count) =
        (args[0], args[1], args[2], args[3], args[4]);
    let architecture = engine.get_data().architecture;
    let truncate = count == truncate_count(architecture);
    let query = destination == 0;
    let (status, image, converted_count) = if source == 0 || query != (capacity == 0) {
        (EINVAL, None, 0)
    } else {
        let requested = if query {
            MAX_CHARS + 1
        } else if truncate {
            capacity
        } else {
            count.min(capacity)
        };
        let prefix = narrow_prefix(engine, source, requested.min(MAX_CHARS + 1))?;
        ensure!(
            prefix.len() as u64 <= MAX_CHARS,
            "CRT conversion exceeds the configured character bound"
        );
        ensure!(
            prefix.is_ascii(),
            "CRT narrow conversion outside invariant ASCII is not modeled"
        );
        if query {
            (0, None, prefix.len() as u64 + 1)
        } else if prefix.len() as u64 == capacity && !truncate {
            (ERANGE, Some(vec![0, 0]), 0)
        } else {
            let kept = (prefix.len() as u64).min(capacity - 1) as usize;
            let mut image = Vec::with_capacity(2 * (kept + 1));
            for value in &prefix[..kept] {
                image.extend([*value, 0]);
            }
            image.extend([0, 0]);
            let status = if kept < prefix.len() { STRUNCATE } else { 0 };
            (status, Some(image), kept as u64 + 1)
        }
    };

    let count_bytes = architecture.width();
    if count_out != 0 {
        require(engine, count_out, count_bytes as u64, P::WRITE)?;
    }
    if let Some(bytes) = &image {
        require(engine, destination, bytes.len() as u64, P::WRITE)?;
        if count_out != 0 {
            let count_end = count_out
                .checked_add(count_bytes as u64)
                .context("CRT count range overflow")?;
            let destination_end = destination
                .checked_add(bytes.len() as u64)
                .context("CRT conversion range overflow")?;
            ensure!(
                count_out >= destination_end || destination >= count_end,
                "CRT conversion count and destination overlap"
            );
        }
        crate::cpu::write(engine, destination, bytes)?;
    }
    if count_out != 0 {
        crate::cpu::write(
            engine,
            count_out,
            &converted_count.to_le_bytes()[..count_bytes],
        )?;
    }
    Ok(status)
}
fn ordering(left: &[u16], right: &[u16]) -> u64 {
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        if a != b {
            return (i64::from(a) - i64::from(b)) as i32 as u32 as u64;
        }
    }
    0
}
fn folded(value: &[u16]) -> Vec<u16> {
    value.iter().map(|unit| fold(*unit, false)).collect()
}
fn radix_text(value: u64, radix: u64, signed: bool) -> Option<Vec<u16>> {
    if !(2..=36).contains(&radix) {
        return None;
    }
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let truncated = value as u32;
    let (negative, mut magnitude) = if signed && radix == 10 && (truncated as i32) < 0 {
        (true, (truncated as i32).unsigned_abs() as u64)
    } else {
        (false, u64::from(truncated))
    };
    let mut digits = Vec::new();
    while magnitude != 0 {
        digits.push(u16::from(ALPHABET[(magnitude % radix) as usize]));
        magnitude /= radix;
    }
    if digits.is_empty() {
        digits.push(u16::from(b'0'));
    }
    if negative {
        digits.push(u16::from(b'-'));
    }
    digits.reverse();
    Some(digits)
}
/// The one persona clock, rendered as the CRT's fixed-width date and time
/// strings. No host date, timezone or DST rule is consulted.
fn clock_text(engine: &Unicorn<Trace>, time: bool) -> Result<Vec<u8>> {
    let clock = &engine.get_data().clock;
    let local =
        emumee_core::kernel_time::local_time(clock.utc_filetime as i64, clock.utc_offset_minutes)
            .map_err(anyhow::Error::msg)?;
    let fields = emumee_core::kernel_time::time_fields(local).map_err(anyhow::Error::msg)?;
    let text = if time {
        format!(
            "{:02}:{:02}:{:02}",
            fields.hour, fields.minute, fields.second
        )
    } else {
        format!(
            "{:02}/{:02}/{:02}",
            fields.month,
            fields.day,
            fields.year.rem_euclid(100)
        )
    };
    let mut bytes = text.into_bytes();
    bytes.push(0);
    Ok(bytes)
}
pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "CRT string APIs require a user process"
    );
    match call {
        Call::Concat { wide, bounded } => {
            let step = width(wide);
            let mut destination = units(engine, args[0], wide, MAX_CHARS)?;
            let limit = if bounded { args[2] } else { MAX_CHARS };
            let source = units(engine, args[1], wide, limit)?;
            ensure!(
                destination.len() + source.len() <= MAX_CHARS as usize,
                "CRT concatenation exceeds the string bound"
            );
            let at = args[0] + destination.len() as u64 * step;
            destination.extend(source.iter().copied());
            put(
                engine,
                at,
                &encode(&destination[destination.len() - source.len()..], wide),
            )?;
            Ok(args[0])
        }
        Call::ConcatSecure | Call::CopySecure => {
            // Classify inaccessible buffers before publishing any output.
            Ok(secure_narrow_string(
                engine,
                args,
                call == Call::ConcatSecure,
            ))
        }
        Call::Span { wide, inside } => {
            let set = units(engine, args[1], wide, MAX_CHARS)?;
            let source = units(engine, args[0], wide, MAX_CHARS)?;
            let mut index = 0;
            while index < source.len() && set.contains(&source[index]) == inside {
                index += 1;
            }
            Ok(index as u64)
        }
        Call::Search { wide } => {
            let haystack = units(engine, args[0], wide, MAX_CHARS)?;
            let needle = units(engine, args[1], wide, MAX_CHARS)?;
            if needle.is_empty() {
                return Ok(args[0]);
            }
            Ok(haystack
                .windows(needle.len())
                .position(|window| window == needle.as_slice())
                .map_or(0, |at| args[0] + at as u64 * width(wide)))
        }
        // Legacy two-argument wcstok keeps its continuation per guest thread and
        // overwrites each delimiter it consumes.
        Call::Token => {
            if args[1] == 0 {
                return Ok(winstrings::unsupported(
                    engine,
                    "wcstok: invalid tokenizer state or delimiter",
                    0,
                ));
            }
            let thread = crate::threads::thread_address(engine);
            let start = if args[0] != 0 {
                args[0]
            } else {
                engine
                    .get_data()
                    .apis
                    .crt_strings
                    .tokens
                    .get(&thread)
                    .copied()
                    .unwrap_or(0)
            };
            if start == 0 {
                return Ok(0);
            }
            let outcome = (|| -> Result<(u64, u64)> {
                let separators = units(engine, args[1], true, MAX_CHARS + 1)?;
                let mut token = None;
                for index in 0..MAX_CHARS {
                    let address = start
                        .checked_add(index * 2)
                        .context("wcstok pointer overflow")?;
                    let bytes = read(engine, address, 2)?;
                    let unit = u16::from_le_bytes([bytes[0], bytes[1]]);
                    if unit == 0 {
                        return Ok((token.unwrap_or(0), 0));
                    }
                    if separators.contains(&unit) {
                        if let Some(token) = token {
                            let next = address.checked_add(2).context("wcstok cursor overflow")?;
                            put(engine, address, &[0, 0])?;
                            return Ok((token, next));
                        }
                    } else {
                        token.get_or_insert(address);
                    }
                }
                bail!("wcstok exceeds the character bound")
            })();
            let tokens = &mut engine.get_data_mut().apis.crt_strings.tokens;
            match outcome {
                Ok((token, next)) => {
                    if next == 0 {
                        tokens.remove(&thread);
                    } else {
                        tokens.insert(thread, next);
                    }
                    Ok(token)
                }
                Err(_) => {
                    tokens.remove(&thread);
                    Ok(winstrings::unsupported(
                        engine,
                        "wcstok: inaccessible or unterminated guest string",
                        0,
                    ))
                }
            }
        }
        // The legacy CRT compares exactly the requested byte count, NULs
        // included, folding invariant ASCII only.
        Call::MemoryFold => {
            ensure!(
                args[2] <= MAX_FOLDED_BYTES,
                "CRT folded comparison exceeds the transfer bound"
            );
            if args[2] == 0 {
                return Ok(0);
            }
            for address in &args[..2] {
                ensure!(
                    *address != 0 && address.checked_add(args[2]).is_some(),
                    "CRT folded comparison has an invalid guest range"
                );
            }
            for offset in (0..args[2]).step_by(MAX_OUTPUT as usize) {
                let count = (args[2] - offset).min(MAX_OUTPUT);
                let left = read(engine, args[0] + offset, count)?;
                let right = read(engine, args[1] + offset, count)?;
                for (a, b) in left.iter().zip(right.iter()) {
                    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
                    if a != b {
                        return Ok((i32::from(a) - i32::from(b)) as u32 as u64);
                    }
                }
            }
            Ok(0)
        }
        Call::FoldCompare { wide, bounded } => {
            let limit = if bounded { args[2] } else { MAX_CHARS };
            if limit == 0 {
                return Ok(0);
            }
            let left = folded(&units(engine, args[0], wide, limit.min(MAX_CHARS))?);
            let right = folded(&units(engine, args[1], wide, limit.min(MAX_CHARS))?);
            Ok(ordering(&left, &right))
        }
        Call::FoldInPlace { wide, upper } => {
            let source = units(engine, args[0], wide, MAX_CHARS)?;
            let mapped: Vec<u16> = if wide {
                source.into_iter().map(|unit| fold(unit, upper)).collect()
            } else {
                source
                    .into_iter()
                    .map(|unit| u16::from(fold_ansi_byte(unit as u8, upper)))
                    .collect()
            };
            // The terminator already present stays; only the units change.
            let bytes = encode(&mapped, wide);
            put(
                engine,
                args[0],
                &bytes[..bytes.len() - width(wide) as usize],
            )?;
            Ok(args[0])
        }
        Call::FoldUnit { wide, upper } => {
            let value = if wide {
                args[0] & 0xffff
            } else {
                u64::from(args[0] as u32)
            };
            if !wide && value > 0x7f {
                // Outside invariant ASCII the narrow classification depends on a
                // locale this profile does not model.
                return Ok(value);
            }
            Ok(u64::from(fold(value as u16, upper)))
        }
        Call::Digit { wide } => {
            let value = if wide {
                args[0] as u16 as u32
            } else {
                args[0] as u32
            };
            Ok(u64::from((0x30..=0x39).contains(&value)))
        }
        Call::Integer => {
            let text = units(engine, args[0], false, MAX_CHARS)?;
            let mut index = 0;
            while matches!(text.get(index), Some(0x09..=0x0d | 0x20)) {
                index += 1;
            }
            let negative = text.get(index) == Some(&u16::from(b'-'));
            if negative || text.get(index) == Some(&u16::from(b'+')) {
                index += 1;
            }
            let mut value: i64 = 0;
            while index < text.len() && (0x30..=0x39).contains(&text[index]) {
                value = value
                    .saturating_mul(10)
                    .saturating_add(i64::from(text[index] - 0x30));
                index += 1;
            }
            if negative {
                value = -value;
            }
            Ok(value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32 as u32 as u64)
        }
        Call::Radix { wide, signed } => {
            let Some(digits) = radix_text(args[0], args[2], signed) else {
                return Ok(0);
            };
            put(engine, args[1], &encode(&digits, wide))?;
            Ok(args[1])
        }
        Call::WideToBytes => {
            let query = args[0] == 0;
            let limit = if query { MAX_CHARS + 1 } else { args[2] };
            if limit == 0 {
                return Ok(0);
            }
            let source = units(engine, args[1], true, limit)?;
            ensure!(
                source.iter().all(|unit| *unit <= 0x7f),
                "CRT wide conversion outside invariant ASCII is not modeled"
            );
            if !query {
                let mut bytes = encode(&source, false);
                if source.len() as u64 == limit {
                    bytes.pop();
                }
                put(engine, args[0], &bytes)?;
            }
            Ok(source.len() as u64)
        }
        Call::BytesToWideSecure => secure_bytes_to_wide(engine, args),
        Call::ByteToWide => {
            if args[1] == 0 {
                return Ok(0);
            }
            if args[2] == 0 {
                return Ok(u64::from(u32::MAX));
            }
            let failed = u64::from(u32::MAX);
            let inaccessible = "mbtowc: inaccessible guest buffer";
            let Ok(value) = byte(engine, args[1]) else {
                return Ok(winstrings::unsupported(engine, inaccessible, failed));
            };
            if !value.is_ascii() {
                return Ok(winstrings::unsupported(
                    engine,
                    "mbtowc: non-ASCII CRT locale conversion",
                    failed,
                ));
            }
            if args[0] != 0 && put(engine, args[0], &[value, 0]).is_err() {
                return Ok(winstrings::unsupported(engine, inaccessible, failed));
            }
            Ok(u64::from(value != 0))
        }
        Call::Date(time) => {
            if args[0] == 0 {
                return Ok(0);
            }
            let bytes = clock_text(engine, time)?;
            put(engine, args[0], &bytes)?;
            Ok(args[0])
        }
        // Only the C locale and the persona's own locale exist here. Categories
        // are process state; the returned string is emulator-owned storage.
        Call::Locale(wide) => {
            let category = args[0] as u32 as usize;
            ensure!(category < 6, "CRT locale category is outside bounds");
            let apis = &engine.get_data().apis;
            let persona = apis.persona.model.locale().to_owned();
            let mut categories = apis.crt_strings.categories.clone();
            if args[1] != 0 {
                let requested = String::from_utf16(&units(engine, args[1], wide, MAX_CHARS)?)?;
                let selected = match requested.as_str() {
                    "" | ".ACP" | ".OCP" | ".437" => persona.clone(),
                    _ => requested,
                };
                ensure!(
                    selected == "C" || selected == persona,
                    "CRT locale {selected} is not modeled"
                );
                if category == 0 {
                    categories[1..].fill(Some(selected));
                } else {
                    categories[category] = Some(selected);
                }
            }
            let names: Vec<&str> = categories[1..]
                .iter()
                .map(|name| name.as_deref().unwrap_or("C"))
                .collect();
            let text = if category != 0 {
                names[category - 1].to_owned()
            } else if names.iter().all(|name| *name == names[0]) {
                names[0].to_owned()
            } else {
                [
                    "LC_COLLATE",
                    "LC_CTYPE",
                    "LC_MONETARY",
                    "LC_NUMERIC",
                    "LC_TIME",
                ]
                .iter()
                .zip(names.iter())
                .map(|(category, name)| format!("{category}={name}"))
                .collect::<Vec<_>>()
                .join(";")
            };
            ensure!(
                wide || text.is_ascii(),
                "Non-ASCII CRT locale is not modeled"
            );
            let encoded = encode(&text.encode_utf16().collect::<Vec<_>>(), wide);
            let size = encoded.len() as u64;
            let slot = usize::from(wide);
            let address = match engine.get_data().apis.crt_strings.locale_storage[slot] {
                Some((address, capacity)) if capacity >= size => address,
                _ => {
                    let state = &engine.get_data().apis;
                    let plan = state.allocations.allocate(
                        &state.memory,
                        0,
                        size.max(512),
                        vm::RESERVE | vm::COMMIT,
                        4,
                    );
                    let Ok(plan) = plan else { return Ok(0) };
                    let address = plan.result;
                    allocation::apply(engine, plan)?;
                    engine.get_data_mut().apis.crt_strings.locale_storage[slot] =
                        Some((address, size.max(512)));
                    address
                }
            };
            crate::cpu::write(engine, address, &encoded)?;
            engine.get_data_mut().apis.crt_strings.categories = categories;
            Ok(address)
        }
    }
}
