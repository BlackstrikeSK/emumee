//! Bounded Windows text APIs over guest bytes and fixed code-page tables.
use super::*;
use emumee_core::{
    codepage::{CodePage, map_case_ansi_byte, map_case_unit},
    persona::Encoding,
};
#[cfg(test)]
#[path = "winstrings_tests.rs"]
mod tests;
const LIMIT: usize = 32767;
#[derive(Clone, Copy)]
pub(super) enum Call {
    Length(bool),
    Compare(bool),
    Find,
    Upper,
    Lower,
    Trim,
    WideFind,
    WideCompare,
    Oem,
    Unicode,
    Convert(bool),
    Ansi,
    OemPage,
    ValidPage,
    CpInfo,
    Dbcs,
    CharOem,
    OemAnsi,
    Case {
        wide: bool,
        upper: bool,
        counted: bool,
    },
    Cursor {
        wide: bool,
        previous: bool,
    },
    Presence,
    Concat(bool),
    Copy {
        wide: bool,
        bounded: bool,
    },
    Ordinal {
        wide: bool,
        fold: bool,
    },
    ShellCompareWide,
    SubString {
        wide: bool,
        fold: bool,
    },
    CharType {
        locale: bool,
        narrow: bool,
    },
    AnsiType,
    MapString {
        wide: bool,
        ex: bool,
    },
    Ipv4Text,
    Crc32,
}
pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T, C)> {
    let kernel = matches!(module, "kernel32" | "kernelbase");
    let strings = kernel || module.starts_with("api-ms-win-core-string-");
    let locale = kernel || module.starts_with("api-ms-win-core-localization-");
    let crt = matches!(
        module,
        "msvcrt" | "ucrtbase" | "api-ms-win-crt-private-l1-1-0" | "api-ms-win-crt-string-l1-1-0"
    );
    let mut convention = C::Stdcall;
    let (call, count, returns) = match name {
        "lstrlenA" | "lstrlenW" if kernel => (Call::Length(name.ends_with('W')), 1, T::U32),
        "CompareStringA" | "CompareStringW" if strings => {
            (Call::Compare(name.ends_with('W')), 6, T::U32)
        }
        "FindStringOrdinal" if kernel || module == "api-ms-win-core-libraryloader-l1-2-0" => {
            (Call::Find, 6, T::U32)
        }
        "CharUpperW" if strings || module == "user32" => (Call::Upper, 1, T::Pointer),
        "CharUpperA" | "CharLowerA" | "CharLowerW" if module == "user32" => (
            Call::Case {
                wide: name.ends_with('W'),
                upper: name.starts_with("CharUpper"),
                counted: false,
            },
            1,
            T::Pointer,
        ),
        "CharLowerBuffA" | "CharLowerBuffW" | "CharUpperBuffA" | "CharUpperBuffW"
            if module == "user32" =>
        {
            (
                Call::Case {
                    wide: name.ends_with('W'),
                    upper: name.starts_with("CharUpper"),
                    counted: true,
                },
                2,
                T::U32,
            )
        }
        "CharNextA" | "CharNextW" | "CharPrevA" | "CharPrevW" if module == "user32" => {
            let previous = name.starts_with("CharPrev");
            (
                Call::Cursor {
                    wide: name.ends_with('W'),
                    previous,
                },
                1 + usize::from(previous),
                T::Pointer,
            )
        }
        "OemToCharA" if module == "user32" => (Call::OemAnsi, 2, T::U32),
        "_wcslwr" if crt => {
            convention = C::Cdecl;
            (Call::Lower, 1, T::Pointer)
        }
        // The frozen string installer owns wcschr only for these two names;
        // msvcrt keeps its own frozen CRT search handler.
        "wcschr" if matches!(module, "ucrtbase" | "api-ms-win-crt-private-l1-1-0") => {
            convention = C::Cdecl;
            (Call::WideFind, 2, T::Pointer)
        }
        "wcsncmp" if crt => {
            convention = C::Cdecl;
            (Call::WideCompare, 3, T::U32)
        }
        "StrTrimW" if module == "shlwapi" => (Call::Trim, 2, T::U32),
        "StrCmpIA" if module == "shlwapi" => (
            Call::Ordinal {
                wide: false,
                fold: true,
            },
            2,
            T::U32,
        ),
        "StrCmpIW" if module == "shlwapi" => (Call::ShellCompareWide, 2, T::U32),
        "StrStrA" | "StrStrW" if module == "shlwapi" => (
            Call::SubString {
                wide: name.ends_with('W'),
                fold: false,
            },
            2,
            T::Pointer,
        ),
        "StrStrIA" | "StrStrIW" if module == "shlwapi" => (
            Call::SubString {
                wide: name.ends_with('W'),
                fold: true,
            },
            2,
            T::Pointer,
        ),
        "RtlOemToUnicodeN" if module == "ntdll" => (Call::Oem, 5, T::U32),
        "RtlIsTextUnicode" if module == "ntdll" => (Call::Unicode, 3, T::U32),
        "WideCharToMultiByte" if strings => (Call::Convert(true), 8, T::U32),
        "MultiByteToWideChar" if strings => (Call::Convert(false), 6, T::U32),
        "GetACP" if locale => (Call::Ansi, 0, T::U32),
        "GetOEMCP" if locale => (Call::OemPage, 0, T::U32),
        "IsValidCodePage" if locale => (Call::ValidPage, 1, T::U32),
        "GetCPInfo" if locale => (Call::CpInfo, 2, T::U32),
        "IsDBCSLeadByte" if locale => (Call::Dbcs, 1, T::U32),
        "CharToOemA"
            if matches!(
                module,
                "user32" | "ext-ms-win-ntuser-chartranslation-l1-1-0"
            ) =>
        {
            (Call::CharOem, 2, T::U32)
        }
        "ApiSetQueryApiSetPresence" if module == "api-ms-win-core-apiquery-l1-1-0" => {
            (Call::Presence, 2, T::U32)
        }
        "lstrcatA" | "lstrcatW" if kernel => (Call::Concat(name.ends_with('W')), 2, T::Pointer),
        "lstrcpyA" | "lstrcpyW" if kernel => (
            Call::Copy {
                wide: name.ends_with('W'),
                bounded: false,
            },
            2,
            T::Pointer,
        ),
        "lstrcpynA" | "lstrcpynW" if kernel => (
            Call::Copy {
                wide: name.ends_with('W'),
                bounded: true,
            },
            3,
            T::Pointer,
        ),
        "lstrcmpA" | "lstrcmpW" if kernel => (
            Call::Ordinal {
                wide: name.ends_with('W'),
                fold: false,
            },
            2,
            T::U32,
        ),
        "lstrcmpiA" | "lstrcmpiW" if kernel => (
            Call::Ordinal {
                wide: name.ends_with('W'),
                fold: true,
            },
            2,
            T::U32,
        ),
        // GetStringTypeA takes a locale first and a narrow string.
        // GetStringTypeWA and GetStringTypeWW keep the W signature and carry a
        // narrow or wide string respectively.
        "GetStringTypeA" if strings => (Call::AnsiType, 5, T::U32),
        "GetStringTypeWA" if strings => (
            Call::CharType {
                locale: false,
                narrow: true,
            },
            4,
            T::U32,
        ),
        "GetStringTypeWW" | "GetStringTypeW" if strings => (
            Call::CharType {
                locale: false,
                narrow: false,
            },
            4,
            T::U32,
        ),
        "LCMapStringA" if strings => (
            Call::MapString {
                wide: false,
                ex: false,
            },
            6,
            T::U32,
        ),
        "LCMapStringW" if strings => (
            Call::MapString {
                wide: true,
                ex: false,
            },
            6,
            T::U32,
        ),
        // LCMapStringEx takes a locale name and adds version, reserved and
        // sort-handle arguments.
        "LCMapStringEx" if strings => (
            Call::MapString {
                wide: true,
                ex: true,
            },
            9,
            T::U32,
        ),
        "RtlIpv4AddressToStringExW" if module == "ntdll" => (Call::Ipv4Text, 4, T::U32),
        "RtlComputeCrc32" if module == "ntdll" => (Call::Crc32, 3, T::U32),
        _ => return None,
    };
    Some((call, count, returns, convention))
}
fn fail(engine: &mut Unicorn<Trace>, error: u32) -> u64 {
    engine.get_data_mut().apis.last_error = error;
    0
}
fn accessible(engine: &Unicorn<Trace>, at: u64, len: usize, permission: P) -> bool {
    at != 0
        && engine
            .get_data()
            .apis
            .memory
            .allows(at, len as u64, permission)
}
fn put(engine: &mut Unicorn<Trace>, at: u64, bytes: &[u8]) -> Result<()> {
    require(engine, at, bytes.len() as u64, P::WRITE)?;
    crate::cpu::write(engine, at, bytes)
}
fn raw(engine: &Unicorn<Trace>, at: u64, count: i32, wide: bool) -> Option<Vec<u8>> {
    if at == 0 || count < -1 || count > LIMIT as i32 {
        return None;
    }
    let width = if wide { 2 } else { 1 };
    if count >= 0 {
        return read(engine, at, count as u64 * width).ok();
    }
    let mut bytes = vec![];
    for i in 0..=LIMIT {
        let p = at.checked_add(i as u64 * width)?;
        let b = read(engine, p, width).ok()?;
        if b.iter().all(|v| *v == 0) {
            return Some(bytes);
        }
        bytes.extend(b);
    }
    None
}
// One readable guest code unit, with the frozen handler's own access rule:
// a null address, an unmapped or unreadable page, or a unit crossing the end
// of its region is absent rather than an error.
fn code_unit(engine: &Unicorn<Trace>, at: u64) -> Option<u16> {
    let memory = &engine.get_data().apis.memory;
    let first = memory.region(at)?;
    let second = memory.region(at.checked_add(1)?)?;
    if first.mapping_id() != second.mapping_id() || !accessible(engine, at, 2, P::READ) {
        return None;
    }
    let bytes = read(engine, at, 2).ok()?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}
fn text(engine: &Unicorn<Trace>, at: u64, count: i32, wide: bool) -> Option<String> {
    let b = raw(engine, at, count, wide)?;
    if wide {
        Encoding::Utf16.decode(&b).ok()
    } else {
        CodePage::Ansi1252.decode(&b)
    }
}
/// Units a guarded string copy may visit before the model stops walking guest
/// memory. Windows has no such bound; only a self-overlapping copy through a
/// very large writable region reaches it.
const COPY_LIMIT: u64 = 1 << 24;
/// How a structured-exception-guarded string copy ended.
#[derive(Debug, PartialEq, Eq)]
enum Guarded {
    Done,
    Fault,
    Bound,
}
fn guarded_result(engine: &mut Unicorn<Trace>, outcome: Guarded, name: &str, destination: u64) -> u64 {
    match outcome {
        Guarded::Done => destination,
        Guarded::Fault => 0,
        Guarded::Bound => unsupported(engine, &format!("{name}: copy exceeds bounded work"), 0),
    }
}
/// One readable code unit of `step` bytes, or None where Windows would fault.
fn guarded_unit(engine: &Unicorn<Trace>, at: Option<u64>, step: u64) -> Option<u64> {
    let at = at?;
    if !accessible(engine, at, step as usize, P::READ) {
        return None;
    }
    let bytes = read(engine, at, step).ok()?;
    Some(bytes.iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte)))
}
/// Store bytes where the guest may write them; false where Windows would fault.
fn guarded_store(engine: &mut Unicorn<Trace>, at: Option<u64>, bytes: &[u8]) -> Result<bool> {
    let Some(at) = at else {
        return Ok(false);
    };
    if !accessible(engine, at, bytes.len(), P::WRITE) {
        return Ok(false);
    }
    crate::cpu::write(engine, at, bytes)?;
    Ok(true)
}
fn unit_at(base: u64, index: u64, step: u64) -> Option<u64> {
    base.checked_add(index.checked_mul(step)?)
}
fn unit_bytes(unit: u64, step: u64) -> Vec<u8> {
    unit.to_le_bytes()[..step as usize].to_vec()
}
/// lstrcpy: read each unit and write it before reading the next, through the
/// terminator.
fn copy_units(engine: &mut Unicorn<Trace>, destination: u64, source: u64, step: u64) -> Result<Guarded> {
    for index in 0..COPY_LIMIT {
        let Some(unit) = guarded_unit(engine, unit_at(source, index, step), step) else {
            return Ok(Guarded::Fault);
        };
        if !guarded_store(engine, unit_at(destination, index, step), &unit_bytes(unit, step))? {
            return Ok(Guarded::Fault);
        }
        if unit == 0 {
            return Ok(Guarded::Done);
        }
    }
    Ok(Guarded::Bound)
}
/// lstrcpyn: a zero count returns at once. Otherwise up to `count` units are
/// copied while the source lasts; a full count steps back one unit, so the
/// terminator replaces the last unit written. A negative count is a large
/// unsigned one.
fn copy_bounded(
    engine: &mut Unicorn<Trace>,
    destination: u64,
    source: u64,
    step: u64,
    count: u32,
) -> Result<Guarded> {
    let mut remaining = u64::from(count);
    if remaining == 0 {
        return Ok(Guarded::Done);
    }
    let mut index = 0;
    while remaining != 0 {
        if index >= COPY_LIMIT {
            return Ok(Guarded::Bound);
        }
        let Some(unit) = guarded_unit(engine, unit_at(source, index, step), step) else {
            return Ok(Guarded::Fault);
        };
        if unit == 0 {
            break;
        }
        if !guarded_store(engine, unit_at(destination, index, step), &unit_bytes(unit, step))? {
            return Ok(Guarded::Fault);
        }
        index += 1;
        remaining -= 1;
    }
    if remaining == 0 {
        index -= 1;
    }
    let stored = guarded_store(engine, unit_at(destination, index, step), &unit_bytes(0, step))?;
    Ok(if stored { Guarded::Done } else { Guarded::Fault })
}
/// The length of a guest string in units, or how the walk ended.
fn guarded_length(engine: &Unicorn<Trace>, at: u64, step: u64) -> std::result::Result<u64, Guarded> {
    for index in 0..COPY_LIMIT {
        match guarded_unit(engine, unit_at(at, index, step), step) {
            None => return Err(Guarded::Fault),
            Some(0) => return Ok(index),
            Some(_) => {}
        }
    }
    Err(Guarded::Bound)
}
/// lstrcat finds the destination's terminator first. The x64 library then
/// copies like lstrcpy. The x86 library measures the source as well and moves
/// that many units plus the terminator as a memory copy: whole 4-byte blocks,
/// each written only when all of it is writable, then the remaining bytes one
/// at a time. Both read an overlapping source as it is overwritten.
fn concatenate(
    engine: &mut Unicorn<Trace>,
    destination: u64,
    source: u64,
    step: u64,
    x86: bool,
) -> Result<Guarded> {
    let length = match guarded_length(engine, destination, step) {
        Ok(length) => length,
        Err(outcome) => return Ok(outcome),
    };
    let Some(start) = unit_at(destination, length, step) else {
        return Ok(Guarded::Fault);
    };
    if !x86 {
        return copy_units(engine, start, source, step);
    }
    let count = match guarded_length(engine, source, step) {
        Ok(count) => count,
        Err(outcome) => return Ok(outcome),
    };
    let total = (count + 1) * step;
    let mut offset = 0;
    while offset < total {
        let size = if total - offset >= 4 { 4 } else { 1 };
        let Some(block) = guarded_unit(engine, source.checked_add(offset), size) else {
            return Ok(Guarded::Fault);
        };
        if !guarded_store(engine, start.checked_add(offset), &unit_bytes(block, size))? {
            return Ok(Guarded::Fault);
        }
        offset += size;
    }
    Ok(Guarded::Done)
}
pub(super) fn unsupported<T>(engine: &mut Unicorn<Trace>, reason: &str, value: T) -> T {
    let state = &mut engine.get_data_mut().apis.winstrings;
    if state.len() < 1024 && !state.iter().any(|s| s == reason) {
        state.push(reason.into());
    }
    value
}

fn map_case(
    engine: &mut Unicorn<Trace>,
    args: &[u64],
    wide: bool,
    upper: bool,
    counted: bool,
) -> Result<u64> {
    let address = args[0];
    if !counted && address <= 0xffff {
        return Ok(if wide {
            u64::from(map_case_unit(address as u16, upper))
        } else {
            (address & 0xff00) | u64::from(map_case_ansi_byte(address as u8, upper))
        });
    }
    let count = if counted { args[1] as u32 } else { 0 };
    if counted && count == 0 {
        return Ok(0);
    }
    let failure = if counted { 0 } else { address };
    if count as usize > LIMIT {
        return Ok(unsupported(
            engine,
            "User32 case mapping count exceeds bound",
            failure,
        ));
    }
    let Some(mut bytes) = raw(
        engine,
        address,
        if counted { count as i32 } else { -1 },
        wide,
    ) else {
        return Ok(unsupported(
            engine,
            "User32 case mapping source inaccessible",
            failure,
        ));
    };
    if !bytes.is_empty() {
        if !accessible(engine, address, bytes.len(), P::WRITE) {
            return Ok(unsupported(
                engine,
                "User32 case mapping destination inaccessible",
                failure,
            ));
        }
        if wide {
            for unit in bytes.chunks_exact_mut(2) {
                let value = u16::from_le_bytes([unit[0], unit[1]]);
                unit.copy_from_slice(&map_case_unit(value, upper).to_le_bytes());
            }
        } else {
            for byte in &mut bytes {
                *byte = map_case_ansi_byte(*byte, upper);
            }
        }
        put(engine, address, &bytes)?;
    }
    Ok(if counted { u64::from(count) } else { address })
}

pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    Ok(match call {
        Call::Ansi => 1252,
        Call::Case {
            wide,
            upper,
            counted,
        } => map_case(engine, args, wide, upper, counted)?,
        Call::Cursor { wide, previous } => {
            let start = args[0];
            let step = if wide { 2 } else { 1 };
            if start == 0 {
                0
            } else if previous {
                let distance = args[1].saturating_sub(start);
                start + distance.saturating_sub(1) / step * step
            } else {
                match read(engine, start, step) {
                    Ok(unit) if unit.iter().any(|byte| *byte != 0) => {
                        start.checked_add(step).unwrap_or(start)
                    }
                    Ok(_) => start,
                    Err(_) => unsupported(engine, "CharNext: inaccessible source", start),
                }
            }
        }
        Call::OemAnsi => {
            let Some(bytes) = raw(engine, args[0], -1, false) else {
                return Ok(unsupported(engine, "OemToCharA: inaccessible source", 0));
            };
            let source = CodePage::Oem437
                .decode(&bytes)
                .expect("CP437 decodes every byte");
            let (mut converted, _) = CodePage::Ansi1252.encode(&source, b'?');
            converted.push(0);
            if !accessible(engine, args[1], converted.len(), P::WRITE) {
                return Ok(unsupported(
                    engine,
                    "OemToCharA: inaccessible destination",
                    0,
                ));
            }
            put(engine, args[1], &converted)?;
            1
        }
        Call::OemPage => 437,
        Call::Dbcs => 0,
        Call::ValidPage => u64::from(CodePage::resolve(args[0] as u32, 437).is_some()),
        Call::CpInfo => {
            let Some(page) = CodePage::resolve(args[0] as u32, 437) else {
                return Ok(fail(engine, 87));
            };
            if !accessible(engine, args[1], 20, P::WRITE) {
                return Ok(fail(engine, 87));
            }
            let mut b = [0; 20];
            b[..4].copy_from_slice(&(if page.utf8() { 4u32 } else { 1 }).to_le_bytes());
            b[4] = b'?';
            put(engine, args[1], &b)?;
            1
        }
        Call::Length(wide) => text(engine, args[0], -1, wide).map_or(0, |s| {
            if wide {
                s.encode_utf16().count() as u64
            } else {
                s.chars().count() as u64
            }
        }),
        // The frozen handler walks one code unit at a time, stops at the first
        // match or terminator, and reports an inaccessible or over-long string
        // as a diagnostic with a zero result rather than failing the call.
        Call::WideFind => {
            let wanted = args[1] as u16;
            for index in 0..=LIMIT as u64 {
                let Some(at) = args[0].checked_add(index * 2) else {
                    return Ok(unsupported(
                        engine,
                        "wcschr: inaccessible or unterminated string",
                        0,
                    ));
                };
                let Some(value) = code_unit(engine, at) else {
                    return Ok(unsupported(
                        engine,
                        "wcschr: inaccessible or unterminated string",
                        0,
                    ));
                };
                if value == wanted {
                    return Ok(at);
                }
                if value == 0 {
                    return Ok(0);
                }
            }
            unsupported(engine, "wcschr: string exceeds limit", 0)
        }
        // A zero count answers equal without reading either string, and the
        // frozen result is the sign alone, not the code-unit difference.
        Call::WideCompare => {
            if args[2] == 0 {
                return Ok(0);
            }
            for index in 0..args[2].min(LIMIT as u64 + 1) {
                let pair = [args[0], args[1]].map(|base| {
                    base.checked_add(index * 2)
                        .and_then(|at| code_unit(engine, at))
                });
                let [Some(left), Some(right)] = pair else {
                    return Ok(unsupported(engine, "wcsncmp: inaccessible string", 0));
                };
                if left != right {
                    return Ok(if left < right { u64::from(u32::MAX) } else { 1 });
                }
                if left == 0 {
                    return Ok(0);
                }
            }
            if args[2] > LIMIT as u64 {
                unsupported(engine, "wcsncmp: comparison exceeds limit", ());
            }
            0
        }
        Call::Compare(wide) => {
            let flags = args[1] as u32;
            if flags & !0x30001 != 0 {
                return Ok(fail(engine, 1004));
            }
            let (Some(mut left), Some(mut right)) = (
                text(engine, args[2], args[3] as i32, wide),
                text(engine, args[4], args[5] as i32, wide),
            ) else {
                return Ok(fail(engine, 87));
            };
            if !left.is_ascii() || !right.is_ascii() {
                unsupported(engine, "CompareString: non-ASCII collation unavailable", ());
                return Ok(fail(engine, 87));
            }
            if flags & 1 != 0 {
                left.make_ascii_lowercase();
                right.make_ascii_lowercase();
            }
            match left.cmp(&right) {
                std::cmp::Ordering::Less => 1,
                std::cmp::Ordering::Equal => 2,
                std::cmp::Ordering::Greater => 3,
            }
        }
        Call::Find => {
            let flags = args[0] as u32;
            if !matches!(flags, 0x100000 | 0x200000 | 0x400000 | 0x800000) {
                fail(engine, 1004);
                return Ok(u32::MAX.into());
            }
            let (Some(mut source), Some(mut value)) = (
                text(engine, args[1], args[2] as i32, true),
                text(engine, args[3], args[4] as i32, true),
            ) else {
                fail(engine, 87);
                return Ok(u32::MAX.into());
            };
            if args[5] as u32 > 1 {
                fail(engine, 87);
                return Ok(u32::MAX.into());
            }
            if args[5] as u32 == 1 {
                if !source.is_ascii() || !value.is_ascii() {
                    unsupported(
                        engine,
                        "FindStringOrdinal: non-ASCII case fold unavailable",
                        (),
                    );
                    fail(engine, 87);
                    return Ok(u32::MAX.into());
                }
                source.make_ascii_lowercase();
                value.make_ascii_lowercase();
            }
            let index = match flags {
                0x100000 => source.starts_with(&value).then_some(0),
                0x200000 => source.ends_with(&value).then(|| source.len() - value.len()),
                0x800000 => source.rfind(&value),
                _ => source.find(&value),
            };
            engine.get_data_mut().apis.last_error = 0;
            index.map_or(u32::MAX as u64, |i| {
                source[..i].encode_utf16().count() as u64
            })
        }
        Call::Upper | Call::Lower => {
            let address = args[0];
            if matches!(call, Call::Upper) && address <= 0xffff {
                return Ok(if address < 128 {
                    u64::from((address as u8).to_ascii_uppercase())
                } else {
                    unsupported(engine, "CharUpperW: non-ASCII mapping unavailable", address)
                });
            }
            let Some(value) = text(engine, address, -1, true) else {
                return Ok(unsupported(
                    engine,
                    "Case mapping: inaccessible string",
                    address,
                ));
            };
            if !value.is_ascii() {
                return Ok(unsupported(
                    engine,
                    "Case mapping: non-ASCII mapping unavailable",
                    address,
                ));
            }
            let mapped = if matches!(call, Call::Upper) {
                value.to_ascii_uppercase()
            } else {
                value.to_ascii_lowercase()
            };
            let b = Encoding::Utf16.encode(&mapped, true);
            if accessible(engine, address, b.len(), P::WRITE) {
                put(engine, address, &b)?;
            } else {
                unsupported(engine, "Case mapping: destination not writable", ());
            }
            address
        }
        Call::Trim => {
            if args[0] == 0 {
                return Ok(0);
            }
            let (Some(value), Some(chars)) = (
                text(engine, args[0], -1, true),
                text(engine, args[1], -1, true),
            ) else {
                return Ok(unsupported(engine, "StrTrimW: inaccessible string", 0));
            };
            let trimmed = value.trim_matches(|ch| chars.contains(ch));
            if trimmed == value {
                return Ok(0);
            }
            let b = Encoding::Utf16.encode(trimmed, true);
            if !accessible(engine, args[0], b.len(), P::WRITE) {
                return Ok(unsupported(engine, "StrTrimW: destination not writable", 0));
            }
            put(engine, args[0], &b)?;
            1
        }
        Call::Convert(false) => to_wide(engine, args)?,
        Call::Convert(true) => convert(engine, args, true)?,
        Call::Oem => {
            let capacity = args[1] as u32 as usize;
            let count = args[4] as u32 as usize;
            if count > LIMIT
                || capacity > LIMIT * 2
                || count != 0 && !accessible(engine, args[3], count, P::READ)
                || args[2] != 0 && !accessible(engine, args[2], 4, P::WRITE)
            {
                return Ok(0xc000000d);
            }
            let bytes = if count == 0 {
                vec![]
            } else {
                read(engine, args[3], count as u64)?
            };
            if !bytes.is_ascii() {
                return Ok(unsupported(
                    engine,
                    "RtlOemToUnicodeN: non-ASCII OEM unavailable",
                    0xc00000bb,
                ));
            }
            let units = count.min(capacity / 2);
            let mut image = bytes[..units]
                .iter()
                .flat_map(|b| [*b, 0])
                .collect::<Vec<_>>();
            if units == count && capacity >= image.len() + 2 {
                image.extend([0, 0]);
            }
            if !image.is_empty() {
                if !accessible(engine, args[0], image.len(), P::WRITE) {
                    return Ok(0xc000000d);
                }
                put(engine, args[0], &image)?;
            }
            if args[2] != 0 {
                put(engine, args[2], &((units * 2) as u32).to_le_bytes())?;
            }
            if units < count { 0x80000005 } else { 0 }
        }
        Call::Unicode => {
            let size = args[1] as u32 as usize;
            if size > 1024 * 1024
                || size != 0 && !accessible(engine, args[0], size, P::READ)
                || args[2] != 0
                    && (!accessible(engine, args[2], 4, P::READ)
                        || !accessible(engine, args[2], 4, P::WRITE))
            {
                return Ok(unsupported(
                    engine,
                    "RtlIsTextUnicode: inaccessible buffer",
                    0,
                ));
            }
            let b = if size == 0 {
                vec![]
            } else {
                read(engine, args[0], size as u64)?
            };
            let requested = if args[2] == 0 {
                u32::MAX
            } else {
                u32::from_le_bytes(read(engine, args[2], 4)?.try_into().unwrap())
            };
            let mut flags = 0;
            if size % 2 != 0 {
                flags = 0x200;
            } else if b.starts_with(&[255, 254]) {
                flags = 8;
            } else if b.starts_with(&[254, 255]) {
                flags = 0x80;
            } else if size >= 4 {
                let high = b.chunks_exact(2).filter(|p| p[1] == 0).count();
                let low = b
                    .chunks_exact(2)
                    .filter(|p| matches!(p[0],9|10|13|32..=126|160..=255))
                    .count();
                if high * 4 >= size / 2 * 3 && low * 4 >= size / 2 * 3 {
                    flags = 2;
                    if high == size / 2 {
                        flags |= 0x1000;
                        flags |= if b.chunks_exact(2).any(|p| matches!(p[0], 9 | 10 | 13 | 32)) {
                            4
                        } else {
                            1
                        };
                    }
                }
            }
            let selected = flags & requested;
            if args[2] != 0 {
                put(engine, args[2], &selected.to_le_bytes())?;
            }
            u64::from(selected & 0x10ff != 0)
        }
        Call::CharOem => {
            let Some(value) = text(engine, args[0], -1, false) else {
                return Ok(unsupported(engine, "CharToOemA: inaccessible source", 0));
            };
            if !value.is_ascii() {
                return Ok(unsupported(
                    engine,
                    "CharToOemA: non-ASCII source unavailable",
                    0,
                ));
            }
            let bytes = Encoding::Cp1252.encode(&value, true);
            if !accessible(engine, args[1], bytes.len(), P::WRITE) {
                return Ok(unsupported(
                    engine,
                    "CharToOemA: destination not writable",
                    0,
                ));
            }
            put(engine, args[1], &bytes)?;
            1
        }
        Call::Presence => {
            let width = engine.get_data().architecture.width();
            let header = if width == 8 { 16 } else { 8 };
            if !accessible(engine, args[0], header, P::READ)
                || !accessible(engine, args[1], 1, P::WRITE)
            {
                fail(engine, 87);
                return Ok(0xc000000d);
            }
            let b = read(engine, args[0], header as u64)?;
            let len = u16::from_le_bytes(b[..2].try_into().unwrap()) as usize;
            let maximum = u16::from_le_bytes(b[2..4].try_into().unwrap()) as usize;
            let pointer = if width == 8 {
                u64::from_le_bytes(b[8..].try_into().unwrap())
            } else {
                u32::from_le_bytes(b[4..].try_into().unwrap()) as u64
            };
            let name = if len != 0 && len % 2 == 0 && len <= maximum {
                text(engine, pointer, (len / 2) as i32, true)
            } else {
                None
            };
            let Some(name) = name else {
                fail(engine, 87);
                return Ok(0xc000000d);
            };
            let name = name.to_ascii_lowercase();
            if !name.starts_with("api-ms-win-") && !name.starts_with("ext-ms-win-") {
                fail(engine, 87);
                return Ok(0xc000000d);
            }
            let present = matches!(
                name.as_str(),
                "ext-ms-win-fsutilext-ulib-l1-1-0" | "ext-ms-win-ntuser-chartranslation-l1-1-0"
            );
            if !present {
                unsupported(
                    engine,
                    &format!("ApiSetQueryApiSetPresence: namespace {name} unavailable"),
                    (),
                );
            }
            put(engine, args[1], &[u8::from(present)])?;
            engine.get_data_mut().apis.last_error = 0;
            0
        }
        // lstrcat, lstrcpy and lstrcpyn copy inside a structured exception
        // handler: a fault returns null and keeps what was already written,
        // and none of them touches the last error.
        Call::Concat(wide) => {
            let step = if wide { 2 } else { 1 };
            let x86 = engine.get_data().architecture.width() == 4;
            let outcome = concatenate(engine, args[0], args[1], step, x86)?;
            guarded_result(engine, outcome, "lstrcat", args[0])
        }
        Call::Copy { wide, bounded } => {
            let step = if wide { 2 } else { 1 };
            let outcome = if bounded {
                copy_bounded(engine, args[0], args[1], step, args[2] as u32)?
            } else {
                copy_units(engine, args[0], args[1], step)?
            };
            let name = if bounded { "lstrcpyn" } else { "lstrcpy" };
            guarded_result(engine, outcome, name, args[0])
        }
        // Ordinal comparison over code units, folded for the i spellings. The
        // frozen reference reports only equality; the sign is the real contract.
        // StrCmpIW compares like lstrcmpiW, but any null string returns -2.
        Call::ShellCompareWide => {
            if args[0] == 0 || args[1] == 0 {
                engine.get_data_mut().apis.last_error = 87;
                return Ok(u64::from(u32::MAX - 1));
            }
            return invoke(
                engine,
                args,
                Call::Ordinal {
                    wide: true,
                    fold: true,
                },
            );
        }
        Call::Ordinal { wide, fold } => {
            // lstrcmp compares with the user locale's word sort. A null
            // string orders before any string and sets
            // ERROR_INVALID_PARAMETER. The first successful comparison in a
            // process clears the last error while Windows loads its sort
            // tables; later ones leave it alone.
            if args[0] == 0 || args[1] == 0 {
                engine.get_data_mut().apis.last_error = 87;
                return Ok(match (args[0] == 0, args[1] == 0) {
                    (true, true) => 0,
                    (true, false) => u64::from(u32::MAX),
                    _ => 1,
                });
            }
            let (Some(left), Some(right)) = (
                text(engine, args[0], -1, wide),
                text(engine, args[1], -1, wide),
            ) else {
                return Ok(fail(engine, 87));
            };
            let order = if left.is_ascii() && right.is_ascii() {
                word_sort(left.as_bytes(), right.as_bytes(), fold)
            } else {
                let (left, right) = if fold {
                    (left.to_lowercase(), right.to_lowercase())
                } else {
                    (left, right)
                };
                left.encode_utf16()
                    .collect::<Vec<_>>()
                    .cmp(&right.encode_utf16().collect::<Vec<_>>())
            };
            load_sort_tables(engine);
            match order {
                std::cmp::Ordering::Less => u64::from(u32::MAX),
                std::cmp::Ordering::Equal => 0,
                std::cmp::Ordering::Greater => 1,
            }
        }
        Call::SubString { wide, fold } => {
            let (Some(hay), Some(needle)) = (
                raw(engine, args[0], -1, wide),
                raw(engine, args[1], -1, wide),
            ) else {
                return Ok(fail(engine, 87));
            };
            let unit = if wide { 2usize } else { 1 };
            if needle.is_empty() {
                return Ok(if fold { 0 } else { args[0] });
            }
            let folded = |data: &[u8]| -> Vec<u8> {
                if !fold {
                    return data.to_vec();
                }
                if wide {
                    data.chunks_exact(2)
                        .flat_map(|c| {
                            let unit = u16::from_le_bytes([c[0], c[1]]);
                            map_case_unit(unit, false).to_le_bytes()
                        })
                        .collect()
                } else {
                    data.iter().map(|&byte| map_case_ansi_byte(byte, false)).collect()
                }
            };
            let hay = folded(&hay);
            let needle = folded(&needle);
            let mut index = 0;
            let mut hit = None;
            while index + needle.len() <= hay.len() {
                if hay[index..index + needle.len()] == needle[..] {
                    hit = Some(args[0] + index as u64);
                    break;
                }
                index += unit;
            }
            hit.unwrap_or(0)
        }
        // CT_CTYPE1 classification only: the frozen reference models no other
        // information type, and a request for one stops explicitly.
        Call::CharType { locale, narrow } => {
            let base = usize::from(locale);
            let kind = args[base] as u32;
            let count = args[base + 2] as i32;
            ensure!(
                kind == 1,
                "GetStringType information type {kind} is not modeled"
            );
            // One output word per source code unit: the narrow spellings decode
            // through the modeled ANSI code page, which is single byte.
            let units: Option<Vec<u16>> = if narrow {
                text(engine, args[base + 1], count, false)
                    .map(|value| value.encode_utf16().collect())
            } else {
                raw(engine, args[base + 1], count, true).map(|bytes| {
                    bytes
                        .chunks_exact(2)
                        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                        .collect()
                })
            };
            let Some(units) = units else {
                return Ok(fail(engine, 87));
            };
            let out = args[base + 3];
            if out == 0 || units.is_empty() {
                return Ok(fail(engine, 87));
            }
            let mut bytes = Vec::with_capacity(units.len() * 2);
            for unit in units {
                let mut flags: u16 = 0;
                if let Some(character) = char::from_u32(u32::from(unit)) {
                    if character.is_uppercase() {
                        flags |= 1;
                    }
                    if character.is_lowercase() {
                        flags |= 2;
                    }
                    if character.is_numeric() {
                        flags |= 4;
                    }
                    if character.is_whitespace() {
                        flags |= 8;
                    }
                    if character.is_ascii_punctuation() {
                        flags |= 0x10;
                    }
                    if character.is_control() {
                        flags |= 0x20;
                    }
                    if character == ' ' || character == '\t' {
                        flags |= 0x40;
                    }
                    if character.is_ascii_hexdigit() {
                        flags |= 0x80;
                    }
                    if character.is_alphabetic() {
                        flags |= 0x100;
                    }
                    flags |= 0x200;
                }
                bytes.extend(flags.to_le_bytes());
            }
            put(engine, out, &bytes)?;
            engine.get_data_mut().apis.last_error = 0;
            1
        }
        Call::AnsiType => string_type(engine, args)?,
        Call::MapString { wide, ex } => map_string(engine, args, wide, ex)?,
        // RtlIpv4AddressToStringExW returns NTSTATUS. A null address or length
        // pointer fails first; a short capacity then reports the required
        // length, even for a null string; only then does a null string fail.
        // Other unusable pointers fault, as they do natively.
        Call::Ipv4Text => {
            const STATUS_INVALID_PARAMETER: u64 = 0xc000000d;
            if args[0] == 0 || args[3] == 0 {
                return Ok(STATUS_INVALID_PARAMETER);
            }
            let octets = read(engine, args[0], 4)?;
            let capacity = u32::from_le_bytes(read(engine, args[3], 4)?.try_into().unwrap());
            let port = (args[1] & 0xffff) as u16;
            let mut rendered = format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]);
            if port != 0 {
                rendered.push(':');
                rendered.push_str(&port.swap_bytes().to_string());
            }
            let required = rendered.chars().count() as u32 + 1;
            if capacity < required {
                put(engine, args[3], &required.to_le_bytes())?;
                return Ok(STATUS_INVALID_PARAMETER);
            }
            if args[2] == 0 {
                return Ok(STATUS_INVALID_PARAMETER);
            }
            let mut bytes: Vec<u8> = rendered.encode_utf16().flat_map(u16::to_le_bytes).collect();
            bytes.extend([0, 0]);
            put(engine, args[2], &bytes)?;
            put(engine, args[3], &required.to_le_bytes())?;
            0
        }
        // RtlComputeCrc32(PartialCrc, Buffer, Length) continues the reflected
        // IEEE CRC-32 from PartialCrc. A null buffer answers 0 for any length,
        // without reading; the last error is untouched.
        Call::Crc32 => {
            if args[1] == 0 {
                return Ok(0);
            }
            let mut crc = !(args[0] as u32);
            let (mut at, mut remaining) = (args[1], args[2] as u32 as u64);
            while remaining > 0 {
                let chunk = remaining.min(0x10000);
                for byte in read(engine, at, chunk)? {
                    crc ^= byte as u32;
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
                    }
                }
                at += chunk;
                remaining -= chunk;
            }
            (!crc) as u64
        }
    })
}
fn convert(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Result<u64> {
    let flags = args[1] as u32;
    let count = args[3] as i32;
    let capacity = args[5] as i32;
    if count == 0
        || count < -1
        || count > LIMIT as i32
        || capacity < 0
        || capacity > LIMIT as i32 * 4
        || args[2] == 0
    {
        return Ok(fail(engine, 87));
    }
    if flags != 0 {
        unsupported(
            engine,
            "Character conversion: unsupported conversion flags",
            (),
        );
        return Ok(fail(engine, 1004));
    }
    let Some(page) = CodePage::resolve(args[0] as u32, 437) else {
        unsupported(engine, "Character conversion: unsupported code page", ());
        return Ok(fail(engine, 87));
    };
    if wide && page.utf8() && (args[6] != 0 || args[7] != 0) {
        return Ok(fail(engine, 87));
    }
    if wide
        && (args[6] != 0 && !accessible(engine, args[6], 1, P::READ)
            || args[7] != 0 && !accessible(engine, args[7], 4, P::WRITE))
    {
        return Ok(fail(engine, 87));
    }
    let Some(mut source) = raw(engine, args[2], count, wide) else {
        return Ok(fail(engine, 87));
    };
    if wide && count == -1 && source.len() >= LIMIT * 2 {
        return Ok(fail(engine, 87));
    }
    if count == -1 {
        source.extend(if wide { vec![0, 0] } else { vec![0] });
    }
    let (bytes, used, units) = if wide {
        let Ok(value) = Encoding::Utf16.decode(&source) else {
            return Ok(fail(engine, 87));
        };
        let replacement = if args[6] == 0 {
            b'?'
        } else {
            read(engine, args[6], 1)?[0]
        };
        if page.decode(&[replacement]).is_none() {
            return Ok(fail(engine, 87));
        }
        let (b, used) = page.encode(&value, replacement);
        let len = b.len();
        (b, used, len)
    } else {
        let Some(value) = page.decode(&source) else {
            return Ok(fail(engine, 1113));
        };
        let b = Encoding::Utf16.encode(&value, false);
        let len = b.len() / 2;
        (b, false, len)
    };
    if capacity != 0 {
        if args[4] != 0
            && args[4] < args[2] + source.len() as u64
            && args[2] < args[4].saturating_add(bytes.len() as u64)
        {
            return Ok(fail(engine, 87));
        }
        if args[4] == 0 || units > capacity as usize {
            return Ok(fail(engine, 122));
        }
        if !accessible(engine, args[4], bytes.len(), P::WRITE) {
            return Ok(fail(engine, 998));
        }
        put(engine, args[4], &bytes)?;
    }
    if wide && args[7] != 0 {
        put(engine, args[7], &u32::from(used).to_le_bytes())?;
    }
    engine.get_data_mut().apis.last_error = 0;
    Ok(units as u64)
}

/// Primary order of the ASCII characters that carry a primary weight under
/// the Windows word sort, as measured with lstrcmpA on Windows 11: blanks,
/// punctuation, math symbols, digits, then letters (case is a later level).
const WORD_PRIMARY: &[u8] =
    b" \t\n\x0b\x0c\r!\"#$%&()*,./:;?@[\\]^_`{|}~+<=>0123456789abcdefghijklmnopqrstuvwxyz";
/// ASCII characters with only a special weight, in weight order: the
/// controls, then the apostrophe and the hyphen.
const WORD_SPECIAL: &[u8] = &[
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x7f, b'\'', b'-',
];

/// Compare ASCII strings like CompareString without SORT_STRINGSORT:
/// primary weights first, then case (lowercase first) unless folded, then
/// the special weights, where an earlier position weighs more.
fn word_sort(left: &[u8], right: &[u8], fold: bool) -> std::cmp::Ordering {
    struct Key {
        primary: Vec<usize>,
        case: Vec<bool>,
        special: Vec<(std::cmp::Reverse<usize>, usize)>,
    }
    let key = |text: &[u8]| {
        let mut key = Key {
            primary: Vec::new(),
            case: Vec::new(),
            special: Vec::new(),
        };
        for (position, &byte) in text.iter().enumerate() {
            if let Some(weight) = WORD_SPECIAL.iter().position(|&c| c == byte) {
                key.special.push((std::cmp::Reverse(position), weight));
                continue;
            }
            let lower = byte.to_ascii_lowercase();
            let weight = WORD_PRIMARY
                .iter()
                .position(|&c| c == lower)
                .unwrap_or(WORD_PRIMARY.len());
            key.primary.push(weight);
            key.case.push(byte.is_ascii_uppercase());
        }
        key
    };
    let (left, right) = (key(left), key(right));
    left.primary
        .cmp(&right.primary)
        .then_with(|| {
            if fold {
                std::cmp::Ordering::Equal
            } else {
                left.case.cmp(&right.case)
            }
        })
        .then_with(|| left.special.cmp(&right.special))
}
/// Fail with `error` and record why the model stops there.
fn refuse(engine: &mut Unicorn<Trace>, reason: &str, error: u32) -> u64 {
    let failed = fail(engine, error);
    unsupported(engine, reason, failed)
}
/// The ANSI code page behind a narrow NLS call's locale. Only locales whose
/// ANSI code page is 1252 are modeled; the default locales resolve to the
/// modeled ANSI code page, which is also 1252.
fn ansi_1252_locale(lcid: u32) -> bool {
    matches!(
        lcid,
        0 | 0x0400
            | 0x0800
            | 0x007f
            | 0x0406
            | 0x0407
            | 0x0409
            | 0x040a
            | 0x040b
            | 0x040c
            | 0x040f
            | 0x0410
            | 0x0413
            | 0x0414
            | 0x0416
            | 0x041d
            | 0x0807
            | 0x0809
            | 0x080a
            | 0x080c
            | 0x0813
            | 0x0816
            | 0x0c07
            | 0x0c09
            | 0x0c0a
            | 0x0c0c
            | 0x1009
            | 0x100c
    )
}
/// Source bytes of a narrow or wide NLS input: a negative count reads up to and
/// including the terminator.
fn nls_source(engine: &Unicorn<Trace>, at: u64, count: i32, wide: bool) -> Option<Vec<u8>> {
    let mut bytes = raw(engine, at, count.max(-1), wide)?;
    if count < 0 {
        bytes.extend(if wide {
            [0, 0].as_slice()
        } else {
            [0].as_slice()
        });
    }
    Some(bytes)
}
/// MultiByteToWideChar as measured on Windows 11. Parameter errors come
/// before code page and flag errors. A short buffer receives the units that
/// fit before the call fails, and a success leaves the last error alone.
fn to_wide(engine: &mut Unicorn<Trace>, args: &[u64]) -> Result<u64> {
    use emumee_core::nls::{SingleByte, utf8_to_utf16};
    const STRICT: u32 = 8;
    let (page, flags, source, destination) = (args[0] as u32, args[1] as u32, args[2], args[4]);
    let (count, capacity) = (args[3] as i32, args[5] as i32);
    if source == 0 || count == 0 || capacity < 0 || capacity > 0 && destination == 0 {
        return Ok(fail(engine, 87));
    }
    if count > LIMIT as i32 || capacity > LIMIT as i32 * 4 {
        return Ok(refuse(
            engine,
            "MultiByteToWideChar: input beyond bounded work",
            87,
        ));
    }
    // CP_ACP and CP_THREAD_ACP are the modeled ANSI code page and CP_OEMCP the
    // modeled OEM code page.
    let single = match page {
        0 | 3 | 1252 => Some(SingleByte::Ansi1252),
        1 | 437 => Some(SingleByte::Oem437),
        850 => Some(SingleByte::Oem850),
        65001 => None,
        _ => {
            return Ok(refuse(
                engine,
                "MultiByteToWideChar: unmodeled code page",
                87,
            ));
        }
    };
    if flags & !0xf != 0 || single.is_some() && flags & 3 == 3 {
        return Ok(fail(engine, 1004));
    }
    // UTF-8 ignores MB_PRECOMPOSED, MB_COMPOSITE and MB_USEGLYPHCHARS.
    if single.is_some() && flags & 6 != 0 {
        return Ok(refuse(
            engine,
            "MultiByteToWideChar: MB_COMPOSITE and MB_USEGLYPHCHARS are not modeled",
            1004,
        ));
    }
    let Some(bytes) = nls_source(engine, source, count, false) else {
        return Ok(fail(engine, 87));
    };
    let (units, invalid) = match single {
        Some(single) => (
            bytes
                .iter()
                .map(|&b| single.table()[usize::from(b)])
                .collect(),
            false,
        ),
        None => utf8_to_utf16(&bytes),
    };
    let refused = invalid && flags & STRICT != 0;
    if capacity == 0 {
        return Ok(if refused {
            fail(engine, 1113)
        } else {
            units.len() as u64
        });
    }
    let room = capacity as u64 * 2;
    if destination < source + bytes.len() as u64 && source < destination.saturating_add(room) {
        return Ok(fail(engine, 87));
    }
    let written = units.len().min(capacity as usize);
    let out: Vec<u8> = units[..written]
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    if !accessible(engine, destination, out.len(), P::WRITE) {
        return Ok(fail(engine, 998));
    }
    put(engine, destination, &out)?;
    Ok(if units.len() > written {
        fail(engine, 122)
    } else if refused {
        fail(engine, 1113)
    } else {
        units.len() as u64
    })
}
/// GetStringTypeA as measured on Windows 11: one word per source byte from
/// the locale's ANSI code page tables. Parameter errors come before the
/// information-type error, and a success leaves the last error alone.
fn string_type(engine: &mut Unicorn<Trace>, args: &[u64]) -> Result<u64> {
    use emumee_core::nls::{CTYPE1_1252, CTYPE2_1252, CTYPE3_1252};
    let (lcid, kind, source, out) = (args[0] as u32, args[1] as u32, args[2], args[4]);
    let count = args[3] as i32;
    if source == 0 || count == 0 || out == 0 {
        return Ok(fail(engine, 87));
    }
    if !ansi_1252_locale(lcid) {
        bail!("GetStringTypeA: locale outside the modeled code page 1252 locales");
    }
    let Some(bytes) = nls_source(engine, source, count, false) else {
        return Ok(fail(engine, 87));
    };
    let length = bytes.len() as u64 * 2;
    if out < source + bytes.len() as u64 && source < out.saturating_add(length) {
        return Ok(fail(engine, 87));
    }
    let table = match kind {
        1 => &CTYPE1_1252,
        2 => &CTYPE2_1252,
        4 => &CTYPE3_1252,
        _ => return Ok(fail(engine, 1004)),
    };
    let words: Vec<u8> = bytes
        .iter()
        .flat_map(|&b| table[usize::from(b)].to_le_bytes())
        .collect();
    if !accessible(engine, out, words.len(), P::WRITE) {
        return Ok(fail(engine, 998));
    }
    put(engine, out, &words)?;
    Ok(1)
}
/// LCMapStringA, LCMapStringW and LCMapStringEx case mappings with Windows'
/// own tables. Parameter errors come before flag errors. LCMapStringA fills a
/// short buffer before failing, the wide spellings write nothing, and a
/// success leaves the last error alone. Other mappings stop explicitly.
fn map_string(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool, ex: bool) -> Result<u64> {
    use emumee_core::nls::{LOWER_1252, UPPER_1252, map_case};
    const LOWERCASE: u32 = 0x100;
    const UPPERCASE: u32 = 0x200;
    const SORTKEY: u32 = 0x400;
    let (flags, source, destination) = (args[1] as u32, args[2], args[4]);
    let (count, capacity) = (args[3] as i32, args[5] as i32);
    if source == 0 || count == 0 || capacity < 0 || capacity > 0 && destination == 0 {
        return Ok(fail(engine, 87));
    }
    if ex {
        // The locale name is not validated for a case mapping; the sort handle
        // must be zero and the reserved pointer is ignored.
        if args[8] != 0 {
            return Ok(fail(engine, 87));
        }
        if args[6] != 0 {
            bail!("LCMapStringEx: version information is not modeled");
        }
    } else if !ansi_1252_locale(args[0] as u32) {
        bail!("LCMapString: locale outside the modeled code page 1252 locales");
    }
    if count > LIMIT as i32 || capacity > LIMIT as i32 {
        bail!("LCMapString: input beyond bounded work");
    }
    // Windows rejects a flag set without a case flag (and LCMapStringA rejects
    // both case flags) before anything else. A case flag with an invalid
    // companion takes the full path, which loads the sort tables, then fails.
    let early = flags & 0x300 == 0 || !wide && flags & 0x300 == 0x300;
    let to_upper = match flags {
        LOWERCASE => false,
        UPPERCASE => true,
        // Title case is a wide-only mapping; NORM_IGNORECASE needs a sort key.
        0 => return Ok(fail(engine, 1004)),
        0x300 if !wide => return Ok(fail(engine, 1004)),
        _ if flags & 0x8000_0000 != 0 || flags & 1 != 0 && flags & SORTKEY == 0 => {
            if !early {
                load_sort_tables(engine);
            }
            return Ok(fail(engine, 1004));
        }
        _ => {
            bail!("LCMapString flags 0x{flags:x} are not modeled");
        }
    };
    let Some(bytes) = nls_source(engine, source, count, wide) else {
        return Ok(fail(engine, 87));
    };
    // LCMapStringA clears the last error whenever it maps 129 bytes or more,
    // and a surrogate sends a wide mapping down the path that loads the sort
    // tables. A later failure still sets its own error.
    if !wide && bytes.len() > 128 {
        engine.get_data_mut().apis.last_error = 0;
    }
    let mapped: Vec<u8> = if wide {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        if units.iter().any(|unit| (0xd800..0xe000).contains(unit)) {
            load_sort_tables(engine);
        }
        map_case(&units, to_upper)
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect()
    } else {
        let table = if to_upper { &UPPER_1252 } else { &LOWER_1252 };
        bytes.iter().map(|&b| table[usize::from(b)]).collect()
    };
    let width = if wide { 2 } else { 1 };
    let produced = mapped.len() / width;
    if capacity == 0 {
        return Ok(produced as u64);
    }
    if produced > capacity as usize {
        if !wide {
            put(engine, destination, &mapped[..capacity as usize])?;
        }
        return Ok(fail(engine, 122));
    }
    if !accessible(engine, destination, mapped.len(), P::WRITE) {
        return Ok(fail(engine, 998));
    }
    put(engine, destination, &mapped)?;
    Ok(produced as u64)
}
/// Windows loads its sort tables once per process, on the first string
/// comparison or on the first case mapping that needs them, and clears the
/// last error while it does.
fn load_sort_tables(engine: &mut Unicorn<Trace>) {
    let apis = &mut engine.get_data_mut().apis;
    if !std::mem::replace(&mut apis.sort_tables_loaded, true) {
        apis.last_error = 0;
    }
}
