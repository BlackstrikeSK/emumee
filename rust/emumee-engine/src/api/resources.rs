//! PE resource-directory model: `FindResource*`, `LoadResource`,
//! `LockResource`, `SizeofResource`, `FreeResource` and `LoadStringA`/`LoadStringW`.
//!
//! Every lookup walks the three-level resource tree of a mapped image directly
//! out of guest memory, so it reflects the bytes the sample actually loaded
//! (including any it rewrote). No host resource loader is consulted and no
//! resource storage is invented: a module with no resource directory, or a type
//! / name / language that is not present, fails with the Windows error the
//! guest would see.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum Call {
    /// `FindResourceA`/`FindResourceW`: `wide` picks the string width.
    Find { wide: bool },
    /// `FindResourceExA`/`FindResourceExW`: type/name are swapped and a
    /// language argument follows.
    FindEx { wide: bool },
    Load,
    Lock,
    Sizeof,
    Free,
    /// `LoadStringA`/`LoadStringW` out of a string-table bundle.
    LoadString { wide: bool },
}

// Windows resource errors.
/// The module has no resources, or is not a module.
const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;
const ERROR_RESOURCE_NAME_NOT_FOUND: u32 = 1814;
const ERROR_RESOURCE_LANG_NOT_FOUND: u32 = 1815;
const ERROR_INVALID_PARAMETER: u32 = 87;

const RT_STRING: u32 = 6;

pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    let call = match (module, name) {
        ("kernel32" | "kernelbase", "FindResourceA") => (Call::Find { wide: false }, 3, T::Pointer),
        ("kernel32" | "kernelbase", "FindResourceW") => (Call::Find { wide: true }, 3, T::Pointer),
        ("kernel32" | "kernelbase", "FindResourceExA") => {
            (Call::FindEx { wide: false }, 4, T::Pointer)
        }
        ("kernel32" | "kernelbase", "FindResourceExW") => (Call::FindEx { wide: true }, 4, T::Pointer),
        ("kernel32" | "kernelbase", "LoadResource") => (Call::Load, 2, T::Pointer),
        ("kernel32" | "kernelbase", "LockResource") => (Call::Lock, 1, T::Pointer),
        ("kernel32" | "kernelbase", "SizeofResource") => (Call::Sizeof, 2, T::U32),
        ("kernel32" | "kernelbase", "FreeResource") => (Call::Free, 1, T::U32),
        (
            "kernel32" | "kernelbase" | "user32" | "api-ms-win-core-libraryloader-l1-2-0",
            "LoadStringW",
        ) => (Call::LoadString { wide: true }, 4, T::U32),
        ("user32", "LoadStringA") => (Call::LoadString { wide: false }, 4, T::U32),
        _ => return None,
    };
    Some(call)
}

/// Either an integer `MAKEINTRESOURCE` id or a string type/name selector.
enum Selector {
    Id(u32),
    Name(Vec<u16>),
}

impl Selector {
    /// `None` is a selector Windows refuses with ERROR_INVALID_PARAMETER: an
    /// unreadable string, or a `#number` above 0xffff. A lone `#` is refused by
    /// the wide exports and is id 0 to the narrow ones.
    fn read(engine: &Unicorn<Trace>, value: u64, wide: bool) -> Option<Self> {
        // MAKEINTRESOURCE packs an id in the low word with the rest zero.
        if value <= 0xffff {
            return Some(Selector::Id(value as u32));
        }
        let text = files::path(engine, value, wide).ok()?;
        match text.strip_prefix('#') {
            Some("") if wide => None,
            Some(number) => decimal(number).map(Selector::Id),
            // The stored names are uppercase; only the request is folded.
            None => Some(Selector::Name(
                text.encode_utf16()
                    .map(|unit| emumee_core::codepage::map_case_unit(unit, true))
                    .collect(),
            )),
        }
    }
}

/// `#number` as `wcstoul` reads it in base 10: leading blanks and a sign, then
/// digits up to the first other character, and 0 without any.
fn decimal(text: &str) -> Option<u32> {
    let text = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let value = digits
        .bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0u32, |value, digit| {
            value.saturating_mul(10).saturating_add(u32::from(digit - b'0'))
        });
    let value = if negative { value.wrapping_neg() } else { value };
    (value <= 0xffff).then_some(value)
}

fn read_u16(engine: &Unicorn<Trace>, address: u64) -> Result<u16> {
    let bytes = read(engine, address, 2)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(engine: &Unicorn<Trace>, address: u64) -> Result<u32> {
    let bytes = read(engine, address, 4)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

/// Resolve `HMODULE` to a mapped PE base: null means the primary image, otherwise
/// the argument is the base a loader handed back. `None` when no PE is there.
fn module_base(engine: &Unicorn<Trace>, handle: u64) -> Result<Option<u64>> {
    let base = if handle == 0 {
        engine
            .get_data()
            .apis
            .modules
            .primary()
            .map(|module| module.base)
            .ok_or_else(|| anyhow::anyhow!("Resource lookup has no primary module identity"))?
    } else {
        handle
    };
    let signature = (|| {
        let lfanew = read_u32(engine, base.checked_add(0x3c)?).ok()?;
        read(engine, base.checked_add(lfanew as u64)?, 4).ok()
    })();
    Ok(signature.is_some_and(|bytes| bytes == *b"PE\0\0").then_some(base))
}

/// The resource directory's RVA and size from a mapped image's data directory,
/// read out of guest memory so a self-modified header is honored. `None` when
/// the image carries no resource directory.
pub(super) fn resource_directory(engine: &Unicorn<Trace>, base: u64) -> Result<Option<(u32, u32)>> {
    let lfanew = read_u32(engine, base + 0x3c)?;
    let pe = base + lfanew as u64;
    let optional = pe + 24;
    let magic = read_u16(engine, optional)?;
    let dd_offset: u64 = match magic {
        0x10b => 96,
        0x20b => 112,
        _ => bail!("Unsupported optional-header magic {magic:#x}"),
    };
    let count = read_u32(engine, optional + dd_offset - 4)?;
    if count <= 2 {
        return Ok(None);
    }
    let entry = optional + dd_offset + 2 * 8;
    let rva = read_u32(engine, entry)?;
    let size = read_u32(engine, entry + 4)?;
    Ok((rva != 0).then_some((rva, size)))
}

/// Match one `Selector` against a resource directory level and return the
/// child offset (relative to the resource base) the matching entry points at,
/// plus whether that child is a subdirectory (high bit of `OffsetToData`).
fn find_entry(
    engine: &Unicorn<Trace>,
    resource_base: u64,
    dir_offset: u32,
    selector: &Selector,
) -> Result<Option<(u32, bool)>> {
    let dir = resource_base + dir_offset as u64;
    let named = read_u16(engine, dir + 12)? as u64;
    let ids = read_u16(engine, dir + 14)? as u64;
    ensure!(named + ids <= 8192, "Resource directory entry count is implausible");
    for index in 0..(named + ids) {
        let entry = dir + 16 + index * 8;
        let name = read_u32(engine, entry)?;
        let offset = read_u32(engine, entry + 4)?;
        let is_named = name & 0x8000_0000 != 0;
        let matches = match selector {
            Selector::Id(id) => !is_named && name == *id,
            Selector::Name(text) => {
                is_named && {
                    let at = resource_base + (name & 0x7fff_ffff) as u64;
                    let length = read_u16(engine, at)? as u64;
                    ensure!(length <= 4096, "Resource name string is implausibly long");
                    let raw = read(engine, at + 2, length * 2)?;
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|b| u16::from_le_bytes([b[0], b[1]]))
                        .collect();
                    units == *text
                }
            }
        };
        if matches {
            return Ok(Some((offset & 0x7fff_ffff, offset & 0x8000_0000 != 0)));
        }
    }
    Ok(None)
}

/// Pick a language leaf the way the loader does. A language with a primary part
/// matches exactly, then without its sublanguage, then the neutral resource. A
/// neutral request matches exactly, then the thread's UI language (with and
/// without its sublanguage), then en-US, then the first language stored.
fn language_leaf(
    engine: &Unicorn<Trace>,
    resource_base: u64,
    dir_offset: u32,
    language: u32,
) -> Result<Option<u32>> {
    let dir = resource_base + dir_offset as u64;
    if read_u16(engine, dir + 12)? == 0 && read_u16(engine, dir + 14)? == 0 {
        return Ok(None);
    }
    let neutral = language & 0x3ff == 0;
    let candidates = if neutral {
        let thread = user_threads::current_id(engine);
        let ui = u32::from(engine.get_data().apis.persona.thread_ui_language(thread));
        [language, ui, ui & 0x3ff, 0x409]
    } else {
        [language, language & 0x3ff, 0, 0]
    };
    for candidate in candidates {
        if let Some((offset, false)) =
            find_entry(engine, resource_base, dir_offset, &Selector::Id(candidate))?
        {
            return Ok(Some(offset));
        }
    }
    if !neutral {
        return Ok(None);
    }
    Ok(Some(read_u32(engine, dir + 16 + 4)? & 0x7fff_ffff))
}

/// Walk type -> name -> language to the data-entry offset for a resource.
fn locate(
    engine: &Unicorn<Trace>,
    base: u64,
    resource: (u32, u32),
    kind: &Selector,
    name: &Selector,
    language: u32,
) -> std::result::Result<u64, u32> {
    let resource_base = base + resource.0 as u64;
    let step = |level: u32, selector: &Selector, miss: u32| -> std::result::Result<u32, u32> {
        match find_entry(engine, resource_base, level, selector) {
            Ok(Some((offset, true))) => Ok(offset),
            Ok(Some((_, false))) => Err(miss),
            Ok(None) => Err(miss),
            Err(_) => Err(miss),
        }
    };
    let type_dir = step(0, kind, ERROR_RESOURCE_TYPE_NOT_FOUND)?;
    let name_dir = step(type_dir, name, ERROR_RESOURCE_NAME_NOT_FOUND)?;
    match language_leaf(engine, resource_base, name_dir, language) {
        Ok(Some(data_offset)) => Ok(resource_base + data_offset as u64),
        _ => Err(ERROR_RESOURCE_LANG_NOT_FOUND),
    }
}

/// A module's base and resource directory, or `None` when it has neither.
fn resources(engine: &Unicorn<Trace>, handle: u64) -> Result<Option<(u64, (u32, u32))>> {
    let Some(base) = module_base(engine, handle)? else {
        return Ok(None);
    };
    Ok(resource_directory(engine, base)?.map(|directory| (base, directory)))
}

fn fail(engine: &mut Unicorn<Trace>, code: u32) -> Result<u64> {
    engine.get_data_mut().apis.last_error = code;
    Ok(0)
}

pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    match call {
        Call::Find { wide } | Call::FindEx { wide } => {
            let ex = matches!(call, Call::FindEx { .. });
            // FindResource(hModule, lpName, lpType); the Ex form swaps the two
            // selectors and adds a language word.
            let (name_arg, type_arg, language) = if ex {
                (args[2], args[1], args[3] as u16 as u32)
            } else {
                (args[1], args[2], 0)
            };
            let (Some(kind), Some(name)) = (
                Selector::read(engine, type_arg, wide),
                Selector::read(engine, name_arg, wide),
            ) else {
                return fail(engine, ERROR_INVALID_PARAMETER);
            };
            let Some((base, resource)) = resources(engine, args[0])? else {
                return fail(engine, ERROR_RESOURCE_DATA_NOT_FOUND);
            };
            match locate(engine, base, resource, &kind, &name, language) {
                Ok(entry) => Ok(entry),
                Err(code) => fail(engine, code),
            }
        }
        Call::Load => {
            // LoadResource(hModule, hResInfo): the HRSRC addresses the data
            // entry; the HGLOBAL is the resource's mapped first byte.
            if args[1] == 0 {
                return fail(engine, ERROR_INVALID_PARAMETER);
            }
            let Some((base, _)) = resources(engine, args[0])? else {
                return fail(engine, ERROR_RESOURCE_DATA_NOT_FOUND);
            };
            let offset = read_u32(engine, args[1])?;
            Ok(base + offset as u64)
        }
        // LockResource is identity on a mapped image: the HGLOBAL already is the
        // first byte. A null handle stays null.
        Call::Lock => Ok(args[0]),
        Call::Sizeof => {
            if args[1] == 0 {
                return fail(engine, ERROR_INVALID_PARAMETER);
            }
            if resources(engine, args[0])?.is_none() {
                return fail(engine, ERROR_RESOURCE_DATA_NOT_FOUND);
            }
            Ok(read_u32(engine, args[1] + 4)? as u64)
        }
        // FreeResource is a documented no-op on mapped images and returns FALSE.
        Call::Free => Ok(0),
        Call::LoadString { wide } => load_string(engine, args, wide),
    }
}

/// The units of string `id` and their guest address, or the lookup's error.
fn string_units(
    engine: &Unicorn<Trace>,
    module: u64,
    id: u32,
) -> Result<std::result::Result<(u64, Vec<u16>), u32>> {
    let Some((base, resource)) = resources(engine, module)? else {
        return Ok(Err(ERROR_RESOURCE_DATA_NOT_FOUND));
    };
    // A string table stores 16 strings per bundle; the bundle id is 1-based.
    let bundle = Selector::Id((id >> 4) + 1);
    let entry = match locate(engine, base, resource, &Selector::Id(RT_STRING), &bundle, 0) {
        Ok(entry) => entry,
        Err(code) => return Ok(Err(code)),
    };
    let mut cursor = base + read_u32(engine, entry)? as u64;
    let end = cursor + read_u32(engine, entry + 4)? as u64;
    for index in 0..16 {
        ensure!(cursor + 2 <= end, "String-table bundle is truncated");
        let length = read_u16(engine, cursor)? as u64;
        cursor += 2;
        ensure!(cursor + length * 2 <= end, "String-table entry overruns its bundle");
        if index == id & 0xf {
            let raw = read(engine, cursor, length * 2)?;
            let units = raw
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect();
            return Ok(Ok((cursor, units)));
        }
        cursor += length * 2;
    }
    unreachable!("a string id selects one of 16 entries")
}

/// `LoadString(hInstance, uID, lpBuffer, cchBufferMax)`. Only the low word of the
/// id counts. A miss still terminates the buffer. With no capacity the wide form
/// stores a pointer to the resource and the narrow form reports -1.
fn load_string(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Result<u64> {
    let (buffer, capacity) = (args[2], args[3] as u32 as usize);
    ensure!(
        capacity <= i32::MAX as usize,
        "LoadString with a negative capacity is not modeled"
    );
    if wide && buffer == 0 {
        return fail(engine, ERROR_INVALID_PARAMETER);
    }
    let width = if wide { 2 } else { 1 };
    let (address, units) = match string_units(engine, args[0], args[1] as u16 as u32)? {
        Ok(found) => found,
        Err(code) => {
            if capacity != 0 {
                require(engine, buffer, width, P::WRITE)?;
                crate::cpu::write(engine, buffer, &[0, 0][..width as usize])?;
            }
            return fail(engine, code);
        }
    };
    if capacity == 0 {
        if !wide {
            return Ok(if units.is_empty() { 0 } else { u32::MAX as u64 });
        }
        let pointer = engine.get_data().architecture.width();
        require(engine, buffer, pointer as u64, P::WRITE)?;
        crate::cpu::write(engine, buffer, &address.to_le_bytes()[..pointer])?;
        return Ok(units.len() as u64);
    }
    let copied = units.len().min(capacity - 1);
    let mut out: Vec<u8> = if wide {
        units[..copied].iter().flat_map(|u| u.to_le_bytes()).collect()
    } else {
        // The ANSI page is single-byte; each lone or paired surrogate unit becomes '?'.
        units[..copied]
            .iter()
            .flat_map(|unit| match char::from_u32(u32::from(*unit)) {
                Some(ch) => {
                    emumee_core::codepage::CodePage::Ansi1252
                        .encode(ch.encode_utf8(&mut [0; 4]), b'?')
                        .0
                }
                None => vec![b'?'],
            })
            .collect()
    };
    out.resize(out.len() + width as usize, 0);
    require(engine, buffer, out.len() as u64, P::WRITE)?;
    crate::cpu::write(engine, buffer, &out)?;
    Ok(copied as u64)
}

#[cfg(test)]
mod tests {
    use super::decimal;

    #[test]
    fn numbered_selectors_parse_like_wcstoul_and_stay_in_a_word() {
        for (text, value) in [
            ("101", Some(101)),
            ("0101", Some(101)),
            (" 101", Some(101)),
            ("101x", Some(101)),
            ("0x65", Some(0)),
            ("abc", Some(0)),
            ("65535", Some(65535)),
            ("65536", None),
            ("-1", None),
            ("99999999999", None),
        ] {
            assert_eq!(decimal(text), value, "{text}");
        }
    }
}
