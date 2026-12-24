//! File version resources: `GetFileVersionInfoSize`, `GetFileVersionInfo`, their
//! `Ex` forms and `VerQueryValue`.
//!
//! A file's version resource comes from its bytes in the guest filesystem, or
//! from the mapped image when the file is a loaded sample image that the
//! filesystem does not hold. A query walks the block in guest memory, so a block
//! the guest built or changed itself is read like any other. System files the
//! guest filesystem does not hold are refused, because their absence would be
//! invented.
use super::*;
use emumee_core::{codepage::CodePage, pe::PeImage};

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_DATA: u32 = 13;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;

const RT_VERSION: u32 = 16;
const VERSION_ID: u32 = 1;
/// VS_FIXEDFILEINFO follows the root key and starts with its signature.
const FIXED: usize = 40;
const FIXED_END: usize = 92;
const FIXED_SIGNATURE: u32 = 0xfeef_04bd;
/// A smaller buffer is refused before the file is looked for.
const LEAST: usize = 72;
/// Marks a copied block and the conversion area behind it.
const MARKER: &[u8; 4] = b"FE2X";

#[derive(Clone, Copy)]
enum Operation {
    Size,
    Info,
    Query,
}

#[derive(Clone, Copy)]
pub(super) struct Call {
    operation: Operation,
    /// The `Ex` forms put a flags word first; it only steers MUI satellites.
    extended: bool,
    wide: bool,
}

pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize)> {
    if module != "version" {
        return None;
    }
    let (stem, wide) = match name.strip_suffix('W') {
        Some(stem) => (stem, true),
        None => (name.strip_suffix('A')?, false),
    };
    let (operation, extended, count) = match stem {
        "GetFileVersionInfoSize" => (Operation::Size, false, 2),
        "GetFileVersionInfoSizeEx" => (Operation::Size, true, 3),
        "GetFileVersionInfo" => (Operation::Info, false, 4),
        "GetFileVersionInfoEx" => (Operation::Info, true, 5),
        "VerQueryValue" => (Operation::Query, false, 4),
        _ => return None,
    };
    Some((Call { operation, extended, wide }, count))
}

pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    let args = &args[usize::from(call.extended)..];
    let result = match call.operation {
        Operation::Size => size(engine, args, call.wide)?,
        Operation::Info => info(engine, args, call)?,
        Operation::Query => query(engine, args, call.wide)?,
    };
    let (value, error) = match result {
        Ok(value) => (value, Some(0)),
        Err(error) => (0, error),
    };
    if let Some(error) = error {
        engine.get_data_mut().apis.last_error = error;
    }
    Ok(value)
}

/// The API result, or the last error to set, if it sets one.
type Outcome = Result<std::result::Result<u64, Option<u32>>>;

fn word(data: &[u8], at: usize) -> usize {
    data.get(at..at + 2).map_or(0, |pair| usize::from(u16::from_le_bytes([pair[0], pair[1]])))
}

fn dword(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().unwrap()))
}

fn align(value: usize) -> usize {
    (value + 3) & !3
}

/// `GetFileVersionInfoSize(name, handle)`.
fn size(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Outcome {
    if args[1] != 0 {
        require(engine, args[1], 4, P::WRITE)?;
        crate::cpu::write(engine, args[1], &[0; 4])?;
    }
    let data = match resource(engine, args[0], wide)? {
        Ok(data) => data,
        Err(error) => return Ok(Err(Some(error))),
    };
    if dword(&data, FIXED) != Some(FIXED_SIGNATURE) {
        return Ok(Err(Some(ERROR_INVALID_DATA)));
    }
    let total = word(&data, 0);
    Ok(Ok(if total == 0 { 0 } else { 2 * align(total) as u64 + 4 }))
}

/// `GetFileVersionInfo(name, handle, length, buffer)`.
fn info(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Outcome {
    let capacity = args[2] as u32 as usize;
    if capacity < LEAST {
        return Ok(Err(Some(ERROR_INSUFFICIENT_BUFFER)));
    }
    let data = match resource(engine, args[0], call.wide)? {
        Ok(data) => data,
        Err(error) => return Ok(Err(Some(error))),
    };
    if capacity < FIXED_END {
        return Ok(Err(Some(ERROR_INSUFFICIENT_BUFFER)));
    }
    let (writes, complete) = copied(&data, capacity, call.extended);
    for (at, bytes) in &writes {
        let address = args[3] + *at as u64;
        require(engine, address, bytes.len() as u64, P::WRITE)?;
        crate::cpu::write(engine, address, bytes)?;
    }
    Ok(if complete { Ok(1) } else { Err(Some(ERROR_INVALID_DATA)) })
}

/// What GetFileVersionInfo writes into `capacity` bytes, in order, and whether
/// that is enough. Half of the buffer is kept for VerQueryValueA's conversions,
/// so the block shrinks to what the other half holds.
fn copied(data: &[u8], capacity: usize, extended: bool) -> (Vec<(usize, Vec<u8>)>, bool) {
    let total = word(data, 0);
    let kept = align(total).min(((capacity - 4) / 2) & !3);
    let mut writes = vec![
        (0, data[..total.min(kept)].to_vec()),
        (kept, MARKER.to_vec()),
        (0, (kept as u16).to_le_bytes().to_vec()),
    ];
    // The plain forms keep the fixed information whole, or fail.
    let complete = extended || capacity >= FIXED_END + 4;
    if complete && !extended {
        writes.push((FIXED, data[FIXED..FIXED_END].to_vec()));
    }
    (writes, complete)
}

/// The version resource of the named file, or the last error.
fn resource(
    engine: &Unicorn<Trace>,
    name: u64,
    wide: bool,
) -> Result<std::result::Result<Vec<u8>, u32>> {
    let name = if name == 0 { String::new() } else { files::path(engine, name, wide)? };
    if name.is_empty() {
        return Ok(Err(ERROR_RESOURCE_DATA_NOT_FOUND));
    }
    let apis = &engine.get_data().apis;
    let leaf = name.rsplit(['\\', '/', ':']).next().unwrap_or_default();
    let suffixed = format!("{name}.dll");
    // Only a missing extension is filled in, and a bare name needs one.
    let candidates = match (leaf.contains('.'), leaf.len() == name.len()) {
        (true, _) => vec![name.as_str()],
        (false, true) => vec![suffixed.as_str()],
        (false, false) => vec![name.as_str(), suffixed.as_str()],
    };
    match apis.files.is_directory(&name) {
        Ok(true) => return Ok(Err(ERROR_RESOURCE_DATA_NOT_FOUND)),
        Err(failure) if failure.win32 == 50 => return Err(failure.into()),
        _ => {}
    }
    if leaf.is_empty() {
        return Ok(Err(ERROR_FILE_NOT_FOUND));
    }
    for candidate in &candidates {
        match apis.files.contents(candidate) {
            Ok(Some(file)) => return Ok(version_resource(engine, file)),
            Ok(None) => {}
            Err(failure) if failure.win32 == 50 => return Err(failure.into()),
            Err(_) => {}
        }
    }
    for candidate in &candidates {
        if let Some(base) = loaded_image(engine, candidate) {
            return Ok(match resources::resource_directory(engine, base)? {
                Some((directory, _)) => choose(engine, directory, |rva, size| {
                    read(engine, base + u64::from(rva), u64::from(size)).ok()
                }),
                None => Err(ERROR_RESOURCE_TYPE_NOT_FOUND),
            });
        }
    }
    for candidate in &candidates {
        let leaf = candidate.rsplit(['\\', '/']).next().unwrap_or_default();
        let system = apis.files.path(candidate).is_ok_and(|p| p.starts_with("c:\\windows\\"));
        ensure!(
            !system && (leaf.len() != candidate.len() || apis.modules.module(leaf)?.is_none()),
            "The version resource of system file {candidate} is not modeled"
        );
    }
    Ok(Err(ERROR_FILE_NOT_FOUND))
}

/// The base of the loaded sample image that `path` names. The guest filesystem
/// does not hold these files.
fn loaded_image(engine: &Unicorn<Trace>, path: &str) -> Option<u64> {
    let apis = &engine.get_data().apis;
    let path = apis.files.path(path).ok()?;
    apis.modules
        .modules()
        .find(|module| {
            module.provenance().is_some_and(|provenance| {
                provenance.origin != emumee_core::modules::ModuleOrigin::SyntheticProvider
                    && apis.files.path(&provenance.guest_path).is_ok_and(|own| own == path)
            })
        })
        .map(|module| module.base)
}

/// The version resource of a PE file.
fn version_resource(engine: &Unicorn<Trace>, file: &[u8]) -> std::result::Result<Vec<u8>, u32> {
    let pe = PeImage::parse(file, "version").map_err(|_| ERROR_RESOURCE_DATA_NOT_FOUND)?;
    match pe.directories[2].rva {
        0 => Err(ERROR_RESOURCE_TYPE_NOT_FOUND),
        directory => choose(engine, directory, |rva, size| {
            pe.rva(file, rva, size as usize).ok().map(<[u8]>::to_vec)
        }),
    }
}

/// Version resource 1 in the language a neutral lookup picks, when it holds the
/// fixed information and its own stated length.
fn choose(
    engine: &Unicorn<Trace>,
    directory: u32,
    bytes: impl Fn(u32, u32) -> Option<Vec<u8>>,
) -> std::result::Result<Vec<u8>, u32> {
    let thread = user_threads::current_id(engine);
    let ui = u32::from(engine.get_data().apis.persona.thread_ui_language(thread));
    let data = locate(directory, bytes, ui).ok_or(ERROR_RESOURCE_TYPE_NOT_FOUND)?;
    if data.len() < FIXED_END || word(&data, 0) > data.len() {
        return Err(ERROR_INVALID_DATA);
    }
    Ok(data)
}

/// Walk the resource directory at `base`, reading the image through `bytes`.
fn locate(
    base: u32,
    bytes: impl Fn(u32, u32) -> Option<Vec<u8>>,
    ui: u32,
) -> Option<Vec<u8>> {
    let field = |offset: u32| dword(&bytes(base.checked_add(offset)?, 4)?, 0);
    let entries = |directory: u32| -> Option<Vec<(u32, u32)>> {
        let counts = field(directory + 12)?;
        (0..(counts & 0xffff) + (counts >> 16))
            .map(|index| {
                let at = directory + 16 + 8 * index;
                Some((field(at)?, field(at + 4)?))
            })
            .collect()
    };
    let child = |directory: u32, id: u32| {
        let found = entries(directory)?.into_iter().find(|entry| entry.0 == id)?.1;
        (found >> 31 != 0).then_some(found & 0x7fff_ffff)
    };
    let languages = entries(child(child(0, RT_VERSION)?, VERSION_ID)?)?;
    let leaf = [0, ui, ui & 0x3ff, 0x409]
        .into_iter()
        .find_map(|language| languages.iter().find(|entry| entry.0 == language))
        .or(languages.first())?
        .1;
    let (rva, size) = (field(leaf)?, field(leaf + 4)?);
    bytes(rva, size)
}

/// `VerQueryValue(block, subblock, value pointer, length)`.
fn query(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Outcome {
    let pointer = engine.get_data().architecture.width();
    // The narrow form reads a NULL name as the root.
    let path = if args[1] == 0 && !wide {
        String::new()
    } else {
        files::path(engine, args[1], wide)?
    };
    require(engine, args[3], 4, P::WRITE)?;
    let header = read(engine, args[0], 6)?;
    ensure!(header[4..] != *b"VS", "16-bit version blocks are not modeled");
    let total = word(&header, 0);
    let block = read(engine, args[0], total.max(6) as u64)?;
    let marked = !wide
        && read(engine, args[0] + align(total) as u64, 4).is_ok_and(|bytes| bytes == *MARKER);
    let found = search(&block, &path, wide, marked);
    let length = found.as_ref().map_or(0, |found| found.length as u32);
    crate::cpu::write(engine, args[3], &length.to_le_bytes())?;
    let found = match found {
        Ok(found) => found,
        Err(error) => return Ok(Err(error)),
    };
    let value = args[0] + found.offset as u64;
    if let Some(text) = found.converted {
        require(engine, value, text.len() as u64, P::WRITE)?;
        crate::cpu::write(engine, value, &text)?;
    }
    require(engine, args[2], pointer as u64, P::WRITE)?;
    crate::cpu::write(engine, args[2], &value.to_le_bytes()[..pointer])?;
    Ok(Ok(1))
}

#[derive(Debug, PartialEq, Eq)]
struct Found {
    /// From the start of the block.
    offset: usize,
    length: usize,
    /// Narrow text to write at `offset`.
    converted: Option<Vec<u8>>,
}

/// One node: a length, a value length, a type and a key, then the value and the
/// children, each aligned.
#[derive(Clone, Copy)]
struct Node {
    end: usize,
    /// Units for text, bytes otherwise.
    length: usize,
    text: bool,
    key: usize,
    terminator: usize,
}

impl Node {
    /// `None` when the node does not fit before `limit` or its value does not fit
    /// in the node. Windows counts a text value's units as bytes for that check.
    fn read(block: &[u8], at: usize, limit: usize) -> Option<Self> {
        let key = at + 6;
        let mut terminator = key;
        while word(block, terminator) != 0 {
            terminator += 2;
        }
        let node = Self {
            end: at + word(block, at),
            length: word(block, at + 2),
            text: word(block, at + 4) != 0,
            key,
            terminator,
        };
        let fits = terminator + 2 <= node.end
            && node.end <= limit
            && (node.length == 0 || node.value() + node.length <= node.end);
        fits.then_some(node)
    }

    fn value(&self) -> usize {
        align(self.terminator + 2)
    }

    fn children(&self) -> usize {
        align(self.value() + self.length * if self.text { 2 } else { 1 })
    }

    fn named(&self, block: &[u8], name: &str) -> bool {
        let fold = |unit| emumee_core::codepage::map_case_unit(unit, true);
        let key = block[self.key..self.terminator]
            .chunks_exact(2)
            .map(|pair| fold(u16::from_le_bytes([pair[0], pair[1]])));
        key.eq(name.encode_utf16().map(fold))
    }
}

fn units(block: &[u8], at: usize, count: usize) -> impl Iterator<Item = u16> + '_ {
    (0..count).map(move |index| word(block, at + 2 * index) as u16)
}

/// Find `path` in a block of its own stated length. `marked` says a copied
/// block's conversion area follows it. `Err(None)` leaves the last error alone.
fn search(
    block: &[u8],
    path: &str,
    wide: bool,
    marked: bool,
) -> std::result::Result<Found, Option<u32>> {
    let total = word(block, 0);
    // The root is binary.
    if word(block, 4) != 0 {
        return Err(None);
    }
    if total < 8 {
        return Err(Some(ERROR_INVALID_DATA));
    }
    let missing = Some(ERROR_RESOURCE_TYPE_NOT_FOUND);
    let mut node = Node::read(block, 0, total).ok_or(missing)?;
    let mut root = true;
    for part in path.split('\\').filter(|part| !part.is_empty()) {
        root = false;
        let mut at = node.children();
        node = loop {
            if at >= node.end {
                return Err(missing);
            }
            // One malformed child ends the search.
            let child = Node::read(block, at, node.end).ok_or(missing)?;
            if child.named(block, part) {
                break child;
            }
            at = align(child.end);
        };
    }
    // An empty value is reported at the key's terminator.
    let offset = if node.length == 0 || node.text && node.length == 1 {
        node.terminator
    } else {
        node.value()
    };
    if wide || root || !node.text || node.length == 0 {
        return Ok(Found { offset, length: node.length, converted: None });
    }
    let start = align(total);
    let target = if marked { start + 4 + offset } else { start + offset / 2 };
    let count = node.length.min((node.end - offset) / 2);
    if marked && target + node.length >= 2 * start + 4 {
        return Err(Some(ERROR_INVALID_DATA));
    }
    let mut text: Vec<u8> = units(block, offset, count)
        .map(|unit| match char::from_u32(u32::from(unit)) {
            Some(ch) => CodePage::Ansi1252.encode(ch.encode_utf8(&mut [0; 4]), b'?').0[0],
            None => b'?',
        })
        .collect();
    // The converted text always ends, even when the stored one does not.
    if let Some(last) = text.last_mut() {
        *last = 0;
    }
    Ok(Found { offset: target, length: count, converted: Some(text) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(key: &str, value: &[u8], length: usize, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = vec![0; 6];
        raw.extend(key.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        raw.resize(align(raw.len()), 0);
        raw.extend_from_slice(value);
        for child in children {
            raw.resize(align(raw.len()), 0);
            raw.extend_from_slice(child);
        }
        let total = raw.len() as u16;
        raw[..2].copy_from_slice(&total.to_le_bytes());
        raw[2..4].copy_from_slice(&(length as u16).to_le_bytes());
        raw[4] = u8::from(text);
        raw
    }

    fn string(key: &str, text: &str) -> Vec<u8> {
        let value: Vec<u8> = text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        node(key, &value, value.len() / 2, true, &[])
    }

    fn sample() -> Vec<u8> {
        let mut fixed = FIXED_SIGNATURE.to_le_bytes().to_vec();
        fixed.resize(52, 0);
        let table = node(
            "040904b0",
            &[],
            0,
            true,
            &[string("CompanyName", "Acme Co"), string("Empty", ""), string("Version", "1.2")],
        );
        let strings = node("StringFileInfo", &[], 0, true, &[table]);
        let translation = node("Translation", &[9, 4, 0xb0, 4], 4, false, &[]);
        let variables = node("VarFileInfo", &[], 0, true, &[translation]);
        node("VS_VERSION_INFO", &fixed, 52, false, &[strings, variables])
    }

    #[test]
    fn queries_find_the_root_binary_values_and_converted_text() {
        let block = sample();
        let total = align(block.len());
        let find = |path, wide, marked| search(&block, path, wide, marked);
        for path in ["", "\\", "\\\\"] {
            let root = find(path, true, false).unwrap();
            assert_eq!((root.offset, root.length), (FIXED, 52));
        }
        let company = "\\stringfileinfo\\040904B0\\companyname";
        let wide = find(company, true, true).unwrap();
        assert_eq!((wide.length, &wide.converted), (8, &None));
        let narrow = find(company, false, true).unwrap();
        assert_eq!(narrow.offset, total + 4 + wide.offset);
        assert_eq!(narrow.converted.as_deref(), Some(&b"Acme Co\0"[..]));
        assert_eq!(find(company, false, false).unwrap().offset, total + wide.offset / 2);
        // An empty value is reported at its key's terminator.
        let empty = find("StringFileInfo\\040904b0\\Empty", true, true).unwrap();
        assert_eq!((empty.length, empty.offset % 4), (1, 0));
        assert_eq!(find("StringFileInfo", true, true).unwrap().length, 0);
        assert_eq!(find("VarFileInfo\\Translation", false, true).unwrap().converted, None);
        assert_eq!(find("\\Nope", true, true), Err(Some(ERROR_RESOURCE_TYPE_NOT_FOUND)));
    }

    #[test]
    fn malformed_blocks_fail_without_reading_past_their_end() {
        assert_eq!(search(&[0; 6], "", true, false), Err(Some(ERROR_INVALID_DATA)));
        let mut old = sample();
        old[4] = 1;
        assert_eq!(search(&old, "", true, false), Err(None));
        for cut in [8, 40, 91] {
            let mut short = sample();
            short.truncate(cut);
            short[0] = cut as u8;
            short[1] = 0;
            let missing = Err(Some(ERROR_RESOURCE_TYPE_NOT_FOUND));
            assert_eq!(search(&short, "", true, false), missing, "{cut}");
        }
    }

    #[test]
    fn a_small_buffer_keeps_the_fixed_information_and_shrinks_the_block() {
        let block = sample();
        let (writes, complete) = copied(&block, 2 * align(block.len()) + 4, false);
        assert!(complete);
        assert_eq!(writes[0].1, block);
        assert_eq!(writes[1], (align(block.len()), MARKER.to_vec()));
        let (writes, complete) = copied(&block, 100, false);
        assert!(complete);
        assert_eq!((writes[1].0, writes[3].0), (48, FIXED));
        for extended in [false, true] {
            let (writes, complete) = copied(&block, 95, extended);
            assert_eq!(complete, extended);
            assert_eq!((writes.len(), writes[1].0), (3, 44));
        }
    }
}
