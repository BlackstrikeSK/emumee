//! `shell32` model: known folders from the persona, command-line splitting,
//! virtual directory trees, and observed execution requests.
//!
//! A launch request is recorded, never performed: `ShellExecute` reports the
//! success a caller checks for while no process, host or guest, is started, so
//! the behavior stays visible in evidence without being carried out. Known
//! folders come from the persona and the process environment, so they are the
//! same on every run.
use super::*;
use anyhow::Context;
use emumee_core::persona::{Encoding, KnownFolder};

/// The persona process the user profile belongs to, matching `api/persona.rs`.
const OWNER: u64 = 1024;

const S_OK: u64 = 0;
const E_INVALIDARG: u64 = 0x8007_0057;
const E_FAIL: u64 = 0x8000_4005;
/// ShellExecute reports success as any value above 32.
const EXEC_OK: u64 = 42;

/// One observed shell request.
#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub api: &'static str,
    pub verb: String,
    pub file: String,
    pub parameters: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Report {
    pub execution_requests: u64,
    pub events: Vec<Event>,
    pub omitted_events: u64,
}

impl Report {
    /// A run that made no shell request serializes nothing.
    pub fn is_empty(&self) -> bool {
        self.execution_requests == 0 && self.events.is_empty() && self.omitted_events == 0
    }
}

#[derive(Default)]
pub(crate) struct State {
    pub report: Report,
}

#[derive(Clone, Copy)]
pub(super) enum Call {
    CommandLineToArgv { wide: bool },
    ExtractIcon,
    IsUserAnAdmin,
    ChangeNotify,
    CreateDirectoryEx { wide: bool },
    GetFolderPath { wide: bool },
    GetMalloc,
    ShellExecute { wide: bool },
    ShellExecuteEx,
}

pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    use Call::*;
    if module != "shell32" {
        return None;
    }
    let row = match name {
        "CommandLineToArgvA" => (CommandLineToArgv { wide: false }, 2, T::Pointer),
        "CommandLineToArgvW" => (CommandLineToArgv { wide: true }, 2, T::Pointer),
        "ExtractIcon" | "ExtractIconA" | "ExtractIconW" => (ExtractIcon, 3, T::Pointer),
        "IsUserAnAdmin" => (IsUserAnAdmin, 0, T::U32),
        "SHChangeNotify" => (ChangeNotify, 4, T::Void),
        "SHCreateDirectoryExA" => (CreateDirectoryEx { wide: false }, 3, T::U32),
        "SHCreateDirectoryExW" => (CreateDirectoryEx { wide: true }, 3, T::U32),
        "SHGetFolderPathA" => (GetFolderPath { wide: false }, 5, T::U32),
        "SHGetFolderPathW" => (GetFolderPath { wide: true }, 5, T::U32),
        "SHGetMalloc" => (GetMalloc, 1, T::U32),
        "ShellExecuteA" => (ShellExecute { wide: false }, 6, T::Pointer),
        "ShellExecuteW" => (ShellExecute { wide: true }, 6, T::Pointer),
        "ShellExecuteEx" | "ShellExecuteExA" | "ShellExecuteExW" => (ShellExecuteEx, 1, T::U32),
        _ => return None,
    };
    Some(row)
}

fn ptr_width(engine: &Unicorn<Trace>) -> u64 {
    if engine.get_data().architecture == Architecture::X64 {
        8
    } else {
        4
    }
}

fn put(engine: &mut Unicorn<Trace>, address: u64, bytes: &[u8]) -> Result<()> {
    require(engine, address, bytes.len() as u64, P::WRITE)?;
    crate::cpu::write(engine, address, bytes)
}

fn write_pointer(engine: &mut Unicorn<Trace>, address: u64, value: u64) -> Result<()> {
    let width = ptr_width(engine) as usize;
    put(engine, address, &value.to_le_bytes()[..width])
}

fn read_pointer(engine: &Unicorn<Trace>, address: u64) -> Result<u64> {
    let width = ptr_width(engine);
    let bytes = read(engine, address, width)?;
    let mut value = [0u8; 8];
    value[..width as usize].copy_from_slice(&bytes);
    Ok(u64::from_le_bytes(value))
}

fn encode(text: &str, wide: bool) -> Vec<u8> {
    if wide {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        bytes.extend([0, 0]);
        bytes
    } else {
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        bytes
    }
}

fn optional_text(engine: &Unicorn<Trace>, address: u64, wide: bool) -> Result<String> {
    if address == 0 {
        return Ok(String::new());
    }
    files::path(engine, address, wide)
}

fn record(
    engine: &mut Unicorn<Trace>,
    api: &'static str,
    verb: String,
    file: String,
    parameters: String,
) {
    let state = &mut engine.get_data_mut().apis.shell;
    if api != "SHChangeNotify" {
        state.report.execution_requests += 1;
    }
    if state.report.events.len() < 64 {
        state.report.events.push(Event { api, verb, file, parameters });
    } else {
        state.report.omitted_events += 1;
    }
}

fn folder(csidl: u32) -> Option<KnownFolder> {
    // CSIDL_FLAG_CREATE and friends live in the high bits.
    Some(match csidl & 0xff {
        0x05 => KnownFolder::Documents,
        0x07 => KnownFolder::Startup,
        0x10 => KnownFolder::Desktop,
        0x1a => KnownFolder::AppData,
        0x1c => KnownFolder::LocalAppData,
        0x23 => KnownFolder::ProgramData,
        0x24 => KnownFolder::Windows,
        0x25 => KnownFolder::System,
        0x26 => KnownFolder::ProgramFiles,
        0x28 => KnownFolder::Profile,
        _ => return None,
    })
}

pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    match call {
        Call::IsUserAnAdmin => Ok(u64::from(
            engine.get_data().apis.persona.model.config().user_is_admin,
        )),
        Call::ExtractIcon => {
            // No icon model exists; reporting "no icon" is the honest answer and
            // keeps the request visible.
            let file = optional_text(engine, args[1], false)?;
            record(engine, "ExtractIcon", String::new(), file, String::new());
            Ok(0)
        }
        Call::ChangeNotify => {
            record(engine, "SHChangeNotify", String::new(), String::new(), String::new());
            Ok(0)
        }
        Call::GetFolderPath { wide } => {
            // SHGetFolderPath(hwnd, csidl, hToken, dwFlags, pszPath).
            if args[4] == 0 {
                return Ok(E_INVALIDARG);
            }
            let Some(folder) = folder(args[1] as u32) else {
                return Ok(E_FAIL);
            };
            let path = engine
                .get_data()
                .apis
                .persona
                .model
                .known_folder(OWNER, folder)?;
            put(engine, args[4], &encode(&path, wide))?;
            Ok(S_OK)
        }
        Call::CreateDirectoryEx { wide } => {
            // SHCreateDirectoryEx(hwnd, pszPath, psa): the whole tree is made.
            if args[1] == 0 {
                return Ok(E_INVALIDARG);
            }
            let raw = files::path(engine, args[1], wide)?;
            let path = engine.get_data().apis.files.path(&raw)?;
            // Create each ancestor in turn; an existing directory is not a
            // failure for the Ex spelling.
            let parts: Vec<&str> = path.split('\\').filter(|p| !p.is_empty()).collect();
            let mut prefix = String::new();
            let mut last: u64 = 0;
            for (index, part) in parts.iter().enumerate() {
                if index > 0 {
                    prefix.push('\\');
                }
                prefix.push_str(part);
                // A bare drive ("c:") is not a directory to create.
                if index == 0 && part.ends_with(':') {
                    continue;
                }
                match engine.get_data_mut().apis.files.create_directory(&prefix) {
                    Ok(()) => last = 0,
                    // ERROR_ALREADY_EXISTS is success for a tree create.
                    Err(error) if error.win32 == 183 => last = 0,
                    Err(error) => last = error.win32 as u64,
                }
            }
            Ok(last)
        }
        Call::CommandLineToArgv { wide } => command_line_to_argv(engine, args, wide),
        Call::GetMalloc => {
            // SHGetMalloc(ppMalloc): a real IMalloc over the guest heap.
            if args[0] == 0 {
                return Ok(E_INVALIDARG);
            }
            let object = com::activate_malloc(engine)?;
            write_pointer(engine, args[0], object)?;
            Ok(S_OK)
        }
        Call::ShellExecute { wide } => {
            // ShellExecute(hwnd, lpOperation, lpFile, lpParameters,
            // lpDirectory, nShowCmd): recorded, never carried out.
            let verb = optional_text(engine, args[1], wide)?;
            let file = optional_text(engine, args[2], wide)?;
            let parameters = optional_text(engine, args[3], wide)?;
            if file.is_empty() {
                return Ok(0);
            }
            record(engine, "ShellExecute", verb, file, parameters);
            Ok(EXEC_OK)
        }
        Call::ShellExecuteEx => {
            if args[0] == 0 {
                return Ok(0);
            }
            let wide64 = ptr_width(engine) == 8;
            // SHELLEXECUTEINFO field offsets differ by pointer width.
            let (verb_at, file_at, params_at, inst_at, process_at) = if wide64 {
                (16u64, 24, 32, 56, 104)
            } else {
                (12, 16, 20, 32, 56)
            };
            let base = args[0];
            let verb_ptr = read_pointer(engine, base + verb_at)?;
            let file_ptr = read_pointer(engine, base + file_at)?;
            let params_ptr = read_pointer(engine, base + params_at)?;
            // The struct carries no width tail; the narrow spelling is assumed
            // unless the caller used the wide export, which shares this model.
            let verb = optional_text(engine, verb_ptr, false)?;
            let file = optional_text(engine, file_ptr, false)?;
            let parameters = optional_text(engine, params_ptr, false)?;
            record(engine, "ShellExecuteEx", verb, file, parameters);
            write_pointer(engine, base + inst_at, EXEC_OK)?;
            // No process exists to hand back, so the handle stays null.
            write_pointer(engine, base + process_at, 0)?;
            Ok(1)
        }
    }
}

/// The longest command line, in code units, the model reads. Windows accepts any
/// NUL-terminated length; a longer guest string stops the run instead of being cut.
const MAX_COMMAND_LINE: u64 = 0x8000;

/// `CommandLineToArgv`: split the line by the rules measured on the installed
/// shell32, then return one `LocalAlloc` block holding `argc + 1` pointers (the
/// last is NULL) followed by the NUL-terminated arguments in order, as Windows
/// lays it out. The caller releases the block with `LocalFree`.
///
/// shell32 exports only the wide form; `CommandLineToArgvA` applies the same
/// rules to ANSI bytes and reports the image path in the ANSI code page.
fn command_line_to_argv(engine: &mut Unicorn<Trace>, args: &[u64], wide: bool) -> Result<u64> {
    // A null count pointer fails before the line is read, so a null line then
    // does not fault.
    if args[1] == 0 {
        engine.get_data_mut().apis.last_error = 87;
        return Ok(0);
    }
    let line = command_line_units(engine, args[0], wide)?;
    let argv = if line.is_empty() {
        // An empty line yields the full path of the process image alone.
        vec![image_units(engine, wide)]
    } else {
        split_command_line(&line)
    };
    let unit = if wide { 2 } else { 1 };
    let width = ptr_width(engine);
    let table = (argv.len() as u64 + 1) * width;
    let total = table + argv.iter().map(|a| (a.len() as u64 + 1) * unit).sum::<u64>();
    let block = heap::alloc(engine, total)?;
    if block == 0 {
        engine.get_data_mut().apis.last_error = 8;
        return Ok(0);
    }
    // The pointer table (its last slot stays NULL), then the strings in order.
    let mut image = vec![0u8; table as usize];
    for (index, item) in argv.iter().enumerate() {
        let pointer = block + image.len() as u64;
        let at = index * width as usize;
        image[at..at + width as usize].copy_from_slice(&pointer.to_le_bytes()[..width as usize]);
        for &code in item {
            if wide {
                image.extend(code.to_le_bytes());
            } else {
                image.push(code as u8);
            }
        }
        image.extend(std::iter::repeat_n(0, unit as usize));
    }
    put(engine, block, &image)?;
    put(engine, args[1], &(argv.len() as u32).to_le_bytes())?;
    // Windows clears the last error on success.
    engine.get_data_mut().apis.last_error = 0;
    Ok(block)
}

/// Read a NUL-terminated guest string as code units; a null or unreadable
/// pointer faults on the first unit, as the native read does.
fn command_line_units(engine: &Unicorn<Trace>, address: u64, wide: bool) -> Result<Vec<u16>> {
    let unit = if wide { 2 } else { 1 };
    let mut units = Vec::new();
    for index in 0..=MAX_COMMAND_LINE {
        let at = address
            .checked_add(index * unit)
            .context("Guest command-line pointer overflow")?;
        let raw = read(engine, at, unit)?;
        let code = if wide {
            u16::from_le_bytes([raw[0], raw[1]])
        } else {
            raw[0] as u16
        };
        if code == 0 {
            return Ok(units);
        }
        units.push(code);
    }
    bail!("CommandLineToArgv input exceeds the modeled {MAX_COMMAND_LINE}-unit bound")
}

/// The process image path, as `GetModuleFileName(NULL)` reports it.
fn image_units(engine: &Unicorn<Trace>, wide: bool) -> Vec<u16> {
    let modules = &engine.get_data().apis.modules;
    let path = modules
        .primary()
        .map(|module| {
            module
                .provenance()
                .map(|p| p.guest_path.clone())
                .unwrap_or_else(|| module.name.clone())
        })
        .unwrap_or_default();
    if wide {
        path.encode_utf16().collect()
    } else {
        Encoding::Cp1252
            .encode(&path, false)
            .into_iter()
            .map(u16::from)
            .collect()
    }
}

const SPACE: u16 = b' ' as u16;
const TAB: u16 = b'\t' as u16;
const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;

fn blank(code: u16) -> bool {
    code == SPACE || code == TAB
}

/// Split a non-empty command line as the installed shell32 does (differential
/// fuzzing against the x86 and x64 libraries found no difference):
///
/// - `argv[0]` takes no escapes. A leading quote runs to the next quote; the
///   character after it starts the next argument. Otherwise it runs to the
///   first unit at or below a space, and that one unit is consumed whatever it
///   is. Blanks (space and tab only) then separate the later arguments.
/// - Later arguments: `2n` backslashes before a quote are `n` backslashes and a
///   quote toggle, `2n+1` are `n` backslashes and a literal quote. In a run of
///   quotes, every third quote counts as a literal quote, and a count of two
///   resets to unquoted.
fn split_command_line(line: &[u16]) -> Vec<Vec<u16>> {
    let n = line.len();
    let mut index = 0;
    let mut first = Vec::new();
    if line[0] == QUOTE {
        index = 1;
        while index < n && line[index] != QUOTE {
            first.push(line[index]);
            index += 1;
        }
        if index < n {
            index += 1;
        }
    } else {
        while index < n && line[index] > SPACE {
            first.push(line[index]);
            index += 1;
        }
        if index < n {
            index += 1;
        }
    }
    let mut argv = vec![first];
    while index < n && blank(line[index]) {
        index += 1;
    }
    if index >= n {
        return argv;
    }
    let mut current = Vec::new();
    let mut quotes = 0u32;
    let mut slashes = 0usize;
    while index < n {
        let code = line[index];
        if blank(code) && quotes == 0 {
            argv.push(std::mem::take(&mut current));
            slashes = 0;
            while index < n && blank(line[index]) {
                index += 1;
            }
            if index >= n {
                return argv;
            }
            continue;
        }
        match code {
            BACKSLASH => {
                current.push(code);
                slashes += 1;
                index += 1;
            }
            QUOTE => {
                if slashes % 2 == 0 {
                    current.truncate(current.len() - slashes / 2);
                    quotes += 1;
                } else {
                    current.truncate(current.len() - (slashes / 2 + 1));
                    current.push(QUOTE);
                }
                slashes = 0;
                index += 1;
                while index < n && line[index] == QUOTE {
                    quotes += 1;
                    if quotes == 3 {
                        current.push(QUOTE);
                        quotes = 0;
                    }
                    index += 1;
                }
                if quotes == 2 {
                    quotes = 0;
                }
            }
            _ => {
                current.push(code);
                slashes = 0;
                index += 1;
            }
        }
    }
    argv.push(current);
    argv
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(line: &str) -> Vec<String> {
        let units: Vec<u16> = line.encode_utf16().collect();
        split_command_line(&units)
            .iter()
            .map(|item| String::from_utf16(item).unwrap())
            .collect()
    }

    /// Vectors measured on the installed x86 and x64 shell32.
    #[test]
    fn command_line_splitting_matches_the_installed_shell32() {
        let cases: &[(&str, &[&str])] = &[
            ("a b", &["a", "b"]),
            ("  a b", &["", "a", "b"]),
            ("\"a b\"c d", &["a b", "c", "d"]),
            ("a\"b c\"d e", &["a\"b", "cd e"]),
            (r#"x a\"b"#, &["x", "a\"b"]),
            (r#"x a\\"b c""#, &["x", r"a\b c"]),
            ("x \"a\"\"b\"", &["x", "a\"b"]),
            ("x \"a\"\"\"b\"", &["x", "a\"b"]),
            ("x a\tb\nc\u{b}d\u{3000}e\u{a0}f", &["x", "a", "b\nc\u{b}d\u{3000}e\u{a0}f"]),
            ("\t x", &["", "x"]),
            ("x \"\"", &["x", ""]),
            ("x \"", &["x", ""]),
            (r#"x a\\\"b"#, &["x", r#"a\"b"#]),
            (r#""a\"b c"#, &[r"a\", "b", "c"]),
            ("x  ", &["x"]),
            ("a\nb c", &["a", "b", "c"]),
            ("\"a", &["a"]),
            (" ", &[""]),
            ("\u{1}Z", &["", "Z"]),
            ("aa\nZ", &["aa", "Z"]),
            ("\u{1f}\t\n\u{3000}a\r", &["", "\n\u{3000}a\r"]),
            ("\u{b}\u{b}\u{1f}", &["", "\u{b}\u{1f}"]),
            ("\u{1f}\"", &["", ""]),
            (r"p.exe C:\dir\file", &["p.exe", r"C:\dir\file"]),
        ];
        for (line, expected) in cases {
            assert_eq!(split(line), *expected, "{line:?}");
        }
    }

    #[test]
    fn known_folder_csidl_mapping_ignores_the_create_flag() {
        assert!(matches!(folder(0x1a), Some(KnownFolder::AppData)));
        // CSIDL_FLAG_CREATE (0x8000) must not change the folder.
        assert!(matches!(folder(0x1a | 0x8000), Some(KnownFolder::AppData)));
        assert!(matches!(folder(0x24), Some(KnownFolder::Windows)));
        assert!(folder(0x99).is_none());
    }
}
