//! Initial user persona/environment adapters. All text comes from supplied
//! guest state; no host environment or native Windows API is consulted.
use super::*;
#[path = "persona_blocks.rs"]
mod blocks;
pub use blocks::Report as EnvironmentBlockReport;
use emumee_core::{
    persona::{
        self, BufferPlan, Directory, Encoding, Persona, PersonaConfig, PersonaError, ProcessConfig,
    },
    virtual_memory as vm,
};
const OWNER: u64 = 1024;
#[derive(Clone, Copy)]
pub(super) enum Call {
    Variable(Encoding),
    Set(Encoding),
    Expand(Encoding),
    Directory(Directory, Encoding),
    Computer(Encoding),
    ComputerEx(Encoding),
    User(Encoding),
    CommandLine(Encoding),
    Blocks(blocks::Call),
    Lcid,
    LangId,
    UiLanguage,
    SetThreadUiLanguage,
    GetThreadUiLanguage,
    SetThreadPreferredUiLanguages,
    ValidLocale,
    SessionId,
    PackageId,
    FeatureConfiguration,
    FirmwareTable,
}
#[derive(Clone, Debug)]
struct StableText {
    address: u64,
    size: u64,
    bytes: usize,
}
pub(crate) struct State {
    pub model: Persona,
    command_lines: BTreeMap<(u64, u8), StableText>,
    environment_blocks: blocks::State,
    thread_ui_languages: BTreeMap<u64, u16>,
}
impl State {
    pub(crate) fn new(model: Persona) -> Self {
        Self {
            model,
            command_lines: BTreeMap::new(),
            environment_blocks: blocks::State::default(),
            thread_ui_languages: BTreeMap::new(),
        }
    }
    pub(crate) fn fixture() -> Self {
        Self::fixture_with_logical(12).expect("validated generated processor profile")
    }
    pub(crate) fn fixture_with_logical(logical: u32) -> Result<Self> {
        let mut config = PersonaConfig::fixture();
        config.logical_processors = logical;
        // The existing generated VFS starts in C:\workspace. Its command line
        // and current-directory APIs must describe that same guest directory.
        config.current_directory = r"C:\workspace".into();
        let mut model = Persona::new(config)?;
        let mut process = ProcessConfig::fixture();
        process.image_path = r"C:\workspace\generated-fixture.exe".into();
        model
            .add_process(OWNER, process)
            .expect("validated generated process literals");
        Ok(Self::new(model))
    }
    fn thread_ui_language(&self, thread: u64) -> u16 {
        self.thread_ui_languages
            .get(&thread)
            .copied()
            .unwrap_or_else(|| self.model.langid())
    }

    pub(super) fn retire_thread(&mut self, thread: u64) {
        self.thread_ui_languages.remove(&thread);
    }

    pub(crate) fn environment_blocks_report(&self) -> EnvironmentBlockReport {
        blocks::report(self)
    }
    pub(crate) fn validate_cpu(&self, profile: &emumee_core::cpu::CpuProfile) -> Result<()> {
        ensure!(
            Some(self.model.config().logical_processors)
                == profile.cores.checked_mul(profile.threads_per_core),
            "Persona NUMBER_OF_PROCESSORS differs from modeled CPU topology"
        );
        Ok(())
    }
    fn overlaps(&self, address: u64, size: u64) -> Result<bool> {
        let end = address
            .checked_add(size.max(1))
            .ok_or_else(|| anyhow::anyhow!("Persona allocation change range overflow"))?;
        Ok(self
            .command_lines
            .values()
            .any(|text| address < text.address + text.size && text.address < end))
    }
}
/// Parent must call before VirtualFree and VirtualProtect planning, including
/// size==0 release. Retained system-owned command lines have no guest free API.
pub(crate) fn require_allocation_change(
    engine: &Unicorn<Trace>,
    address: u64,
    size: u64,
) -> Result<()> {
    super::user_bootstrap::require_change(engine, address, size)?;
    super::user_loader::require_change(engine, address, size)?;
    ensure!(
        !engine.get_data().apis.persona.overlaps(address, size)?,
        "Guest allocation change overlaps system-owned command-line storage"
    );
    blocks::require_change(&engine.get_data().apis.persona, address, size)?;
    Ok(())
}
pub(super) fn definition(module: &str, name: &str) -> Option<(Call, usize, T)> {
    if let Some(binding) = blocks::definition(module, name) {
        return Some(binding);
    }
    let kernel = matches!(module, "kernel32" | "kernelbase");
    let environment = kernel
        || matches!(
            module,
            "api-ms-win-core-processenvironment-l1-1-0"
                | "api-ms-win-core-processenvironment-l1-2-0"
        );
    let system = kernel || module == "api-ms-win-core-sysinfo-l1-1-0";
    let localization = kernel || module == "api-ms-win-core-localization-l1-2-0";
    let file = kernel
        || matches!(
            module,
            "api-ms-win-core-file-l1-1-0" | "api-ms-win-core-file-l1-2-0"
        );
    let wide = name.ends_with('W');
    let ansi = if wide {
        Encoding::Utf16
    } else {
        Encoding::Cp1252
    };
    let env = if wide {
        Encoding::Utf16
    } else {
        Encoding::Cp437
    };
    Some(match name {
        "GetEnvironmentVariableA" | "GetEnvironmentVariableW" if environment => {
            (Call::Variable(env), 3, T::U32)
        }
        "SetEnvironmentVariableA" | "SetEnvironmentVariableW" if environment => {
            (Call::Set(env), 2, T::U32)
        }
        "ExpandEnvironmentStringsA" | "ExpandEnvironmentStringsW" if environment => {
            (Call::Expand(env), 3, T::U32)
        }
        "GetCommandLineA" | "GetCommandLineW" if environment => {
            (Call::CommandLine(ansi), 0, T::Pointer)
        }
        "GetCurrentDirectoryA" | "GetCurrentDirectoryW" if environment => {
            (Call::Directory(Directory::Current, ansi), 2, T::U32)
        }
        "GetWindowsDirectory"
        | "GetWindowsDirectoryA"
        | "GetWindowsDirectoryW"
        | "GetSystemWindowsDirectoryA"
        | "GetSystemWindowsDirectoryW"
            if system =>
        {
            (Call::Directory(Directory::Windows, ansi), 2, T::U32)
        }
        "GetSystemDirectoryA" | "GetSystemDirectoryW" if system => {
            (Call::Directory(Directory::System, ansi), 2, T::U32)
        }
        "GetTempPathA" | "GetTempPathW" if file => (
            Call::Directory(
                Directory::Temp,
                if wide {
                    Encoding::Utf16
                } else {
                    Encoding::Utf8
                },
            ),
            2,
            T::U32,
        ),
        "GetComputerNameA" | "GetComputerNameW" if system => (Call::Computer(ansi), 2, T::U32),
        "GetComputerNameExA" | "GetComputerNameExW" if system => {
            (Call::ComputerEx(ansi), 3, T::U32)
        }
        "GetUserNameA" | "GetUserNameW" if module == "advapi32" => (Call::User(ansi), 2, T::U32),
        // One modeled locale serves the system and user defaults alike; this
        // profile has no separate per-user regional selection.
        "GetSystemDefaultLCID" | "GetUserDefaultLCID" if system => (Call::Lcid, 0, T::U32),
        "GetSystemDefaultLangID" | "GetUserDefaultLangID" if system => (Call::LangId, 0, T::U32),
        "GetSystemDefaultUILanguage" | "GetUserDefaultUILanguage" if localization => {
            (Call::UiLanguage, 0, T::U32)
        }
        "SetThreadUILanguage" if localization => (Call::SetThreadUiLanguage, 1, T::U32),
        "SetThreadUILanguageStub" if module == "ext-ms-win-fsutilext-ulib-l1-1-0" => {
            (Call::SetThreadUiLanguage, 1, T::U32)
        }
        "GetThreadUILanguage" if localization => (Call::GetThreadUiLanguage, 0, T::U32),
        "SetThreadPreferredUILanguages" if localization => {
            (Call::SetThreadPreferredUiLanguages, 3, T::U32)
        }
        "IsValidLocale" if system => (Call::ValidLocale, 2, T::U32),
        "WTSGetActiveConsoleSessionId" if kernel => (Call::SessionId, 0, T::U32),
        "GetCurrentPackageId" if kernel => (Call::PackageId, 2, T::U32),
        "RtlQueryFeatureConfiguration" if module == "ntdll" => {
            (Call::FeatureConfiguration, 4, T::U32)
        }
        "GetSystemFirmwareTable" if kernel => (Call::FirmwareTable, 4, T::U32),
        _ => return None,
    })
}
fn requested_thread_ui_language(value: u64) -> Option<u16> {
    u16::try_from(value)
        .ok()
        .filter(|id| *id == 0 || persona::is_known_windows_langid(*id))
}

fn console_filter_request(args: &[u64]) -> bool {
    args[0] as u32 == 0x100 && args[1] == 0 && args[2] == 0
}

pub(super) fn thread_ui_effect(call: Call, args: &[u64]) -> Option<&'static str> {
    match call {
        Call::SetThreadUiLanguage if requested_thread_ui_language(args[0]).is_none() => {
            Some("unsupported_thread_ui_language")
        }
        Call::SetThreadPreferredUiLanguages if !console_filter_request(args) => {
            Some("unsupported_thread_ui_preference")
        }
        _ => None,
    }
}

fn input(engine: &Unicorn<Trace>, address: u64, encoding: Encoding) -> Result<String> {
    if address == 0 {
        return Err(PersonaError {
            win32: 87,
            reason: "null guest persona input string",
        }
        .into());
    }
    let mut bytes = Vec::new();
    for index in 0..=persona::MAX_STRING_UNITS as u64 {
        let at = address
            .checked_add(index * encoding.width() as u64)
            .ok_or(PersonaError {
                win32: 87,
                reason: "guest persona input pointer overflow",
            })?;
        if !engine
            .get_data()
            .apis
            .memory
            .allows(at, encoding.width() as u64, P::READ)
        {
            return Err(PersonaError {
                win32: 998,
                reason: "unreadable guest persona input string",
            }
            .into());
        }
        let unit = read(engine, at, encoding.width() as u64)?;
        if unit.iter().all(|byte| *byte == 0) {
            return encoding.decode(&bytes).map_err(Into::into);
        }
        bytes.extend(unit);
    }
    Err(PersonaError {
        win32: 87,
        reason: "unterminated or oversized guest persona input string",
    }
    .into())
}
fn ordinary_failure(engine: &mut Unicorn<Trace>, error: anyhow::Error) -> Result<u64> {
    if let Some(error) = error.downcast_ref::<PersonaError>() {
        ensure!(error.win32 != 50, "Unsupported persona profile: {error}");
        engine.get_data_mut().apis.last_error = error.win32;
        return Ok(0);
    }
    Err(error)
}
fn apply(engine: &mut Unicorn<Trace>, plan: BufferPlan, output: u64, count: u64) -> Result<u64> {
    let mut writes = Vec::new();
    if let Some(bytes) = plan.bytes {
        writes.push((output, bytes));
    }
    if let Some(value) = plan.count {
        writes.push((count, value.to_le_bytes().to_vec()));
    }
    if writes.iter().any(|(at, bytes)| {
        !engine
            .get_data()
            .apis
            .memory
            .allows(*at, bytes.len() as u64, P::WRITE)
    }) {
        engine.get_data_mut().apis.last_error = 998;
        return Ok(0);
    }
    for (at, bytes) in writes {
        crate::cpu::write(engine, at, &bytes)?;
    }
    if let Some(error) = plan.last_error {
        engine.get_data_mut().apis.last_error = error;
    }
    Ok(plan.result as u64)
}
fn count(engine: &Unicorn<Trace>, at: u64) -> Result<u32> {
    if at == 0 {
        return Err(PersonaError {
            win32: 87,
            reason: "null persona count pointer",
        }
        .into());
    }
    if !engine.get_data().apis.memory.allows(at, 4, P::READ) {
        return Err(PersonaError {
            win32: 998,
            reason: "unreadable persona count pointer",
        }
        .into());
    }
    Ok(u32::from_le_bytes(read(engine, at, 4)?.try_into().unwrap()))
}
pub(super) fn stable_command_line(engine: &mut Unicorn<Trace>, encoding: Encoding) -> Result<u64> {
    let key = (OWNER, if encoding == Encoding::Utf16 { 1 } else { 0 });
    if let Some(text) = engine.get_data().apis.persona.command_lines.get(&key) {
        ensure!(
            engine
                .get_data()
                .apis
                .memory
                .allows(text.address, text.bytes as u64, P::READ),
            "System-owned guest command line no longer has its readable backing"
        );
        return Ok(text.address);
    }
    let payload = engine
        .get_data()
        .apis
        .persona
        .model
        .command_line(OWNER, encoding)?;
    let state = &engine.get_data().apis;
    let plan = match state.allocations.allocate(
        &state.memory,
        0,
        payload.len() as u64,
        vm::RESERVE | vm::COMMIT,
        2,
    ) {
        Ok(plan) => plan,
        Err(error) => {
            engine.get_data_mut().apis.last_error = error.win32;
            return Ok(0);
        }
    };
    let address = plan.result;
    let size = (payload.len() as u64).div_ceil(4096) * 4096;
    allocation::apply(engine, plan)?;
    // Model writes can initialize read-only guest pages, as for PE/shared-data
    // initialization. Native guest stores and API helpers still see P::READ.
    engine.get_data_mut().apis.persona.command_lines.insert(
        key,
        StableText {
            address,
            size,
            bytes: payload.len(),
        },
    );
    crate::cpu::write(engine, address, &payload)?;
    Ok(address)
}
pub(super) fn invoke(engine: &mut Unicorn<Trace>, args: &[u64], call: Call) -> Result<u64> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "User persona APIs are outside the kernel target profile"
    );
    engine
        .get_data()
        .apis
        .persona
        .validate_cpu(&engine.get_data().cpu.profile)?;
    let result = (|| -> Result<u64> {
        match call {
            Call::Variable(encoding) => {
                let name = input(engine, args[0], encoding)?;
                let plan = engine.get_data().apis.persona.model.variable(
                    OWNER,
                    &name,
                    encoding,
                    args[2] as u32,
                    args[1] != 0,
                )?;
                apply(engine, plan, args[1], 0)
            }
            Call::Set(encoding) => {
                let name = input(engine, args[0], encoding)?;
                let value = if args[1] == 0 {
                    None
                } else {
                    Some(input(engine, args[1], encoding)?)
                };
                if value.is_none()
                    && engine
                        .get_data()
                        .apis
                        .persona
                        .model
                        .environment(OWNER)?
                        .get(&name)?
                        .is_none()
                {
                    bail!(
                        "Deleting an absent environment variable requires a verified native error contract"
                    );
                }
                engine.get_data_mut().apis.persona.model.set_variable(
                    OWNER,
                    &name,
                    value.as_deref(),
                )?;
                super::user_bootstrap::refresh_process(engine)?;
                // https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-setenvironmentvariablew
                // No host/system/other-process environment is modified.
                Ok(1)
            }
            Call::Expand(encoding) => {
                let text = input(engine, args[0], encoding)?;
                ensure!(
                    args[0] != args[1],
                    "In-place ExpandEnvironmentStrings is outside the documented profile"
                );
                let plan = engine.get_data().apis.persona.model.expand(
                    OWNER,
                    &text,
                    encoding,
                    args[2] as u32,
                    args[1] != 0,
                )?;
                if let Some(bytes) = &plan.bytes {
                    let input_end = args[0]
                        .checked_add(encoding.encode(&text, true).len() as u64)
                        .ok_or_else(|| {
                            anyhow::anyhow!("Environment expansion input range overflow")
                        })?;
                    let output_end = args[1].checked_add(bytes.len() as u64).ok_or_else(|| {
                        anyhow::anyhow!("Environment expansion output range overflow")
                    })?;
                    ensure!(
                        args[0] >= output_end || args[1] >= input_end,
                        "Overlapping ExpandEnvironmentStrings buffers are outside the documented profile"
                    );
                }
                apply(engine, plan, args[1], 0)
            }
            Call::Directory(kind, encoding) => {
                let (capacity, output) = if matches!(kind, Directory::Current | Directory::Temp) {
                    (args[0] as u32, args[1])
                } else {
                    (args[1] as u32, args[0])
                };
                let plan = engine.get_data().apis.persona.model.directory(
                    OWNER,
                    kind,
                    encoding,
                    capacity,
                    output != 0,
                )?;
                apply(engine, plan, output, 0)
            }
            Call::Computer(encoding) | Call::User(encoding) => {
                let capacity = count(engine, args[1])?;
                let model = &engine.get_data().apis.persona.model;
                let plan = if matches!(call, Call::User(_)) {
                    model.user_name(encoding, capacity, args[0] != 0)?
                } else {
                    model.computer_name(encoding, capacity, args[0] != 0)?
                };
                apply(engine, plan, args[0], args[1])
            }
            Call::ComputerEx(encoding) => {
                let capacity = count(engine, args[2])?;
                let plan = engine.get_data().apis.persona.model.computer_name_ex(
                    args[0] as u32,
                    encoding,
                    capacity,
                    args[1] != 0,
                )?;
                apply(engine, plan, args[1], args[2])
            }
            Call::CommandLine(encoding) => stable_command_line(engine, encoding),
            Call::Blocks(call) => blocks::invoke(engine, args, call),
            Call::Lcid => Ok(engine.get_data().apis.persona.model.lcid().into()),
            Call::LangId | Call::UiLanguage => {
                Ok(engine.get_data().apis.persona.model.langid().into())
            }
            Call::GetThreadUiLanguage => Ok(engine
                .get_data()
                .apis
                .persona
                .thread_ui_language(crate::threads::current_id(engine))
                .into()),
            Call::SetThreadUiLanguage => {
                let thread = crate::threads::current_id(engine);
                let state = &mut engine.get_data_mut().apis;
                match requested_thread_ui_language(args[0]) {
                    Some(0) => {
                        state.persona.thread_ui_languages.remove(&thread);
                        Ok(state.persona.model.langid().into())
                    }
                    Some(id) => {
                        state.persona.thread_ui_languages.insert(thread, id);
                        Ok(id.into())
                    }
                    None => {
                        state.last_error = 87;
                        Ok(state.persona.thread_ui_language(thread).into())
                    }
                }
            }
            Call::SetThreadPreferredUiLanguages => {
                let supported = console_filter_request(args);
                engine.get_data_mut().apis.last_error = if supported { 0 } else { 87 };
                Ok(u64::from(supported))
            }
            Call::ValidLocale => {
                // LCID_INSTALLED and LCID_SUPPORTED are the only modeled
                // classes; alternate sorts have no ordering model here.
                let flags = args[1] as u32;
                if flags == 0 || flags & !0x3 != 0 {
                    engine.get_data_mut().apis.last_error = 1004;
                    return Ok(0);
                }
                let locale = engine.get_data().apis.persona.model.lcid();
                // The configured locale and the invariant locale exist; no
                // other LCID is installed in this profile.
                Ok(u64::from(args[0] as u32 == locale || args[0] as u32 == 0x7f))
            }
            Call::SessionId => Ok(engine.get_data().apis.persona.model.session_id().into()),
            // The modeled process has no package identity, so the documented
            // APPMODEL_ERROR_NO_PACKAGE is the whole contract and no output is
            // written. The frozen reference reported success without filling
            // the buffer, which would hand the guest uninitialized bytes.
            Call::PackageId => Ok(15700),
            Call::FeatureConfiguration => {
                // An empty boot/runtime override store with a stable change
                // stamp: every feature query is answered "not found".
                let kind = args[1] as u32;
                let writable = |at: u64, size: u64| {
                    at != 0 && engine.get_data().apis.memory.allows(at, size, P::WRITE)
                };
                if !matches!(kind, 0 | 1) || !writable(args[2], 8) || !writable(args[3], 12) {
                    return Ok(0xc000_000d);
                }
                crate::cpu::write(engine, args[2], &1u64.to_le_bytes())?;
                Ok(0xc000_0225)
            }
            Call::FirmwareTable => {
                // Provider 'RSMB' is the raw SMBIOS table that fingerprinting
                // code reads; the modeled machine exposes exactly one, table 0.
                // Other providers report no table, as a machine without that
                // firmware interface does, rather than inventing bytes.
                const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
                if args[0] as u32 != RSMB || args[1] as u32 != 0 {
                    engine.get_data_mut().apis.last_error = 0;
                    return Ok(0);
                }
                let table = engine.get_data().apis.persona.model.firmware().raw_smbios();
                let capacity = args[3] as u32 as usize;
                // A null buffer or a short buffer reports the required size and
                // writes nothing, as the documented contract requires.
                if args[2] != 0 && capacity >= table.len() {
                    if !engine
                        .get_data()
                        .apis
                        .memory
                        .allows(args[2], table.len() as u64, P::WRITE)
                    {
                        engine.get_data_mut().apis.last_error = 998;
                        return Ok(0);
                    }
                    crate::cpu::write(engine, args[2], &table)?;
                }
                engine.get_data_mut().apis.last_error = 0;
                Ok(table.len() as u64)
            }
        }
    })();
    match result {
        Ok(value) => Ok(value),
        Err(error) => ordinary_failure(engine, error),
    }
}
