//! Guest-only Windows API dispatch. No host DLL entry points are called.
use crate::{Trace, uc};
use anyhow::{Result, bail, ensure};
use emumee_core::{
    abi::{self, AbiError, CallingConvention as C, GuestRead, Register as R, ReturnType as T},
    memory::{AddressSpace, Permissions as P},
    pe::{Architecture, ImportName, PeImage},
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use unicorn_engine::{RegisterX86, Unicorn, unicorn_const::Prot};
mod allocation;
mod legacy_literals;
mod legacy_voids;
mod delay_imports;
pub use delay_imports::Observation as DelayImportObservation;
#[cfg(test)]
mod abi_tests;
pub(crate) mod callbacks;
mod crt;
mod crt_alloc;
pub(crate) mod crt_misc;
mod crt_strings;
mod win_alloc;
mod win_messages;
mod crt_math;
pub(crate) mod crt_startup;
pub(crate) mod dynamic_loader;
mod files;
mod filesystem_metadata;
mod volumes;
mod filesystem_mutation;
mod heap;
mod internet;
#[cfg(test)]
mod internet_tests;
mod kernel;
pub(crate) mod kernel_capture;
pub(crate) mod kernel_code_integrity;
pub(crate) mod kernel_modules;
pub(crate) mod kernel_pushlocks;
pub(crate) mod kernel_sections;
pub(crate) mod kernel_spin;
pub(crate) mod kernel_sync;
pub(crate) mod mdl;
pub(crate) mod native_loader;
mod adapters;
mod com;
mod atoms;
mod crypto;
mod dns;
mod http_config;
mod icmp;
mod lanman;
mod lsa;
mod network;
mod path;
mod resources;
mod security;
mod services;
mod shell;
mod sockets;
#[cfg(test)]
mod resources_tests;
#[cfg(test)]
mod network_tests;
pub(crate) mod user_bootstrap;
pub(crate) mod user_callbacks;
pub(crate) mod user_lifecycle;
pub(crate) mod user_loader;
pub(crate) mod user_providers;
pub(crate) mod user_runtime;
mod user_version;
mod version_info;
pub(crate) mod user_processes;
mod user_sync;
mod user_interlocked;
pub(crate) mod user_threads;
mod winstrings;
pub use adapters::Report as AdapterReport;
pub use com::Report as ComReport;
pub use dns::Report as DnsReport;
pub use http_config::Report as HttpConfigReport;
pub use icmp::Report as IcmpReport;
pub use lanman::Report as LanmanReport;
pub use lsa::Report as LsaReport;
pub use sockets::Report as SocketsReport;
pub use security::Report as SecurityReport;
pub use services::Report as ServicesReport;
pub use shell::Report as ShellReport;
pub use network::Report as NetworkReport;
mod console;
pub(crate) mod crt_format;
mod crt_stdio;
pub(crate) mod kernel_callback_continuation;
pub(crate) mod kernel_environment;
pub(crate) mod kernel_files;
pub(crate) mod kernel_objects;
pub(crate) mod kernel_prompt;
pub(crate) mod kernel_registry;
pub(crate) mod kernel_rtl;
pub(crate) mod kernel_thread_objects;
pub(crate) mod kernel_time;
mod persona;
mod pool;
pub(crate) mod provider_metadata;
mod providers;
pub(crate) mod reference_mapping;
pub(crate) mod reference_unload;
mod registry;
pub(crate) mod rundown;
mod stack_probe;
mod time;
mod winhttp;
#[cfg(test)]
mod winhttp_tests;
pub use kernel::KernelReport;
pub use persona::EnvironmentBlockReport;
pub use providers::ProviderDenial;
pub use providers::ProviderEvidence;

pub(super) const BASE: u64 = 0x68000000;
const MAX_TRANSFER: u64 = 16 * 1024 * 1024;
#[derive(Clone, Copy)]
enum Model {
    UserProcess(user_processes::Call),
    CrtStartup(crt_startup::Call),
    CrtAlloc(crt_alloc::Call),
    UserRuntime(user_runtime::Call),
    WinStrings(winstrings::Call),
    ExitProcess,
    UserThread(user_threads::Call),
    UserSync(user_sync::Call),
    UserInterlocked(user_interlocked::Call),
    OpenSection,
    DynamicLoader(dynamic_loader::Call),
    Objects(kernel_objects::Call),
    Environment(kernel_environment::Call),
    Rundown(rundown::Call),
    Callbacks(callbacks::Call),
    CallbackDereference,
    Persona(persona::Call),
    CrtStdio(crt_stdio::Call),
    Console(console::Call),
    FileMetadata(filesystem_metadata::Call),
    FileHandle(files::Call),
    Volumes(volumes::Call),
    FileMutation(filesystem_mutation::Call),
    CrtFormat(crt_format::Call),
    Mdl(mdl::Call),
    Registry(registry::Call),
    NativeRegistry(kernel_registry::Call),
    NativeFiles(kernel_files::Call),
    KernelRtl(kernel_rtl::Call),
    Pool2,
    PoolTagged,
    PoolAllocate,
    PoolFree,
    PoolFreeTagged,
    SystemRoutine,
    ModuleHandleA,
    ModuleHandleW,
    Procedure,
    DelayImport,
    Pid,
    LastError,
    SetError,
    Sleep,
    Tick32,
    Tick64,
    Calendar(time::Calendar),
    Counter,
    Frequency,
    FileTime,
    KernelCounter,
    KernelTime,
    InterruptTime,
    InitEvent,
    SetEvent,
    ResetEvent,
    ClearEvent,
    WaitEvent,
    WaitMany,
    Ipi,
    DpcQueue(bool),
    DelayThread,
    Irql,
    PersistentCapture,
    Copy,
    Zero,
    Fill,
    Compare,
    Strcmp,
    Strlen,
    Prompt,
    Breakpoint,
    NativeCSpecific,
    Allocate,
    Protect,
    Free,
    CreateFileA,
    CreateFileW,
    ReadFile,
    WriteFile,
    SeekFile,
    FileSize,
    CloseHandle,
    InitGuardedMutex,
    AcquireGuardedMutex,
    ReleaseGuardedMutex,
    EnterCritical,
    LeaveCritical,
    RaiseIrql,
    LowerIrql,
    NormalSync(kernel_sync::Call),
    Spin(kernel_spin::Call),
    Timer(crate::threads::timers::Call),
    KernelModules(kernel_modules::Call),
    CreateSystemThread,
    SetActualBasePriorityThread,
    TerminateSystemThread,
    CloseKernelHandle,
    StackProbe,
    Unsupported,
    UrlDownloadA,
    UrlDownloadW,
    UrlCacheDownloadA,
    UrlCacheDownloadW,
    WinHttp(winhttp::Call),
    Internet(internet::Call),
    Resources(resources::Call),
    VersionInfo(version_info::Call),
    Crypto(crypto::Call),
    Path(path::Call, bool),
    Com(com::Call),
    Shell(shell::Call),
    Security(security::Call),
    Services(services::Call),
    Lsa(lsa::Call),
    Sockets(sockets::Call),
    Adapters(adapters::Call),
    Icmp(icmp::Call),
    Dns(dns::Call),
    Lanman(lanman::Call),
    Atoms(atoms::Call),
    Heap(heap::Call),
    Crt(crt::Call),
    WinAlloc(win_alloc::Call),
    CrtStrings(crt_strings::Call),
    CrtMisc(crt_misc::Call),
    FormatMessage,
    ExplicitUnsupported(&'static str),
    LegacyLiteral(u32),
    LegacyVoid,
    CrtMath(crt_math::Call),
}
#[derive(Clone)]
pub(super) struct Binding {
    name: String,
    model: Model,
    count: usize,
    convention: C,
    returns: T,
}
pub(super) fn return_stub(architecture: Architecture, binding: &Binding) -> Result<Vec<u8>> {
    let mut bytes = abi::return_stub(architecture, binding.convention, binding.count)?;
    if architecture == Architecture::X64
        && matches!(binding.model, Model::Prompt | Model::Breakpoint)
    {
        bytes.resize(10, 0x90);
        bytes[8] = 0xcc;
        bytes[9] = 0xc3;
    }
    Ok(bytes)
}
pub(crate) fn debug_gate_kind(
    engine: &Unicorn<Trace>,
    pc: u64,
) -> Option<crate::native_exceptions::api_frame::Kind> {
    use crate::native_exceptions::api_frame::Kind;
    let state = &engine.get_data().apis;
    let offset = pc.checked_sub(state.base)?;
    if offset % 16 != 0 {
        return None;
    }
    let binding = state.bindings.get(usize::try_from(offset / 16).ok()?)?;
    match binding.model {
        Model::Prompt => Some(Kind::Prompt),
        Model::Breakpoint => Some(Kind::Breakpoint),
        _ => None,
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct ApiEvent {
    pub api: String,
    /// Address of the immutable API gate entered by the guest, not its callsite.
    pub api_gate_pc: u64,
    /// Global instruction count immediately before this gate's RET is counted.
    pub instruction_ordinal: u64,
    pub arguments: Vec<u64>,
    pub result: Option<u64>,
    pub error: Option<String>,
    pub last_error: u32,
    pub thread_id: u64,
    pub process_id: Option<u64>,
    pub processor: u32,
    pub current_thread: u64,
    pub execution_domain: &'static str,
    pub effect: Option<&'static str>,
    pub pending: bool,
}
#[derive(Clone, Debug, Serialize)]
pub struct KernelExportQuery {
    pub instruction_ordinal: u64,
    pub name: String,
}
#[derive(Debug, Serialize)]
pub struct ApiRegion {
    pub base: u64,
    pub size: u64,
    pub bindings: usize,
    pub scope: &'static str,
}
pub(super) struct ApiState {
    pub broker: Option<Box<dyn emumee_core::broker::Client>>,
    pub network: NetworkReport,
    pub heaps: emumee_core::heap::Heaps,
    pub callbacks: callbacks::State,
    pub rundown: rundown::State,
    pub environment: kernel_environment::State,
    pub objects: kernel_objects::State,
    pub thread_objects: kernel_thread_objects::State,
    pub kernel_capture: kernel_capture::State,
    pub kernel_pushlocks: kernel_pushlocks::State,
    pub persona: persona::State,
    pub crt_stdio: crt_stdio::State,
    pub crt_startup: crt_startup::State,
    crt_alloc: crt_alloc::State,
    crt_strings: crt_strings::State,
    crt_misc: crt_misc::State,
    pub user_runtime: user_runtime::State,
    pub(crate) win_alloc: win_alloc::State,
    pub user_sync: emumee_core::user_sync::Dispatcher,
    pub user_callbacks: user_callbacks::State,
    pub winstrings: Vec<String>,
    /// Whether Windows' sort tables are loaded. The first string comparison
    /// in a process, or the first case mapping that needs them, clears the
    /// last error while it loads them.
    pub sort_tables_loaded: bool,
    pub kernel_formatting: crt_format::KernelFormatting,
    pub console: console::State,
    pub file_metadata: filesystem_metadata::State,
    pub volumes: volumes::State,
    pub mdls: mdl::State,
    pub registry: emumee_core::registry::Registry,
    pub kernel_registry: kernel_registry::State,
    pub kernel_files: kernel_files::State,
    pub kernel_rtl: kernel_rtl::State,
    pub kernel_prompt: kernel_prompt::State,
    pub kernel_callback_continuation: kernel_callback_continuation::State,
    pub reference_unload: reference_unload::State,
    http: emumee_core::winhttp::WinHttp,
    internet: emumee_core::winhttp::WinHttp,
    pub captures: emumee_core::artifacts::ArtifactCatalog,
    protected_catalog: Option<providers::CatalogStorage>,
    pub provider_denials: Vec<ProviderDenial>,
    pub provider_denials_omitted: u64,
    pub delay_imports: Vec<delay_imports::Observation>,
    pub delay_imports_omitted: u64,
    pub pool: emumee_core::pool::Pool,
    pub providers: Vec<ProviderEvidence>,
    pub memory: AddressSpace,
    pub allocations: emumee_core::virtual_memory::VirtualMemory,
    pub modules: emumee_core::modules::ModuleCatalog,
    pub files: emumee_core::filesystem::VirtualFileSystem,
    pub kernel: kernel::KernelState,
    pub kernel_mode: bool,
    pub kernel_modules: kernel_modules::State,
    pub kernel_code_integrity: kernel_code_integrity::State,
    pub kernel_sections: kernel_sections::State,
    bindings: Vec<Arc<Binding>>,
    pub base: u64,
    pub end: u64,
    pub(crate) last_error: u32,
    pub(crate) crypto: crypto::State,
    pub(crate) com: com::State,
    pub(crate) shell: shell::State,
    pub(crate) security: security::State,
    pub(crate) services: services::State,
    pub(crate) lsa: lsa::State,
    pub(crate) sockets: sockets::State,
    pub(crate) adapters: adapters::State,
    pub(crate) icmp: icmp::State,
    pub(crate) dns: dns::State,
    pub(crate) http_config: http_config::State,
    pub(crate) lanman: lanman::State,
    pub(crate) atoms: atoms::State,
    pub(crate) service_control_handles: u64,
    pub(crate) user_bootstrap: Option<user_bootstrap::State>,
    pub(crate) user_loader: user_loader::State,
    pub calls: u64,
    pub events: Vec<ApiEvent>,
    pub kernel_export_queries: Vec<KernelExportQuery>,
    pub kernel_export_queries_omitted: u64,
    pub fault: Option<String>,
}
impl ApiState {
    pub(crate) fn next_event_index(&self) -> Option<usize> {
        // Kernel initialization can resolve thousands of exports before its
        // first substantive failure. Keep a bounded, stable-index log so saved
        // wait/IPI/loader observations can still be completed in place.
        let limit = if self.kernel_mode { 8192 } else { 512 };
        (self.events.len() < limit).then_some(self.events.len())
    }
    pub(crate) fn environment_blocks_report(&self) -> EnvironmentBlockReport {
        self.persona.environment_blocks_report()
    }
    pub fn region(&self) -> Option<ApiRegion> {
        (self.end>self.base).then_some(ApiRegion {base:self.base,size:self.end-self.base,bindings:self.bindings.len(),scope:"Synthetic API call gates; mapped provider profiles are reported separately. Complete Windows exports and binary-reference metadata remain pending."})
    }
    pub fn new(architecture: Architecture) -> Self {
        Self::with_models(
            architecture,
            persona::State::fixture(),
            emumee_core::registry::Registry::new(133000000000000000),
            emumee_core::filesystem::VirtualFileSystem::new(),
        )
    }
    pub(super) fn seeded(
        architecture: Architecture,
        persona: emumee_core::persona::Persona,
        registry: emumee_core::registry::Registry,
        files: emumee_core::filesystem::VirtualFileSystem,
    ) -> Self {
        Self::with_models(architecture, persona::State::new(persona), registry, files)
    }
    fn with_models(
        architecture: Architecture,
        persona: persona::State,
        registry: emumee_core::registry::Registry,
        files: emumee_core::filesystem::VirtualFileSystem,
    ) -> Self {
        Self {
            broker: None,
            delay_imports: Vec::new(),
            delay_imports_omitted: 0,
            network: NetworkReport::default(),
            heaps: emumee_core::heap::Heaps::default(),
            callbacks: callbacks::State::new(architecture),
            rundown: rundown::State::new(architecture),
            environment: kernel_environment::State::default(),
            objects: kernel_objects::State::default(),
            thread_objects: kernel_thread_objects::State::default(),
            kernel_capture: kernel_capture::State::default(),
            kernel_pushlocks: kernel_pushlocks::State::default(),
            persona,
            crt_stdio: crt_stdio::State::fixture(architecture),
            crt_startup: crt_startup::State::default(),
            crt_alloc: crt_alloc::State::default(),
            crt_strings: crt_strings::State::default(),
            crt_misc: crt_misc::State::default(),
            user_runtime: user_runtime::State::default(),
            win_alloc: win_alloc::State::default(),
            user_sync: emumee_core::user_sync::Dispatcher::default(),
            user_callbacks: user_callbacks::State::default(),
            winstrings: Vec::new(),
            sort_tables_loaded: false,
            console: console::State::fixture(),
            file_metadata: filesystem_metadata::State::default(),
            volumes: volumes::State::default(),
            mdls: mdl::State::new(architecture),
            registry,
            kernel_registry: kernel_registry::State::default(),
            kernel_files: kernel_files::State::default(),
            kernel_rtl: kernel_rtl::State::default(),
            kernel_prompt: kernel_prompt::State::default(),
            kernel_callback_continuation: kernel_callback_continuation::State::default(),
            reference_unload: reference_unload::State::default(),
            http: emumee_core::winhttp::WinHttp::default(),
            internet: emumee_core::winhttp::WinHttp::internet_profile(),
            captures: emumee_core::artifacts::ArtifactCatalog::default(),
            protected_catalog: None,
            provider_denials: Vec::new(),
            provider_denials_omitted: 0,
            pool: emumee_core::pool::Pool::default(),
            providers: Vec::new(),
            memory: AddressSpace::new(architecture),
            allocations: emumee_core::virtual_memory::VirtualMemory::new(architecture),
            modules: emumee_core::modules::ModuleCatalog::new(architecture),
            files,
            kernel: kernel::KernelState::default(),
            kernel_mode: false,
            kernel_modules: kernel_modules::State::default(),
            kernel_code_integrity: kernel_code_integrity::State::default(),
            kernel_sections: kernel_sections::State::default(),
            bindings: Vec::new(),
            base: BASE,
            end: BASE,
            last_error: 0,
            crypto: crypto::State::default(),
            com: com::State::default(),
            shell: shell::State::default(),
            security: security::State::default(),
            services: services::State::default(),
            lsa: lsa::State::default(),
            sockets: sockets::State::default(),
            adapters: adapters::State::default(),
            icmp: icmp::State::default(),
            dns: dns::State::default(),
            http_config: http_config::State::default(),
            lanman: lanman::State::default(),
            atoms: atoms::State::default(),
            service_control_handles: 0,
            user_bootstrap: None,
            user_loader: user_loader::State::default(),
            calls: 0,
            events: Vec::new(),
            kernel_export_queries: Vec::new(),
            kernel_export_queries_omitted: 0,
            kernel_formatting: crt_format::KernelFormatting::default(),
            fault: None,
        }
    }
    pub(crate) fn configure_owned_fixture_cpu(
        &mut self,
        profile: &emumee_core::cpu::CpuProfile,
    ) -> Result<()> {
        ensure!(
            self.bindings.is_empty() && !self.kernel_mode,
            "Fixture processor configuration must precede target binding"
        );
        profile.validate()?;
        let logical = profile
            .cores
            .checked_mul(profile.threads_per_core)
            .ok_or_else(|| anyhow::anyhow!("Fixture CPU topology overflow"))?;
        self.persona = persona::State::fixture_with_logical(logical)?;
        self.persona.validate_cpu(profile)
    }
    pub fn target(&mut self, architecture: Architecture, kernel: bool) -> Result<()> {
        ensure!(
            self.bindings.is_empty() && self.end == self.base,
            "API target cannot change after bindings are mapped"
        );
        self.kernel_mode = kernel;
        if kernel {
            self.callbacks.configure_owned_kernel_namespace()?;
        }
        self.base = match (architecture, kernel) {
            (Architecture::X64, true) => 0xfffff80200000000,
            (Architecture::X86, true) => 0x82000000,
            _ => BASE,
        };
        self.end = self.base;
        Ok(())
    }
}
fn definition(architecture: Architecture, module: &str, name: &str) -> Binding {
    let module = module.to_ascii_lowercase();
    let module = module
        .strip_suffix(".dll")
        .or_else(|| module.strip_suffix(".exe"))
        .unwrap_or(&module);
    let name = user_providers::ordinal_name(module, name).unwrap_or(name);
    let mut binding = Binding {
        name: format!("{module}.{name}"),
        model: Model::Unsupported,
        count: 0,
        convention: C::Stdcall,
        returns: T::U32,
    };
    if let Some((call, count, returns)) = user_processes::definition(module, name) {
        binding.model = Model::UserProcess(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = user_interlocked::definition(module, name) {
        binding.model = Model::UserInterlocked(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = user_sync::definition(module, name) {
        binding.model = Model::UserSync(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = user_threads::definition(module, name) {
        binding.model = Model::UserThread(call);
        if matches!(
            call,
            user_threads::Call::Begin(_) | user_threads::Call::End(_)
        ) {
            binding.convention = C::Cdecl;
        }
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if matches!(module, "kernel32" | "kernelbase") && name == "ExitProcess"
        || module == "ntdll" && name == "RtlExitUserProcess"
    {
        binding.model = Model::ExitProcess;
        binding.count = 1;
        binding.returns = T::Void;
        return binding;
    }
    if architecture == Architecture::X64
        && matches!(module, "ntoskrnl" | "ntdll")
        && name == "DbgBreakPoint"
    {
        binding.model = Model::Breakpoint;
        binding.returns = T::Void;
        return binding;
    }
    if architecture == Architecture::X64
        && matches!(module, "ntoskrnl" | "ntdll")
        && name == "__C_specific_handler"
    {
        binding.model = Model::NativeCSpecific;
        binding.count = 4;
        return binding;
    }
    if let Some((call, count, convention, returns)) = dynamic_loader::definition(module, name) {
        binding.model = Model::DynamicLoader(call);
        binding.count = count;
        binding.convention = convention;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, convention, returns)) = kernel_sync::definition(module, name) {
        binding.model = Model::NormalSync(call);
        binding.count = count;
        binding.convention = convention;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = filesystem_mutation::definition(module, name) {
        binding.model = Model::FileMutation(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = volumes::definition(module, name) {
        binding.model = Model::Volumes(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = files::definition(architecture, module, name) {
        binding.model = Model::FileHandle(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = filesystem_metadata::definition(module, name) {
        binding.model = Model::FileMetadata(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = console::definition(module, name) {
        binding.model = Model::Console(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = crt_format::definition(architecture, module, name) {
        binding.model = Model::CrtFormat(call);
        binding.count = count;
        binding.convention = crt_format::convention(name);
        binding.returns = returns;
        return binding;
    }
    if let Some((count, returns)) = win_messages::definition(module, name) {
        binding.model = Model::FormatMessage;
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = crt_misc::definition(module, name) {
        binding.model = Model::CrtMisc(call);
        binding.count = count;
        binding.convention = C::Cdecl;
        binding.returns = returns;
        return binding;
    }
    if let Some((reason, count, convention)) = explicit_unsupported(architecture, module, name) {
        binding.model = Model::ExplicitUnsupported(reason);
        binding.count = count;
        binding.convention = convention;
        binding.returns = T::U32;
        return binding;
    }
    if let Some((call, count, returns)) = crt_strings::definition(module, name) {
        binding.model = Model::CrtStrings(call);
        binding.count = count;
        binding.convention = C::Cdecl;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = win_alloc::definition(module, name) {
        binding.model = Model::WinAlloc(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = crt_alloc::definition(module, name) {
        binding.model = Model::CrtAlloc(call);
        binding.count = count;
        binding.convention = C::Cdecl;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = crt_startup::definition(architecture, module, name) {
        binding.model = Model::CrtStartup(call);
        binding.count = count;
        binding.convention = C::Cdecl;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = crt_stdio::definition(module, name) {
        binding.model = Model::CrtStdio(call);
        binding.count = count;
        binding.convention = C::Cdecl;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns, convention)) = winstrings::definition(module, name) {
        binding.model = Model::WinStrings(call);
        binding.count = count;
        binding.returns = returns;
        binding.convention = convention;
        return binding;
    }
    if let Some((call, count, returns)) = user_runtime::definition(architecture, module, name) {
        if matches!(call, user_runtime::Call::Exception(crate::native_exceptions::user::Call::Eh4)) {
            if architecture != Architecture::X86 {
                return binding;
            }
            binding.convention = C::Cdecl;
        }
        binding.model = Model::UserRuntime(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = persona::definition(module, name) {
        binding.model = Model::Persona(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if module == "ntoskrnl" {
        // x64 compiler helper: the allocation size is in RAX, not RCX. The
        // dispatch path below decodes that custom register without changing
        // the ordinary API ABI or its return stub.
        if architecture == Architecture::X64 && name == "__chkstk" {
            binding.model = Model::StackProbe;
            binding.count = 1;
            binding.returns = T::Void;
            return binding;
        }
        if let Some((call, count, returns)) = crate::threads::timers::definition(architecture, name)
        {
            binding.model = Model::Timer(call);
            binding.count = count;
            binding.convention = C::Stdcall;
            binding.returns = returns;
            return binding;
        }

        if let Some((call, count, convention, returns)) =
            kernel_spin::definition(architecture, name)
        {
            binding.model = Model::Spin(call);
            binding.count = count;
            binding.convention = convention;
            binding.returns = returns;
            return binding;
        }

        if let Some((call, count, convention, returns)) = kernel_rtl::definition(name) {
            binding.model = Model::KernelRtl(call);
            binding.count = count;
            binding.convention = convention;
            binding.returns = returns;
            return binding;
        }
        if let Some((call, count, returns)) = kernel_modules::definition(name) {
            binding.model = Model::KernelModules(call);
            binding.count = count;
            binding.returns = returns;
            return binding;
        }
        if matches!(name, "ZwOpenSection" | "NtOpenSection") {
            binding.model = Model::OpenSection;
            binding.count = 3;
            binding.convention = C::Stdcall;
            binding.returns = T::U32;
            return binding;
        }
        if let Some((call, count)) = kernel_files::definition(name) {
            binding.model = Model::NativeFiles(call);
            binding.count = count;
            binding.convention = C::Stdcall;
            binding.returns = T::U32;
            return binding;
        }
        if matches!(name, "KeInsertQueueDpc" | "KeRemoveQueueDpc") {
            binding.model = Model::DpcQueue(name == "KeInsertQueueDpc");
            binding.count = if name == "KeInsertQueueDpc" { 3 } else { 1 };
            binding.convention = C::Stdcall;
            binding.returns = T::U32;
            return binding;
        }
        if let Some((call, count)) = kernel_registry::definition(name) {
            binding.model = Model::NativeRegistry(call);
            binding.count = count;
            binding.convention = C::Stdcall;
            binding.returns = T::U32;
            return binding;
        }
        if let Some((call, count, convention, returns)) = kernel_objects::definition(name) {
            binding.model = Model::Objects(call);
            binding.count = count;
            binding.convention = convention;
            binding.returns = returns;
            return binding;
        }
        if let Some((call, count, convention, returns)) = kernel_environment::definition(name) {
            binding.model = Model::Environment(call);
            binding.count = count;
            binding.convention = convention;
            binding.returns = returns;
            return binding;
        }
        if let Some((call, count, convention, returns)) = rundown::definition(name) {
            binding.model = Model::Rundown(call);
            binding.count = count;
            binding.convention = convention;
            binding.returns = returns;
            return binding;
        }
        if matches!(name, "ObDereferenceObject" | "ObfDereferenceObject") {
            binding.model = Model::CallbackDereference;
            binding.count = 1;
            binding.convention = C::Fastcall;
            binding.returns = T::Void;
            return binding;
        }
        if let Some((call, count, returns)) = callbacks::definition(name) {
            binding.model = Model::Callbacks(call);
            binding.count = count;
            binding.returns = returns;
            return binding;
        }
    }
    if module == "ntoskrnl" {
        if let Some((call, count, returns)) = mdl::definition(name) {
            binding.model = Model::Mdl(call);
            binding.count = count;
            binding.returns = returns;
            return binding;
        }
    }
    if matches!(
        module,
        "advapi32" | "kernelbase" | "api-ms-win-core-registry-l1-1-0"
    ) {
        if let Some((call, count)) = registry::definition(name) {
            binding.model = Model::Registry(call);
            binding.count = count;
            return binding;
        }
    }
    if matches!(
        module,
        "msvcrt"
            | "ucrtbase"
            | "api-ms-win-crt-string-l1-1-0"
            | "api-ms-win-crt-private-l1-1-0"
    ) {
        // The private API set forwards the same byte and code-unit helpers.
        if let Some((call, count, returns)) =
            crt::definition(name.strip_prefix("_o_").unwrap_or(name))
        {
            binding.model = Model::Crt(call);
            binding.count = count;
            binding.convention = C::Cdecl;
            binding.returns = returns;
            return binding;
        }
    }
    if module == "msvcrt" {
        if let Some((call, count)) = crt_math::definition(name) {
            binding.model = Model::CrtMath(call);
            binding.count = count;
            binding.convention = C::Float;
            binding.returns = T::F64;
            return binding;
        }
    }
    if let Some((call, count, returns)) = resources::definition(module, name) {
        binding.model = Model::Resources(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count)) = version_info::definition(module, name) {
        binding.model = Model::VersionInfo(call);
        binding.count = count;
        binding.returns = T::U32;
        return binding;
    }
    if let Some((call, count, convention, returns)) = crypto::definition(module, name) {
        binding.model = Model::Crypto(call);
        binding.count = count;
        binding.convention = convention;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns, wide)) = path::definition(module, name) {
        binding.model = Model::Path(call, wide);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = com::definition(module, name) {
        binding.model = Model::Com(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = shell::definition(module, name) {
        binding.model = Model::Shell(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = security::definition(module, name) {
        binding.model = Model::Security(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = services::definition(module, name) {
        binding.model = Model::Services(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = lsa::definition(module, name) {
        binding.model = Model::Lsa(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = sockets::definition(module, name) {
        binding.model = Model::Sockets(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = adapters::definition(module, name) {
        binding.model = Model::Adapters(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = icmp::definition(module, name) {
        binding.model = Model::Icmp(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = dns::definition(module, name) {
        binding.model = Model::Dns(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = atoms::definition(module, name) {
        binding.model = Model::Atoms(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    if let Some((call, count, returns)) = lanman::definition(module, name) {
        binding.model = Model::Lanman(call);
        binding.count = count;
        binding.returns = returns;
        return binding;
    }
    let definition = match (module, name) {
        ("api-ms-win-core-delayload-l1-1-1" | "kernelbase", "ResolveDelayLoadedAPI") => {
            (Model::DelayImport, 6, C::Stdcall, T::Pointer)
        }
        ("urlmon", "URLDownloadToFileA") => (Model::UrlDownloadA, 5, C::Stdcall, T::U32),
        ("urlmon", "URLDownloadToCacheFileA") => (Model::UrlCacheDownloadA, 6, C::Stdcall, T::U32),
        ("urlmon", "URLDownloadToCacheFileW") => (Model::UrlCacheDownloadW, 6, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "GetProcessHeap") => {
            (Model::Heap(heap::Call::Process), 0, C::Stdcall, T::Pointer)
        }
        ("kernel32" | "kernelbase", "HeapCreate") => {
            (Model::Heap(heap::Call::Create), 3, C::Stdcall, T::Pointer)
        }
        ("kernel32" | "kernelbase", "HeapAlloc") => {
            (Model::Heap(heap::Call::Allocate), 3, C::Stdcall, T::Pointer)
        }
        ("kernel32" | "kernelbase", "HeapReAlloc") => (
            Model::Heap(heap::Call::Reallocate),
            4,
            C::Stdcall,
            T::Pointer,
        ),
        ("kernel32" | "kernelbase", "HeapSize") => {
            (Model::Heap(heap::Call::Size), 3, C::Stdcall, T::Pointer)
        }
        ("kernel32" | "kernelbase", "HeapFree") => {
            (Model::Heap(heap::Call::Free), 3, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase", "HeapDestroy") => {
            (Model::Heap(heap::Call::Destroy), 1, C::Stdcall, T::U32)
        }
        ("urlmon", "URLDownloadToFileW") => (Model::UrlDownloadW, 5, C::Stdcall, T::U32),
        ("wininet", "InternetOpenA" | "InternetOpenW") => (
            Model::Internet(internet::Call::Open(name.ends_with('W'))),
            5,
            C::Stdcall,
            T::Pointer,
        ),
        ("wininet", "InternetOpenUrlA" | "InternetOpenUrlW") => (
            Model::Internet(internet::Call::Url(name.ends_with('W'))),
            6,
            C::Stdcall,
            T::Pointer,
        ),
        ("wininet", "InternetReadFile") => {
            (Model::Internet(internet::Call::Read), 4, C::Stdcall, T::U32)
        }
        ("wininet", "InternetQueryDataAvailable") => (
            Model::Internet(internet::Call::Available),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetCloseHandle") => (
            Model::Internet(internet::Call::Close),
            1,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetConnectA" | "InternetConnectW") => (
            Model::Internet(internet::Call::Connect(name.ends_with('W'))),
            8,
            C::Stdcall,
            T::Pointer,
        ),
        ("wininet", "HttpOpenRequestA" | "HttpOpenRequestW") => (
            Model::Internet(internet::Call::Request(name.ends_with('W'))),
            8,
            C::Stdcall,
            T::Pointer,
        ),
        ("wininet", "HttpSendRequestA" | "HttpSendRequestW") => (
            Model::Internet(internet::Call::Send(name.ends_with('W'))),
            5,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "HttpQueryInfoA" | "HttpQueryInfoW") => (
            Model::Internet(internet::Call::Query(name.ends_with('W'))),
            5,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "HttpSendRequestExA" | "HttpSendRequestExW") => (
            Model::Internet(internet::Call::Begin(name.ends_with('W'))),
            5,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetWriteFile") => (
            Model::Internet(internet::Call::Write),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "HttpEndRequestA" | "HttpEndRequestW") => {
            (Model::Internet(internet::Call::End), 4, C::Stdcall, T::U32)
        }
        // The undecorated spelling a sample may import is the ANSI one.
        ("wininet", "HttpSendRequest") => (
            Model::Internet(internet::Call::Send(false)),
            5,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetCrackUrlA" | "InternetCrackUrlW") => (
            Model::Internet(internet::Call::CrackUrl(name.ends_with('W'))),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetErrorDlg") => (
            Model::Internet(internet::Call::ErrorDialog),
            5,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetGetConnectedState") => (
            Model::Internet(internet::Call::ConnectedState),
            2,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetQueryOptionA" | "InternetQueryOptionW" | "InternetQueryOption") => (
            Model::Internet(internet::Call::QueryOption),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("wininet", "InternetSetOptionA" | "InternetSetOptionW" | "InternetSetOption") => (
            Model::Internet(internet::Call::SetOption),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("winhttp", "WinHttpOpen") => (
            Model::WinHttp(winhttp::Call::Open),
            5,
            C::Stdcall,
            T::Pointer,
        ),
        ("winhttp", "WinHttpConnect") => (
            Model::WinHttp(winhttp::Call::Connect),
            4,
            C::Stdcall,
            T::Pointer,
        ),
        ("winhttp", "WinHttpOpenRequest") => (
            Model::WinHttp(winhttp::Call::Request),
            7,
            C::Stdcall,
            T::Pointer,
        ),
        ("winhttp", "WinHttpSendRequest") => {
            (Model::WinHttp(winhttp::Call::Send), 7, C::Stdcall, T::U32)
        }
        ("winhttp", "WinHttpReceiveResponse") => (
            Model::WinHttp(winhttp::Call::Receive),
            2,
            C::Stdcall,
            T::U32,
        ),
        ("winhttp", "WinHttpReadData") => {
            (Model::WinHttp(winhttp::Call::Read), 4, C::Stdcall, T::U32)
        }
        ("winhttp", "WinHttpQueryDataAvailable") => (
            Model::WinHttp(winhttp::Call::Available),
            2,
            C::Stdcall,
            T::U32,
        ),
        ("winhttp", "WinHttpQueryHeaders") => {
            (Model::WinHttp(winhttp::Call::Query), 6, C::Stdcall, T::U32)
        }
        ("winhttp", "WinHttpWriteData") => {
            (Model::WinHttp(winhttp::Call::Write), 4, C::Stdcall, T::U32)
        }
        ("winhttp", "WinHttpCloseHandle") => {
            (Model::WinHttp(winhttp::Call::Close), 1, C::Stdcall, T::U32)
        }
        ("winhttp", "WinHttpAddRequestHeaders") => (
            Model::WinHttp(winhttp::Call::AddHeaders),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("winhttp", "WinHttpCrackUrl") => {
            (Model::WinHttp(winhttp::Call::CrackUrl), 4, C::Stdcall, T::U32)
        }
        ("winhttp", "WinHttpGetIEProxyConfigForCurrentUser") => (
            Model::WinHttp(winhttp::Call::IeProxyConfig),
            1,
            C::Stdcall,
            T::U32,
        ),
        ("winhttp", "WinHttpGetProxyForUrl") => (
            Model::WinHttp(winhttp::Call::ProxyForUrl),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("winhttp", "WinHttpSetOption") => (
            Model::WinHttp(winhttp::Call::SetOption),
            4,
            C::Stdcall,
            T::U32,
        ),
        ("ntoskrnl", "ExAllocatePool2") => (
            Model::Pool2,
            if architecture == Architecture::X86 {
                4
            } else {
                3
            },
            C::Stdcall,
            T::Pointer,
        ),
        ("ntoskrnl", "ExAllocatePoolWithTag") => (Model::PoolTagged, 3, C::Stdcall, T::Pointer),
        ("ntoskrnl", "ExAllocatePool") => (Model::PoolAllocate, 2, C::Stdcall, T::Pointer),
        ("ntoskrnl", "ExFreePool") => (Model::PoolFree, 1, C::Stdcall, T::Void),
        ("ntoskrnl", "ExFreePoolWithTag") => (Model::PoolFreeTagged, 2, C::Stdcall, T::Void),
        ("ntoskrnl", "MmGetSystemRoutineAddress") => {
            (Model::SystemRoutine, 1, C::Stdcall, T::Pointer)
        }
        (
            "kernel32" | "kernelbase" | "api-ms-win-core-libraryloader-l1-2-0",
            "GetModuleHandleA",
        ) => (Model::ModuleHandleA, 1, C::Stdcall, T::Pointer),
        (
            "kernel32" | "kernelbase" | "api-ms-win-core-libraryloader-l1-2-0",
            "GetModuleHandleW",
        ) => (Model::ModuleHandleW, 1, C::Stdcall, T::Pointer),
        ("kernel32" | "kernelbase" | "api-ms-win-core-libraryloader-l1-2-0", "GetProcAddress") => {
            (Model::Procedure, 2, C::Stdcall, T::Pointer)
        }
        ("kernel32" | "kernelbase", "GetCurrentProcessId") => (Model::Pid, 0, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "GetLastError") => (Model::LastError, 0, C::Stdcall, T::U32),
        // ntdll reads the same TEB field that GetLastError answers.
        ("ntdll", "RtlGetLastWin32Error") => (Model::LastError, 0, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "SetLastError") => (Model::SetError, 1, C::Stdcall, T::Void),
        ("kernel32" | "kernelbase", "Sleep") => (Model::Sleep, 1, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "GetTickCount") => (Model::Tick32, 0, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "GetTickCount64") => (Model::Tick64, 0, C::Stdcall, T::U64),
        ("kernel32" | "kernelbase", "GetSystemTime") => {
            (Model::Calendar(time::Calendar::Utc), 1, C::Stdcall, T::Void)
        }
        ("kernel32" | "kernelbase", "GetLocalTime") => {
            (Model::Calendar(time::Calendar::Local), 1, C::Stdcall, T::Void)
        }
        ("kernel32" | "kernelbase" | "api-ms-win-core-timezone-l1-1-0", "GetTimeZoneInformation") => {
            (Model::Calendar(time::Calendar::Zone), 1, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase" | "api-ms-win-core-timezone-l1-1-0", "GetDynamicTimeZoneInformation") => {
            (Model::Calendar(time::Calendar::DynamicZone), 1, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase", "CompareFileTime") => {
            (Model::Calendar(time::Calendar::Compare), 2, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase", "FileTimeToSystemTime") => {
            (Model::Calendar(time::Calendar::Fields), 2, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase", "SystemTimeToFileTime") => {
            (Model::Calendar(time::Calendar::FromFields), 2, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase", "GetSystemTimes") => {
            (Model::Calendar(time::Calendar::SystemTimes), 3, C::Stdcall, T::U32)
        }
        ("winmm", "timeGetTime") => {
            (Model::Calendar(time::Calendar::MultimediaUptime), 0, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase", "QueryPerformanceCounter") => {
            (Model::Counter, 1, C::Stdcall, T::U32)
        }
        ("kernel32" | "kernelbase", "QueryPerformanceFrequency") => {
            (Model::Frequency, 1, C::Stdcall, T::U32)
        }
        (
            "kernel32" | "kernelbase",
            "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime",
        ) => (Model::FileTime, 1, C::Stdcall, T::Void),
        ("ntoskrnl" | "hal", "KeQueryPerformanceCounter") => {
            (Model::KernelCounter, 1, C::Stdcall, T::U64)
        }
        ("ntoskrnl", "KeQuerySystemTime" | "KeQuerySystemTimePrecise") => {
            (Model::KernelTime, 1, C::Stdcall, T::Void)
        }
        ("ntoskrnl", "KeQueryInterruptTime") => (Model::InterruptTime, 0, C::Stdcall, T::U64),
        ("ntoskrnl", "KeInitializeEvent") => (Model::InitEvent, 3, C::Stdcall, T::Void),
        ("ntoskrnl", "KeSetEvent") => (Model::SetEvent, 3, C::Stdcall, T::U32),
        ("ntoskrnl", "KeResetEvent") => (Model::ResetEvent, 1, C::Stdcall, T::U32),
        ("ntoskrnl", "KeClearEvent") => (Model::ClearEvent, 1, C::Stdcall, T::Void),
        ("ntoskrnl", "KeWaitForSingleObject") => (Model::WaitEvent, 5, C::Stdcall, T::U32),
        ("ntoskrnl", "KeWaitForMultipleObjects") => (Model::WaitMany, 8, C::Stdcall, T::U32),
        ("ntoskrnl", "KeIpiGenericCall") => (Model::Ipi, 2, C::Stdcall, T::Pointer),
        ("ntoskrnl", "KeDelayExecutionThread") => (Model::DelayThread, 3, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "VirtualAlloc") => (Model::Allocate, 4, C::Stdcall, T::Pointer),
        ("kernel32" | "kernelbase", "VirtualProtect") => (Model::Protect, 4, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "VirtualFree") => (Model::Free, 3, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "CreateFileA") => {
            (Model::CreateFileA, 7, C::Stdcall, T::Pointer)
        }
        ("kernel32" | "kernelbase", "CreateFileW") => {
            (Model::CreateFileW, 7, C::Stdcall, T::Pointer)
        }
        ("kernel32" | "kernelbase", "ReadFile") => (Model::ReadFile, 5, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "WriteFile") => (Model::WriteFile, 5, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "SetFilePointer") => (Model::SeekFile, 4, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase", "GetFileSizeEx") => (Model::FileSize, 2, C::Stdcall, T::U32),
        ("kernel32" | "kernelbase" | "api-ms-win-core-handle-l1-1-0", "CloseHandle") => {
            (Model::CloseHandle, 1, C::Stdcall, T::U32)
        }
        ("ntoskrnl", "KeGetCurrentIrql") => (Model::Irql, 0, C::Stdcall, T::U32),
        ("ntoskrnl", "KeCapturePersistentThreadState") => {
            (Model::PersistentCapture, 8, C::Stdcall, T::U32)
        }
        ("ntoskrnl", "KeInitializeGuardedMutex") => {
            (Model::InitGuardedMutex, 1, C::Stdcall, T::U32)
        }
        ("ntoskrnl", "KeAcquireGuardedMutex") => {
            (Model::AcquireGuardedMutex, 1, C::Stdcall, T::U32)
        }
        ("ntoskrnl", "KeReleaseGuardedMutex") => {
            (Model::ReleaseGuardedMutex, 1, C::Stdcall, T::U32)
        }
        ("ntoskrnl", "KeEnterCriticalRegion") => (Model::EnterCritical, 0, C::Stdcall, T::U32),
        ("ntoskrnl", "KeLeaveCriticalRegion") => (Model::LeaveCritical, 0, C::Stdcall, T::U32),
        ("ntoskrnl", "KeRaiseIrql") => (Model::RaiseIrql, 2, C::Stdcall, T::U32),
        ("ntoskrnl", "KeLowerIrql") => (Model::LowerIrql, 1, C::Fastcall, T::Void),
        ("ntoskrnl", "PsCreateSystemThread") => (Model::CreateSystemThread, 7, C::Stdcall, T::U32),
        ("ntoskrnl", "KeSetActualBasePriorityThread") => {
            (Model::SetActualBasePriorityThread, 2, C::Stdcall, T::U32)
        }
        ("ntoskrnl", "PsTerminateSystemThread") => {
            (Model::TerminateSystemThread, 1, C::Stdcall, T::U32)
        }
        ("ntoskrnl", "ZwClose" | "NtClose") => (Model::CloseKernelHandle, 1, C::Stdcall, T::U32),
        ("ntoskrnl", "DbgPrompt") => (Model::Prompt, 3, C::Stdcall, T::U32),
        ("ntoskrnl", "RtlMoveMemory" | "RtlCopyMemory") => (Model::Copy, 3, C::Stdcall, T::U32),
        ("ntoskrnl", "RtlZeroMemory") => (Model::Zero, 2, C::Stdcall, T::U32),
        ("ntdll" | "kernel32", "RtlMoveMemory" | "RtlCopyMemory") => {
            (Model::Copy, 3, C::Stdcall, T::Void)
        }
        ("ntdll" | "kernel32", "RtlZeroMemory") => (Model::Zero, 2, C::Stdcall, T::Void),
        ("ntoskrnl" | "ntdll" | "kernel32", "RtlFillMemory") => {
            (Model::Fill, 3, C::Stdcall, T::U32)
        }
        ("ntoskrnl" | "ntdll", "RtlCompareMemory") => (Model::Compare, 3, C::Stdcall, T::Pointer),
        ("ntoskrnl" | "ntdll" | "msvcrt", "strcmp") => (Model::Strcmp, 2, C::Cdecl, T::U32),
        ("ntoskrnl" | "ntdll" | "msvcrt", "strlen") => (Model::Strlen, 1, C::Cdecl, T::Pointer),
        _ if legacy_voids::lookup(architecture, module, name).is_some() => {
            let void = legacy_voids::lookup(architecture, module, name).unwrap();
            if void.export != name {
                let canonical = definition(architecture, module, &void.export);
                (canonical.model, canonical.count, canonical.convention, canonical.returns)
            } else {
                (Model::LegacyVoid, void.argc, C::Stdcall, T::Void)
            }
        },
        _ => {
            let Some(literal) = legacy_literals::lookup(architecture, module, name) else {
                return binding;
            };
            if literal.export != name {
                // Existing stateful models and explicit refusals take precedence
                // over an older literal when a folded alias selects its base.
                let canonical = definition(architecture, module, &literal.export);
                (canonical.model, canonical.count, canonical.convention, canonical.returns)
            } else {
                (Model::LegacyLiteral(literal.value), literal.argc, C::Stdcall, T::U32)
            }
        },
    };
    (
        binding.model,
        binding.count,
        binding.convention,
        binding.returns,
    ) = definition;
    binding
}

/// Reviewed refusals. Each entry has a frozen reference behaviour that cannot be
/// reproduced without a model this profile does not have, so the call stops with
/// its reason instead of returning a value the guest would act on.
fn explicit_unsupported(
    architecture: Architecture,
    module: &str,
    name: &str,
) -> Option<(&'static str, usize, C)> {
    if matches!(module, "kernel32" | "kernelbase") {
        // Locale text, calendar text and firmware tables have no owned model
        // here. The frozen reference answers these from the host C library's
        // locale and from fabricated table bytes, neither of which is a
        // deterministic guest model, so the call stops with its reason instead
        // of handing the guest text or bytes it would act on.
        match name {
            "GetLocaleInfoA" | "GetLocaleInfoW" => {
                return Some((
                    "Locale information strings require a locale data model this profile does not have",
                    4,
                    C::Stdcall,
                ));
            }
            "GetDateFormatA" | "GetDateFormatW" => {
                return Some((
                    "Locale date pictures require a calendar and locale name model this profile does not have",
                    6,
                    C::Stdcall,
                ));
            }
            "GetTimeFormatA" | "GetTimeFormatW" => {
                return Some((
                    "Locale time pictures require a calendar and locale name model this profile does not have",
                    6,
                    C::Stdcall,
                ));
            }
            // Detaching the console would retire the modeled standard handles
            // and console streams, which this profile keeps for the life of the
            // process. Reporting success while they stayed usable would be a
            // state the guest could catch us in.
            "FreeConsole" => {
                return Some(("Console detachment is not modeled", 0, C::Stdcall));
            }
            _ => {}
        }
    }
    // Section objects, interprocess channels, device control and serial ports
    // have no model in this offline single-process profile. Returning a handle
    // or a view the guest could then read or write would be inventing storage
    // and peers that do not exist.
    if matches!(
        module,
        "kernel32" | "kernelbase" | "api-ms-win-core-memory-l1-1-0"
    ) {
        let section = match name {
            "CreateFileMappingA" | "CreateFileMappingW" => Some((
                "File mapping objects are not modeled; no section model backs a guest view",
                6,
            )),
            "OpenFileMappingA" | "OpenFileMappingW" => Some((
                "Named section objects are not modeled; no mapping namespace exists",
                3,
            )),
            "MapViewOfFile" => Some((
                "Mapped views are not modeled; view storage would not be coherent with the virtual filesystem",
                5,
            )),
            "UnmapViewOfFile" => Some(("Mapped views are not modeled; no view can exist to unmap", 1)),
            "FlushViewOfFile" => Some((
                "Mapped views are not modeled; there is no view to write back",
                2,
            )),
            _ => None,
        };
        if let Some((reason, count)) = section {
            return Some((reason, count, C::Stdcall));
        }
    }
    if matches!(module, "kernel32" | "kernelbase") {
        let channel = match name {
            "CreateNamedPipeA" | "CreateNamedPipeW" => {
                Some(("Named pipe servers are not modeled; no pipe namespace exists", 8))
            }
            "ConnectNamedPipe" => Some(("Named pipes are not modeled; no client can connect", 2)),
            "DisconnectNamedPipe" => Some(("Named pipes are not modeled; no connection exists", 1)),
            // Both ends of an anonymous pipe belong to the caller, so this one
            // needs no peer: it is an unbuilt in-process buffer object, not an
            // impossible contract.
            "PeekNamedPipe" => Some(("Pipe buffer objects are not modeled", 6)),
            "CreatePipe" => Some(("Anonymous pipe buffer objects are not modeled", 4)),
            "CreateIoCompletionPort" => Some((
                "Completion ports require the pending I/O model this profile does not have",
                4,
            )),
            "GetMailslotInfo" => Some(("Mailslots are not modeled; no mailslot can be opened", 5)),
            "DeviceIoControl" => Some((
                "No device objects exist in this user profile; a control code has no target",
                8,
            )),
            "GetCommProperties" => Some(("Serial ports are not modeled", 2)),
            "GetCommTimeouts" => Some(("Serial ports are not modeled", 2)),
            _ => None,
        };
        if let Some((reason, count)) = channel {
            return Some((reason, count, C::Stdcall));
        }
    }
    let crt = matches!(
        module,
        "msvcrt" | "ucrtbase" | "api-ms-win-crt-private-l1-1-0" | "vcruntime140"
    );
    if !crt {
        return None;
    }
    Some(match name.strip_prefix("_o_").unwrap_or(name) {
        // Returning from a throw would let the guest continue past code that can
        // never continue on Windows.
        "_CxxThrowException" => (
            "C++ exception dispatch is not modeled; _CxxThrowException cannot return",
            2,
            C::Stdcall,
        ),
        // Installing an x86 C++ frame is pointless without that dispatcher, and
        // a wrong frame would corrupt the guest exception chain.
        "_EH_prolog" => (
            "x86 C++ exception frame prologues require the unmodeled C++ dispatcher",
            0,
            C::Cdecl,
        ),
        // EH4 scope dispatch is an x86 mechanism; the x64 row has no contract.
        "_except_handler4_common" if architecture == Architecture::X64 => (
            "Scope-table exception dispatch is an x86 mechanism",
            6,
            C::Cdecl,
        ),
        // The frozen reference leaves the result register undefined; the real
        // helper converts an x87 stack value this profile does not model.
        "_ftol" => (
            "x87 stack floating-point conversion is not modeled",
            0,
            C::Cdecl,
        ),
        _ => return None,
    })
}
/// Read-only dispatcher inventory. A present model is not evidence of behavioral
/// parity or admission of every argument combination. No CPU or host API runs.
pub(crate) fn describe(architecture: Architecture, module: &str, name: &str) -> serde_json::Value {
    let binding = definition(architecture, module, name);
    let data = matches!(binding.model, Model::CrtStartup(crt_startup::Call::CommandLineData));
    let class = match binding.model {
        Model::CrtStartup(crt_startup::Call::CommandLineData) => "data_model",
        Model::Unsupported => "unmodeled",
        Model::ExplicitUnsupported(_) => "explicit_unsupported",
        Model::CrtStdio(crt_stdio::Call::Unsupported(_)) => "explicit_unsupported",
        _ => "model",
    };
    let mut result = serde_json::json!({"module":module,"export":name,"architecture":architecture,
        "dispatch":class,"argc":binding.count,"convention":binding.convention,
        "binding_kind":if data {"data"} else {"function"},"callable":!data,
        "legacy_placeholder":matches!(binding.model, Model::LegacyLiteral(_) | Model::LegacyVoid),
        "legacy_void_placeholder":matches!(binding.model, Model::LegacyVoid),
        "return_type":match binding.returns {T::Void=>"void",T::U32=>"u32",T::Pointer=>"pointer",T::U64=>"u64",T::F64=>"f64"},
        "semantic_parity_verified":false});
    if data {
        result["data_layout"] = serde_json::json!({"cell_bytes":architecture.width(),
            "alignment":architecture.width(),"mutable":true,"executable":false,"lifetime":"process"});
    }
    result
}
fn install_binding(engine: &mut Unicorn<Trace>, binding: Binding) -> Result<u64> {
    let base = engine.get_data().apis.base;
    if let Some(index) = engine
        .get_data()
        .apis
        .bindings
        .iter()
        .position(|row| row.name == binding.name)
    {
        return Ok(base + index as u64 * 16);
    }
    let index = engine.get_data().apis.bindings.len();
    ensure!(index < 4096, "Windows API binding count exceeds 4096");
    if engine.get_data().apis.end == base {
        uc(engine.mem_map(base, 65536, Prot::READ | Prot::EXEC))?;
        engine.get_data_mut().apis.memory.map(
            base,
            65536,
            P::RX,
            None,
            "generated Windows API stubs",
        )?;
        engine.get_data_mut().apis.end = base + 65536;
    }
    let address = base + index as u64 * 16;
    crate::cpu::write(
        engine,
        address,
        &return_stub(engine.get_data().architecture, &binding)?,
    )?;
    engine.get_data_mut().apis.bindings.push(Arc::new(binding));
    Ok(address)
}
fn import_target(engine: &mut Unicorn<Trace>, module: &str, symbol: &ImportName) -> Result<u64> {
    match engine.get_data().apis.modules.resolve(module, symbol)? {
        emumee_core::modules::Resolution::Found { address, .. } => Ok(address),
        emumee_core::modules::Resolution::MissingExport { module, .. } => {
            bail!("Guest export is missing from loaded module {module}")
        }
        emumee_core::modules::Resolution::MissingModule { module, symbol, .. } => {
            let name = match symbol {
                ImportName::Name(name) => name,
                ImportName::Ordinal { ordinal } => format!("#{ordinal}"),
            };
            let binding = definition(engine.get_data().architecture, &module, &name);
            install_binding(engine, binding)
        }
    }
}
pub(super) fn bind(engine: &mut Unicorn<Trace>, pe: &PeImage) -> Result<()> {
    ensure!(
        pe.imports.len() <= 4096,
        "Generated import table exceeds the current4096-import model bound"
    );
    for import in &pe.imports {
        let name = match &import.name { ImportName::Name(name) => name.as_str(), _ => "" };
        if matches!(definition(pe.sample.architecture, &import.module, name).model, Model::CrtStartup(crt_startup::Call::CommandLineData)) {
            crt_startup::command_line::mark_import(engine);
        }
        let address = import_target(engine, &import.module, &import.name)?;
        crate::cpu::write(
            engine,
            pe.image_base + import.iat_rva as u64,
            &address.to_le_bytes()[..pe.sample.architecture.width()],
        )?;
    }
    Ok(())
}
pub(super) fn initialize_metadata_providers(
    engine: &mut Unicorn<Trace>,
    pe: &PeImage,
) -> Result<()> {
    provider_metadata::initialize(engine, pe)
}
pub(super) fn initialize_providers(engine: &mut Unicorn<Trace>) -> Result<()> {
    providers::initialize(engine)
}
pub(super) fn initialize_providers_with_reference(
    engine: &mut Unicorn<Trace>,
    reference: &reference_mapping::IntegratedPrepared,
) -> Result<Option<reference_mapping::MappingReceipt>> {
    providers::initialize_with_reference(engine, Some(reference))
}
pub(super) fn record_provider_access(
    engine: &mut Unicorn<Trace>,
    address: u64,
    size: usize,
    access: &'static str,
) {
    callbacks::record_private_access(engine, address, size as u64, access);
    rundown::record_private_access(engine, address, size as u64, access);
    kernel_objects::record_private_access(engine, address, size as u64, access);
    kernel_thread_objects::record_private_access(engine, address, size as u64, access);
    providers::record_access(engine, address, size, access)
}
fn native_register(architecture: Architecture, register: R) -> RegisterX86 {
    match (architecture, register) {
        (Architecture::X64, R::Ax) => RegisterX86::RAX,
        (Architecture::X64, R::Cx) => RegisterX86::RCX,
        (Architecture::X64, R::Dx) => RegisterX86::RDX,
        (Architecture::X64, R::Sp) => RegisterX86::RSP,
        (_, R::R8) => RegisterX86::R8,
        (_, R::R9) => RegisterX86::R9,
        (_, R::Xmm0) => RegisterX86::XMM0,
        (_, R::Xmm1) => RegisterX86::XMM1,
        (_, R::Xmm2) => RegisterX86::XMM2,
        (_, R::Xmm3) => RegisterX86::XMM3,
        (_, R::Ax) => RegisterX86::EAX,
        (_, R::Cx) => RegisterX86::ECX,
        (_, R::Dx) => RegisterX86::EDX,
        (_, R::Sp) => RegisterX86::ESP,
    }
}
struct Frame<'a, 'b>(&'a Unicorn<'b, Trace>);
impl GuestRead for Frame<'_, '_> {
    fn architecture(&self) -> Architecture {
        self.0.get_data().architecture
    }
    fn register(&self, register: R) -> std::result::Result<u64, AbiError> {
        if matches!(register, R::Xmm0 | R::Xmm1 | R::Xmm2 | R::Xmm3) {
            let bytes = self
                .0
                .reg_read_long(native_register(self.architecture(), register))
                .map_err(|_| AbiError("cannot read floating argument register"))?;
            return Ok(u64::from_le_bytes(bytes[..8].try_into().unwrap()));
        }
        self.0
            .reg_read(native_register(self.architecture(), register))
            .map_err(|_| AbiError("cannot read argument register"))
    }
    fn memory(&self, address: u64, size: usize) -> std::result::Result<Vec<u8>, AbiError> {
        let mut output = vec![0; size];
        self.memory_into(address, &mut output)?;
        Ok(output)
    }
    fn memory_into(&self, address: u64, output: &mut [u8]) -> std::result::Result<(), AbiError> {
        mdl::pfn::require_api_access(self.0, address, output.len() as u64)
            .map_err(|_| AbiError("stack argument intersects guarded PFN metadata"))?;
        if !self
            .0
            .get_data()
            .apis
            .memory
            .allows(address, output.len() as u64, P::READ)
        {
            return Err(AbiError("stack argument is not readable"));
        }
        kernel_thread_objects::require_api_access(self.0, address, output.len() as u64, P::READ)
            .map_err(|_| AbiError("stack argument intersects private kernel thread body"))?;
        reference_unload::require_api_access(self.0, address, output.len() as u64, P::READ)
            .map_err(|_| AbiError("stack argument intersects private reference unload padding"))?;
        crate::kernel_loader::require_api_access(self.0, address, output.len() as u64, P::READ)
            .map_err(|_| AbiError("stack argument intersects private kernel loader metadata"))?;
        self.0
            .mem_read(address, output)
            .map_err(|_| AbiError("cannot read guest argument"))
    }
}
fn require(engine: &Unicorn<Trace>, address: u64, size: u64, permissions: P) -> Result<()> {
    if permissions.contains(P::WRITE) {
        kernel_spin::require_write(engine, address, size)?;
    }
    require_without_spin_guard(engine, address, size, permissions)
}
// Only typed spin transitions skip their own write guard. All existing owner,
// protected/paged-memory and full-range checks remain identical.
fn require_without_spin_guard(
    engine: &Unicorn<Trace>,
    address: u64,
    size: u64,
    permissions: P,
) -> Result<()> {
    if permissions.contains(P::WRITE) {
        crate::threads::timers::require_write(engine, address, size)?;
    }
    require_owner_ranges(engine, address, size, permissions)
}
pub(crate) fn require_without_timer_guard(
    engine: &Unicorn<Trace>,
    address: u64,
    size: u64,
    permissions: P,
) -> Result<()> {
    if permissions.contains(P::WRITE) {
        kernel_spin::require_write(engine, address, size)?;
    }
    require_owner_ranges(engine, address, size, permissions)
}
fn require_owner_ranges(
    engine: &Unicorn<Trace>,
    address: u64,
    size: u64,
    permissions: P,
) -> Result<()> {
    mdl::pfn::require_api_access(engine, address, size)?;
    ensure!(size <= MAX_TRANSFER, "API transfer exceeds16MiB bound");
    kernel_rtl::require_api_access(engine, address, size)?;
    provider_metadata::require_api_access(engine, address, size, permissions)?;
    reference_unload::require_api_access(engine, address, size, permissions)?;
    crate::kernel_loader::require_api_access(engine, address, size, permissions)?;
    reference_mapping::require_api_access(engine, address, size, permissions)?;
    crate::ipi::require_api_access(engine, address, size, permissions)?;
    crate::threads::dpc::require_api_access(engine, address, size, permissions)?;
    callbacks::require_api_access(engine, address, size, permissions)?;
    rundown::require_api_access(engine, address, size, permissions)?;
    kernel_environment::require_api_access(engine, address, size, permissions)?;
    kernel_objects::require_api_access(engine, address, size, permissions)?;
    kernel_thread_objects::require_api_access(engine, address, size, permissions)?;
    if size != 0 {
        if !engine
            .get_data()
            .apis
            .memory
            .allows(address, size, permissions)
        {
            if let Some(symbol) = providers::describe(engine, address, size as usize, "api_access")
            {
                bail!(
                    "Unmodeled catalog symbol {} ({}) at offset 0x{:x}",
                    symbol.name,
                    symbol.kind,
                    symbol.offset
                );
            }
        }
        ensure!(
            engine
                .get_data()
                .apis
                .memory
                .allows(address, size, permissions),
            "API guest range0x{address:x}+0x{size:x} lacks permission{}",
            permissions.0
        );
    }
    Ok(())
}
fn read(engine: &Unicorn<Trace>, address: u64, size: u64) -> Result<Vec<u8>> {
    require(engine, address, size, P::READ)?;
    if size == 0 {
        Ok(Vec::new())
    } else {
        uc(engine.mem_read_as_vec(address, size as usize))
    }
}
fn byte(engine: &Unicorn<Trace>, address: u64) -> Result<u8> {
    require(engine, address, 1, P::READ)?;
    let mut data = [0u8; 1];
    uc(engine.mem_read(address, &mut data))?;
    Ok(data[0])
}
fn kernel_export_query(engine: &Unicorn<Trace>, arguments: &[u64]) -> Option<String> {
    let module = engine.get_data().apis.modules.containing(arguments[1])?;
    let rva = arguments[1].checked_sub(module.base)?;
    if module.name != "ntoskrnl.exe" || !(0x2000..0x42000).contains(&rva) {
        return None;
    }
    let mut bytes = Vec::new();
    for offset in 0..128u64 {
        let value = byte(engine, arguments[0].checked_add(offset)?).ok()?;
        if value == 0 {
            return String::from_utf8(bytes)
                .ok()
                .filter(|value| !value.is_empty());
        }
        if !value.is_ascii_graphic() {
            return None;
        }
        bytes.push(value);
    }
    None
}
fn string_length(engine: &Unicorn<Trace>, address: u64, limit: u64) -> Result<u64> {
    for offset in 0..limit {
        if byte(
            engine,
            address
                .checked_add(offset)
                .ok_or_else(|| anyhow::anyhow!("String pointer overflow"))?,
        )? == 0
        {
            return Ok(offset);
        }
    }
    bail!("API string is not terminated within its modeled bound")
}
fn call(engine: &mut Unicorn<Trace>, binding: &Binding, args: &[u64]) -> Result<u64> {
    kernel_thread_objects::require_quiescent_callback_api(engine)?;
    kernel_spin::require_ready(engine)?;
    crate::threads::timers::require_ready(engine)?;
    kernel_rtl::require_native_ready(engine)?;
    Ok(match binding.model {
        Model::UserThread(call) => user_threads::invoke(engine, call, args)?,
        Model::UserSync(call) => user_sync::invoke(engine, call, args)?,
        Model::UserInterlocked(call) => user_interlocked::invoke(engine, call, args)?,
        Model::ExitProcess => {
            ensure!(
                !engine.get_data().apis.kernel_mode && engine.get_data().threads.is_none(),
                "Process exit requires an ordinary modeled user process"
            );
            user_lifecycle::request_exit(engine, args[0] as u32, false)?;
            0
        }
        Model::Breakpoint => crate::native_exceptions::api_frame::queue(
            engine,
            crate::native_exceptions::api_frame::Kind::Breakpoint,
        )?,
        Model::NativeCSpecific => crate::native_exceptions::c_scope::queue(engine, args)?,
        Model::Pool2
        | Model::PoolTagged
        | Model::PoolAllocate
        | Model::PoolFree
        | Model::PoolFreeTagged => pool::call(engine, binding.model, args)?,
        Model::SystemRoutine | Model::ModuleHandleA | Model::ModuleHandleW | Model::Procedure => {
            providers::call(engine, binding.model, args)?
        }
        Model::DynamicLoader(call) => dynamic_loader::invoke(engine, call, args)?,
        Model::DelayImport => delay_imports::invoke(engine, args),
        Model::Unsupported => bail!("Unsupported Windows API: {}", binding.name),
        Model::UrlDownloadA => network::download(engine, args, false)?,
        Model::UrlDownloadW => network::download(engine, args, true)?,
        Model::UrlCacheDownloadA => network::download_to_cache(engine, args, false)?,
        Model::UrlCacheDownloadW => network::download_to_cache(engine, args, true)?,
        Model::WinHttp(call) => winhttp::invoke(engine, args, call)?,
        Model::Internet(call) => internet::invoke(engine, args, call)?,
        Model::Resources(call) => resources::invoke(engine, args, call)?,
        Model::VersionInfo(call) => version_info::invoke(engine, args, call)?,
        Model::Crypto(call) => crypto::invoke(engine, args, call)?,
        Model::Path(call, wide) => path::invoke(engine, args, call, wide)?,
        Model::Com(call) => com::invoke(engine, args, call)?,
        Model::Shell(call) => shell::invoke(engine, args, call)?,
        Model::Security(call) => security::invoke(engine, args, call)?,
        Model::Services(call) => services::invoke(engine, args, call)?,
        Model::Lsa(call) => lsa::invoke(engine, args, call)?,
        Model::Sockets(call) => sockets::invoke(engine, args, call)?,
        Model::Adapters(call) => adapters::invoke(engine, args, call)?,
        Model::Icmp(call) => icmp::invoke(engine, args, call)?,
        Model::Dns(call) => dns::invoke(engine, args, call)?,
        Model::Lanman(call) => lanman::invoke(engine, args, call)?,
        Model::Atoms(call) => atoms::invoke(engine, args, call)?,
        Model::Heap(call) => heap::invoke(engine, args, call)?,
        Model::Registry(call) => registry::invoke(engine, args, call)?,
        Model::NativeRegistry(call) => kernel_registry::call(engine, call, args)?,
        Model::NativeFiles(call) => kernel_files::call(engine, call, args)?,
        Model::KernelRtl(call) => kernel_rtl::invoke(engine, call, args)?,
        Model::Persona(call) => persona::invoke(engine, args, call)?,
        Model::CrtStdio(call) => crt_stdio::invoke(engine, args, call)?,
        Model::CrtStartup(call) => crt_startup::invoke(engine, args, call)?,
        Model::CrtAlloc(call) => crt_alloc::invoke(engine, args, call)?,
        Model::WinAlloc(call) => win_alloc::invoke(engine, args, call)?,
        Model::CrtStrings(call) => crt_strings::invoke(engine, args, call)?,
        Model::CrtMisc(call) => crt_misc::invoke(engine, args, call)?,
        Model::FormatMessage => win_messages::invoke(engine, args)?,
        Model::ExplicitUnsupported(reason) => bail!("{reason}"),
        Model::LegacyLiteral(value) => legacy_literals::invoke(engine, value)?,
        Model::LegacyVoid => legacy_literals::invoke(engine, 0)?,
        Model::UserRuntime(call) => user_runtime::invoke(engine, args, call)?,
        Model::UserProcess(call) => user_processes::invoke(engine, call, args)?,
        Model::WinStrings(call) => winstrings::invoke(engine, args, call)?,
        Model::Console(call) => console::invoke(engine, args, call)?,
        Model::FileMetadata(call) => filesystem_metadata::invoke(engine, args, call)?,
        Model::FileHandle(call) => files::invoke(engine, args, call)?,
        Model::Volumes(call) => volumes::invoke(engine, args, call)?,
        Model::FileMutation(call) => filesystem_mutation::invoke(engine, args, call)?,
        Model::CrtFormat(call) => crt_format::invoke(engine, args, call)?,
        Model::Objects(call) => kernel_objects::call(engine, call, args)?,
        Model::Environment(call) => kernel_environment::call(engine, call, args)?,
        Model::Rundown(call) => rundown::call(engine, call, args)?,
        Model::Callbacks(call) => callbacks::call(engine, call, args)?,
        Model::CallbackDereference => {
            ensure!(
                callbacks::dereference(engine, args[0])?
                    || kernel_objects::dereference(engine, args[0])?,
                "Object reference release for this object subsystem is not modeled"
            );
            0
        }
        Model::Mdl(call) => mdl::call(engine, call, args)?,
        Model::Crt(call) => crt::invoke(engine, args, call)?,
        Model::CrtMath(call) => crt_math::invoke(args, call)?,
        Model::Pid => 1024,
        Model::LastError => engine.get_data().apis.last_error as u64,
        Model::SetError => {
            engine.get_data_mut().apis.last_error = args[0] as u32;
            0
        }
        Model::Sleep => {
            engine
                .get_data_mut()
                .clock
                .advance_milliseconds(args[0] as u32)?;
            0
        }
        Model::Tick32 | Model::Tick64 => {
            engine.get_data_mut().clock.observe()?;
            let value = engine.get_data().clock.tick64();
            if matches!(binding.model, Model::Tick32) {
                value as u32 as u64
            } else {
                value
            }
        }
        Model::Calendar(call) => time::calendar(engine, call, args)?,
        Model::Counter
        | Model::Frequency
        | Model::FileTime
        | Model::KernelCounter
        | Model::KernelTime
        | Model::InterruptTime => time::call(engine, binding.model, args)?,
        Model::InitEvent => crate::threads::initialize_event(engine, args)?,
        Model::SetEvent => crate::threads::set_event(engine, args)?,
        Model::ResetEvent | Model::ClearEvent => crate::threads::reset_event(engine, args[0])?,
        Model::WaitEvent => crate::threads::wait_event(engine, args)?,
        Model::WaitMany => crate::threads::wait_many(engine, args)?,
        Model::DpcQueue(insert) => crate::threads::dpc::call(engine, insert, args)?,
        Model::Ipi => crate::ipi::call(engine, args)?,
        Model::KernelModules(call) => kernel_modules::call(engine, call, args)?,
        Model::PersistentCapture => kernel_capture::call(engine, args)?,
        Model::OpenSection => kernel_sections::open(engine, args)?,
        Model::NormalSync(call) => kernel_sync::call(engine, call, args)?,
        Model::Spin(call) => kernel_spin::call(engine, call, args)?,
        Model::Timer(call) => crate::threads::timers::call(engine, call, args)?,
        Model::DelayThread => crate::threads::delay(engine, args)?,
        Model::Irql
        | Model::InitGuardedMutex
        | Model::AcquireGuardedMutex
        | Model::ReleaseGuardedMutex
        | Model::EnterCritical
        | Model::LeaveCritical
        | Model::RaiseIrql
        | Model::LowerIrql => {
            let value = kernel::call(engine, binding.model, args)?;
            if !matches!(binding.model, Model::Irql) {
                crate::kernel_cpu::sync(engine, crate::threads::thread_address(engine))?;
            }
            value
        }
        Model::CreateSystemThread => crate::threads::create(engine, args)?,
        Model::SetActualBasePriorityThread => {
            crate::threads::set_actual_base_priority(engine, args)?
        }
        Model::StackProbe => stack_probe::call(engine, args[0])?,
        Model::TerminateSystemThread => crate::threads::terminate(engine, args[0] as u32)?,
        Model::CloseKernelHandle => kernel_registry::close(engine, args[0])?,
        Model::Allocate => allocation::allocate(engine, args)?,
        Model::Protect => allocation::protect(engine, args)?,
        Model::Free => allocation::free(engine, args)?,
        Model::CreateFileA | Model::CreateFileW => {
            files::create(engine, args, matches!(binding.model, Model::CreateFileW))?
        }
        Model::ReadFile | Model::WriteFile => {
            files::transfer(engine, args, matches!(binding.model, Model::WriteFile))?
        }
        Model::SeekFile => files::seek(engine, args)?,
        Model::FileSize => files::size(engine, args)?,
        Model::CloseHandle => files::close(engine, args)?,
        Model::Copy => {
            require(engine, args[0], args[2], P::WRITE)?;
            let data = read(engine, args[1], args[2])?;
            if !data.is_empty() {
                crate::cpu::write(engine, args[0], &data)?;
            }
            0
        }
        Model::Zero | Model::Fill => {
            require(engine, args[0], args[1], P::WRITE)?;
            let value = if matches!(binding.model, Model::Zero) {
                0
            } else {
                args[2] as u8
            };
            if args[1] != 0 {
                crate::cpu::write(engine, args[0], &vec![value; args[1] as usize])?;
            }
            0
        }
        Model::Compare => {
            let left = read(engine, args[0], args[2])?;
            let right = read(engine, args[1], args[2])?;
            left.iter()
                .zip(right.iter())
                .take_while(|(a, b)| a == b)
                .count() as u64
        }
        Model::Strlen => string_length(engine, args[0], 65536)?,
        Model::Strcmp => {
            let mut result = None;
            for offset in 0..65536u64 {
                let a = byte(
                    engine,
                    args[0]
                        .checked_add(offset)
                        .ok_or_else(|| anyhow::anyhow!("strcmp pointer overflow"))?,
                )?;
                let b = byte(
                    engine,
                    args[1]
                        .checked_add(offset)
                        .ok_or_else(|| anyhow::anyhow!("strcmp pointer overflow"))?,
                )?;
                if a != b {
                    result = Some((a as i32 - b as i32) as u32 as u64);
                    break;
                }
                if a == 0 {
                    result = Some(0);
                    break;
                }
            }
            result.ok_or_else(|| anyhow::anyhow!("strcmp exceeded65536 bytes"))?
        }
        Model::Prompt => kernel_prompt::invoke(engine, args)?,
    })
}
pub(super) fn dispatch(engine: &mut Unicorn<Trace>, pc: u64) -> Result<()> {
    let base = engine.get_data().apis.base;
    let binding = engine
        .get_data()
        .apis
        .bindings
        .get(if pc >= base && (pc - base) % 16 == 0 {
            ((pc - base) / 16) as usize
        } else {
            usize::MAX
        })
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("Execution entered an unmodeled API stub offset0x{pc:x}"))?;
    engine.get_data_mut().apis.calls += 1;
    let mut storage = [0u64; 32];
    let arguments = &mut storage[..binding.count];
    // __chkstk has a compiler-defined x64 ABI: RAX carries the requested
    // frame bytes and must survive the call. Keep the size in the ordinary
    // API event so a contained run records what it actually probed.
    let decoded = if matches!(binding.model, Model::StackProbe) {
        engine
            .reg_read(RegisterX86::RAX)
            .map(|value| arguments[0] = value)
            .map_err(|_| AbiError("cannot read stack-probe size register"))
    } else {
        abi::arguments_into(&Frame(engine), binding.convention, arguments)
    };
    let result = match &decoded {
        Ok(()) => call(engine, &binding, arguments),
        Err(error) => Err(anyhow::anyhow!("{} argument decode: {error}", binding.name)),
    };
    if decoded.is_ok()
        && matches!(binding.model, Model::Strcmp)
        && engine.get_data().apis.kernel_mode
        && let Some(name) = kernel_export_query(engine, arguments)
    {
        let ordinal = engine.get_data().instructions;
        let state = &mut engine.get_data_mut().apis;
        if state
            .kernel_export_queries
            .last()
            .is_none_or(|previous| previous.name != name)
        {
            // Keep the final distinct lookups: a failure can follow thousands
            // of successful export comparisons, beyond the ordinary API log.
            if state.kernel_export_queries.len() == 64 {
                state.kernel_export_queries.remove(0);
                state.kernel_export_queries_omitted += 1;
            }
            state.kernel_export_queries.push(KernelExportQuery {
                instruction_ordinal: ordinal,
                name,
            });
        }
    }
    let pending = matches!(
        engine.get_data().thread_action,
        Some(crate::threads::Action::Wait { .. })
    ) || matches!(
        engine.get_data().ipi_action,
        Some(crate::ipi::Action::Begin)
    ) || user_callbacks::queued(engine)
        || user_threads::queued(engine)
        || dynamic_loader::queued(engine)
        || crt_startup::queued(engine)
        || crate::native_exceptions::queued(engine);
    // A self-exit has no suspended API caller to resume. Its scheduling action
    // still stops the CPU, but the recorded API is terminal rather than pending.
    let terminates_user_thread = result.is_ok() && user_threads::exiting(engine);
    if engine.get_data().apis.next_event_index().is_some() {
        let event = ApiEvent {
            api: binding.name.clone(),
            api_gate_pc: pc,
            instruction_ordinal: engine.get_data().instructions,
            arguments: if decoded.is_ok() {
                arguments.to_vec()
            } else {
                vec![]
            },
            result: if pending || terminates_user_thread
                || binding.returns == T::Void
                || (matches!(binding.model, Model::TerminateSystemThread) && result.is_ok())
            {
                None
            } else {
                result.as_ref().ok().copied()
            },
            error: result.as_ref().err().map(|e| format!("{e:#}")),
            last_error: engine.get_data().apis.last_error,
            // Zero denotes no ordinary scheduler slot; current_thread and the
            // explicit domain identify a parked/source IPI environment honestly.
            thread_id: if crate::ipi::member_running(engine) {
                0
            } else {
                user_processes::tid(user_processes::pid(engine), crate::threads::current_id(engine))
            },
            process_id: engine.get_data().apis.user_bootstrap.as_ref().map(|_| user_processes::pid(engine)),
            processor: engine.get_data().cpu.processor,
            current_thread: crate::threads::thread_address(engine),
            execution_domain: if crate::ipi::member_running(engine) {
                "ipi_member"
            } else if crate::threads::dpc::active(engine) {
                "dpc"
            } else {
                "ordinary_thread"
            },
            effect: if terminates_user_thread {
                Some("terminates_current_thread")
            } else if pending {
                Some(match binding.model {
                    Model::Ipi => "ipi_broadcast_pending",
                    Model::DynamicLoader(_) => "dynamic_loader_pending",
                    Model::UserThread(_) => "user_thread_pending",
                    Model::UserSync(_) => "user_dispatcher_wait_pending",
                    Model::UserRuntime(user_runtime::Call::Exception(crate::native_exceptions::user::Call::Raise)) => "raises_user_software_exception",
                    Model::UserRuntime(user_runtime::Call::Exception(crate::native_exceptions::user::Call::Eh4)) => "eh4_scope_dispatch_pending",
                    Model::UserRuntime(_) if user_callbacks::queued(engine) => {
                        "fls_destructors_pending"
                    }
                    Model::Procedure if dynamic_loader::queued(engine) => "dynamic_loader_pending",
                    Model::NativeCSpecific => "c_language_handler_pending",
                    Model::Breakpoint => "raises_native_breakpoint",
                    Model::Prompt => "raises_debug_service_exception",
                    Model::WaitEvent if kernel_thread_objects::owns(engine, arguments[0]) => {
                        "waits_for_thread"
                    }
                    Model::WaitEvent => "waits_for_event",
                    Model::WaitMany => "waits_for_multiple_objects",
                    Model::DelayThread => "delays_current_thread",
                    Model::CrtStartup(_) => "crt_initializers_pending",
                    _ => "waits_for_mutex",
                })
            } else if matches!(binding.model, Model::ExitProcess) && result.is_ok() {
                Some("terminates_current_process")
            } else if matches!(binding.model, Model::TerminateSystemThread) && result.is_ok() {
                Some("terminates_current_thread")
            } else if matches!(binding.model, Model::UserRuntime(user_runtime::Call::Debugger))
                && result.is_ok()
            {
                Some("virtual_debugger_check")
            } else if let Model::Registry(call) = binding.model && decoded.is_ok() {
                registry::event(call)
            } else if matches!(binding.model, Model::LegacyLiteral(_) | Model::LegacyVoid) {
                Some("frozen_legacy_placeholder")
            } else if let Model::Persona(call) = binding.model && result.is_ok() {
                persona::thread_ui_effect(call, arguments)
            } else {
                None
            },
            pending: pending && !terminates_user_thread,
        };
        engine.get_data_mut().apis.events.push(event);
    }
    let value = result?;
    if pending {
        return Ok(());
    }
    for (register, value) in
        abi::return_register_values(engine.get_data().architecture, binding.returns, value)
    {
        if register == R::Xmm0 {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&value.to_le_bytes());
            uc(engine.reg_write_long(RegisterX86::XMM0, &bytes))?;
            continue;
        }
        uc(engine.reg_write(
            native_register(engine.get_data().architecture, register),
            value,
        ))?;
    }
    if matches!(binding.model, Model::Callbacks(callbacks::Call::Create)) {
        kernel_callback_continuation::arm(engine, pc, value as u32);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn timer_test_pool(
    engine: &mut Unicorn<Trace>,
    kind: Option<u64>,
    address: u64,
) -> Result<u64> {
    match kind {
        Some(kind) => pool::call(
            engine,
            Model::PoolTagged,
            &[kind, 128, u32::from_le_bytes(*b"Time").into()],
        ),
        None => pool::call(engine, Model::PoolFree, &[address]),
    }
}

#[cfg(test)]
#[test]
fn reviewed_user_void_helpers_preserve_their_abi() {
    for architecture in [Architecture::X86, Architecture::X64] {
        for module in ["kernel32", "ntdll"] {
            for (export, count) in [
                ("RtlCopyMemory", 3),
                ("RtlMoveMemory", 3),
                ("RtlZeroMemory", 2),
            ] {
                let binding = definition(architecture, module, export);
                assert_eq!(binding.count, count);
                assert!(binding.returns == T::Void);
            }
        }
        for module in ["kernel32", "kernelbase"] {
            let binding = definition(architecture, module, "SetLastError");
            assert_eq!(binding.count, 1);
            assert!(binding.returns == T::Void);
        }
    }
}
