//! Finite modeled user DLL namespaces, shared by IAT binding and guest PE walks.
//! These generated images are model declarations, not Windows binary catalogs.
use super::*;
use anyhow::Context;
use emumee_core::modules::ModuleOrigin;
use std::collections::BTreeSet;
use std::sync::OnceLock;

#[derive(serde::Deserialize)]
struct Inventory {
    entries: Vec<ExportDeclaration>,
}

#[derive(serde::Deserialize)]
struct ExportDeclaration {
    module: String,
    export: String,
    ordinal: Option<u16>,
}

fn inventory() -> &'static [ExportDeclaration] {
    static INVENTORY: OnceLock<Inventory> = OnceLock::new();
    &INVENTORY.get_or_init(|| {
        serde_json::from_str(include_str!("../../../api-parity/legacy-inventory.json"))
            .expect("compiled frozen native API inventory")
    }).entries
}

pub(super) fn ordinal_name(module: &str, name: &str) -> Option<&'static str> {
    let ordinal: u16 = name.strip_prefix('#')?.parse().ok()?;
    inventory().iter().find(|entry| entry.module == module && entry.ordinal == Some(ordinal))
        .map(|entry| entry.export.as_str())
}

pub(crate) fn initialize(engine: &mut Unicorn<Trace>) -> Result<()> {
    ensure!(
        !engine.get_data().apis.kernel_mode,
        "User providers require a user process"
    );
    let architecture = engine.get_data().architecture;
    let system_directory = engine
        .get_data()
        .apis
        .persona
        .model
        .config()
        .system_directory
        .clone();
    let mut modules: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut known = BTreeSet::new();
    // Preserve conventional core identities even when the input has no imports.
    for module in ["kernel32", "kernelbase", "ntdll", "msvcrt"] {
        modules.entry(format!("{module}.dll")).or_default();
    }
    for entry in inventory() {
        let module = entry.module.as_str();
        let name = entry.export.as_str();
        if matches!(module, "ntoskrnl" | "hal" | "wdfldr" | "wdf01000") {
            continue;
        }
        known.insert(format!("{module}.dll"));
        let binding = definition(architecture, module, name);
        if !matches!(
            binding.model,
            Model::Unsupported | Model::CrtStdio(crt_stdio::Call::Unsupported(_))
        ) {
            modules
                .entry(format!("{module}.dll"))
                .or_default()
                .insert(name.into());
            if legacy_literals::has_width_aliases(architecture, module, name)
                || legacy_voids::exact(architecture, module, name).is_some()
                || user_interlocked::definition(module, name).is_some()
            {
                for suffix in ["A", "W"] {
                    let alias = format!("{name}{suffix}");
                    if !matches!(definition(architecture, module, &alias).model, Model::Unsupported) {
                        modules.entry(format!("{module}.dll")).or_default().insert(alias);
                    }
                }
            }
        }
        // Kernelbase shares the modeled Win32 ABI, including APIs that only
        // appear under kernel32 in the frozen registration inventory.
        if module == "kernel32"
            && !matches!(
                definition(architecture, "kernelbase", name).model,
                Model::Unsupported
            )
        {
            modules
                .get_mut("kernelbase.dll")
                .unwrap()
                .insert(name.into());
        }
    }
    for (module, names) in [
        ("kernel32.dll", &["ExitProcess"][..]),
        ("kernelbase.dll", &["ExitProcess"][..]),
        ("ole32.dll", &["OleUninitialize"][..]),
        (
            "ntdll.dll",
            &["RtlExitUserProcess", "LdrLoadDll", "LdrUnloadDll"][..],
        ),
    ] {
        modules
            .get_mut(module)
            .unwrap()
            .extend(names.iter().map(|name| (*name).into()));
    }
    // Imported unsupported routines in known modeled namespaces retain stop
    // gates. An unknown DLL must remain unresolved, not become a provider merely
    // because an input import table declares its name.
    for binding in &engine.get_data().apis.bindings {
        let (module, name) = binding
            .name
            .split_once('.')
            .context("Invalid API binding name")?;
        let module = format!("{module}.dll");
        if known.contains(&module) || !matches!(binding.model, Model::Unsupported) {
            modules.entry(module).or_default().insert(name.into());
        }
    }
    ensure!(modules.len() <= 128, "User provider module quota exceeded");
    for (index, (module, names)) in modules.into_iter().enumerate() {
        // Supplied guest modules retain authority over their own names/exports.
        if engine.get_data().apis.modules.module(&module)?.is_some() {
            continue;
        }
        // The provider image holds 512 export stubs across two pages; typed
        // data namespaces keep the single-page geometry and are checked there.
        ensure!(
            !names.is_empty() && names.len() <= 512,
            "User provider export quota exceeded: {module}"
        );
        let mut exports = Vec::with_capacity(names.len());
        for name in &names {
            let binding = definition(architecture, &module, name);
            if matches!(binding.model, Model::CrtStartup(crt_startup::Call::CommandLineData)) {
                continue;
            }
            exports.push((name.as_str(), install_binding(engine, binding)?));
        }
        let data = crt_startup::command_line::data_exports(engine, &module)?;
        let data_capacity = data.iter().fold(0usize, |cursor, item| cursor.next_multiple_of(item.alignment) + item.bytes.len());
        // Reserve what the image will actually declare: one or two stub pages,
        // the export directory, and any typed data pages.
        let stubs = if exports.len() + data.len() > 256 { 0x2000u64 } else { 0x1000 };
        let image_size =
            0x1000 + stubs + 0x4000 + data_capacity.div_ceil(4096) as u64 * 4096;
        let base =
            dynamic_loader::place_image(engine, 0x74000000 + index as u64 * 0x100000, image_size)?;
        let bare_module = module.strip_suffix(".dll").unwrap_or(&module);
        let ordinals: Vec<_> = inventory().iter()
            .filter(|entry| entry.module == bare_module)
            .filter_map(|entry| Some((entry.export.as_str(), entry.ordinal?)))
            .collect();
        let bytes = if ordinals.is_empty() {
            emumee_core::provider::image_with_mutable_data(architecture, base, &module, &exports, &data)?
        } else {
            ensure!(data.is_empty(), "Reviewed ordinal and typed data provider layouts cannot be combined");
            emumee_core::provider::image_with_ordinals(architecture, base, &module, &exports, &ordinals)?
        };
        let pe = PeImage::parse(&bytes, &module)?;
        crate::map_image(engine, &pe, &bytes, base)?;
        crate::protect_image(engine, &pe)?;
        engine.get_data_mut().apis.modules.add_with_path(
            &module,
            base,
            &pe,
            &format!(r"{}\{module}", system_directory.trim_end_matches('\\')),
            ModuleOrigin::SyntheticProvider,
        )?;
        crt_startup::command_line::publish(engine, &module, &data)?;
        engine.get_data_mut().apis.providers.push(ProviderEvidence {
            module, base, exports: pe.exports.len(), image_size: pe.image_size,
            reference_catalog: None, metadata_only: None,
            scope: "Finite generated user DLL export namespace from the modeled dispatcher and input bindings. Routine exports and IATs share call gates; typed CRT data exports use owned mutable RW/NX storage. Unsupported imported routines stop explicitly. Synthetic ordinals do not establish Windows ordinal compatibility or semantic parity.",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use emumee_core::modules::Resolution;

    #[test]
    fn frozen_ordinals_match_named_provider_addresses_and_dispatch_metadata() -> Result<()> {
        for arch in [Architecture::X86, Architecture::X64] {
            let mut engine = crate::new_engine(arch)?;
            engine.get_data_mut().apis.target(arch, false)?;
            crt_startup::initialize(&mut engine)?;
            initialize(&mut engine)?;
            let catalog = &engine.get_data().apis.modules;
            let mut reviewed = BTreeSet::new();
            for entry in inventory() {
                let Some(ordinal) = entry.ordinal else { continue };
                ensure!(reviewed.insert((&entry.module, ordinal)), "Duplicate declared ordinal");
                let Some(module) = catalog.module(&entry.module)? else {
                    ensure!(matches!(
                        definition(arch, &entry.module, &entry.export).model,
                        Model::Unsupported | Model::ExplicitUnsupported(_)
                    ), "Missing catalog module: {}", entry.module);
                    continue;
                };
                let number = catalog.resolve(&module.name, &ImportName::Ordinal { ordinal })?;
                let named = catalog.resolve(&module.name, &ImportName::Name(entry.export.clone()))?;
                match (number, named) {
                    (Resolution::Found { address: actual, .. }, Resolution::Found { address: expected, .. }) => {
                        ensure!(actual == expected, "Different addresses for {} #{}", module.name, ordinal);
                    }
                    (Resolution::MissingExport { .. }, Resolution::MissingExport { .. }) => {}
                    result => bail!("Different ordinal and named routes for {} #{}: {result:?}", module.name, ordinal),
                }
                let by_number = definition(arch, &entry.module, &format!("#{ordinal}"));
                let by_name = definition(arch, &entry.module, &entry.export);
                ensure!(
                    by_number.name == by_name.name && by_number.count == by_name.count
                        && by_number.convention == by_name.convention,
                    "Different dispatcher ABI for {} #{}", module.name, ordinal
                );
            }
            for (module, ordinal) in [("msi32", 28), ("msi32", 30), ("sfc", 1), ("sfc", 3)] {
                ensure!(matches!(
                    catalog.resolve(module, &ImportName::Ordinal { ordinal })?,
                    Resolution::MissingExport { .. }
                ), "Unexpected catalog export {module} #{ordinal}");
            }
        }
        Ok(())
    }
}
