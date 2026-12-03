//! Differential observations of trusted legacy handlers over synthetic memory.
use super::*;
use emumee_core::report_bundle::digest;
fn hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn lstrlen_matches_independent_frozen_boundaries_encoding_and_read_permissions() {
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("lstrlen_semantic_reference.json")).unwrap();
    assert_eq!(
        reference["reference_sha256"],
        digest(include_bytes!("../../../../src/emumee/winstrings.py"))
    );
    for case in reference["cases"].as_array().unwrap() {
        let arch = if case["width"] == 8 {
            Architecture::X64
        } else {
            Architecture::X86
        };
        let mut engine = crate::new_engine(arch).unwrap();
        engine
            .mem_map(0x1000, 0x10000, Prot::READ | Prot::WRITE)
            .unwrap();
        let readable = case["readable"].as_bool().unwrap_or(true);
        engine
            .get_data_mut()
            .apis
            .memory
            .map(
                0x1000,
                0x10000,
                if readable { P::RW } else { P::WRITE },
                Some(4),
                "independent lstrlen arena",
            )
            .unwrap();
        for patch in case["patches"].as_array().unwrap() {
            let bytes = hex(patch["hex"].as_str().unwrap());
            let count = patch["repeat"].as_u64().unwrap() as usize;
            assert!(bytes.len().checked_mul(count).is_some_and(|n| n <= 0x10000));
            engine
                .mem_write(patch["address"].as_u64().unwrap(), &bytes.repeat(count))
                .unwrap();
        }
        engine.get_data_mut().apis.last_error = 0x12345678;
        let (call, _, _, _) = definition("kernel32", case["export"].as_str().unwrap()).unwrap();
        let actual = invoke(&mut engine, &[case["address"].as_u64().unwrap()], call).unwrap();
        assert_eq!(actual, case["result"].as_u64().unwrap(), "{case}");
        assert_eq!(
            u64::from(engine.get_data().apis.last_error),
            case["last_error"].as_u64().unwrap(),
            "{case}"
        );
        assert_eq!(
            digest(&engine.mem_read_as_vec(0x1000, 0x10000).unwrap()),
            case["memory_sha256"],
            "{case}"
        );
        assert!(engine.get_data().apis.winstrings.is_empty(), "{case}");
    }
}
#[test]
fn winstrings_match_frozen_legacy_returns_errors_memory_and_unsupported_observations() {
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("winstrings_reference.json")).unwrap();
    assert_eq!(
        reference["reference_sha256"],
        digest(include_bytes!("../../../../src/emumee/winstrings.py")),
        "Legacy string baseline changed; inspect and regenerate the trusted observations deliberately"
    );
    for (index, case) in reference["cases"].as_array().unwrap().iter().enumerate() {
        let arch = if case["width"] == 8 {
            Architecture::X64
        } else {
            Architecture::X86
        };
        let mut engine = crate::new_engine(arch).unwrap();
        engine
            .mem_map(0x1000, 0x10000, Prot::READ | Prot::WRITE)
            .unwrap();
        engine
            .get_data_mut()
            .apis
            .memory
            .map(
                0x1000,
                0x10000,
                P::RW,
                Some(4),
                "legacy string reference synthetic bytes",
            )
            .unwrap();
        for patch in case["patches"].as_array().unwrap() {
            engine
                .mem_write(
                    patch["address"].as_u64().unwrap(),
                    &hex(patch["hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        engine.get_data_mut().apis.last_error = 0x12345678;
        let (call, argc, returns, _) = definition(
            case["module"].as_str().unwrap(),
            case["export"].as_str().unwrap(),
        )
        .unwrap();
        let args: Vec<u64> = case["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_u64().unwrap())
            .collect();
        assert_eq!(argc, args.len());
        let actual = invoke(&mut engine, &args, call);
        let last_error = engine.get_data().apis.last_error;
        let memory_digest = digest(&engine.mem_read_as_vec(0x1000, 0x10000).unwrap());
        let unmodeled = !engine.get_data().apis.winstrings.is_empty();
        drop(engine);
        let actual = actual.unwrap();
        let mask = if matches!(returns, T::U32) {
            u32::MAX as u64
        } else {
            u64::MAX
        };
        assert_eq!(
            actual & mask,
            case["result"].as_u64().unwrap() & mask,
            "case {index}: {case}"
        );
        assert_eq!(
            last_error,
            case["last_error"].as_u64().unwrap() as u32,
            "case {index}: {case}"
        );
        assert_eq!(memory_digest, case["memory_sha256"], "case {index}: {case}");
        assert_eq!(
            unmodeled,
            case["unsupported"].as_bool().unwrap(),
            "case {index}: {case}"
        );
    }
}

#[test]
fn frozen_windows_string_expanded_memory_and_null_controls_match_all_module_identities() {
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("winstrings_semantic_reference.json")).unwrap();
    assert_eq!(
        reference["source_sha256"],
        digest(include_bytes!("../../../../src/emumee/winstrings.py"))
    );
    assert_eq!(reference["contracts"].as_array().unwrap().len(), 42);
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1004);
    for (index, case) in cases.iter().enumerate() {
        let arch = if case["width"] == 8 {
            Architecture::X64
        } else {
            Architecture::X86
        };
        let mut engine = crate::new_engine(arch).unwrap();
        engine
            .mem_map(0x26000000, 0x10000, Prot::READ | Prot::WRITE)
            .unwrap();
        engine
            .get_data_mut()
            .apis
            .memory
            .map(
                0x26000000,
                0x10000,
                P(case["protection"].as_u64().unwrap() as u8),
                Some(4),
                "independent expanded Windows string arena",
            )
            .unwrap();
        for patch in case["patches"].as_array().unwrap() {
            engine
                .mem_write(
                    patch["address"].as_u64().unwrap(),
                    &hex(patch["hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        engine.get_data_mut().apis.last_error = 0x12345678;
        let (call, argc, returns, _) = definition(
            case["module"].as_str().unwrap(),
            case["export"].as_str().unwrap(),
        )
        .unwrap();
        let arguments = case["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(argc, arguments.len());
        assert!(case["error"].is_null(), "case {index}: {case}");
        let actual = invoke(&mut engine, &arguments, call).unwrap();
        let mask = if matches!(returns, T::U32) {
            u32::MAX as u64
        } else {
            u64::MAX
        };
        assert_eq!(
            actual & mask,
            case["result"].as_u64().unwrap() & mask,
            "case {index}: {case}"
        );
        assert_eq!(
            u64::from(engine.get_data().apis.last_error),
            case["last_error"].as_u64().unwrap(),
            "case {index}: {case}"
        );
        assert_eq!(
            digest(&engine.mem_read_as_vec(0x26000000, 0x10000).unwrap()),
            case["memory_sha256"],
            "case {index}: {case}"
        );
        assert_eq!(
            !engine.get_data().apis.winstrings.is_empty(),
            case["unsupported"].as_bool().unwrap(),
            "case {index}: {case}"
        );
    }
}
#[test]
fn frozen_wide_search_compare_and_lead_byte_match_every_module_identity() {
    let reference: serde_json::Value =
        serde_json::from_str(include_str!("wide_semantic_reference.json")).unwrap();
    assert_eq!(
        reference["source_sha256"],
        digest(include_bytes!("../../../../src/emumee/winstrings.py")),
        "Frozen string baseline changed; regenerate the wide observations deliberately"
    );
    assert_eq!(reference["contracts"].as_array().unwrap().len(), 16);
    let cases = reference["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 228);
    for (index, case) in cases.iter().enumerate() {
        let arch = if case["width"] == 8 {
            Architecture::X64
        } else {
            Architecture::X86
        };
        let export = case["export"].as_str().unwrap();
        let module = case["module"].as_str().unwrap();
        let mut engine = crate::new_engine(arch).unwrap();
        engine
            .mem_map(0x26000000, 0x10000, Prot::READ | Prot::WRITE)
            .unwrap();
        engine
            .get_data_mut()
            .apis
            .memory
            .map(
                0x26000000,
                0x10000,
                P(case["protection"].as_u64().unwrap() as u8),
                Some(4),
                "independent frozen wide-character arena",
            )
            .unwrap();
        let split = case["split"].as_bool().unwrap();
        if split {
            engine
                .mem_map(0x26010000, 0x1000, Prot::READ | Prot::WRITE)
                .unwrap();
            engine
                .get_data_mut()
                .apis
                .memory
                .map(
                    0x26010000,
                    0x1000,
                    P::RW,
                    Some(4),
                    "adjacent wide-character arena",
                )
                .unwrap();
        }
        if let Some(fill) = case["fill"].as_u64() {
            let pattern = (fill as u32).to_le_bytes().repeat(0x4000);
            engine.mem_write(0x26000000, &pattern).unwrap();
        }
        for patch in case["patches"].as_array().unwrap() {
            engine
                .mem_write(
                    patch["address"].as_u64().unwrap(),
                    &hex(patch["hex"].as_str().unwrap()),
                )
                .unwrap();
        }
        engine.get_data_mut().apis.last_error = 0x12345678;
        let (call, argc, returns, convention) = definition(module, export).unwrap();
        // The frozen installer registers the two CRT helpers as cdecl and the
        // lead-byte probe with the ordinary stdcall Windows convention.
        let expected_convention = if export == "IsDBCSLeadByte" {
            C::Stdcall
        } else {
            C::Cdecl
        };
        assert_eq!(convention, expected_convention, "case {index}: {case}");
        let arguments = case["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(argc, arguments.len());
        let pointer = case["pointer_result"].as_bool().unwrap();
        assert_eq!(
            pointer,
            matches!(returns, T::Pointer),
            "case {index}: {case}"
        );
        let actual = invoke(&mut engine, &arguments, call).unwrap();
        let mask = if pointer { u64::MAX } else { u32::MAX as u64 };
        assert_eq!(
            actual & mask,
            case["result"].as_u64().unwrap(),
            "case {index}: {case}"
        );
        assert_eq!(
            u64::from(engine.get_data().apis.last_error),
            case["last_error"].as_u64().unwrap(),
            "case {index}: {case}"
        );
        assert_eq!(
            digest(
                &engine
                    .mem_read_as_vec(0x26000000, if split { 0x11000 } else { 0x10000 })
                    .unwrap()
            ),
            case["memory_sha256"],
            "the frozen handlers never write guest memory: case {index}: {case}"
        );
        // The frozen report names the import; this model names the operation.
        // Nothing else about the diagnostic may differ.
        let expected = case["legacy_diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|message| {
                let text = message.as_str().unwrap();
                let prefix = format!("{module}.{export}: ");
                format!("{export}: {}", text.strip_prefix(&prefix).unwrap())
            })
            .collect::<Vec<_>>();
        assert_eq!(
            engine.get_data().apis.winstrings,
            expected,
            "case {index}: {case}"
        );
        assert_eq!(
            !expected.is_empty(),
            case["unsupported"].as_bool().unwrap(),
            "case {index}: {case}"
        );
    }
}

/// The probe arena: page 0 RW, page 1 no access, page 2 read-only and page 3
/// RW, every byte 'X' unless a case writes text.
const ARENA: u64 = 0x10000;
const PAGE: u64 = 0x1000;
fn guarded_arena(architecture: Architecture) -> crate::NativeEngine {
    let mut engine = crate::new_engine(architecture).unwrap();
    engine.mem_map(ARENA, 4 * PAGE, Prot::READ | Prot::WRITE).unwrap();
    engine.mem_write(ARENA, &vec![b'X'; 4 * PAGE as usize]).unwrap();
    for (page, permission) in [(0, P::RW), (1, P::NONE), (2, P::READ), (3, P::RW)] {
        engine
            .get_data_mut()
            .apis
            .memory
            .map(ARENA + page * PAGE, PAGE, permission, Some(4), "guarded copy arena")
            .unwrap();
    }
    engine
}
fn put_text(engine: &mut Unicorn<Trace>, at: u64, step: u64, text: &str, terminate: bool) {
    let mut bytes = vec![];
    for unit in text.bytes().chain(terminate.then_some(0)) {
        bytes.extend(&u64::from(unit).to_le_bytes()[..step as usize]);
    }
    engine.mem_write(at, &bytes).unwrap();
}

/// Results and destination windows measured from the installed kernel32
/// through the probe in output/rust-pe-lstr-copy-20261203.
#[test]
fn guarded_string_copies_match_the_installed_library() {
    let cases = [
        ("lstrcpyA", Architecture::X86, "rw", "short", 0, Some(0), "616263005858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyA", Architecture::X64, "rw", "short", 0, Some(0), "616263005858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyW", Architecture::X86, "rw", "edge", 0, None, "750076007700780079007a00585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyW", Architecture::X64, "rw", "edge", 0, None, "750076007700780079007a00585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyA", Architecture::X86, "edge", "long", 0, None, "585858583031323358585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyA", Architecture::X64, "edge", "long", 0, None, "585858583031323358585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyW", Architecture::X86, "ro", "short", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyW", Architecture::X64, "ro", "short", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyA", Architecture::X86, "null", "short", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyA", Architecture::X64, "null", "short", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyA", Architecture::X86, "rw", "null", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpyA", Architecture::X64, "rw", "null", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X86, "rw", "short", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X64, "rw", "short", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X86, "rw", "null", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X64, "rw", "null", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X86, "rw", "null", 1, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X64, "rw", "null", 1, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X86, "rw", "long", 5, Some(0), "303132330058585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X64, "rw", "long", 5, Some(0), "303132330058585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynW", Architecture::X86, "rw", "long", -1, Some(0), "30003100320033003400350036003700380039006100620063006400650066006700680069006a006b006c006d006e00"),
        ("lstrcpynW", Architecture::X64, "rw", "long", -1, Some(0), "30003100320033003400350036003700380039006100620063006400650066006700680069006a006b006c006d006e00"),
        ("lstrcpynA", Architecture::X86, "rw", "edge", 5, Some(0), "757677780058585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X64, "rw", "edge", 5, Some(0), "757677780058585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X86, "edge", "long", 5, None, "585858583031323358585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynA", Architecture::X64, "edge", "long", 5, None, "585858583031323358585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynW", Architecture::X86, "edge", "long", 4, Some(0), "585858585858585830003100320000005858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcpynW", Architecture::X64, "edge", "long", 4, Some(0), "585858585858585830003100320000005858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X86, "prefix", "short", 0, Some(0), "707161626300585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X64, "prefix", "short", 0, Some(0), "707161626300585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatW", Architecture::X86, "prefix", "long", 0, Some(0), "7000710030003100320033003400350036003700380039006100620063006400650066006700680069006a006b006c00"),
        ("lstrcatW", Architecture::X64, "prefix", "long", 0, Some(0), "7000710030003100320033003400350036003700380039006100620063006400650066006700680069006a006b006c00"),
        ("lstrcatA", Architecture::X86, "rw", "short", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X64, "rw", "short", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X86, "prefix", "null", 0, None, "707100585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X64, "prefix", "null", 0, None, "707100585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X86, "prefix", "edge", 0, None, "707100585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X64, "prefix", "edge", 0, None, "707175767778797a58585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X86, "prefix", "self", 0, Some(0), "707170717058585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X64, "prefix", "self", 0, None, "707170717071707170717071707170717071707170717071707170717071707170717071707170717071707170717071"),
        ("lstrcatW", Architecture::X86, "ro", "short", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatW", Architecture::X64, "ro", "short", 0, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X86, "edgeprefix", "short", 0, None, "585858587071005858585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X64, "edgeprefix", "short", 0, None, "585858587071616258585858585858585858585858585858585858585858585858585858585858585858585858585858"),
        ("lstrcatA", Architecture::X86, "at7", "long", 100, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585870713031323358"),
        ("lstrcatA", Architecture::X64, "at7", "long", 100, None, "585858585858585858585858585858585858585858585858585858585858585858585858585858585870713031323334"),
        ("lstrcatW", Architecture::X86, "at5", "long", 100, None, "585858585858585858585858585858585858585858585858585858585858585858585858585870007100300031005858"),
        ("lstrcatW", Architecture::X64, "at5", "long", 100, None, "585858585858585858585858585858585858585858585858585858585858585858585858585870007100300031003200"),
        ("lstrcatA", Architecture::X86, "at10", "len5", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858585858585858585870714142434445005858"),
        ("lstrcatA", Architecture::X64, "at10", "len5", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858585858585858585870714142434445005858"),
        ("lstrcatW", Architecture::X86, "at9", "len6", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858700071004100420043004400450046000000"),
        ("lstrcatW", Architecture::X64, "at9", "len6", 0, Some(0), "585858585858585858585858585858585858585858585858585858585858700071004100420043004400450046000000"),
    ];
    for (export, architecture, dst_kind, src_kind, count, result, window) in cases {
        let mut engine = guarded_arena(architecture);
        let step = if export.ends_with('W') { 2 } else { 1 };
        let destination = match dst_kind {
            "null" => 0,
            "rw" | "prefix" => ARENA + 0x100,
            "ro" => ARENA + 2 * PAGE,
            "edge" | "edgeprefix" => ARENA + PAGE - 4 * step,
            at => ARENA + PAGE - at[2..].parse::<u64>().unwrap() * step,
        };
        if dst_kind.contains("prefix") || dst_kind.starts_with("at") {
            put_text(&mut engine, destination, step, "pq", true);
        }
        let source = match src_kind {
            "null" => 0,
            "short" => {
                put_text(&mut engine, ARENA + 3 * PAGE, step, "abc", true);
                ARENA + 3 * PAGE
            }
            "long" => {
                let text = "0123456789abcdefghijklmnopqrstuvwxyzABCD";
                put_text(&mut engine, ARENA + 3 * PAGE, step, text, true);
                ARENA + 3 * PAGE
            }
            "edge" => {
                put_text(&mut engine, ARENA + PAGE - 6 * step, step, "uvwxyz", false);
                ARENA + PAGE - 6 * step
            }
            "self" => destination,
            length => {
                let letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
                let length = length[3..].parse::<usize>().unwrap();
                put_text(&mut engine, ARENA + 3 * PAGE, step, &letters[..length], true);
                ARENA + 3 * PAGE
            }
        };
        engine.get_data_mut().apis.last_error = 0x0BAD_F00D;
        let (call, _, _, _) = definition("kernel32", export).unwrap();
        let actual = invoke(&mut engine, &[destination, source, count as u32 as u64], call).unwrap();
        let label = format!("{export} {architecture:?} {dst_kind} {src_kind} {count}");
        assert_eq!(actual, result.map_or(0, |offset| destination + offset), "{label}");
        assert_eq!(engine.get_data().apis.last_error, 0x0BAD_F00D, "{label}");
        let start = if dst_kind.starts_with("edge") {
            ARENA + PAGE - 8 * step
        } else if dst_kind.starts_with("at") {
            ARENA + PAGE - 48
        } else if destination == 0 {
            ARENA + 0x100
        } else {
            destination
        };
        assert_eq!(engine.mem_read_as_vec(start, 48).unwrap(), hex(window), "{label}");
        assert!(engine.get_data().apis.winstrings.is_empty(), "{label}");
    }
}
