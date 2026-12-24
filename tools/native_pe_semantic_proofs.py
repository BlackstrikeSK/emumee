"""Check semantic proof identity, exact release bytes and transitive artifacts."""
from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path, PurePosixPath

from native_pe_parallel import ordered_map
from native_pe_worklist import CLOSED_STATES, contract_key, fingerprint, validate_evidence

CHECKERS = {
    'emumee.native-semantic.legacy-literals.v1': 'native_pe_semantic_literals',
    'emumee.native-semantic.lstrlen.v1': 'native_pe_semantic_strlen',
    'emumee.native-semantic.legacy-voids.v1': 'native_pe_semantic_voids',
    'emumee.native-semantic.legacy-local-constants.v1': 'native_pe_semantic_locals',
    'emumee.native-semantic.interlocked.v1': 'native_pe_semantic_interlocked',
    'emumee.native-semantic.crt-data.v1': 'native_pe_semantic_crt_data',
    'emumee.native-semantic.winstrings.v1': 'native_pe_semantic_winstrings',
    'emumee.native-semantic.heap-checks.v1': 'native_pe_semantic_heap_checks',
    'emumee.native-semantic.wide-chars.v1': 'native_pe_semantic_wide',
    'emumee.native-semantic.literal-ordinals.v1': 'native_pe_semantic_ordinals',
    'emumee.native-semantic.allocation-queries.v1': 'native_pe_semantic_allocation_queries',
    'emumee.native-semantic.crt-float.v1': 'native_pe_semantic_crt_float',
    'emumee.native-semantic.psapi-misses.v1': 'native_pe_semantic_psapi_misses',
    'emumee.native-semantic.oleaut32.v1': 'native_pe_semantic_oleaut32',
    'emumee.native-semantic.crt-memory.v1': 'native_pe_semantic_crt_memory',
    'emumee.native-semantic.user-identity.v1': 'native_pe_semantic_user_identity',
    'emumee.native-semantic.shlwapi-queries.v1': 'native_pe_semantic_shlwapi_queries',
    'emumee.native-semantic.user-memory-voids.v1': 'native_pe_semantic_user_memory_voids',
    'emumee.native-semantic.locale-codepages.v1': 'native_pe_semantic_locale_codepages',
    'emumee.native-semantic.persona-administrator.v1': 'native_pe_semantic_persona_administrator',
    'emumee.native-semantic.thread-ui-language.v1': 'native_pe_semantic_thread_ui_language',
    'emumee.native-semantic.version-condition.v1': 'native_pe_semantic_version_condition',
    'emumee.native-semantic.registry-keys.v1': 'native_pe_semantic_registry_keys',
    'emumee.native-semantic.version-identity.v1': 'native_pe_semantic_version_identity',
    'emumee.native-semantic.registry-values.v1': 'native_pe_semantic_registry_values',
    'emumee.native-semantic.registry-metadata.v1': 'native_pe_semantic_registry_metadata',
    'emumee.native-semantic.crt-string-units.v1': 'native_pe_semantic_crt_string_units',
    'emumee.native-semantic.crt-scalar-strings.v1': 'native_pe_semantic_crt_scalar_strings',
    'emumee.native-semantic.vfs-paths.v1': 'native_pe_semantic_vfs_paths',
    'emumee.native-semantic.vfs-metadata.v1': 'native_pe_semantic_vfs_metadata',
    'emumee.native-semantic.vfs-search.v1': 'native_pe_semantic_vfs_search',
    'emumee.native-semantic.crt-conversion.v1': 'native_pe_semantic_crt_conversion',
    'emumee.native-semantic.vfs-cursor.v1': 'native_pe_semantic_vfs_cursor',
    'emumee.native-semantic.volume.v1': 'native_pe_semantic_volume',
    'emumee.native-semantic.clock-services.v1': 'native_pe_semantic_clock_services',
    'emumee.native-semantic.environment.v1': 'native_pe_semantic_environment',
    'emumee.native-semantic.temp-paths.v1': 'native_pe_semantic_temp_paths',
    'emumee.native-semantic.identity-names.v1': 'native_pe_semantic_identity_names',
    'emumee.native-semantic.clock-conversions.v1': 'native_pe_semantic_clock_conversions',
    'emumee.native-semantic.user32-text.v1': 'native_pe_semantic_user32_text',
    'emumee.native-semantic.shlwapi-path-voids.v1': 'native_pe_semantic_shlwapi_path_voids',
    'emumee.native-semantic.shlwapi-path-edits.v1': 'native_pe_semantic_shlwapi_path_edits',
    'emumee.native-semantic.shlwapi-canonical-spelling.v1': 'native_pe_semantic_shlwapi_canonical_spelling',
    'emumee.native-semantic.registry-delete-value.v1': 'native_pe_semantic_registry_delete_value',
    'emumee.native-semantic.registry-legacy-metadata.v1': 'native_pe_semantic_registry_legacy_metadata',
    'emumee.native-semantic.shlwapi-strstri.v1': 'native_pe_semantic_shlwapi_strstri',
    'emumee.native-semantic.shlwapi-path-append.v1': 'native_pe_semantic_shlwapi_path_append',
    'emumee.native-semantic.muldiv.v1': 'native_pe_semantic_muldiv',
    'emumee.native-semantic.guid-strings.v1': 'native_pe_semantic_guid_strings',
    'emumee.native-semantic.com-apartments.v1': 'native_pe_semantic_com_apartments',
    'emumee.native-semantic.system-info.v1': 'native_pe_semantic_system_info',
    'emumee.native-semantic.windows-directories.v1': 'native_pe_semantic_windows_directories',
    'emumee.native-semantic.affinity-query.v1': 'native_pe_semantic_affinity_query',
    'emumee.native-semantic.console-output.v1': 'native_pe_semantic_console_output',
    'emumee.native-semantic.memory-status.v1': 'native_pe_semantic_memory_status',
    'emumee.native-semantic.byte-order.v1': 'native_pe_semantic_byte_order',
    'emumee.native-semantic.sid-helpers.v1': 'native_pe_semantic_sid_helpers',
    'emumee.native-semantic.inet-addresses.v1': 'native_pe_semantic_inet_addresses',
    'emumee.native-semantic.net-helpers.v1': 'native_pe_semantic_net_helpers',
    'emumee.native-semantic.local-atoms.v1': 'native_pe_semantic_local_atoms',
    'emumee.native-semantic.command-line.v1': 'native_pe_semantic_command_line',
    'emumee.native-semantic.privilege-lookups.v1': 'native_pe_semantic_privilege_lookups',
    'emumee.native-semantic.crt-random.v1': 'native_pe_semantic_crt_random',
    'emumee.native-semantic.lstr-copy.v1': 'native_pe_semantic_lstr_copy',
    'emumee.native-semantic.slots.v1': 'native_pe_semantic_slots',
    'emumee.native-semantic.export-misses.v1': 'native_pe_semantic_export_misses',
    'emumee.native-semantic.critical-sections.v1': 'native_pe_semantic_critical_sections',
    'emumee.native-semantic.sync-objects.v1': 'native_pe_semantic_sync_objects',
    'emumee.native-semantic.heap-lifecycle.v1': 'native_pe_semantic_heap_lifecycle',
    'emumee.native-semantic.virtual-memory.v1': 'native_pe_semantic_virtual_memory',
    'emumee.native-semantic.handles.v1': 'native_pe_semantic_handles',
    'emumee.native-semantic.process-queries.v1': 'native_pe_semantic_process_queries',
    'emumee.native-semantic.lstrcmp.v1': 'native_pe_semantic_lstrcmp',
    'emumee.native-semantic.global-local.v1': 'native_pe_semantic_global_local',
    'emumee.native-semantic.module-loader.v1': 'native_pe_semantic_module_loader',
    'emumee.native-semantic.buffer-printf.v1': 'native_pe_semantic_buffer_printf',
    'emumee.native-semantic.nls.v1': 'native_pe_semantic_nls',
    'emumee.native-semantic.waitable-timers.v1': 'native_pe_semantic_waitable_timers',
    'emumee.native-semantic.resources.v1': 'native_pe_semantic_resources',
    'emumee.native-semantic.version-info.v1': 'native_pe_semantic_version_info',
    'emumee.native-semantic.crypto-providers.v1': 'native_pe_semantic_crypto_providers',
    'emumee.native-semantic.crt-allocators.v1': 'native_pe_semantic_crt_allocators',
}


def contract_identities(rows):
    """Use JSON arrays, so sealed documents compare identically after loading."""
    keys = [contract_key({**row, 'kind': row.get('kind', 'function')}) for row in rows]
    assert len(keys) == len(set(keys)), 'Duplicate semantic proof contract'
    return [list(key) for key in sorted(keys)]


def verify_artifacts(entries, root, *, bundle=None, runtime_fingerprint=None, source_index=None):
    root = Path(root).resolve()
    strict = bundle is not None
    receipt = json.loads((Path(bundle) / 'rust-worker-build.json').read_bytes()) if strict else None
    expected_files = {name: hashlib.sha256((Path(bundle) / name).read_bytes()).hexdigest()
                      for name in ('emumee-rs.exe', 'emumee-worker.exe', 'unicorn.dll')} if strict else {}
    checked = {}
    active = set()
    verified = set()
    rechecks = []

    def walk(record, depth=0):
        assert depth <= 16, 'Semantic proof nesting exceeds bound'
        relative = record['path']
        assert isinstance(relative, str) and relative and '\\' not in relative and ':' not in relative
        assert not PurePosixPath(relative).is_absolute() and '..' not in PurePosixPath(relative).parts
        path = root / relative
        assert path.resolve().is_relative_to(root), 'Evidence artifact escapes repository'
        identity = relative, record['size'], record['sha256']
        assert identity not in active, 'Cyclic semantic proof'
        if identity in checked:
            return checked[identity]
        assert path.is_file() and path.stat().st_size == record['size'], 'Missing/resized semantic artifact'
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == record['sha256'], 'Semantic artifact hash mismatch'
        active.add(identity)
        payload = None
        if path.suffix == '.json':
            try:
                payload = json.loads(raw)
            except (ValueError, UnicodeError):
                pass
        proofs = []
        if isinstance(payload, dict) and str(payload.get('profile', '')).startswith('emumee.native-semantic.'):
            assert payload['profile'] in CHECKERS, 'Unknown semantic proof profile'
            assert payload.get('fingerprint') == fingerprint({k:v for k,v in payload.items() if k != 'fingerprint'}), 'Semantic proof fingerprint mismatch'
            artifacts = payload.get('artifacts')
            assert isinstance(artifacts, list) and artifacts, 'Semantic proof lacks raw artifacts'
            for child in artifacts:
                proofs.extend(walk(child, depth + 1))
            if strict:
                assert payload.get('runtime_fingerprint') == runtime_fingerprint, 'Semantic proof runtime is stale'
                assert payload.get('source_tree_sha256') == receipt['source_tree_sha256'], 'Semantic proof source build differs'
                identities = payload.get('contract_identities')
                assert isinstance(identities, list) and identities, 'Semantic proof lacks contract identities'
                keys = [tuple(key) for key in identities]
                assert len(keys) == len(set(keys)), 'Duplicate semantic proof contract'
                for key in keys:
                    assert len(key) == 4
                    contract_key(dict(zip(('module','export','kind','architecture'), key)))
                binaries = [r for r in artifacts if PurePosixPath(r['path']).parent.name == 'bundle'
                            and PurePosixPath(r['path']).name in expected_files]
                assert len(binaries) == 3 and {PurePosixPath(r['path']).name for r in binaries} == set(expected_files), 'Semantic proof lacks exact bundle bytes'
                for binary in binaries:
                    assert binary['sha256'] == expected_files[PurePosixPath(binary['path']).name], 'Semantic proof uses another release binary'
                if source_index is not None and identity not in verified:
                    checker = importlib.import_module(CHECKERS[payload['profile']])
                    assert checker.proof_path(path.parent).resolve() == path.resolve(), 'Semantic proof filename differs from its checker'
                    rechecks.append((checker, path.parent))
                    verified.add(identity)
            proofs.append(payload)
        active.remove(identity)
        checked[identity] = proofs
        return proofs

    for row in entries:
        if row['semantic_status'] not in CLOSED_STATES:
            continue
        validate_evidence(row)
        supported = False
        for evidence in row['behavioral_evidence']:
            artifacts = evidence.get('artifacts')
            assert isinstance(artifacts, list) and artifacts, 'Closed evidence needs bound artifacts'
            for record in artifacts:
                for proof in walk(record):
                    if list(contract_key(row)) in proof.get('contract_identities', []):
                        supported = True
        if strict:
            assert supported, 'Closed contract is absent from its semantic proof'
    # Every referenced proof is re-sealed from its raw artifacts; the families are independent.
    ordered_map(lambda item: item[0].seal(item[1], Path(source_index).resolve(), check=True), rechecks)
    return len(checked)
