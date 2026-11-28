"""Build submitted PE controls for core registry key lifetimes."""

import argparse
import json
from pathlib import Path
import subprocess

from native_pe_registry_key_reference import (
    ADVAPI, BRIDGE_METHODS, CHILD, HKCU, INVENTORY, KEY, MANAGER, MISSING, MODULES, ORPHAN,
    ROOT, SOURCE, observations,
)
from native_pe_m4 import verify as verify_process
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_strlen import load, record
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_persona_administrator import dynamic_call, read_dword
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_winstrings_guest import Probe, packed
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

HELPERS = ("SetLastError", "GetLastError", "LoadLibraryA", "GetProcAddress")
TARGET = len(HELPERS)
ACCESS = 0x20019
ARG_COUNTS = {"RegCreateKey": 3, "RegCreateKeyEx": 9, "RegOpenKey": 3,
               "RegOpenKeyEx": 5, "RegDeleteKey": 2, "RegCloseKey": 1}


def profiles():
    for width in (4, 8):
        for module in MODULES:
            for stem in BRIDGE_METHODS:
                for suffix in (("",) if stem == "RegCloseKey" else ("A", "W")):
                    yield dict(width=width, module=module, export=stem + suffix,
                               stem=stem, suffix=suffix, variant="lifecycle")
                    if stem in ("RegCreateKeyEx", "RegOpenKeyEx"):
                        yield dict(width=width, module=module, export=stem + suffix,
                                   stem=stem, suffix=suffix, variant="unsupported")


def program(case, header):
    probe = Probe(case, header, helpers=HELPERS)
    base = probe.base
    stem = case["stem"]
    suffix = case["suffix"]
    target = case["export"]
    width = case["width"]
    wide = suffix == "W"
    arch_root = 0xffffffff80000001 if width == 8 else HKCU
    dll = base + 0x3400
    output = base + 0x3500
    first = base + 0x3510
    second = base + 0x3520
    disposition = base + 0x3530
    datum = base + 0x3540
    probe.write(0x3540, packed(0xc0decafe, 4))

    expected = []

    def text(value, convert=False):
        return probe.blob((value + "\0").encode("utf-16le" if convert else "cp1252"))

    def target_call(args, result, *, stopped=False):
        probe.call(0, [POISON])
        probe.call(TARGET, args)
        expected.append((None if stopped else result, len(args)))
        if not stopped:
            probe.expect(result)
            probe.call(1, [])
            probe.expect(POISON)

    if case["variant"] == "unsupported":
        path = text(KEY, wide)
        if stem == "RegOpenKeyEx":
            target_call([arch_root, path, 1, ACCESS, output], 50, stopped=True)
        else:
            target_call([arch_root, path, 1, 0, 0, ACCESS, 0, output, disposition],
                        50, stopped=True)
        return probe.finish(), expected

    probe.call(2, [text("advapi32.dll")])
    probe.save(dll)
    slots = {}

    def support(export, args, result):
        if export not in slots:
            assert export != target or case["module"] != "advapi32"
            slot = base + 0x3410 + len(slots) * 16
            slots[export] = slot
            probe.call(3, [(dll,), text(export)])
            probe.save(slot)
        dynamic_call(probe, slots[export], args)
        probe.expect(result)

    create_helper = "RegCreateKeyW" if target == "RegCreateKeyA" else "RegCreateKeyA"

    def setup(path, handle):
        support(create_helper, [arch_root, text(path, create_helper.endswith("W")), handle], 0)

    def read_pointer(address, value):
        probe.code += (b"\x48" if probe.wide else b"") + b"\xa1" + packed(address, width)
        probe.expect(value, pointer=True)

    def check_handle(address):
        # A successful open must set the whole HKEY cell and issue a handle.
        probe.code += (b"\x48" if probe.wide else b"") + b"\xa1" + packed(address, width)
        probe.code += (b"\x48" if probe.wide else b"") + bytes.fromhex("85c07501cc")

    def check_distinct(left, right):
        probe.code += (b"\x48" if probe.wide else b"") + b"\xa1" + packed(left, width)
        if probe.wide:
            probe.code += bytes.fromhex("48ba") + packed(right, width) + bytes.fromhex("483b02")
        else:
            probe.code += bytes.fromhex("3b05") + packed(right, width)
        probe.code += bytes.fromhex("7501cc")

    if stem in ("RegCreateKey", "RegCreateKeyEx"):
        def create(parent, name, out, result, disp=disposition):
            args = [parent, name, out] if stem == "RegCreateKey" else [
                parent, name, 0, 0, 0, ACCESS, 0, out, disp]
            target_call(args, result)

        create(arch_root, 0, output, 0, 0)
        read_pointer(output, HKCU)
        create(1, text(KEY, wide), output, 6)
        create(arch_root, text(KEY, wide), 0, 87)
        create(arch_root, text(KEY, wide), first, 0)
        check_handle(first)
        if stem == "RegCreateKeyEx":
            read_dword(probe, disposition, 1)
        create(arch_root, text(KEY.lower(), wide), second, 0)
        check_handle(second)
        check_distinct(first, second)
        if stem == "RegCreateKeyEx":
            read_dword(probe, disposition, 2)
            create(arch_root, text(ORPHAN, wide), output, 998, 1)
            read_pointer(output, HKCU)
        else:
            create(arch_root, text(ORPHAN, wide), 1, 998)
        support("RegOpenKeyA", [arch_root, text(KEY), base + 0x3550], 0)
        support("RegCloseKey", [(base + 0x3550,)], 0)
        support("RegOpenKeyA", [arch_root, text(ORPHAN), output], 2)
        support("RegCloseKey", [(first,)], 0)
        support("RegCloseKey", [(second,)], 0)
    elif stem in ("RegOpenKey", "RegOpenKeyEx"):
        def open_key(parent, name, out, result):
            args = [parent, name, out] if stem == "RegOpenKey" else [parent, name, 0, ACCESS, out]
            target_call(args, result)

        setup(CHILD, first)
        open_key(arch_root, 0, output, 0)
        read_pointer(output, HKCU)
        open_key(arch_root, text(MISSING, wide), output, 2)
        read_pointer(output, HKCU)
        open_key(1, text(KEY, wide), output, 6)
        open_key(arch_root, text(KEY, wide), 0, 87)
        open_key(arch_root, text(KEY, wide), 1, 998)
        open_key(arch_root, text(CHILD.lower(), wide), second, 0)
        check_handle(second)
        check_distinct(first, second)
        if stem == "RegOpenKeyEx":
            support("RegSetValueExA", [(second,), 0, 0, 4, datum, 4], 5)
        support("RegCloseKey", [(first,)], 0)
        support("RegCloseKey", [(second,)], 0)
    elif stem == "RegDeleteKey":
        setup(KEY, first)
        setup(CHILD, second)
        target_call([1, text(CHILD, wide)], 6)
        target_call([arch_root, 0], 87)
        target_call([arch_root, text(MISSING, wide)], 2)
        target_call([arch_root, text(KEY, wide)], 5)
        target_call([(first,), text("cHiLd", wide)], 0)
        support("RegOpenKeyA", [arch_root, text(CHILD), output], 2)
        support("RegSetValueExA", [(second,), 0, 0, 4, datum, 4], 1018)
        support("RegCloseKey", [(second,)], 0)
        target_call([arch_root, text(KEY, wide)], 0)
        support("RegCloseKey", [(first,)], 0)
    else:
        assert stem == "RegCloseKey"
        setup(KEY, first)
        support("RegOpenKeyA", [arch_root, text(KEY.lower()), second], 0)
        check_distinct(first, second)
        target_call([arch_root], 0)
        target_call([1], 6)
        target_call([(first,)], 0)
        target_call([(first,)], 6)
        target_call([(second,)], 0)
        target_call([(second,)], 6)
        support("RegOpenKeyA", [arch_root, text(KEY), output], 0)
        check_handle(output)

    return probe.finish(), expected


PROFILE = "emumee.native-semantic.registry-keys.v1"
OUTPUT = "semantic-registry-keys"
REVIEW = ROOT / "docs/native-pe/registry-key-contracts.md"
EFFECT = {
    "RegCreateKey": "virtual_registry_key_create",
    "RegCreateKeyEx": "virtual_registry_key_create",
    "RegOpenKey": "virtual_registry_key_open",
    "RegOpenKeyEx": "virtual_registry_key_open",
    "RegDeleteKey": "virtual_registry_key_delete",
    "RegCloseKey": "virtual_registry_key_close",
}
DEVIATIONS = {
    "RegCreateKey": "Roll back the key creation and handle issuance when the guest output is unwritable.",
    "RegCreateKeyEx": "Roll back denied guest outputs, enforce requested access and stop on unsupported options.",
    "RegOpenKeyEx": "Enforce requested access and stop on unsupported options.",
    "RegDeleteKey": "Reject stale key access after deletion while permitting closure of the outstanding handle.",
}


def identity(case):
    return case["module"], case["export"], "function", "x64" if case["width"] == 8 else "x86"


def controls():
    return {"-".join((identity(case)[3], case["module"], case["export"], case["variant"])): case
            for case in profiles()}


def observe(root, directory, case, header):
    assert load(directory / "specification.json") == case
    sample = directory / "sample.exe"
    data, expected = program(case, header)
    assert sample.read_bytes() == data
    receipt = load(root / "bundle/rust-worker-build.json")
    facts = check_submitted(directory, sample, identity(case)[3], receipt, None)
    stopped = case["variant"] == "unsupported"
    assert facts["completion_reason"] == ("error" if stopped else "entry_return")
    selected = [item for item in facts["api_events"]
                if item["api"] == f'{case["module"]}.{case["export"]}']
    assert [(item["result"], len(item["arguments"])) for item in selected] == expected
    assert all(not item["pending"] and item["last_error"] == POISON
               and item["effect"] == EFFECT[case["stem"]]
               and len(item["arguments"]) == ARG_COUNTS[case["stem"]] for item in selected)
    if stopped:
        assert facts["guest_entry_return"] is None
        assert selected[-1]["error"] == facts["error"] and "options" in facts["error"]
    else:
        assert facts["guest_entry_return"] == 1 and all(item["error"] is None for item in selected)
    return dict(case=directory.name, identity=list(identity(case)), calls=[
        {key: event[key] for key in ("arguments", "result", "last_error", "effect", "error")}
        for event in selected
    ])


def run(root):
    headers = templates(root)
    output = root / OUTPUT
    output.mkdir()
    for name, case in controls().items():
        directory = output / name
        directory.mkdir()
        sample = directory / "sample.exe"
        header = headers[case["width"]]
        sample.write_bytes(program(case, header)[0])
        atomic_write(directory / "specification.json", json.dumps(case, indent=2) + "\n")
        result = subprocess.run(
            [str(root / "bundle/emumee-rs.exe"), "run", str(sample),
             "--output", str(directory / "run"), "--max-instructions", str(BUDGET),
             "--timeout-us", str(TIMEOUT_US)], capture_output=True, timeout=120,
        )
        (directory / "stdout").write_bytes(result.stdout)
        (directory / "stderr").write_bytes(result.stderr)
        assert result.returncode == int(case["variant"] == "unsupported"), (name, result.stderr)
        observe(root, directory, case, header)
        print(f"{name} verified", flush=True)


def process_observation(root, arch):
    name = f"{arch.upper()}-m4-process-shared-registry"
    fixture = root / "fixtures-final" / name
    run_directory = root / "m4" / name
    record = verify_process(root, fixture)
    facts = load(run_directory / "manifest.json")["result"]["execution"]
    parent, child = facts["user_processes"]
    assert (parent["id"], child["id"], child["parent"], child["exit_code"]) == (1024, 1025, 1024, 73)
    assert child["backing_released"] and child["failure"] is None
    calls = [(event["api"], event["process_id"], event["result"]) for event in facts["api_events"]
             if event["api"].startswith("advapi32.")]
    assert calls == [
        ("advapi32.RegCreateKeyA", 1024, 0),
        ("advapi32.RegSetValueExA", 1024, 0),
        ("advapi32.RegCloseKey", 1025, 6),
        ("advapi32.RegOpenKeyA", 1025, 0),
        ("advapi32.RegQueryValueExA", 1025, 0),
        ("advapi32.RegSetValueExA", 1025, 0),
        ("advapi32.RegQueryValueExA", 1024, 0),
        ("advapi32.RegCloseKey", 1024, 0),
    ]
    files = {path for directory in (fixture, run_directory)
             for path in directory.rglob("*") if path.is_file()}
    return dict(record, calls=[list(call) for call in calls]), files


def proof_path(root):
    return root / f"qualified-semantic-registry-keys-{fingerprint(runtime_snapshot(ROOT))}.json"


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    headers = templates(root)
    findings = [observe(root, output / name, case, headers[case["width"]])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / ADVAPI, ROOT / MANAGER, INVENTORY, REVIEW, DECISION,
             ROOT / "tools/native_pe_registry_key_reference.py", *template_paths(root).values()}
    shared = []
    for arch in ("x86", "x64"):
        observation, files = process_observation(root, arch)
        shared.append(observation)
        paths.update(files)
    for directory in (root / "bundle", output):
        paths.update(path for path in directory.rglob("*") if path.is_file())
    identities = sorted(set(map(identity, cases.values())))
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / "bundle/rust-worker-build.json")["source_tree_sha256"],
                    contract_identities=[list(item) for item in identities],
                    frozen=[row for width in (4, 8) for row in observations(width)],
                    controls=findings, process_observations=shared,
                    artifacts=[record(path) for path in sorted(paths)])
    document["fingerprint"] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert document == load(destination), "Registry key semantic proof differs"
    else:
        assert not destination.exists(), "Preserve sealed evidence"
        atomic_write(destination, json.dumps(document, indent=2) + "\n")
    print(json.dumps(dict(contracts=len(identities), controls=len(findings),
                          shared_process_controls=len(shared), fingerprint=document["fingerprint"])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, "Publish through the atomic family publisher"
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger["runtime_source_hashes"] == runtime_snapshot(ROOT)
    policy = load(DECISION)
    targets = {}
    for name, case in controls().items():
        targets.setdefault(identity(case), {})[name] = case
    claims = []
    for row in ledger["entries"]:
        key = contract_key(row)
        if key not in targets:
            continue
        cases = targets[key]
        case = next(iter(cases.values()))
        sources = {SOURCE}
        if row["module"] == "advapi32" and case["stem"] != "RegDeleteKey":
            sources.add(ADVAPI)
        assert {ref["source"] for ref in row["reference_sources"]} == sources
        dispatch = row["rust_dispatch"]
        assert dispatch["dispatch"] == "model" and dispatch["callable"] is True
        assert dispatch["argc"] == ARG_COUNTS[case["stem"]]
        assert dispatch["convention"] == "stdcall" and dispatch["return_type"] == "u32"
        deviation = DEVIATIONS.get(case["stem"])
        evidence = dict(
            id=f'frozen-registry-key-{row["export"]}-{row["architecture"]}-v1',
            architecture=row["architecture"], source_fingerprint=row["source_fingerprint"],
            oracle="Frozen effective registry callbacks and same-build contained guests",
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, pointer_bytes=case["width"]),
            tests=[*cases, f'{row["architecture"].upper()}-m4-process-shared-registry'],
            negative_controls=["Invalid handle, denied output, absent key, or nonempty/deleted key",
                               *[name for name, item in cases.items() if item["variant"] == "unsupported"]],
            artifacts=[record(path) for path in (proof_path(root), REVIEW, DECISION, ROOT / MANAGER,
                                                  *(ROOT / source for source in sorted(sources)))],
        )
        claim = {field: row[field] for field in ("module", "export", "kind", "architecture", "source_fingerprint")}
        claim.update(semantic_status="verified_intentional_change" if deviation else "verified_model",
                     submitted_route="verified", behavioral_evidence=[evidence])
        if deviation:
            claim["accepted_deviation"] = dict(decision=policy["decision"], date=policy["date"],
                                               policy=record(DECISION), change=deviation)
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(targets) == 44
    return claims


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--source-index", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ("run", "seal", "check"):
        action.add_argument(f"--{name}", action="store_true")
    args = parser.parse_args()
    root, index = args.root.resolve(), args.source_index.resolve()
    if args.run:
        build_gate(root, index)
        run(root)
    else:
        seal(root, index, check=args.check)
