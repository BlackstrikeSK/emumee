"""Qualify bounded subkey enumeration and registry metadata in the submitted PE worker."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from native_pe_m6 import build_gate
from native_pe_registry_key_reference import ADVAPI, INVENTORY, MANAGER, ROOT, SOURCE
from native_pe_registry_metadata_controls import EFFECTS, OUT, controls, program
from native_pe_registry_metadata_reference import observations
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

PROFILE = "emumee.native-semantic.registry-metadata.v1"
OUTPUT = "semantic-registry-metadata"
REVIEW = ROOT / "docs/native-pe/registry-metadata-contracts.md"
ARG_COUNTS = dict(RegEnumKeyEx=8, RegQueryInfoKey=12)
DEVIATIONS = {
    "RegEnumKeyEx": "Validate all guest outputs before publishing name, class or timestamp, and require enumeration access for the timestamp.",
    "RegQueryInfoKey": "Validate the whole output set before publishing any field and report the modeled security descriptor size.",
}


def identity(case):
    return case["module"], case["export"], "function", "x64" if case["width"] == 8 else "x86"


def observe(root, directory, case, header):
    assert load(directory / "specification.json") == case
    sample = directory / "sample.exe"
    data, expected = program(case, header)
    assert sample.read_bytes() == data
    receipt = load(root / "bundle/rust-worker-build.json")
    facts = check_submitted(directory, sample, identity(case)[3], receipt, None)
    assert facts["completion_reason"] == "entry_return" and facts["error"] is None
    assert facts["guest_entry_return"] == 1
    selected = [item for item in facts["api_events"]
                if item["api"] == f'{case["module"]}.{case["export"]}']
    assert [item["result"] for item in selected] == expected
    assert all(not item["pending"] and item["last_error"] == POISON
               and item["effect"] == EFFECTS[case["stem"]]
               and len(item["arguments"]) == ARG_COUNTS[case["stem"]] for item in selected)
    assert all(item["error"] is None for item in selected)
    manifest = load(directory / "run/manifest.json")
    value = manifest["result"]["input_receipt"]["clock_utc_filetime"].to_bytes(8, "little")
    artifact, = facts["artifacts"]
    assert artifact["sha256"] == hashlib.sha256(value).hexdigest() and artifact["size"] == 8
    origin, = artifact["observations"]
    assert origin["kind"] == "guest_file" and origin["guest_path"].casefold() == OUT.casefold()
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
        assert result.returncode == 0, (name, result.stderr)
        observe(root, directory, case, header)
        print(f"{name} verified", flush=True)


def proof_path(root):
    return root / f"qualified-semantic-registry-metadata-{fingerprint(runtime_snapshot(ROOT))}.json"


def seal(root, index, *, check=False):
    build_gate(root, index)
    cases = controls()
    output = root / OUTPUT
    assert {path.name for path in output.iterdir()} == set(cases)
    headers = templates(root)
    findings = [observe(root, output / name, case, headers[case["width"]])
                for name, case in cases.items()]
    paths = {ROOT / SOURCE, ROOT / ADVAPI, ROOT / MANAGER, INVENTORY, REVIEW, DECISION,
             ROOT / "tools/native_pe_registry_key_reference.py",
             ROOT / "tools/native_pe_registry_value_controls.py",
             ROOT / "tools/native_pe_registry_value_reference.py",
             ROOT / "tools/native_pe_registry_metadata_controls.py",
             ROOT / "tools/native_pe_registry_metadata_reference.py",
             *template_paths(root).values()}
    for directory in (root / "bundle", output):
        paths.update(path for path in directory.rglob("*") if path.is_file())
    identities = sorted(set(map(identity, cases.values())))
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / "bundle/rust-worker-build.json")["source_tree_sha256"],
                    contract_identities=[list(item) for item in identities], frozen=observations(),
                    controls=findings, artifacts=[record(path) for path in sorted(paths)])
    document["fingerprint"] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert document == load(destination), "Registry value semantic proof differs"
    else:
        assert not destination.exists(), "Preserve sealed evidence"
        atomic_write(destination, json.dumps(document, indent=2) + "\n")
    print(json.dumps(dict(contracts=len(identities), controls=len(findings), fingerprint=document["fingerprint"])))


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
        if row["module"] == "advapi32" and case["stem"] == "RegEnumKeyEx":
            sources.add(ADVAPI)
        assert {ref["source"] for ref in row["reference_sources"]} == sources
        dispatch = row["rust_dispatch"]
        assert dispatch["dispatch"] == "model" and dispatch["callable"] is True
        assert dispatch["argc"] == ARG_COUNTS[case["stem"]]
        assert dispatch["convention"] == "stdcall" and dispatch["return_type"] == "u32"
        evidence = dict(
            id=f'frozen-registry-metadata-{row["export"]}-{row["architecture"]}-v1',
            architecture=row["architecture"], source_fingerprint=row["source_fingerprint"],
            oracle="Pinned registry metadata callbacks and same-build guest outcomes",
            baseline=record(ROOT / SOURCE),
            limits=dict(max_instructions=BUDGET, pointer_bytes=case["width"]),
            tests=list(cases),
            negative_controls=["Unknown key, short buffer, missing output and denied destination"],
            artifacts=[record(path) for path in (proof_path(root), REVIEW, DECISION, ROOT / MANAGER,
                                                  *(ROOT / source for source in sorted(sources)))],
        )
        claim = {field: row[field] for field in ("module", "export", "kind", "architecture", "source_fingerprint")}
        claim.update(semantic_status="verified_intentional_change", submitted_route="verified",
                     behavioral_evidence=[evidence])
        claim["accepted_deviation"] = dict(decision=policy["decision"], date=policy["date"],
                                           policy=record(DECISION), change=DEVIATIONS[case["stem"]])
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(targets) == 16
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
