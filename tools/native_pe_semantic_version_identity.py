"""Qualify the Win32 compatibility view and native persona version APIs."""

import argparse
import hashlib
from pathlib import Path
import json
import subprocess

from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_staging_seal import binding
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence
from native_pe_version_controls import CPU, MANIFEST, ROOT, VERIFY, cases, program, version
from native_pe_version_child import CHILD_PATH, fixtures
from native_pe_version_reference import check_frozen

PROFILE = "emumee.native-semantic.version-identity.v1"
OUTPUT = "semantic-version-identity"
REVIEW = ROOT / "docs/native-pe/version-identity-contracts.md"
INVENTORY = ROOT / "rust/api-parity/legacy-inventory.json"
CHILD_CASES = (("win81", "win10"), ("win10", "win81"))


def arch(width):
    return "x64" if width == 8 else "x86"


def identity(case):
    return case["module"], case["export"], "function", arch(case["width"])


def controls():
    return {"-".join((arch(c["width"]), c["export"], c["profile"])): c for c in cases()}


def child_controls():
    return {f"{arch(width)}-child-{parent}-{child}": (width, parent, child)
            for width in (4, 8) for parent, child in CHILD_CASES}


def validate_persona(directory, manifest, build):
    raw = (directory / "input-persona.json").read_bytes()
    assert json.loads(raw) == {"windows_build": build}
    assert raw == (directory / "run/persona.json").read_bytes()
    assert manifest["result"]["input_receipt"]["persona_sha256"] == hashlib.sha256(raw).hexdigest()


def observe(root, directory, case, header):
    assert load(directory / "specification.json") == case
    sample = directory / "sample.exe"
    image, expected = program(case, header)
    assert sample.read_bytes() == image
    manifest = load(directory / "run/manifest.json")
    validate_persona(directory, manifest, case["build"])
    execution = check_submitted(directory, sample, arch(case["width"]),
                                load(root / "bundle/rust-worker-build.json"), None)
    assert execution["error"] is None and execution["completion_reason"] == "entry_return"
    assert execution["guest_entry_return"] == 1 and not execution["artifacts"]
    calls = [event for event in execution["api_events"] if event["api"] == f'{case["module"]}.{case["export"]}']
    for event, (arguments, result, error) in zip(calls, expected, strict=True):
        assert event["arguments"] == arguments and event["result"] == result and event["last_error"] == error
        assert not event["pending"] and event["error"] is None
    return dict(case=directory.name, identity=list(identity(case)), expected=list(version(case)),
                results=[event["result"] for event in calls])


def child_observation(root, directory, case, header):
    width, parent_profile, child_profile = case
    parent, child = fixtures(width, header, parent_profile, child_profile)
    sample = directory / "sample.exe"
    assert sample.read_bytes() == parent
    assert (directory / "child.bin").read_bytes() == child
    run = directory / "run"
    manifest = binding(run, sample)
    validate_persona(directory, manifest, 26100)
    assert manifest["bundle_receipt"] == load(root / "bundle/rust-worker-build.json")
    request = manifest["result"]["input_receipt"]
    assert request["staged"] == [dict(guest_path=CHILD_PATH, kind="file", size=len(child),
                                       sha256=hashlib.sha256(child).hexdigest())]
    assert (run / "inputs/0000.bin").read_bytes() == child and not request["arguments"]
    assert request["max_instructions"] == BUDGET and request["timeout_us"] == TIMEOUT_US
    job = load(run / "general-job-profile.json")
    assert job["profile"] == "submitted_user_1024_v1" and job["cleanup"] == "restored"
    assert job["active_process_limit"] == 1 and job["network_capabilities"] == 0
    assert 0 < job["peak_process_memory_bytes"] <= job["process_memory_bytes"] == 1024**3
    stop = load(run / "worker-stop.json")
    assert stop["cleanup"] == "restored" and stop["worker"]["reason"] == "exited"
    assert stop["worker"]["exit_code"] == 0
    execution = manifest["result"]["execution"]
    assert execution["architecture"] == arch(width) and execution["api_events_omitted"] == 0
    assert execution["configuration"]["initialized"] and not execution["configuration"]["generated_only"]
    assert execution["error"] is None and execution["completion_reason"] == "entry_return"
    assert execution["guest_entry_return"] == 1 and not execution["artifacts"]
    _, child_report = execution["user_processes"]
    assert child_report["id"] == 1025 and child_report["parent"] == 1024
    assert child_report["exit_code"] == 1 and child_report["backing_released"]
    assert child_report["failure"] is None
    calls = [[event["process_id"], event["result"]] for event in execution["api_events"]
             if event["api"] == "kernel32.GetVersion"]
    observed_version = {"win10": (26100 << 16) | 10, "win81": (9600 << 16) | (3 << 8) | 6}
    assert calls == [[1024, observed_version[parent_profile]], [1025, observed_version[child_profile]],
                     [1024, observed_version[parent_profile]]]
    return dict(case=directory.name, architecture=arch(width), calls=calls)


def execute(root, directory, sample, build, inputs=None):
    persona = directory / "input-persona.json"
    atomic_write(persona, json.dumps(dict(windows_build=build)) + "\n")
    command = [str(root / "bundle/emumee-rs.exe"), "run", str(sample),
               "--output", str(directory / "run"), "--persona", str(persona),
               "--max-instructions", str(BUDGET), "--timeout-us", str(TIMEOUT_US)]
    if inputs is not None:
        command.extend(["--inputs", str(inputs)])
    completed = subprocess.run(command, capture_output=True, timeout=120)
    (directory / "stdout").write_bytes(completed.stdout)
    (directory / "stderr").write_bytes(completed.stderr)
    assert completed.returncode == 0, (directory.name, completed.stderr)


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
        execute(root, directory, sample, case["build"])
        observe(root, directory, case, header)
        print(f"{name} verified", flush=True)
    for name, case in child_controls().items():
        directory = output / name
        directory.mkdir()
        header = headers[case[0]]
        parent, child = fixtures(case[0], header, case[1], case[2])
        sample = directory / "sample.exe"
        sample.write_bytes(parent)
        (directory / "child.bin").write_bytes(child)
        inputs = directory / "inputs.json"
        atomic_write(inputs, json.dumps(dict(schema=1,
            files=[dict(guest_path=CHILD_PATH, kind="file", source="child.bin")],
            invocation=dict(all_exports=False, environment=[], force_quotes=[]),
        )) + "\n")
        execute(root, directory, sample, 26100, inputs)
        child_observation(root, directory, case, header)
        print(f"{name} verified", flush=True)


def proof_path(root):
    return root / f"qualified-semantic-version-identity-{fingerprint(runtime_snapshot(ROOT))}.json"


def seal(root, index, *, check=False):
    build_gate(root, index)
    output = root / OUTPUT
    selected = controls()
    children = child_controls()
    assert {path.name for path in output.iterdir()} == set(selected) | set(children)
    headers = templates(root)
    observed = [observe(root, output/name, case, headers[case["width"]])
                for name, case in selected.items()]
    child_runs = [child_observation(root, output/name, case, headers[case[0]]) for name, case in children.items()]
    source = [CPU, MANIFEST, VERIFY, INVENTORY, REVIEW, DECISION, *template_paths(root).values()]
    source.extend(ROOT / "tools" / name for name in ("native_pe_version_controls.py",
                  "native_pe_version_child.py", "native_pe_version_reference.py"))
    paths = set(source)
    for directory in (root / "bundle", output):
        paths.update(path for path in directory.rglob("*") if path.is_file())
    identities = sorted(set(map(identity, selected.values())))
    document = dict(schema=1, profile=PROFILE, runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                    source_tree_sha256=load(root / "bundle/rust-worker-build.json")["source_tree_sha256"],
                    contract_identities=[list(item) for item in identities], frozen=check_frozen(root),
                    controls=observed, cross_process=child_runs, artifacts=[record(path) for path in sorted(paths)])
    document["fingerprint"] = fingerprint(document)
    destination = proof_path(root)
    if check:
        assert document == load(destination), "Version compatibility semantic proof differs"
    else:
        assert not destination.exists(), "Preserve sealed evidence"
        atomic_write(destination, json.dumps(document, indent=2) + "\n")
    print(json.dumps(dict(contracts=len(identities), controls=len(observed), cross_process=len(child_runs),
                          fingerprint=document["fingerprint"])))


def publish_evidence(root, index, ledger_path, *, collect_only=False):
    assert collect_only, "Publish through the atomic family publisher"
    seal(root, index, check=True)
    ledger = load(ledger_path)
    assert ledger["runtime_source_hashes"] == runtime_snapshot(ROOT)
    selected = {}
    for name, case in controls().items():
        selected.setdefault(identity(case), {})[name] = case
    claims = []
    decision = load(DECISION)
    for row in ledger["entries"]:
        key = contract_key(row)
        if key not in selected:
            continue
        cases = selected[key]
        case = next(iter(cases.values()))
        export = case["export"]
        dispatch = row["rust_dispatch"]
        assert dispatch["dispatch"] == "model" and dispatch["callable"] is True
        void = export == "RtlGetNtVersionNumbers"
        count = len(program(case, templates(root)[case["width"]])[1][0][0])
        assert dispatch["argc"] == count and dispatch["convention"] == "stdcall"
        assert dispatch["return_type"] == ("void" if void else "u32")
        sources = {ROOT / ref["source"] for ref in row["reference_sources"]}
        assert CPU in sources
        claim = {field: row[field] for field in ("module", "export", "kind", "architecture", "source_fingerprint")}
        negative = [name for name, item in cases.items() if item["profile"] in ("unmanifested", "doctype")]
        if export != "GetVersion" and not void:
            negative.append("Wrong-sized structure, null or unreadable pointer, and comparison errors")
        if void:
            negative.append("Null output slots, adjacent canary and accumulator preservation")
        tests = list(cases)
        if export == "GetVersion":
            tests += [name for name in child_controls() if name.startswith(row["architecture"] + "-")]
        claim.update(semantic_status="verified_intentional_change" if void else "verified_model",
                     submitted_route="verified",
                     behavioral_evidence=[dict(
                         id=f'frozen-version-identity-{export}-{row["architecture"]}-v1',
                         architecture=row["architecture"], source_fingerprint=row["source_fingerprint"],
                         oracle="Pinned effective version callbacks, PE resource parser and contained register checks",
                         baseline=record(CPU), limits=dict(pointer_bytes=case["width"], max_instructions=BUDGET),
                         tests=tests, negative_controls=negative,
                         artifacts=[record(path) for path in (proof_path(root), REVIEW, DECISION, MANIFEST, VERIFY,
                                                               *sorted(sources))],
                     )])
        if void:
            claim["accepted_deviation"] = dict(decision=decision["decision"], date=decision["date"],
                                               policy=record(DECISION),
                                               change="Honor the declared void ABI and preserve the caller accumulator.")
        validate_evidence(claim)
        claims.append(claim)
    assert len(claims) == len(selected) == 16
    return claims


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--source-index", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    for mode in ("run", "seal", "check"):
        modes.add_argument(f"--{mode}", action="store_true")
    args = parser.parse_args()
    root, index = args.root.resolve(), args.source_index.resolve()
    if args.run:
        build_gate(root, index)
        run(root)
    else:
        seal(root, index, check=args.check)
