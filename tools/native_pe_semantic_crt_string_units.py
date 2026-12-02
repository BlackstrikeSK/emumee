"""Qualify the byte and UTF-16 semantics of the frozen CRT string spellings."""
import argparse
import json
from pathlib import Path
import subprocess

from native_pe_crt_string_controls import ROOT, controls, program
from native_pe_crt_string_reference import CRT, EXTENSION, HOOKS, INVENTORY, READER, observations
from native_pe_m6 import build_gate
from native_pe_semantic_heap_checks import DECISION
from native_pe_semantic_ordinals import BUDGET, POISON, TIMEOUT_US, check_submitted
from native_pe_semantic_strlen import load, record
from native_pe_semantic_winstrings import template_paths, templates
from native_pe_worklist import atomic_write, contract_key, fingerprint, runtime_snapshot, validate_evidence

PROFILE="emumee.native-semantic.crt-string-units.v1"
OUTPUT="semantic-crt-string-units"
REVIEW=ROOT/"docs/native-pe/crt-string-unit-contracts.md"
CHANGES={
    "length": "Count guest bytes or UTF-16 code units through the first terminator.",
    "compare": "Return the signed first differing byte or code-unit difference, honoring the counted prefix.",
    "find_unit": "Use a bounded guest scan and stop on an inaccessible string without a successful return.",
    "copy": "Preserve raw byte and UTF-16 units and honor the counted destination extent and padding.",
    "concat": "Append raw guest units without decoding, rewriting or losing the existing byte prefix.",
    "span": "Scan bounded raw units and stop on an inaccessible string without a successful return.",
    "find_string": "Return the guest byte address of the matching position without decoding the input.",
}


def identity(case):
    return "msvcrt",case["export"],"function",case["architecture"]


def observe(root,directory,case,header):
    assert load(directory/"specification.json")==case
    sample=directory/"sample.exe"
    image,expected=program(case,header)
    assert sample.read_bytes()==image
    receipt=load(root/"bundle/rust-worker-build.json")
    execution=check_submitted(directory,sample,case["architecture"],receipt,None)
    error=case["profile"]!="values"
    assert execution["completion_reason"]==("error" if error else "entry_return")
    assert execution["guest_entry_return"]==(None if error else 1) and not execution["artifacts"]
    events=[event for event in execution["api_events"] if event["api"]=="msvcrt."+case["export"]]
    for event,(arguments,result) in zip(events,expected,strict=True):
        assert event["arguments"]==arguments and event["result"]==result
        assert event["last_error"]==POISON and not event["pending"]
        assert event["error"]==execution["error"]
    if error:
        message="invalid-parameter" if case["profile"]=="zero_count" else "permission"
        assert message in execution["error"]
    else:
        assert execution["error"] is None
    return dict(case=directory.name,identity=list(identity(case)),calls=[
        {k:event[k] for k in ("arguments","result","last_error","error")} for event in events
    ])


def run(root):
    headers=templates(root)
    output=root/OUTPUT
    output.mkdir()
    for name,case in controls().items():
        directory=output/name
        directory.mkdir()
        sample=directory/"sample.exe"
        header=headers[case["width"]]
        sample.write_bytes(program(case,header)[0])
        atomic_write(directory/"specification.json",json.dumps(case,indent=2)+"\n")
        completed=subprocess.run(
            [str(root/"bundle/emumee-rs.exe"),"run",str(sample),"--output",str(directory/"run"),
             "--max-instructions",str(BUDGET),"--timeout-us",str(TIMEOUT_US)],
            capture_output=True,timeout=120)
        (directory/"stdout").write_bytes(completed.stdout)
        (directory/"stderr").write_bytes(completed.stderr)
        assert completed.returncode==int(case["profile"]!="values"), (name,completed.stderr)
        observe(root,directory,case,header)
        print(f"{name} verified",flush=True)


def proof_path(root):
    return root/f"qualified-semantic-crt-string-units-{fingerprint(runtime_snapshot(ROOT))}.json"


def seal(root,index,*,check=False):
    build_gate(root,index)
    cases=controls()
    output=root/OUTPUT
    assert {p.name for p in output.iterdir()}==set(cases)
    headers=templates(root)
    reports=[observe(root,output/name,case,headers[case["width"]]) for name,case in cases.items()]
    frozen=observations(root)
    observed_differences={(entry["export"],entry["architecture"]) for entry in frozen
                          if any(vector["result"]!=vector["rust_expected"]
                                 or vector.get("memory")!=vector.get("rust_expected_memory")
                                 for vector in entry["vectors"])}
    assert observed_differences=={(c["export"],c["architecture"]) for c in cases.values()}
    paths={ROOT/CRT,ROOT/EXTENSION,ROOT/READER,INVENTORY,REVIEW,DECISION,*template_paths(root).values(),
           ROOT/"tools/native_pe_crt_string_controls.py",ROOT/"tools/native_pe_crt_string_reference.py"}
    for directory in (root/"bundle",output):
        paths.update(path for path in directory.rglob("*") if path.is_file())
    identities=sorted(set(map(identity,cases.values())))
    document=dict(schema=1,profile=PROFILE,runtime_fingerprint=fingerprint(runtime_snapshot(ROOT)),
                  source_tree_sha256=load(root/"bundle/rust-worker-build.json")["source_tree_sha256"],
                  contract_identities=[list(item) for item in identities],frozen=frozen,
                  controls=reports,artifacts=[record(path) for path in sorted(paths)])
    document["fingerprint"]=fingerprint(document)
    destination=proof_path(root)
    if check:
        assert document==load(destination),"CRT string units semantic proof differs"
    else:
        assert not destination.exists(),"Preserve sealed evidence"
        atomic_write(destination,json.dumps(document,indent=2)+"\n")
    print(json.dumps(dict(contracts=len(identities),controls=len(reports),fingerprint=document["fingerprint"])))


def publish_evidence(root,index,ledger_path,*,collect_only=False):
    assert collect_only,"Publish through the atomic family publisher"
    seal(root,index,check=True)
    ledger=load(ledger_path)
    assert ledger["runtime_source_hashes"]==runtime_snapshot(ROOT)
    policy=load(DECISION)
    targets={}
    for name,case in controls().items():
        targets.setdefault(identity(case),{})[name]=case
    claims=[]
    for row in ledger["entries"]:
        key=contract_key(row)
        if key not in targets:
            continue
        group=targets[key]
        case=next(iter(group.values()))
        source=EXTENSION if case["export"] in HOOKS else CRT
        assert source in {ref["source"] for ref in row["reference_sources"]}
        dispatch=row["rust_dispatch"]
        assert dispatch["dispatch"]=="model" and dispatch["callable"] is True
        assert dispatch["argc"]==case["argc"] and dispatch["convention"]=="cdecl"
        assert dispatch["return_type"]==("u32" if case["group"]=="compare" else "pointer")
        entry={field:row[field] for field in ("module","export","kind","architecture","source_fingerprint")}
        entry.update(semantic_status="verified_intentional_change",submitted_route="verified",
                     behavioral_evidence=[dict(
                         id=f'frozen-crt-string-unit-{row["export"]}-{row["architecture"]}-v1',
                         architecture=row["architecture"],source_fingerprint=row["source_fingerprint"],
                         oracle="Pinned effective callbacks, raw guest bytes and cdecl register observations",
                         baseline=record(ROOT/source),
                         limits=dict(max_instructions=BUDGET,pointer_bytes=case["width"]),
                         tests=list(group),negative_controls=[name for name,c in group.items()
                                                             if c["profile"]!="values"],
                         artifacts=[record(path) for path in (proof_path(root),ROOT/CRT,ROOT/EXTENSION,
                                                              ROOT/READER,REVIEW,DECISION)],
                     )])
        entry["accepted_deviation"]=dict(decision=policy["decision"],date=policy["date"],
                                         policy=record(DECISION),change=CHANGES[case["group"]])
        validate_evidence(entry)
        claims.append(entry)
    assert len(claims)==len(targets)==42
    return claims


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--source-index",type=Path,required=True)
    modes=parser.add_mutually_exclusive_group(required=True)
    for mode in ("run","seal","check"):
        modes.add_argument(f"--{mode}",action="store_true")
    args=parser.parse_args()
    root,index=args.root.resolve(),args.source_index.resolve()
    if args.run:
        build_gate(root,index)
        run(root)
    else:
        seal(root,index,check=args.check)
