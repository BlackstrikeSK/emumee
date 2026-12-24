# Native PE session checkpoint

## File versions, CryptoAPI providers and msvcrt allocators

The rebuilt release at `output/rust-pe-batch5-20261224/` closes 1636 contracts and leaves 954 open.
The new rows are the ten version.dll exports, the advapi32 CryptoAPI contexts, hashes, derived keys,
decryption and random exports, ProcessPrng and the msvcrt allocators with operator new and delete.
Every expected value comes from the installed Windows: each guest has a native twin that exits 1
on the installed x86 and x64 libraries. The RSA and the DSS provider libraries check their arguments
in different orders and report different errors, so the model keeps them apart.

## Waitable timers, extended mutexes, resources and LoadString

The rebuilt release at `output/rust-pe-batch4-20261222/` closes 1583 contracts and leaves 1007 open.
The new rows are the kernel32 waitable timers with their APC routines, CreateMutexExA/W, the
FindResource family, LoadResource, LockResource, SizeofResource, FreeResource and LoadStringA/W.
Every expected value comes from the installed Windows: each guest has a native twin that exits 1
on the installed x86 and x64 libraries. `tools/qualify_native_batch.py` now drives a whole
qualification from one batch description. Frozen legacy results are recorded by guest and
frozen-runtime hash, so the later passes of one qualification reuse the first pass's result.

## Parallel qualification

The release at `output/rust-pe-speed-20261212/` requalifies the same 1541 closed and 1049 open
contracts with the qualification tools running independent controls concurrently.
Families capture and seal in parallel and each script family runs its cases on a bounded
thread pool. Every control still runs. Frozen legacy runs stay serial behind a session-wide
mutex, since a single run can touch about 8 GB. That also leaves too little commit for
concurrent in-process checks, so this release ran the publisher and closure audit with
`EMUMEE_QUALIFY_WORKERS=1`. `EMUMEE_FAMILY_WORKERS=1` restores serial family runs.

## NLS conversions, case mappings and character types

The rebuilt release at `output/rust-pe-batch3-20261212/` closes 1541 contracts and leaves 1049 open.
The new rows are kernel32 MultiByteToWideChar, LCMapStringA/W/Ex and GetStringTypeA, now
backed by tables measured on the installed Windows in `emumee-core/src/nls.rs`. Case
mappings share the per-process sort table load with lstrcmp. Every expected value comes
from the installed Windows: each guest has a native twin that exits 1 on the installed
x86 and x64 libraries.

## Buffer printf formatters

The rebuilt release at `output/rust-pe-batch2-20261207/` closes 1531 contracts and leaves 1059 open.
The new rows are the msvcrt, ucrtbase, user32 and shlwapi buffer formatters, rendered by a
new printf engine in `emumee-core/src/printf.rs`. Every expected value comes from the
installed Windows: each guest has a native twin that exits 1 on the installed x86 and x64
libraries.

## Virtual memory, handles, process queries, lstrcmp, Global/Local and modules

The rebuilt release at `output/rust-pe-batch1-20261207/` closes 1495 contracts and leaves 1095 open.
The new rows are the kernel32 Virtual* functions, handle duplication and flags, process and
thread queries, lstrcmp, the Global/Local allocator and the module loader. Every expected
value comes from the installed Windows: each guest has a native twin that exits 1 on the
installed x86 and x64 libraries.

## Sync objects, waits and heap lifecycles

The rebuilt release at `output/rust-pe-sync-heap-followup-20261203/` closes 1345 contracts and leaves 1245 open.
The new rows are the kernel32 event, mutex and semaphore functions, the single and
multiple waits, and the Heap* lifecycle, measured by running each guest on the
installed libraries.

## Missing export spellings and critical sections

The rebuilt release at `output/rust-pe-misses-critical-followup-20261203/` closes 1301 contracts and leaves 1289 open.
The new rows are 161 frozen spellings that the installed x86 or x64 library does not
export, proven by the Windows loader refusing each guest, and the kernel32
critical-section functions, measured by running each guest on the installed libraries.

## lstr copies and TLS/FLS slots

The rebuilt release at `output/rust-pe-lstr-slots-followup-20261203/` closes 1128 contracts and leaves 1462 open.
The new rows cover kernel32 `lstrcpyA/W`, `lstrcpynA/W` and `lstrcatA/W` over protected
pages, and the kernel32 TLS and FLS slot functions, measured against the installed x86
and x64 libraries.

## Command-line splitting, privilege lookups and CRT random

The rebuilt release at `output/rust-pe-argv-privileges-followup-20261203/` closes 1098 contracts and leaves 1492 open.
The new rows cover shell32 `CommandLineToArgvA/W`, the advapi32 privilege value, name and
display-name lookups, msvcrt `rand`, `srand` and `abs` and ntdll `RtlGetLastWin32Error`,
measured against the installed x86 and x64 libraries.

## Winsock text addresses, network helpers and local atoms

The rebuilt release at `output/rust-pe-inet-atoms-followup-20261202/` closes 1074 contracts and leaves 1516 open.
The new rows cover the Winsock text-address helpers, ntdll `RtlComputeCrc32` and
`RtlIpv4AddressToStringExW`, iphlpapi `ConvertLengthToIpv4Mask` and the kernel32 local
atom table, measured against the installed x86 and x64 libraries.

## Winsock byte order and ADVAPI32 SID helpers

The rebuilt release at `output/rust-pe-sid-byteorder-followup-20261202/` closes 1042 contracts and leaves 1548 open.
The new rows cover named and numbered Winsock byte-order helpers and the ten
ADVAPI32 SID helpers, measured against the installed x86 and x64 libraries.

## COM apartments, system information and Windows directories

The rebuilt release at `output/rust-pe-com-system-followup-20261202/` closes 1006 contracts and leaves 1584 open.
The new rows cover COM and OLE apartment initialization and caller-width
system-information, affinity, memory, Windows-directory and console output on both guest architectures.

## SHLWAPI substring and path join contracts

The rebuilt release at `output/rust-pe-shlwapi-followup-20261202/` closes 934 contracts and leaves 1656 open.
The new rows cover SHLWAPI path and substring helpers, and COM/RPC GUID APIs and Kernel32 MulDiv
on both guest architectures.

## Secure strings, scalar CRT and guest path contracts (2026-11-28)

The rebuilt release is qualified under `output/rust-pe-crt-paths-qualification-20261128/`, covering 916 of
2590 contracts with 1674 open. The 318 added rows cover secure strings, scalar CRT conversions, guest
paths, working directories, directory enumeration, file cursors, volume queries, guest calendar services, the guest environment, temporary files, configured identity names, UTC conversions, User32 text and SHLWAPI path edits and void ABIs. See
`../../docs/native-pe/crt-scalar-string-contracts.md` and
`../../docs/native-pe/vfs-path-contracts.md` and
`../../docs/native-pe/clock-service-contracts.md`.

## Registry value, key metadata and CRT string contracts (2026-11-28)

The rebuilt release is qualified under `output/rust-pe-registry-values-20261128/`, covering 598 of
2590 contracts with 1992 open. The 90 added rows cover registry value
operations and key metadata alongside MSVCRT byte and UTF-16 string
contracts. See `../../docs/native-pe/registry-value-contracts.md`,
`../../docs/native-pe/registry-metadata-contracts.md` and
`../../docs/native-pe/crt-string-unit-contracts.md`.

## Manifest-selected and native version identity (2026-11-27)

The rebuilt release is qualified under `output/rust-pe-version-identity-20261127/`, covering 508 of
2590 contracts with 2082 open. The 16 new rows cover manifest-selected
Win32 version queries and predicates and native persona version
queries and predicates. Cross-process controls verify each image's
manifest selection. See `../../docs/native-pe/version-identity-contracts.md`.

## Shared guest registry and key lifetimes (2026-11-27)

The rebuilt release is qualified under `output/rust-pe-registry-sharing-20261127/`, covering 492 of
2590 contracts with 2098 open. The 44 new rows cover registry key
creation, opening, deletion and closure in ADVAPI32 and the registry
API set. The contained process replay exercises writes in both
directions and invalid foreign handles. See
`../../docs/native-pe/registry-key-contracts.md`.

## Persona administrator identity and thread UI language (2026-11-27)

The rebuilt release is qualified under `output/rust-pe-persona-admin-20261128/`, covering 448 of
2590 contracts with 2142 open. The 22 new rows cover configured Shell32
administrator identity, thread language and console filter preferences,
and version-condition mask packing. See `../../docs/native-pe/persona-administrator-contracts.md`
and `../../docs/native-pe/thread-ui-language-contracts.md`.

## Locale and code-page queries (2026-11-27)

The rebuilt release is qualified under `output/rust-pe-locale-20261126/`, covering 426 of
2590 contracts with 2164 open. The 24 new rows cover configured locale
defaults, locale validity, and code-page queries. The immutable locale
table matches the effective frozen UI-language hook. See
`../../docs/native-pe/locale-codepage-contracts.md`.

## User memory, BSTR release and debugger observation (2026-11-26)

The rebuilt release is qualified under `output/rust-pe-next-runtime-20261126/`, covering 402 of
2590 contracts with 2188 open. The 20 new rows cover BSTR retirement,
`SetLastError`, user-mode Rtl byte operations and the debugger observation.
See `../../docs/native-pe/user-memory-void-contracts.md`.

## User identity and SHLWAPI queries (2026-11-26)

The same release is qualified under `output/rust-pe-user-shlwapi-20261126/`, covering 382 of 2590
contracts with 2208 open. Sixteen new rows cover pointer transforms,
current process and thread identities, and last-error reads. Twenty cover SHLWAPI path and string queries on both architectures
and character widths. See `../../docs/native-pe/user-identity-contracts.md`
and `../../docs/native-pe/shlwapi-query-contracts.md`.

## OLE Automation and CRT memory (2026-11-26)

The same release is qualified under `output/rust-pe-oleaut32-20261126/`, covering 346 of 2590
contracts with 2244 open. Twelve new rows cover BSTR allocation and
VARIANT initialization through named and numbered imports. Eight cover
MSVCRT copying, moving, filling and comparing. The 86 new submitted
controls use pinned legacy handlers and explicit oracles for retained
Rust behavior. See `../../docs/native-pe/oleaut32-contracts.md` and
`../../docs/native-pe/crt-memory-contracts.md`.

## Floating math and doubled PSAPI spellings (2026-11-26)

The current receipt root is `output/rust-pe-math-psapi-20261126/`. The audit has 326 closed
and 2264 open contracts. Six are new MSVCRT floating-point models, and 16
doubled PSAPI width spellings stay in the denominator with affirmative
evidence that the frozen runner does not implement them. This release
reuses the same runtime binaries. See `../../docs/native-pe/floating-math-contracts.md`
and `../../docs/native-pe/psapi-width-misses.md`.

## Frozen ordinals and allocation queries (2026-11-26)

The current qualification root is `output/rust-pe-ordinals-20261126-02/`. The ledger
qualifies 304 of 2590 contracts, with 2286 open. The new claims cover the
MSI and SFC placeholder ordinals and three allocation queries on x86 and x64.
Generated providers now keep the frozen ordinal numbers instead of deriving
them from names. The registration gate is current and the remaining global
gates still apply. See `../../docs/native-pe/frozen-ordinal-contracts.md` and
`../../docs/native-pe/allocation-query-contracts.md`.

## Wide-character qualification (2026-11-26)

The current qualification root is `output/rust-pe-wide-20261126-02/`. The ledger
qualifies 294 of 2590 contracts, with 2296 open. The new 16 contracts cover
the frozen installer participants for `wcschr`, `wcsncmp` and
`IsDBCSLeadByte` across x86 and x64. The 228 contained controls include
unreadable pointers, bounds and a unit crossing adjacent readable allocations.
The same-release M10 matrix and M11 audit also recheck the existing eight
semantic families. See `../../docs/native-pe/wide-character-contracts.md`.

## Guest heap validation and size qualification (2026-11-26)

Current qualification root: `output/rust-pe-heap-checks-20261126/`. The ledger
closes 278 of 2590 contracts: 210 frozen placeholders, 56 models and 12 accepted
intentional changes. 2312 remain open, with 2121 represented bindings, 469
missing bindings and no inventory drift. `complete` stays false, and only the
effective registration review gate is verified.

The release that carries this revision fixes a real defect: the previous build
reported success for a live allocation whose pages were `PAGE_NOACCESS`. Both
`HeapValidate` and `RtlSizeHeap` now check one byte of guest read access. The
four failing x86/x64 controls are preserved under `exploratory-before-fix/` and
the same cases pass under `exploratory-after-fix/`. The eight new heap contracts
publish as accepted intentional changes under the maintained 2026-11-24 policy:
Rust rejects a pointer owned by another known heap and reports the requested
block size rather than the frozen padded extent. Scope and the exact comparison:
`../../docs/native-pe/heap-checks-qualification.md`.

Because the runtime changed, all eight semantic families were re-sealed and
re-checked against this one release (runtime fingerprint `c8ffe9cc...`) and
published atomically: 146 literal, 12 lstrlen, 26 void, 44 local-constant, 133
interlocked, 16 CRT-data, 24 heap-check and 962 Windows-string contained
controls, 1363 in all. Initial full source validation passed 1277 Rust tests,
262 accounting tests, five inventory tests, strict Clippy and the partition,
syntax and whitespace checks. The effective registration review was recollected
and its gate refreshed to scope fingerprint `7c99f28c...`.

An exploratory contained run also checked `IsDBCSLeadByte` for all 256 byte
values through both frozen DLL names on both architectures: 1024 calls, each
returning zero with last error preserved, matching the frozen always-zero
handler. That is retained as exploration under `exploratory-is-dbcs-lead-byte/`;
it closes no contract and is not published evidence.

Required final receipts in this root are `source-validation-final/index.json`,
`qualified-m10.json` and `qualified-m11.json`. The final audit must recheck all
eight semantic proofs and the same-build milestone seals against the final
source index. Interrupted or partial runs are preserved, not counted.

## Previous Windows-string semantic qualification (2026-11-25)

The 42 Windows-string contracts are qualified across x86 and x64. The current
ledger closes 270 of 2590 contracts: 210 frozen placeholders, 56 models and
four accepted intentional changes. 2320 remain open.

Current qualification root: `output/rust-pe-winstrings-proof-20261125/`.
The proof checker verifies 1004 frozen reference observations and all 962
contained controls from the unchanged release, including exact diagnostic
expectations and each declared DLL and API-set identity. The remaining 42
write-only observations are direct Rust controls. Seven semantic families
publish atomically. Current evidence and reproduction are described in
`../../docs/native-pe/windows-string-reference.md`.

## Active interlocked/CRT/audit continuation (2026-11-25)

Current requalification root: `output/rust-pe-interlocked-20261125/`. The previous
root's final source run passed, then its strict proof check detected a maintained
evidence fingerprint bug during gate invalidation. The fix copies gates before
invalidating them and has a real CLI regression (accounting total now 253).
`preserved-raw-provenance.json` binds identical copies of the unchanged release,
fixtures and raw executions; re-seal/check all six families against the current
sources before publication. Required final receipts in this new root are
`source-validation-final/index.json`, `qualified-m8.json` and
`strict-semantic-chain-check.json`. Preserve the failed strict attempt.

Current source adds the five interlocked models and 378 pinned observations.
All five focused Rust tests pass, covering direct vectors, authority/name guards
and 133 submitted programs. Six new proof-chain tamper tests and ten new
reference/semantic/accepted-policy tests pass, as do the existing 13 M11 tests.
The user explicitly chose to retain tested Rust improvements and qualify each
individual departure; the accepted CRT shared-cell decision is now maintained
in `docs/native-pe/behavior-decisions.json` and `.md`.

Qualification root: `output/rust-pe-interlocked-20261124/`. Published: 228 contracts
(214 refreshed, ten interlocked, four accepted CRT data/accessor contracts).
The ledger reports 210 placeholders, 14 models, four intentional changes and
2362 open of 2590, with 2121 represented and 469 missing bindings, no drift.
Fresh full source validation passed 1276 Rust tests, 252 accounting tests,
five inventory tests and strict Clippy. All 377 contained semantic controls and
34 M8 controls passed; all six immutable proofs passed and were published
atomically. Data queries now include the typed CRT storage contracts.
Required final receipts are `source-validation-final/index.json`, `qualified-m8.json`
and `strict-semantic-chain-check.json`; run `check_final_proofs.py` against the
final index. Preserved interrupted runs do not count as passing evidence.
Earlier claims become historical when runtime/checker sources change.
Scope: `../../docs/native-pe/interlocked-crt-qualification.md`.

## Previous qualified void/local-constant runtime (2026-11-24)

Current maintained evidence closes 214 of 2590 contracts: 210 explicit frozen
legacy placeholders and four lstrlen models. `audit/ledger-after-evidence.json`
reports 2376 open, 2109 represented bindings, 481 missing bindings and no
inventory drift. The two typed CRT data contracts remain semantically unverified.

Evidence root: `output/rust-pe-void-20261124-02/`. Initial full source validation
passed 1271 Rust tests, 235 accounting tests and strict Clippy, and its index
passed checking. One current release bundle passed 228 contained semantic
controls: 146 return-only, 12 string, 26 void and 44 local-constant programs.
All four immutable proofs were sealed and independently checked; the 34 raw M8
capture replays also passed. `evidence-publication.log` records the single atomic
publication of all 214 claims. Required final receipts are
`source-validation-final/index.json` and `qualified-m8.json`; recheck all four
semantic proofs against the final source index before this batch is complete.

The old `output/rust-pe-void-20261124/` root preserves an initial failed source
run: its two void tests refused overwriting fixtures from an earlier focused run
after scalar-provider addresses changed. The fresh root preserves that refusal
and regenerates all fixtures without weakening the emitter. Future focused runs
should emit `fixtures-focused`, leaving `fixtures-final` to a fixed full build.

Scope: `../../docs/native-pe/legacy-void-contracts.md` and
`../../docs/native-pe/legacy-local-constant-contracts.md`. Next model work is the
five interlocked APIs: 378 independent fake-memory reference observations and
an inactive Rust candidate are prepared under `output/future-interlocked-20261124/`.
Before final M11, strengthen its proof checks to traverse raw artifact records
and bind proof contracts and bundle/runtime identities; publishers already check
the raw semantic proofs, but the final auditor must independently enforce this.
The full M10 matrix and global closure remain open.

Previous exact-runtime evidence remains at
`output/rust-pe-legacy-literals-20261124/`: 160 contracts, final source fingerprint
`0836006b929e435960dad3c28bb337e229d6d442208abf5b4f52ea1f035d2e6b`,
1268 Rust tests, 219 accounting tests and strict Clippy, both semantic proofs and
all 34 M8 controls checked. Preserve its bundle and immutable receipts.

## Earlier qualified return-only contract batch (2026-11-24)

The active source adds 156 architecture contracts for 78 explicitly reviewed
return-only legacy exports, with A/W miss aliases where the frozen normalizer
supports them. Source guest controls cover 144 grouped programs with zero,
poisoned and valid-arena arguments plus two dynamic-alias programs. The complete
64 KiB arena, results and error state are checked; no Windows UI/GDI behavior is
claimed. The full source gate passed 1268 Rust tests, 219 accounting tests and
strict Clippy. All 146 literal and 12 lstrlen contained controls passed
independently, and both immutable semantic proofs passed rechecking. Maintained
evidence contains 156 verified legacy placeholders and four verified string
models. `audit/ledger-after-evidence.json` reports 160 closed and 2430 open of
2590, with 2055 represented bindings and 535 missing bindings. Required final receipts are `source-validation-final/index.json` and
`qualified-m8.json`; both must pass checking before this batch is complete.
The next model batch is the reviewed frozen void handlers, preserving the
pre-call return register rather than substituting zero.

Scope and reproducible proof machinery: `../../docs/native-pe/legacy-literal-contracts.md`.
The current evidence root is `output/rust-pe-legacy-literals-20261124/`. The earlier
four lstrlen claims have been refreshed against the same runtime. Typed `_acmdln`
data binding metadata is now represented correctly; those two data contracts
remain semantically unverified. All 2590 contracts remain in the required scope.

## Earlier qualified capture/string continuation (2026-11-24)

HEAD is `88f8b2b`; capture fixes and the semantic-audit continuation are uncommitted.
The remote-write and shared read-budget fixes have independently checked M8
receipts at `output/rust-pe-m8-remote-20261124/` (24 controls) and
`output/rust-pe-m8-read-budget-20261124/` (28 controls). Preserve those exact-source
receipts. Current source also adds real companion-image scanning and a repaired
M11 gate. The previous audit's all-open requirement could not accept semantic
progress and did not meet the zero-open-contract exit test.

Current qualification work lives under `output/rust-pe-semantic-closure-20261124/`.
Four kernel32 lstrlenA/W x86/x64 contracts now have published semantic evidence:
the safe frozen AST oracle contributes 580 observations, and twelve contained
submitted-route controls check return/error state and the complete 64 KiB arena.
The sealed proof is `qualified-semantic-lstrlen-<runtime-fingerprint>.json`; the post-publication ledger
is `audit/ledger-after-evidence.json` and reports 4 verified / 2586 open contracts.
Final source validation must include the maintained evidence publication. The
full 2590-contract denominator remains required; missing receipts are not proof.

No supplied sample, native host guest execution, quarantine or security-setting
change is part of this continuation. Guest operations remain emulated in one
contained worker. Periodic string scanning was not observed in the frozen native
runner and is an enhancement rather than a reason to postpone baseline closure.

## Historical M5 completion checkpoint (2026-11-19)

M4 is committed at `2f2dc98`. All four M5 obligations and the milestone exit
criterion are complete: the imported CRT data export and its aliases, the heap,
local, global and virtual allocation families, CRT startup, teardown, atexit,
reentrancy and state separation, and the string, conversion, locale, formatting,
numeric and file/stdio contracts. 149 previously unmodeled exports across the
crt, crt-format, crt-math, crt-stdio, allocation and strings families are now
modeled or reviewed explicit refusals, with 110 contained guest controls across
both architectures.

The exit criterion is met by harmless compiler-produced C programs built with the
installed MSVC toolchain against a generated legacy `msvcrt.dll` import library:
one exercises startup accessors, strings, heap, formatting, file streams, console
output and exit-time teardown and exits with a known code on x86 and x64, and one
negative control stops explicitly on an unmodeled contract.

Scope, intentional model policies, reviewed refusals, receipt locations and what
stays open: `docs/native-pe/m5-crt-foundations.md`. Per-contract semantic rows,
later milestones and M10 remain open; the frozen string reference corpus and
baseline sources are unchanged.

## Historical M4 completion checkpoint (2026-11-19)

The bounded M4 runtime and source/package regression qualification are complete.
All 1,123 workspace tests pass, including 539 engine tests and 43 M4 tests;
170 accounting controls, four inventory controls, partition/syntax/whitespace,
strict workspace all-target Clippy and dependency/registration audit/check pass.
The fresh frozen bundle repeats 398 M2/M3 outcomes and adds 172 M4 guest outcomes.
All chained seals and the final current-source M4 seal pass independent checks.

Evidence: output/rust-pe-m4-complete-20261119-02/, final source index under
source-validation-final/, qualified-m4-final.json, audits-02/, final-ledger.json.
Maintained scope/limits: docs/native-pe/m4-user-runtime.md and rust/USER_PE.md.
The final ledger leaves all 2,590 semantic API contracts open. M10 remains open.
The allocator boundary and DACL-control regression diagnostics are preserved;
the passing evidence includes their fixes and negative controls.

Next bounded work: M5 CRT/allocation/string foundations. Source remains
uncommitted at starting HEAD 24056c1; no push occurred. No subagents, supplied
samples, host-native guest execution or security-configuration changes.

## Historical M4 continuation checkpoint (2026-11-12)

2026-11-12: starting HEAD remains `24056c1`; M4 is in progress and all maintained
changes are uncommitted. Thread/dispatcher handle authority, full legacy context
transport, CRT starts, deterministic scheduling, FLS retirement, nested alertable
APCs and thread TLS/DLL notifications use checked owned continuations. Guest
handler waits and nested x86/AMD64 vectored exceptions execute without recursive
host guest-execution frames. AMD64 runtime-function registration/lookup/delete
feeds actual exception dispatch; software exceptions retain caller/argument ABI.

Current source: `output/rust-pe-m4/continuation-workspace-tests-01.log` passes
all 1,106 Rust workspace tests (526 engine, 30 M4), including M3/kernel controls.
Strict workspace all-target Clippy passes in `continuation-workspace-clippy-01.log`
(46.61 seconds). The replay includes exact software parameters, both-architecture
divide faults, resumable thread notifications, process-exit frame cancellation
and worker-owned process detach. The execution driver preserves the exiting
worker through terminal DLL callbacks and restores the root only before backing
retirement. Older failed/intermediate logs are diagnostic history, not the latest
verification state. Accounting consistency passes all 163 controls in
continuation-accounting-tests-02.log with system Python (the first replay used
.venv and the trusted-pip guard refused it). All four inventory controls pass in
continuation-inventory-tests-01.log. The ignored continuation-checkpoint-20261112.json
records current development evidence and explicitly leaves M4 incomplete.

Still required: virtual children with isolated address spaces/remote memory and
aggregate admission, frozen x86 EH4 scope/filter behavior, further qualification
and fresh contained package seals. One NativeEngine lifetime is allowed on
Windows; do not remove NATIVE_INSTANCE or create simultaneous engines. Use owned
address-space/process snapshots on the one CPU. The unexecuted extraction helper
under output predates this constraint and must not be applied blindly.

No M4 package qualification, semantic closure, commit or push is claimed. Review:
`docs/native-pe/m4-user-runtime.md`; authority: `.codex/plans/rust-pe-completion.md`;
working plan: `.codex/plans/m4-user-runtime.md`. Preserve all task source and raw
ignored evidence; keep output and private plans out of the eventual clean commit.

## Historical M3 completion checkpoint

M3 completion (2026-11-11): all remaining checkboxes and the bounded M3 exit
are qualified. Unified catalog/LDR/export views, recursive VFS graphs and lazy
forwarders, static TLS for root/companions/new threads, normal/forced lifecycle,
nested callbacks/ABI/fault unwind and shared instruction/wall/resource admission
pass x86/x64 controls. The same-source frozen bundle passes 398 required outcomes
(328 prior controls plus 70 M3 lifecycle controls); all chained seals pass.
Source controls pass 1073 Rust tests, 163 accounting tests, four inventory tests,
partition/syntax, strict all-target Clippy and whitespace. Fresh dependency and
effective registration audits/checks pass. Final source index is
output/rust-pe-m3-complete/final-validation-04/index.json; independent package
seal: output/rust-pe-m3-complete/qualification-20261111/qualified-m3.json.
Build-source SHA-256: 084f1a7e7ed1f83e0fb915bc512a263a0a187a3deca5f2a0a7d2472a3470d99d.
All 2,590 API contracts remain unreviewed (1,809 missing/781 unverified); zero
semantic closures. M4 scheduling/waits/FLS and global M10 remain separate.
Review: docs/native-pe/m3-loader-lifecycle.md. No commit/push, supplied-sample
execution, host DLL search or security-setting change occurred.

## Historical bootstrap checkpoint



2026-11-07: the **first M3 checkbox (owned root user bootstrap) is qualified**.
PEB/TEB, x86 FS/x64 GS, process parameters, environment/cwd/command-line/desktop,
IDs and shared LastError project existing persona/VFS/stdio/process authorities.
Direct FS/GS loads and API/model writes are tested; DesktopInfo reuses the exact
GetStartupInfoW pointer, and counted strings include the admitted maximum without
uint16 wrap. Owned free/protect attempts require their specific refusal.
See `docs/native-pe/m3-user-bootstrap.md` for scope, reference and resolved findings.

Clean source-only M2 commit `503d0d77a04ecb50b46ccc52de8d4a4702501777` was pushed
to `origin/main` and independently matched with `git ls-remote`. Subsequent M3
changes remain uncommitted. No generated/private output was included in that
commit; no branch, supplied-sample execution, host DLL search or security change.

Serial source validation passes 1,060 Rust controls and strict all-target Clippy.
Fresh release/freeze and **328 required package outcomes** pass: all 294 M2
outcomes plus 34 bootstrap controls, including 16 required guest-owned-memory
refusals and 18 returns. Chained independent seals bind 2,201 prior-matrix files,
789 M2-extension files and 358 bootstrap-extension files and pass repeat checks.
Build-source SHA-256:
`63d3a247da60362ddeccdcdbae49cb97590a5c73228bafb89ea3becfdd32e2bd`.

Current evidence root: `output/rust-pe-m3-bootstrap/`. Use `bundle/`,
`fixtures-final/`, `qualification/`, `staging/`, `binding/`, `bootstrap/`,
`bootstrap-reference.json`, all three `qualified-*.json` seals,
`dependencies-complete/report.json`, `registration-complete/review.json`,
`dispatch.log`, `final-ledger.json`, `final-status.json` and
`final-validation/index.json`. Require the independent source-index and bootstrap
seal checks before reuse. The index records the final source fingerprint and
suite timings; this checkpoint is itself hashed there. Before-desktop bundles,
failed probes and the interrupted build log remain historical, not current proof.
Dependency checks unset CARGO_NET_OFFLINE and RUST_TEST_THREADS; source validation
uses offline=true/threads=1 and one-job Cargo. Missing ignored captures require
recapture, not an assumption that a prior run passed.

**Next: M3 module catalog/LDR/export/dynamic-loader lifecycle**, with shared
refcounts, placement/relocations, unload/invalidation, cycles/unresolved imports
and failed-initialization rollback. Static TLS, complete startup/termination and
nested callback/horizon checkboxes remain later M3 work; M4 scheduling follows
the complete milestone. All 2,590 semantic contracts remain open
(1,819 missing/771 unverified bindings), with zero semantic closures and no
inventory loss. The global M10 package gate remains unreviewed. No work from the
first bootstrap checkbox is deferred into those later obligations.

## Historical complete M2 checkpoint

2026-11-06: **all five M2 checkboxes and the bounded M2 exit are qualified**.
Exact request/primary/persona/slot identity, full accepted-option receipts,
parent artifact/result verification, transactional staging and a 512 MiB
aggregate live guest-mapping ceiling are implemented. Existing 1 GiB worker job,
module/VFS/output authorities remain independent limits. No M2 work is deferred.
See `docs/native-pe/m2-binding-exit.md` for the complete final outcome.

Fresh strict all-target Clippy, serial workspace tests, release and freeze pass.
The same-build package passes **294 required outcomes**: 120 prior contained
runs/28 refusals, 52 staging runs/30 refusals, and 64 new binding/rollback/staged
EXE/DLL import controls. Required failures are verified, not fabricated returns.
The independently rechecked seals bind 2,083 prior-matrix and 789 new-control
files, with the latter chaining the former's hash. Build-source SHA-256:
`befbc76f4edbf71372056b2fdec5852f9e9ad3051556fc008fadf01f27a9ff2c`.

Current evidence root: `output/rust-pe-m2-binding/`. Use `bundle/`,
`fixtures-final/`, `qualification/`, `staging/`, `binding/`, `qualified-smoke.json`,
`qualified-m2.json`, `dependencies-complete/report.json`,
`registration-complete/review.json`, `dispatch.log`, `final-ledger.json`,
`final-status.json` and `final-validation/index.json`. Require independent source
index and M2 seal checks before reuse. The final index records the exact source
fingerprint and suite timings; this checkpoint is itself hashed there. Missing
ignored captures require recapture. Failed development evidence is preserved.
Dependency checks unset both CARGO_NET_OFFLINE and RUST_TEST_THREADS; source
validation uses offline=true, threads=1 and one-job Cargo commands.

**Next: M3-user-bootstrap**, direct PEB/TEB/LDR/static-TLS/lifecycle audits against
the owned process/module authority, not bulk API binding expansion.
The 2,590 semantic contracts remain open (1,819 missing/771 unverified bindings).
Only the source-registration global gate is verified. Comprehensive M10 package
qualification and API semantics are not implied by bounded M2 completion.
No commit/push/branch, supplied-sample execution, host DLL search, quarantine or
security change occurred. HEAD: `d3962057d01ae2064f51244aa90a6f6293dbf092`.

## Historical fourth-checkbox checkpoint

2026-11-05 M2 versioned input staging: **the first four M2 checkboxes are
complete**. `run --inputs` captures explicit bounded companion/VFS bytes and
environment/zero-based quoting/export options in a strict schema-2 hashed request.
Schema 1 remains valid without extended inputs. Parent preflight and independent
worker checks use the existing configured process/VFS/module authorities; no
host DLL search or fixture-only alternative model was introduced.

All **1,053 Rust tests** pass (497 core, 480 engine, 76 other), strict all-target
Clippy passes, and **152 Python accounting plus four inventory controls** and
the exact partition pass. Six independent static pefile vectors check export
selection, separate aliases/name-table/unnamed ordinal order and original
forwarder RVAs. Failed development captures remain preserved; see
docs/native-pe/m2-input-staging.md for each corrected root cause and reproduction.
The source validator now actually uses and records one build job.

Fresh release (425.435s), freeze (1.655s), **120 prior contained runs/28 refusals**
(28.538s) and **52 staging contained runs/30 refusals** (11.015s) pass. Required
budget/fault cases must fail, not fabricate entry returns. The independent
maintained sealer binds **2,019 files**, canonical build inputs, both build-info
identities, exact binaries, all input/request/result/staged bytes and specs,
artifact bytes, containment and cleanup. Build-source SHA-256:
a73d281bf249e307dc5c262e0b0c2439025408b934f3f244f9bdc45e8bb9d08f.
Seal: 047e126c67557160be2179024abd022965a513b584dcf0ffcbdb80ef961fcf76.

Current root: output/rust-pe-m2-staging/. Use fixtures-final/, bundle/,
qualification/, staging/, qualified-smoke.json, export-reference.json,
dependencies-closed/report.json, registration-qualified/review.json,
dispatch.log, final-ledger.json, final-status.json and final-validation/index.json.
Require the independent source-index check and seal --check before reusing
captures. The source fingerprint/timings are in that index, not this file (which
the index itself hashes). Missing ignored captures require recapture. Earlier
ABI/import/layout/M0 checkpoints and unsuccessful attempts remain historical.
Dependency audit/check must unset BOTH CARGO_NET_OFFLINE and RUST_TEST_THREADS;
source validation uses offline=true/threads=1 and one-job Cargo commands.

Next executable action: **the fifth M2 binding/bounds/rollback checkbox**. Audit
all staged-byte/option/result substitutions at the real worker/parent boundaries,
aggregate runtime dependency/memory accounting and partial-load/admission
rollback, then prove M2's overall exit. Start from the live controller, worker,
core contract, static/dynamic loader and configured authorities, not another
bulk API binding expansion. No staging implementation, test or package item is
deferred there. M3 bootstrap/loader/static-TLS follows only after M2's exit.

The denominator remains **2,590 open semantic contracts and 151 batches**;
binding availability is 1,819 missing/771 unverified. One source-registration
global gate is verified and the seven other global gates remain open. This is
not M10 or broad Windows/legacy parity. No commit, push, branch, supplied-sample
execution, host DLL search, quarantine restoration or security change occurred.
Starting/current HEAD: d3962057d01ae2064f51244aa90a6f6293dbf092. Preserve inherited
source edits and raw evidence. The detailed authority remains
.codex/plans/rust-pe-completion.md and docs/native-pe/worklist.json.

### Historical ABI continuation checkpoint

2026-11-04 M2 ABI batch: **the first three M2 checkboxes are complete**.
The frozen XMM floating convention and msvcrt pow/floor/sin are implemented;
x86 preserves 64-bit payloads and its frozen argc*4 cleanup quirk. Direct CPU
controls qualify stdcall/cdecl/fastcall, x64 home/stack arguments, return widths
and nonvolatile state. CRT CDECL and loader STDCALL3/Win64 callbacks have
separate positive, nested-import and stack/GPR/vector/flags/MXCSR/FPCW controls.
The x86 loader MXCSR preservation gap is fixed, not waived.

All **1,047 Rust tests** pass (494 core, 477 engine, 76 other), strict all-target
Clippy passes, and **199 independent frozen references** pass (143 math plus
56 transport/cleanup vectors), with four Python reference integrity controls.
The initial parallel full compile exhausted LLVM memory; serial one-job build
and all tests pass. Failed development captures remain preserved with their
corrected root causes in docs/native-pe/m2-abi.md.

Fresh offline release (468.792s), freeze (1.155s) and **120 contained executions
plus 28 admission/direct-worker refusals** (21.799s) pass. Those 120 include
52 new ABI controls: 18 required returns and 34 required failure outcomes.
Independent **1,320-file** sealing verifies current canonical build inputs,
exact binaries, raw floating API observations, request/result/input bindings,
AppContainer/job/child/network restrictions and cleanup. Build-source SHA-256:
a85e653ccb26a4c3324f44cd81535bc52cee5b015860f6f20387cc70d7d3b56b.
Seal fingerprint: 3b80c4bdbdf9261ca17cf2100ec62241f19760481e9f3d1d5c674907e91b5cb3.

Current root: output/rust-pe-m2-abi/. Generated fixtures are under
fixtures-closed-serial/; fresh release bundle/, submitted qualification/,
qualified-smoke.json, final-validation/index.json, dependencies/report.json,
registration-final/review.json, packaged dispatch.log, final-ledger.json and
final-status.json anchor this checkpoint. The final full safe-source receipt
must be captured after maintained text/evidence stabilize and independently
checked before closure. Every receipt must be rechecked before reuse; missing
ignored captures after a clone require recapture. Previous M0/layout/import
captures and failed attempts remain historical. Dependency audit/check must
unset BOTH CARGO_NET_OFFLINE and RUST_TEST_THREADS; source validation uses
CARGO_NET_OFFLINE=true and RUST_TEST_THREADS=1.

Next executable action: **M2 bounded versioned staging**. Audit user_input.rs,
user_controller.rs and user_worker.rs against the frozen companion/VFS,
environment/quoting/export option contract, then implement strict hashed
admission, collision/architecture/quota/path/reparse/race refusals and actual
contained controls. Never search host DLL directories. Next two ready batches
are exact parent/worker byte/option binding with total bounds/rollback, then M3
bootstrap/loader/static-TLS qualification after M2's exit gate. No ABI work is
deferred to those items. M2 as a whole and the later milestones remain open.

Global accounting preserves **2,590 open semantic contracts and 151 batches**;
new binding availability is 1,819 missing/771 unverified. One source-registration
gate is freshly verified and the seven other global gates stay open. ABI
mechanism/package controls do not invent API semantic closures or M10 completion.
No commit, push, branch, security-setting change, quarantine restoration or
supplied-sample execution occurred. Preserve all inherited edits and captures.

### Historical M0 completion checkpoint

2026-11-04 fresh trusted-source M0 package continuation: M0 and M1 are complete;
M2 request/staging is next. Six package fingerprint/refusal controls and all
42 dependency controls pass. Packaging uses PowerShell 5-compatible primitives,
retains the independent canonical Rust/Python digest and existing no-overwrite/
stale-build guards, and exposes source-only fingerprint mode. The capability probe
now exercises the actual portable primitives. No tool installation was needed.

Fresh offline release build (207.048s), frozen bundle (1.046s), generated harmless
fixtures/two engine controls (2.766s) and 16 guest/four refusal smoke controls
(3.379s) pass. Exact scope, package hashes, failed-attempt diagnosis and reproduction
are maintained in `docs/native-pe/m0-package-smoke.md`. First smoke was not a pass:
PowerShell 5 threw on expected negative stderr; corrected narrow handling now
requires status 2 and exact reasons, with no invalid CLI publication. Existing
failure classification is updated, not erased. No Rust model or API semantics
changed. All 2,590 semantic contracts and seven global qualification gates remain
open; only source registration review is verified. M0 smoke does not close M10.

The operator requested continuation after reporting a D:\Projects exclusion.
Only new trusted repository builds and harmless contained fixtures were used;
no exclusion/protection setting was changed or independently verified, no old
quarantined artifact was restored, and no supplied sample ran on the host.
That authorization is not retroactive clearance of the historical incident.

Current root: `output/rust-pe-m0-smoke/`. Bundle `bundle/`; current guest/refusal
records in `qualification-verified/`; 172-file seal `qualified-smoke.json`;
fresh dispatcher `dispatch-verified.log`; dependency and registration reports in
`dependencies/report.json` and `registration/review.json`; preserved-history ledger/
status `final-ledger.json` and `final-status.json`; full serial safe-source index
`final-validation/index.json`. Check each report/index before relying on local
captures. Missing raw output after a clone is missing proof. Prior roots below
are historical and no longer the current-source baseline.

Next executable action: M2 admission negative controls plus a harmless submitted
companion/env reproducer. Inspect `rust/emumee-core/src/user_input.rs`,
`rust/emumee-cli/src/user_controller.rs`, `rust/emumee-worker/src/user_worker.rs`
and `rust/emumee-engine/src/user.rs` against N01/N02/N03/N04/N05/N07/N09 before
extending the versioned request. Preserve parent/worker binding and containment;
finish a coherent end-to-end checkbox, not bulk API name bindings. M3 bootstrap
follows M2. Preserve inherited dirty files; no commits or branches were created.

### Historical packaging-blocker checkpoint

2026-11-04 M0 packaging-prerequisite/failure-classification continuation:
`tools/native_pe_baseline.py` now probes actual PowerShell/.NET capabilities,
not executable presence. Six new controls cover positive, missing-capability,
missing/failed/timed-out process and malformed-result cases. Available Windows
PowerShell 5 lacks every required packaging capability; `pwsh` is absent.
Source dependency integrity passes. Read `docs/native-pe/baseline-failures.md`
for the complete owner/action classification rather than reopening old logs.

M0 is explicitly **blocked** on P01 (approved compatible packaging runtime) and
P02 (operator/security review of the recorded quarantine incident). Existing
release controller/worker/DLL paths are present but were not executed, packaged
or authenticated. No release build, guest smoke, legacy pipeline, download,
installation, quarantine restoration or protection change occurred. Do not
rebuild or run existing artifacts as a workaround. M2 is not dependency-ready.

Current evidence root: `output/rust-pe-m0-packaging/`. Dependency report:
`dependencies/report.json`; refreshed registration review: `registration/review.json`;
preserved-history ledger/status: `final-ledger.json` and `final-status.json`;
full serial safe-source receipt: `final-validation/index.json`. Repeat each
tool's check subcommand before relying on local artifacts. Missing output is
missing proof. Detailed counts/fingerprints/timings are in the index/local plan.

Rust runtime and registration authorities are unchanged. The refreshed registration
review retains all 2,590 contract dispositions and 514 hooks per architecture;
only that narrow source-review gate is verified. All semantic contracts and seven
other gates remain open; the package gate now explicitly records its blocker.

Next executable action requires the operator/security decision for P02 and
approved provision of P01. After both, re-audit dependencies, build/package once
from final reviewed source into fresh paths, then execute existing harmless
contained x86/x64 controls. Close M0 only after its mandatory smoke exit test.
M2 request/staging follows; M3 bootstrap follows M2. Preserve inherited dirty
inventory/accounting files. No commits or branches are created.

### Historical dependency audit checkpoint

2026-11-04 continuation: the selected M0 toolchain/legacy-hash/dependency audit is
implemented in `tools/native_pe_baseline.py`, with 36 new corruption, missing-input,
marker/extras, path-escape, archive, report and toolchain controls. All 89 accounting
controls pass. The initial local audit verified 82 frozen source hashes, 35 Python
distributions and 83 Cargo registry archives/unpacked source trees. It found no
integrity issues; modern PowerShell is missing for packaging. RECORD self-consistency
does not establish independent authenticity or restore security clearance. No legacy
imports, package installs, downloads or submitted/native sample execution occurred.
The first test run exposed unavailable Windows file-symlink privileges; portable
synthetic file-resolution guards and a real unprivileged directory junction now
cover escaping paths without changing host privileges. The later CLI negative
test needed to inspect argparse's captured message, not an empty mock exception.
Neither failure was a runtime model regression; both are resolved.

Current dependency report: `output/rust-pe-m0-dependencies/final/report.json`.
Run `python tools/native_pe_baseline.py check --report` with that path to repeat
the static audit. Current full-source receipt:
`output/rust-pe-m0-dependencies/final-validation/index.json`; run
`python tools/native_pe_validation.py check --index` with that path. Missing or
stale local proof requires recapture, not inferred success. Ledger/status inputs
are in `output/rust-pe-m0-dependencies/current-ledger.json` and `current-status.json`.
Exact fingerprints, measured times and command logs live in the report/index;
do not duplicate self-referential hashes in maintained source files.

Next executable action: finish M0 effective registration review for N18/N20:
trace `src/emumee/native.py` constructor guards, original-handler delegation and
last-registration overrides by architecture into a deterministic source-bound
review artifact with synthetic positive/negative controls. Do not import the
legacy pipeline. Following M0 work is same-build harmless package qualification
and explicit failure ownership; modern PowerShell and the recorded security
boundary must be resolved safely before any package claim. M2 request/staging
remains dependent on M0. All M1 source tooling is complete; all 2,590 behavioral
contracts and eight qualification gates remain open. Preserve inherited dirty
files, including inventory and accounting edits. No runtime model changed.

### Historical M1 index checkpoint

Continuation: all M1 source-tooling deliverables are implemented, including
artifact/source indexing in
`tools/native_pe_validation.py` with maintained `docs/native-pe/validation-policy.json`.
The 53 accounting/index/partition controls and four inventory controls pass,
including real harmless subprocess timeout/reaping and synthetic tree-cleanup,
tamper, deletion/addition, environment/reference drift and interruption negatives.
The initial real indexed full run passed all 1,024 Rust tests, 50 then-current
accounting controls, four inventory controls, syntax, strict lint and whitespace.
It is retained under `output/rust-pe-m1-index-initial/`; subsequent hardening and
handoff changes supersede its source fingerprint. Initial measured wall times:
Rust tests 57.170228s, strict lint 0.742245s, accounting 6.752263s. No performance
threshold is inferred. No runtime source changed or API semantics were closed.

Final-source baseline: `output/rust-pe-m1-index/final/index.json`. The tool's `check`
command verifies current source/environment and all hashed logs; `plan` uses a
verified full baseline to select affected suites. Detailed timestamps, argv,
source hashes, toolchain/build environment and measured timings live in the
index, not duplicated into this document's own source fingerprint. A missing
index after a clone requires a new full run. Existing output is never overwritten.
Use `check` to establish the actual final-source result; missing/failed/stale
receipts are never proof of success. Only a complete successful receipt is a
full baseline. Incremental receipts do not claim unchanged suites were rerun.
Reference-only ledger/status inputs are in `output/rust-pe-m1-index-inputs/`.
An intervening indexed run at `output/rust-pe-m1-index/index.json` correctly
failed on a partition test that hardcoded M1 as unfinished. Its failed receipt
and logs are retained, not overwritten or treated as baseline proof. The test
now builds an explicit pending graph fixture and verifies closing M1 leaves M0
as the only ready foundation; no runtime regression was suppressed.
Current status command:
`python tools/native_pe_status.py --ledger output/rust-pe-m1-index-inputs/current-ledger.json`.

M1 worklist state is closed as a source-tooling milestone, not a qualification
gate. M0 is the next ready batch: effective conditional/override registration
review, dependency configuration and safely available same-build package smoke.
All 2,590 behavioral contracts and eight completion gates remain open. Preserve
package/security blockers; do not jump to broad API bindings or run legacy samples.
Keep all inherited dirty files; no commits, branches or unrelated changes made.

The earlier partition-only session below is historical; its accounting hash is
superseded by the new tools/tests. Runtime source and debug binary are unchanged.

### Previous partition checkpoint

2026-11-03: exact partition implemented and production CLI checks passed. All
2,590 contracts occur exactly once in 151 canonical, dependency-ordered batches.
The 33 accounting/partition tests and four inventory tests pass. Full serial
Rust validation-profile regression passes all 1,024 tests (58.128s helper wall
time); strict workspace/all-target Clippy passes (0.829s). Python syntax and
diff whitespace checks pass. Commands, exit codes and timings are recorded in
`output/rust-pe-m1-partition/validation-commands.json`; individual command logs
are in the same directory. Accounting controls took 2.717s; inventory 0.172s.
Current accounting scope fingerprint:
`9df6fe4e753c005257dbaf8cffa8a1d474c2a3e2cb04fcabe686fc16b21a2a10`.
Status uses `output/rust-pe-m1-partition/current-ledger.json`; old M0 ledgers
predate partition fingerprints and must be regenerated with preserved history.
No runtime code changed, no semantic API closure, no release qualification.
The selected M1 accounting-regression and exact-partition checkboxes are fully
complete. The separate artifact/test-impact indexing item was not started.
Preserve the inherited dirty checkout. Detailed M0 history follows.

Partition inventory fingerprint:
`0fd485da3a4bfca7693647f582105a5973c7b708f81a19156bda282d079fb9bf`.
`partition-check.log` proves canonical coverage/graph; `ledger.log` and
`current-ledger.json` preserve the M0 history with zero added/removed contracts;
`status.log` reports zero source/evidence/partition drift and 151 API batches.
All 2,590 semantics and eight required gates remain open (1,829 missing bindings,
761 unverified bindings). Only M0/M1 foundations are dependency-ready.
The manifest records planned oracles and guest/negative controls, not completed
API observations. CLI regressions include corrupted-partition refusal before
ledger overwrite and actionable refusal of old partition-less ledgers.

Next M1 action: implement the artifact/source index and affected-test selection
with timing baselines as one complete checkbox; no partial selector is present.
Next M0 action: effective conditional/override registration review, preserving
package/security blockers. M2 follows those foundations, not bulk API bindings.
Use the generator/status summaries instead of reading the entire large manifest.

## Historical M0 baseline (superseded accounting fingerprint)

Date: 2026-11-03, Europe/Bratislava. Start/end Git HEAD:
`92f258d48d8222b0e88c8bcb5bbd4198cc4095ba`. Initial worktree clean; preserve
all current edits. No runtime, admission schema or guest-model implementation
changed in this batch. Full port completion is **not** claimed.

Final debug build source fingerprint (467 files):
`fd293e30d57f291e41071cead742431b7f93050f530bf8bfef3c94bba11bc6ce`.
Final accounting scope fingerprint:
`7c4a22fc2fd137721938997281ab38f5508b18cf844fe96a5f333551e61414be`.
These are different domains, not interchangeable build/package receipts.

## Implemented

- M0: traced 20 feature groups in `native-feature-matrix.md`; static audit
  captures 15 inputs, 24 install sites, 27 hook sites and 18 summary fields.
  Effective conditional/override activation remains unreviewed.
- M1: source-bound ledger schema 2; preserved closures/history, conservative
  shared-source invalidation, explicit inventory-drift review, archived retired
  contracts, separate semantics/routes, required computed gates, maintained
  sparse evidence import, atomic publication and cheap source-aware status.
- Added maintained routing worklist and empty evidence store in `docs/native-pe/`.
  No semantic row was closed. Exact per-family partition remains unfinished.
- Inventory now refuses absent/empty installed baseline handlers instead of
  silently shrinking the denominator.

## Verified evidence

Raw local index: `output/rust-pe-m0/final-validation-commands.json`,
`final-source-tests.log`, `final-lint.log`, `final-debug-build.log`,
`final-rust-dispatch.json`, `current-ledger.json`, `current-status.json`,
`dependency-integrity.json`, `accounting-tests.log` and `inventory-tests.log`
in that directory. Missing local files do not become proof. The earlier
`output/rust-pe-m0-source-tests.log` is superseded by final-source validation.

- Frozen inventory matches all 82 source hashes: 806 baseline declarations,
  514 extension declarations, zero unresolved static sites.
- Fresh debug dispatcher: 2,590 architecture contracts, 1,829 missing bindings,
  761 unverified bindings. All behavioral contracts remain open.
- Serial validation-profile workspace source baseline: 1,024 passing tests;
  core library 483, engine 465, CLI 43, platform 13, worker 4, integration 16.
  Final helper wall time 66.012s; engine execution 58.51s. No release
  qualification follows from source tests.
- Final strict workspace/all-target Clippy passed (0.742s helper wall time).
- Fresh debug CLI build passed (initial 48.495s; final cached rebuild 4.317s).
- Static installed RECORD check: 35 distributions, 3,788 hashed files, no missing
  or mismatched records. This is self-reported installed-integrity evidence,
  not independent package authenticity or authorization to run legacy probes.
- Accounting/source-audit controls: 20 tests; inventory controls: 4 tests.
  Controls cover regeneration, stale gates, clone-restored sparse evidence,
  architecture/data separation, orphan/duplicate/cycle rejection, source drift,
  false completion and interrupted atomic publication.
- Python syntax compilation and `git diff --check` passed. Final status found
  no changed source/evidence fingerprints; all 2,590 contracts remain unreviewed,
  and all eight required completion gates remain open. No closed contract ID.

## Failures and limitations

- PowerShell 5 native stderr redirection raised NativeCommandError on ordinary
  Cargo progress. Reproducer: redirect the build helper with `*>` in this shell.
  Run the helper in a Python subprocess and let subprocess capture both streams.
- Python CreateProcess rejected the relative forward-slash executable path;
  the resolved absolute path worked. Fresh dispatcher collection then passed.
- No unsafe full Python regression/reference pipeline was imported or run.
  Do not restore quarantined artifacts or weaken protection. Earlier security
  incidents in `docs/release-readiness.md` are not cleared by RECORD matching.
- Fresh release/package smoke was not run. Current package helper uses modern
  PowerShell/.NET features; this session discovered only Windows PowerShell 5
  on PATH. Find an existing approved modern shell before attempting packaging.
- M0 effective registration/dependency configuration and package qualification
  remain open. M1 artifact/source indexing, affected-test selection and timing
  baselines remain open. No M2 behavioral scope reduction is authorized.

## Next executable action

Run `python tools/native_pe_status.py --ledger output/rust-pe-m1-index-inputs/current-ledger.json`.
If local evidence is absent, regenerate from the frozen inventory using a fresh
build's `inspect-api-surface` output and the maintained evidence store.

1. M0-effective-baseline: statically trace bridge constructor guards, conditional
   installs, original-handler delegation and final overrides by architecture;
   record exact activation disposition for N18/N20. Exit: no unreviewed effective
   registration path; preserve explicit package/security blockers separately.
2. M1 source accounting is implemented. Verify retained receipts using
   `python tools/native_pe_validation.py check --index output/rust-pe-m1-index/final/index.json`;
   missing artifacts require a new full run. Use `plan --baseline` to avoid
   repeating unaffected tests; invalid receipts are refused, not trusted.
3. M2-request-staging follows those prerequisites: start with a harmless
   companion/environment submitted-route reproducer and negative admission
   tests, not another bulk API binding expansion.
