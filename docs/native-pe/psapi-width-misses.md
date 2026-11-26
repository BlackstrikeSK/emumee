# Doubled PSAPI width spellings

The frozen denominator includes 16 x86/x64 rows ending in AA, AW, WA or WW.
They come from applying width expansion to declarations whose names already
carry a width suffix. The effective frozen registration leaves the stacked
decorators' outer unsuffixed names. The legacy import normalizer strips one
suffix and then stops, so these doubled names still miss. The proof checks
the successful-initialization registration, both bundled signature sources and
the frozen persona's disabled generic-success fallback.

All 16 rows stay in the denominator. Each submitted test imports the exact
doubled name, observes the unsupported-API stop before a guest return, and
checks last error and restored containment. The qualification records these
specific spellings as inapplicable with proof. The single-suffix and
unsuffixed API contracts have their own behavior and remain governed by
their separate ledger rows.

The qualification receipts are under `output/rust-pe-math-psapi-20261126/`.
