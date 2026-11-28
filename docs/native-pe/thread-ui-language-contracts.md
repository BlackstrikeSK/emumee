# Frozen thread UI language

Both x86 and x64 controls use named imports through Kernel32 and the
localization API set. The extension module's `SetThreadUILanguageStub`
uses the same state model. Each guest starts with a Japanese or German
persona and runs an ordinary worker thread.

An explicit language change applies to the calling thread. Zero resets
that thread to the persona default. The worker begins with the persona
default even when the parent has set another language. After the worker
exits, the parent's override is still present.

An unknown language ID preserves the previous value, sets last error to
87, and emits an unsupported-language observation. The console filter
preference succeeds with two null pointer arguments. A non-null
preference list returns zero with error 87 and emits its own observation.
The proof replays the effective frozen callbacks and compares the
ordered guest results, thread identities and diagnostics.
