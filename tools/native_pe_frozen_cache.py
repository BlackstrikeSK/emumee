"""Content-keyed reuse of frozen legacy results.

A frozen legacy result is a function of the guest bytes and the frozen runtime: the frozen
interpreter's site-packages (the pinned speakeasy and everything it imports), the emumee extensions
under src/emumee, and the replay script. The key binds all of them. Anything that touches how a frozen
result is produced selects a fresh run; anything else may reuse the result recorded the first time.

EMUMEE_FROZEN_REUSE selects the policy:
  off     always run (the default)
  on      reuse a recorded result for the same key; run and record on a miss
  verify  always run, and require any recorded result for the key to match
The first run for a key is recorded, whatever the policy. EMUMEE_FROZEN_CACHE moves the store
(default output/frozen-legacy-cache).

A frozen run that cannot allocate (some guests make the legacy runtime ask for about 8 GB) reports an
empty error. That reflects the host, not the guest, so it fails loudly and is never recorded.
"""
import hashlib
import json
import os
from pathlib import Path
import threading

from native_pe_worklist import atomic_write

ROOT = Path(__file__).resolve().parents[1]
RUNNER = Path(__file__).resolve().with_name('native_pe_frozen_legacy.py')
VENV = ROOT / '.venv'
POLICIES = ('off', 'on', 'verify')
_lock = threading.Lock()
_fingerprint = None
counts = {'reused': 0, 'ran': 0}


def policy():
    value = os.environ.get('EMUMEE_FROZEN_REUSE', 'off')
    if value not in POLICIES:
        raise ValueError(f'EMUMEE_FROZEN_REUSE must be one of {POLICIES}')
    return value


def store():
    return Path(os.environ.get('EMUMEE_FROZEN_CACHE', ROOT / 'output/frozen-legacy-cache'))


def _tree(base):
    for path in sorted(base.rglob('*')):
        if path.is_file() and '__pycache__' not in path.parts and path.suffix != '.pyc':
            yield path


def runtime_fingerprint():
    """Hash every input that decides a frozen result other than the guest itself."""
    global _fingerprint
    with _lock:
        if _fingerprint is None:
            digest = hashlib.sha256()
            sources = [RUNNER, VENV / 'pyvenv.cfg', *_tree(ROOT / 'src/emumee'), *_tree(VENV / 'Lib/site-packages')]
            for path in sources:
                digest.update(path.relative_to(ROOT).as_posix().encode() + b'\0')
                digest.update(hashlib.sha256(path.read_bytes()).digest())
            _fingerprint = digest.hexdigest()
        return _fingerprint


def _count(name):
    with _lock:
        counts[name] += 1


def frozen_result(sample, run):
    """Return run(sample)'s frozen observation, reusing a recorded one when the policy allows."""
    mode = policy()
    image = hashlib.sha256(Path(sample).read_bytes()).hexdigest()
    runtime = runtime_fingerprint()
    entry = store() / runtime / f'{image}.json'
    recorded = None
    if entry.exists():
        recorded = json.loads(entry.read_bytes())
        assert recorded['sample_sha256'] == image and recorded['runtime_fingerprint'] == runtime, entry
    if mode == 'on' and recorded is not None:
        _count('reused')
        return recorded['result']
    result = run(sample)
    _count('ran')
    if result.get('error') == '':
        raise RuntimeError(f'Frozen legacy run of {sample} failed to allocate (empty error): free host memory '
                           'or disk for the page file and retry')
    if recorded is not None and mode == 'verify':
        assert recorded['result'] == json.loads(json.dumps(result)), ('Frozen legacy result changed', str(sample))
    elif recorded is None:
        entry.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(entry, json.dumps(dict(schema=1, runtime_fingerprint=runtime, sample_sha256=image,
                                            result=result), indent=1, sort_keys=True) + '\n')
    return result
