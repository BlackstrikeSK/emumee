"""Replay one guest on the frozen legacy runtime and print its observable calls as JSON.

The frozen runtime is the pinned speakeasy engine plus the emumee extensions, run in process
through `emumee.native.run_native` with the default persona. Run this with the repository's
`.venv` interpreter, which carries the pinned speakeasy package. The work directory is temporary;
only the entry return, the completion reason, the error type and the API calls are kept.
"""
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = next(path for path in Path(__file__).resolve().parents if (path / 'src/emumee').is_dir())
sys.path.insert(0, str(ROOT / 'src'))

from emumee.native import run_native  # noqa: E402
from emumee.pe import inspect_pe  # noqa: E402
from emumee.persona import load_persona  # noqa: E402

TIMEOUT_SECONDS = 60
MAX_INSTRUCTIONS = 2_000_000


def observe(sample):
    data = Path(sample).read_bytes()
    work = Path(tempfile.mkdtemp(prefix='emumee-frozen-'))
    try:
        result = run_native(data, inspect_pe(data, Path(sample).name), load_persona(None), work, [],
                            TIMEOUT_SECONDS, MAX_INSTRUCTIONS)
        report = json.loads((work / 'engine-report.json').read_bytes())
    finally:
        shutil.rmtree(work, ignore_errors=True)
    entry, = report['entry_points'][:1]
    error = entry.get('error')
    calls = [dict(api=event['api_name'], args=event.get('args', []), result=event.get('ret_val'))
             for entry in report['entry_points'] for event in entry.get('events', [])
             if event.get('event') == 'api']
    return dict(completion_reason=result.get('completion_reason'),
                guest_entry_return=result.get('guest_entry_return'),
                error=None if not error else str(error.get('type'))[:512], calls=calls)


if __name__ == '__main__':
    sys.stdout.write(json.dumps(observe(sys.argv[1]), sort_keys=True) + '\n')
