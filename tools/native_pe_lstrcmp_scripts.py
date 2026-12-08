"""Self-checking kernel32 lstrcmp guests: lstrcmpA/W and lstrcmpiA/W, one script per export and architecture.

Every expected value is what the installed Windows returns; the guests' native twins exit 1 on it. The strings
avoid letters whose order differs between locales (such as Slovak "ch"), so the results hold for any user locale.
"""
from native_pe_probe_scripts import ProbeScript
from native_pe_script_guest import POISON

EXPORTS = {name: dict(argc=2) for name in ('lstrcmpA', 'lstrcmpW', 'lstrcmpiA', 'lstrcmpiW')}
IMPORTS = tuple(EXPORTS)
LESS, EQUAL, GREATER = 0xFFFFFFFF, 0, 1
INVALID_PARAMETER = 87

# (first, second, lstrcmp, lstrcmpi); None is a null pointer.
PAIRS = (
    ('abc', 'abc', EQUAL, EQUAL),
    ('abc', 'abd', LESS, LESS),
    ('abd', 'abc', GREATER, GREATER),
    ('abc', 'ABC', LESS, EQUAL),
    ('ABC', 'abc', GREATER, EQUAL),
    ('ab', 'abc', LESS, LESS),
    ('abc', 'ab', GREATER, GREATER),
    ('', '', EQUAL, EQUAL),
    ('', 'a', LESS, LESS),
    ('a', '', GREATER, GREATER),
    ('a1', 'a10', LESS, LESS),
    ('a2', 'a10', GREATER, GREATER),
    ('B', 'a', GREATER, GREATER),
    ('a', 'B', LESS, LESS),
    ('_', 'a', LESS, LESS),
    ('Zebra', 'apple', GREATER, GREATER),
    (None, 'a', LESS, LESS),
    ('a', None, GREATER, GREATER),
    (None, None, EQUAL, EQUAL),
    (None, '', LESS, LESS),
    # Word sort: hyphen and apostrophe weigh only after case, and an earlier position weighs more.
    ('coop', 'co-op', LESS, LESS),
    ('a-b', 'ab', GREATER, GREATER),
    ("a'b", 'a-b', LESS, LESS),
    ('-a', 'a-', GREATER, GREATER),
    ('ab-', 'a-b', LESS, LESS),
    ('aB', 'Ab', LESS, EQUAL),
    ('Ab', 'ab-', GREATER, LESS),
    ('A-b', 'a-B', GREATER, EQUAL),
    ('-', '', GREATER, GREATER),
    ('a b', 'ab', LESS, LESS),
    ('x1', 'x01', GREATER, GREATER),
    ('a+b', 'a_b', GREATER, GREATER),
)


def build(case, header):
    s = ProbeScript(case, header, IMPORTS)
    export = case['export']
    wide = export.endswith('W')
    insensitive = 'i' in export[5:]
    texts = {}

    def text(value):
        # Each distinct string lives in its own 64-byte scratch buffer (string blobs are too few).
        if value not in texts:
            texts[value] = len(texts)
            s.fill(texts[value], value.encode('utf-16-le' if wide else 'ascii') + bytes(2))
        return s.buffer(texts[value])

    for index, (first, second, sensitive_result, insensitive_result) in enumerate(PAIRS):
        arguments = [0 if value is None else text(value) for value in (first, second)]
        # The first comparison in a process may clear the last error while Windows initializes its sort tables.
        error = None if index == 0 else INVALID_PARAMETER if None in (first, second) else POISON
        s.call(export, arguments, result=insensitive_result if insensitive else sensitive_result, error=error)
    return s
