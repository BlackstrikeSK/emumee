"""Frozen wide-character search, bounded compare and lead-byte observations.

The three remaining registrations of the frozen Windows-string installer --
`wcschr`, `wcsncmp` and `IsDBCSLeadByte` -- are extracted from the pinned
legacy source and exercised over one bounded synthetic mapping. Nothing from
the legacy runtime is imported and no guest is executed here.
"""
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'Cargo.toml').exists())
SOURCE = 'src/emumee/winstrings.py'
OUTPUT = 'rust/emumee-engine/src/api/wide_semantic_reference.json'
BASE, SIZE, PAGE = 0x26000000, 65536, 4096
POISON = 0x12345678
# Method, the argument positions that carry a guest pointer, and the width of
# the C return value: a searched pointer, or an int the ABI returns in eax.
METHODS = {
    'wcschr': ('_wcschr', (0,), None),
    'wcsncmp': ('_wcsncmp', (0, 1), 4),
    'IsDBCSLeadByte': ('_is_dbcs_lead_byte', (), 4),
}
# Every string the cases use, placed in the one synthetic mapping.
STRINGS = {
    0x1000: 'Alpha\0',
    0x1100: 'Alphb\0',
    0x1200: '\0',
    0x1301: 'Odd\0',
    0x1700: 'Alpha\0',
}
PATCHES = {
    # An unterminated pair in the final four bytes: the third code unit of a
    # scan started here lies one byte past the end of the mapping.
    0xfffc: '41004200',
    # A lone high surrogate is a raw code unit to the frozen handler, which
    # compares units and never decodes them.
    0x1400: '3dd80000',
    0x1500: 'ffff0000',
    0x1600: '01000000',
}
FILL = 0x00410041


def handler():
    """The frozen string class, source-pinned and free of its installer."""
    raw = (ROOT / SOURCE).read_bytes()
    frozen = json.loads((ROOT / 'rust/api-parity/legacy-inventory.json').read_bytes())
    assert hashlib.sha256(raw).hexdigest() == frozen['sources'][SOURCE], 'Frozen string source changed'
    tree = ast.parse(raw)
    owner, = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == 'GuestStrings']
    owner = copy.deepcopy(owner)
    owner.body = [n for n in owner.body if isinstance(n, ast.FunctionDef) and n.name != 'install']
    constants = [n for n in tree.body if isinstance(n, ast.Assign)]
    namespace = dict(common=SimpleNamespace(PERM_MEM_READ=1, PERM_MEM_WRITE=2))
    exec(compile(ast.Module(body=constants + [owner], type_ignores=[]), SOURCE, 'exec'), namespace)
    return namespace['GuestStrings'], frozen


class Memory:
    """One bounded mapping with explicit read/write permission bits."""

    def __init__(self, width, prot, fill, split=False):
        self.width, self.prot = width, prot
        self.split = split
        self.memory = bytearray(SIZE + (PAGE if split else 0))
        if fill is not None:
            pattern = fill.to_bytes(4, 'little')
            self.memory[:] = pattern * (SIZE // 4)
        self.last_error = POISON

    def get_address_map(self, address):
        if BASE <= address < BASE + SIZE:
            return SimpleNamespace(base=BASE, size=SIZE, free=False, prot=self.prot)
        if self.split and BASE + SIZE <= address < BASE + SIZE + PAGE:
            return SimpleNamespace(base=BASE + SIZE, size=PAGE, free=False, prot=self.prot)

    def mem_read(self, address, size):
        assert self.prot & 1 and BASE <= address and address + size <= BASE + len(self.memory)
        return bytes(self.memory[address - BASE:address - BASE + size])

    def mem_write(self, address, value):
        assert self.prot & 2 and BASE <= address and address + len(value) <= BASE + len(self.memory)
        self.memory[address - BASE:address - BASE + len(value)] = value

    def set_last_error(self, value):
        self.last_error = value

    def get_ptr_size(self):
        return self.width


def text_patches(*offsets):
    """Hex patches for the named strings, so one case seeds only what it uses."""
    rows = []
    for offset in offsets:
        if offset in STRINGS:
            rows.append(dict(address=BASE + offset, hex=STRINGS[offset].encode('utf-16le').hex()))
        else:
            rows.append(dict(address=BASE + offset, hex=PATCHES[offset]))
    return rows


def find_cases():
    """Searches over a known string, its boundaries and its failure paths."""
    seed = text_patches(0x1000)
    yield dict(label='found-first', arguments=[BASE + 0x1000, 0x41], patches=seed)
    yield dict(label='found-middle', arguments=[BASE + 0x1000, 0x70], patches=seed)
    yield dict(label='found-last', arguments=[BASE + 0x1000, 0x61], patches=seed)
    yield dict(label='found-terminator', arguments=[BASE + 0x1000, 0], patches=seed)
    yield dict(label='absent', arguments=[BASE + 0x1000, 0x5a], patches=seed)
    # Only the low word selects the wanted code unit.
    yield dict(label='masked-wanted', arguments=[BASE + 0x1000, 0x1230041], patches=seed)
    yield dict(label='read-only', arguments=[BASE + 0x1000, 0x70], patches=seed, protection=1)
    yield dict(label='null-target', arguments=[0, 0x41], patches=seed)
    yield dict(label='unreadable', arguments=[BASE + 0x1000, 0x41], patches=seed, protection=0)
    yield dict(label='walks-off-mapping', arguments=[BASE + 0xfffc, 0x5a],
               patches=text_patches(0xfffc))
    yield dict(label='crosses-readable-regions', arguments=[BASE + SIZE - 1, 0x41],
               patches=[dict(address=BASE + SIZE - 1, hex='4100')], split=True)
    yield dict(label='odd-aligned', arguments=[BASE + 0x1301, 0x64], patches=text_patches(0x1301))
    yield dict(label='raw-code-unit', arguments=[BASE + 0x1400, 0xd83d], patches=text_patches(0x1400))
    # A whole mapping of non-matching, non-zero units reaches the frozen bound.
    yield dict(label='exceeds-limit', arguments=[BASE, 0x5a], patches=[], fill=FILL)


def compare_cases():
    """Bounded comparisons, their count rules and their failure paths."""
    both = text_patches(0x1000, 0x1100)
    copies = text_patches(0x1000, 0x1700)
    units = text_patches(0x1500, 0x1600)
    yield dict(label='zero-count', arguments=[0, 0, 0], patches=[])
    yield dict(label='equal-same-pointer', arguments=[BASE + 0x1000, BASE + 0x1000, 8], patches=text_patches(0x1000))
    yield dict(label='equal-distinct', arguments=[BASE + 0x1000, BASE + 0x1700, 8], patches=copies)
    yield dict(label='less', arguments=[BASE + 0x1000, BASE + 0x1100, 8], patches=both)
    yield dict(label='greater', arguments=[BASE + 0x1100, BASE + 0x1000, 8], patches=both)
    # The count stops the walk one unit before the only difference.
    yield dict(label='count-stops-before-difference', arguments=[BASE + 0x1000, BASE + 0x1100, 4], patches=both)
    yield dict(label='empty-equal', arguments=[BASE + 0x1200, BASE + 0x1200, 8], patches=text_patches(0x1200))
    # 0xffff against 0x0001 separates an unsigned unit compare from a signed one.
    yield dict(label='unsigned-units', arguments=[BASE + 0x1500, BASE + 0x1600, 2], patches=units)
    yield dict(label='single-unit-count', arguments=[BASE + 0x1500, BASE + 0x1600, 1], patches=units)
    yield dict(label='read-only', arguments=[BASE + 0x1000, BASE + 0x1700, 8], patches=copies, protection=1)
    yield dict(label='null-first', arguments=[0, BASE + 0x1000, 4], patches=text_patches(0x1000))
    yield dict(label='null-second', arguments=[BASE + 0x1000, 0, 4], patches=text_patches(0x1000))
    yield dict(label='unreadable', arguments=[BASE + 0x1000, BASE + 0x1100, 4], patches=both, protection=0)
    yield dict(label='walks-off-mapping', arguments=[BASE + 0xfffc, BASE + 0xfffc, 4],
               patches=text_patches(0xfffc))
    yield dict(label='crosses-readable-regions', arguments=[BASE + SIZE - 1, BASE + SIZE, 1],
               patches=[dict(address=BASE + SIZE - 1, hex='414200')], split=True)
    # A terminator ends the walk long before an enormous count is a problem.
    yield dict(label='large-count-terminates', arguments=[BASE + 0x1000, BASE + 0x1000, 0xffffffff],
               patches=text_patches(0x1000))
    yield dict(label='exceeds-limit', arguments=[BASE, BASE, 0x8000], patches=[], fill=FILL)


def lead_byte_cases():
    """The default single-byte ANSI persona answers every value identically."""
    for value in (0, 0x41, 0x81, 0x9f, 0xe0, 0xff, 0x100, 0xffffffff):
        yield dict(label=f'value-{value:08x}', arguments=[value], patches=[])
    yield dict(label='unreadable-mapping', arguments=[0x81], patches=[], protection=0)


def specifications():
    for export, cases in (('wcschr', find_cases()), ('wcsncmp', compare_cases()),
                          ('IsDBCSLeadByte', lead_byte_cases())):
        for case in cases:
            for width in (4, 8):
                yield dict(dict(fill=None, protection=3, split=False), export=export, width=width, **case)


def observe():
    factory, inventory = handler()
    contracts = [row for row in inventory['entries']
                 if row['export'] in METHODS and row['kind'] == 'function' and row['source'] == SOURCE]
    modules = {name: sorted({r['module'] for r in contracts if r['export'] == name}) for name in METHODS}
    assert all(modules.values()), 'A frozen registration disappeared from the inventory'
    cases = []
    for spec in specifications():
        method, pointers, returns = METHODS[spec['export']]
        for module in modules[spec['export']]:
            memory = Memory(spec['width'], spec['protection'], spec['fill'], spec['split'])
            api = factory()
            for patch in spec['patches']:
                data = bytes.fromhex(patch['hex'])
                offset = patch['address'] - BASE
                assert 0 <= offset and offset + len(data) <= len(memory.memory)
                memory.memory[offset:offset + len(data)] = data
            name = f'{module}.{spec["export"]}'
            result = getattr(api, method)(memory, name, None, list(spec['arguments']))
            mask = (1 << (8 * (returns or spec['width']))) - 1
            observation = dict(module=module, **spec, result=result & mask,
                               pointer_result=returns is None, last_error=memory.last_error,
                               memory_sha256=hashlib.sha256(memory.memory).hexdigest(),
                               unsupported=bool(api.unsupported),
                               legacy_diagnostics=list(api.unsupported))
            assert all(index < len(spec['arguments']) for index in pointers)
            assert all(message.startswith(name + ': ') for message in api.unsupported)
            assert len(api.unsupported) <= 1, 'One call records at most one frozen diagnostic'
            cases.append(observation)
    identities = [list(key) for key in sorted({
        (c['module'], c['export'], 'function', 'x64' if c['width'] == 8 else 'x86') for c in cases})]
    return dict(schema=1, scope='Independent frozen observations; no qualification or publication',
                source=SOURCE, source_sha256=inventory['sources'][SOURCE],
                contracts=identities, cases=cases)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--output', type=Path, default=ROOT / OUTPUT)
    options = parser.parse_args()
    document = observe()
    if options.check:
        assert json.loads(options.output.read_bytes()) == document, 'Frozen wide observations drifted'
    else:
        assert not options.output.exists(), 'Preserve observations; use --check'
        options.output.write_text(json.dumps(document, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(dict(contracts=len(document['contracts']), cases=len(document['cases']))))
