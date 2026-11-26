import hashlib
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

from native_pe_wide_reference import BASE, METHODS, OUTPUT, PAGE, POISON, SIZE, observe

ROOT = Path(__file__).resolve().parents[1]
MODULES = {
    'wcschr': {'api-ms-win-crt-private-l1-1-0', 'ucrtbase'},
    'wcsncmp': {'api-ms-win-crt-private-l1-1-0', 'api-ms-win-crt-string-l1-1-0', 'msvcrt', 'ucrtbase'},
    'IsDBCSLeadByte': {'api-ms-win-core-localization-l1-2-0', 'kernel32'},
}


class WideReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = observe()
        cls.cases = cls.document['cases']

    def test_stored_observations_reproduce_exactly(self):
        stored = json.loads((ROOT / OUTPUT).read_bytes())
        self.assertEqual(stored, self.document)
        self.assertEqual(stored['source_sha256'],
                         hashlib.sha256((ROOT / stored['source']).read_bytes()).hexdigest())

    def test_identities_cover_every_frozen_registration_on_both_architectures(self):
        identities = {tuple(row) for row in self.document['contracts']}
        expected = {(module, export, 'function', arch)
                    for export, modules in MODULES.items() for module in modules
                    for arch in ('x86', 'x64')}
        self.assertEqual(identities, expected)
        self.assertEqual(len(identities), 16)
        self.assertEqual(set(MODULES), set(METHODS))
        # msvcrt.wcschr belongs to the frozen CRT search handler, not this one.
        self.assertNotIn(('msvcrt', 'wcschr', 'function', 'x86'), identities)

    def test_every_identity_is_exercised_by_the_same_case_labels(self):
        by_identity = {}
        for case in self.cases:
            key = (case['module'], case['export'],
                   'x64' if case['width'] == 8 else 'x86')
            by_identity.setdefault(key, set()).add(case['label'])
        self.assertEqual(len(by_identity), 16)
        for export in MODULES:
            labels = {frozenset(value) for key, value in by_identity.items() if key[1] == export}
            self.assertEqual(len(labels), 1, export)
        self.assertEqual(len(self.cases), 228)

    def test_no_frozen_handler_writes_guest_memory(self):
        for case in self.cases:
            memory = bytearray(SIZE + (PAGE if case['split'] else 0))
            if case['fill'] is not None:
                memory[:] = case['fill'].to_bytes(4, 'little') * (SIZE // 4)
            for patch in case['patches']:
                data = bytes.fromhex(patch['hex'])
                offset = patch['address'] - BASE
                memory[offset:offset + len(data)] = data
            with self.subTest(case=case['label'], module=case['module']):
                self.assertEqual(case['memory_sha256'], hashlib.sha256(memory).hexdigest())
                self.assertEqual(case['last_error'], POISON)

    def test_search_returns_addresses_inside_the_mapping_or_zero(self):
        for case in (c for c in self.cases if c['export'] == 'wcschr'):
            with self.subTest(case=case['label'], width=case['width']):
                self.assertTrue(case['pointer_result'])
                if case['result']:
                    self.assertTrue(BASE <= case['result'] < BASE + SIZE)
                    self.assertFalse(case['unsupported'])
                    # A hit is an even number of code units from the argument.
                    self.assertEqual((case['result'] - case['arguments'][0]) % 2, 0)
        found = {c['label']: c for c in self.cases
                 if c['export'] == 'wcschr' and c['width'] == 4 and c['module'] == 'ucrtbase'}
        self.assertEqual(found['found-first']['result'], BASE + 0x1000)
        self.assertEqual(found['found-middle']['result'], BASE + 0x1004)
        self.assertEqual(found['found-last']['result'], BASE + 0x1008)
        # Searching for the terminator answers the terminator's own address.
        self.assertEqual(found['found-terminator']['result'], BASE + 0x100a)
        # Only the low word of the wanted value selects the code unit.
        self.assertEqual(found['masked-wanted']['result'], found['found-first']['result'])
        self.assertEqual(found['absent']['result'], 0)
        self.assertFalse(found['absent']['unsupported'])

    def test_bounded_compare_reports_sign_only(self):
        compare = [c for c in self.cases if c['export'] == 'wcsncmp']
        self.assertEqual({case['result'] for case in compare}, {0, 1, 0xffffffff})
        for case in compare:
            with self.subTest(case=case['label'], width=case['width']):
                self.assertFalse(case['pointer_result'])
                # A departed result is never reported for an unsupported call.
                self.assertFalse(case['unsupported'] and case['result'])
        labels = {c['label']: c for c in compare if c['width'] == 8 and c['module'] == 'msvcrt'}
        self.assertEqual(labels['less']['result'], 0xffffffff)
        self.assertEqual(labels['greater']['result'], 1)
        # 0xffff against 0x0001 separates unsigned units from signed ones.
        self.assertEqual(labels['unsigned-units']['result'], 1)
        self.assertEqual(labels['count-stops-before-difference']['result'], 0)
        # A zero count answers equal without reading either null pointer.
        self.assertEqual(labels['zero-count']['arguments'], [0, 0, 0])
        self.assertEqual(labels['zero-count']['result'], 0)
        self.assertFalse(labels['zero-count']['unsupported'])
        self.assertFalse(labels['large-count-terminates']['unsupported'])

    def test_lead_byte_answers_zero_for_every_value_without_touching_memory(self):
        lead = [c for c in self.cases if c['export'] == 'IsDBCSLeadByte']
        self.assertEqual(len(lead), 36)
        for case in lead:
            with self.subTest(case=case['label'], module=case['module']):
                self.assertEqual(case['result'], 0)
                self.assertFalse(case['unsupported'])
                self.assertEqual(case['legacy_diagnostics'], [])
        self.assertIn('unreadable-mapping', {case['label'] for case in lead})

    def test_each_failure_path_records_exactly_one_import_qualified_diagnostic(self):
        expected = {
            ('wcschr', 'null-target'): 'inaccessible or unterminated string',
            ('wcschr', 'unreadable'): 'inaccessible or unterminated string',
            ('wcschr', 'walks-off-mapping'): 'inaccessible or unterminated string',
            ('wcschr', 'crosses-readable-regions'): 'inaccessible or unterminated string',
            ('wcschr', 'exceeds-limit'): 'string exceeds limit',
            ('wcsncmp', 'null-first'): 'inaccessible string',
            ('wcsncmp', 'null-second'): 'inaccessible string',
            ('wcsncmp', 'unreadable'): 'inaccessible string',
            ('wcsncmp', 'walks-off-mapping'): 'inaccessible string',
            ('wcsncmp', 'crosses-readable-regions'): 'inaccessible string',
            ('wcsncmp', 'exceeds-limit'): 'comparison exceeds limit',
        }
        seen = set()
        for case in self.cases:
            key = (case['export'], case['label'])
            messages = case['legacy_diagnostics']
            self.assertEqual(bool(messages), case['unsupported'])
            self.assertLessEqual(len(messages), 1)
            if key in expected:
                seen.add(key)
                self.assertEqual(messages, [f'{case["module"]}.{case["export"]}: {expected[key]}'])
                self.assertEqual(case['result'], 0)
            else:
                self.assertEqual(messages, [])
        self.assertEqual(seen, set(expected))


if __name__ == '__main__':
    unittest.main()
