import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

from native_pe_semantic_ordinals import controls, identity


class FrozenOrdinalProofTests(unittest.TestCase):
    def test_controls_match_numeric_identity_and_preserve_frozen_argument_count(self):
        cases = controls()
        self.assertEqual(len(cases), 16)
        expected = {(module, ordinal, 'function', arch)
                    for module, ordinal in (('msi32', '#29'), ('sfc', '#2'))
                    for arch in ('x86', 'x64')}
        self.assertEqual({identity(case) for case in cases.values()}, expected)
        for case in cases.values():
            self.assertEqual(len(case['arguments']), 3 if case['module'] == 'msi32' else 0)
