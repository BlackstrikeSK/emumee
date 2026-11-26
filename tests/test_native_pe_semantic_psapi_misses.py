import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

from native_pe_semantic_psapi_misses import BASE_NAMES, controls, identity


class PsapiWidthProofTests(unittest.TestCase):
    def test_denominator_retains_only_the_doubled_spelling_identities(self):
        identities = {identity(case) for case in controls().values()}
        self.assertEqual(len(identities), 16)
        for arch in ('x86', 'x64'):
            for name in BASE_NAMES:
                for suffix in ('', 'A', 'W'):
                    self.assertNotIn(('psapi', name + suffix, 'function', arch), identities)
