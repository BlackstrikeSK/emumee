import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

from native_pe_semantic_crt_float import bits, controls


class FloatingContractProofTests(unittest.TestCase):
    def test_controls_cover_each_abi_and_preserve_signed_zero(self):
        cases = controls()
        self.assertEqual(len(cases), 22)
        for arch in ('X86', 'X64'):
            self.assertEqual(cases[f'{arch}-abi-SinZero']['expected'], bits(-0.0))
            self.assertEqual(cases[f'{arch}-abi-FloorZero']['expected'], bits(0.0))
            self.assertIsNone(cases[f'{arch}-abi-PowOverflow']['expected'])
