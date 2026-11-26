import hashlib
import unittest

import native_pe_semantic_crt_memory as crt
import native_pe_semantic_oleaut32 as oleaut


class NativePeAutomationMemoryTests(unittest.TestCase):
    def test_oleaut32_preserves_ordinal_identities_and_observes_the_frozen_deltas(self):
        cases = oleaut.controls()
        self.assertEqual(len(cases), 48)
        self.assertEqual(len({oleaut.identity(case) for case in cases.values()}), 12)
        for arch in ('x86', 'x64'):
            variant = cases[f'{arch}-VariantInit-ordinal-variant']
            self.assertEqual(oleaut.identity(variant), ('oleaut32', '#8', 'function', arch))
            self.assertIsNone(variant['legacy']['result'])
            self.assertEqual(bytes.fromhex(variant['arena'])[:4], oleaut.CANARY[:4])
            empty = cases[f'{arch}-SysAllocString-name-empty']
            self.assertEqual(empty['legacy']['result'], 0)
            self.assertEqual(bytes.fromhex(empty['payload']), bytes(6))
            invalid = cases[f'{arch}-SysAllocString-ordinal-unpaired-unit']
            self.assertEqual(invalid['legacy']['result'], 0)
            self.assertEqual(invalid['error'], 'Invalid UTF-16 guest path')
            raw = cases[f'{arch}-SysAllocStringLen-ordinal-unpaired-unit']
            self.assertEqual(bytes.fromhex(raw['payload']), b'\x02\x00\x00\x00\x00\xd8\x00\x00')
            embedded = cases[f'{arch}-SysAllocStringLen-ordinal-embedded-null']
            self.assertNotEqual(embedded['legacy']['sha256'],
                                hashlib.sha256(bytes.fromhex(embedded['payload'])).hexdigest())

    def test_crt_oracle_captures_overlap_truncation_and_later_byte_differences(self):
        cases = crt.controls()
        self.assertEqual(len(cases), 38)
        for arch in ('x86', 'x64'):
            overlap = cases[f'{arch}-memcpy-overlap']
            self.assertEqual(overlap['legacy']['result'], crt.A + 1)
            self.assertEqual(overlap['error'], crt.OVERLAP)
            for direction in ('forward', 'backward'):
                move = cases[f'{arch}-memmove-{direction}-overlap']
                self.assertEqual(move['legacy'], dict(result=move['result'], sha256=move['sha256']))
            truncate = cases[f'{arch}-memset-truncate']
            self.assertEqual(truncate['legacy'], dict(error='OverflowError'))
            compare = cases[f'{arch}-memcmp-positive-after-equal']
            self.assertEqual((compare['legacy']['result'], compare['result']), (0, 0x66))
