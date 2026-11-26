import unittest

import native_pe_semantic_shlwapi_queries as shlwapi
import native_pe_semantic_user_identity as identity


class NativePeUserIdentityShlwapiTests(unittest.TestCase):
    def test_pointer_width_and_current_last_error_are_independent_of_signed_python_values(self):
        cases = identity.controls()
        for arch, maximum in (('x86', (1 << 32) - 1), ('x64', (1 << 64) - 1)):
            encode = cases[f'{arch}-kernel32-EncodePointer']
            decode = cases[f'{arch}-ntdll-RtlDecodePointer']
            self.assertEqual(encode['expected'][-1], 0)
            self.assertEqual(decode['expected'][0], maximum)
            self.assertEqual(encode['expected'], encode['legacy'])
            last_error = cases[f'{arch}-kernel32-GetLastError']
            self.assertEqual(last_error['legacy'], [identity.POISON, 0])
            self.assertEqual(last_error['expected'], [identity.POISON] * 2)

    def test_shlwapi_distinguishes_frozen_character_offsets_from_guest_byte_offsets(self):
        cases = shlwapi.controls()
        for arch in ('x86', 'x64'):
            filename = cases[f'{arch}-PathFindFileNameA-leaf']
            self.assertEqual(filename['result'], shlwapi.BASE)
            self.assertEqual(filename['legacy']['result'], shlwapi.BASE + len('leaf.bin'))
            extension = cases[f'{arch}-PathFindExtensionW-unit-offset']
            self.assertEqual(extension['result'], shlwapi.BASE + 4)
            self.assertEqual(extension['legacy']['result'], shlwapi.BASE + 1)
            comparison = cases[f'{arch}-StrCmpIW-less']
            self.assertEqual((comparison['legacy']['result'], comparison['result']), (1, 0xffffffff))
            relative = cases[f'{arch}-PathIsRelativeW-rooted-two-dots']
            self.assertEqual((relative['legacy']['result'], relative['result']), (1, 0))
