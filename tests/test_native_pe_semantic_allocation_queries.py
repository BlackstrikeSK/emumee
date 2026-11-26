import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

from native_pe_semantic_allocation_queries import controls, identity


class AllocationQueryProofTests(unittest.TestCase):
    def test_frozen_differences_separate_permissions_and_range_geometry(self):
        cases = controls()
        self.assertEqual(len({identity(case) for case in cases.values()}), 6)
        self.assertEqual(sum(len(case['vectors']) for case in cases.values()), 62)
        for case in cases.values():
            rows = {row['label']: row for row in case['vectors']}
            if case['export'] == 'HeapSetInformation':
                self.assertEqual((rows['unknown-heap']['legacy'], rows['unknown-heap']['expected']), (1, 0))
            else:
                self.assertEqual((rows['gap-between-endpoints']['legacy'], rows['gap-between-endpoints']['expected']),
                                 (0, 1))
                self.assertEqual(rows['read-only']['expected'], int(case['export'] == 'IsBadWritePtr'))
