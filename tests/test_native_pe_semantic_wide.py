import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

from native_pe_semantic_wide import (
    CORPUS, NEGATIVE_LABELS, POINTER_EXPORTS, PROFILE, controls, diagnostics, identity,
    publish_evidence, reference, require_dispatch,
)
from native_pe_semantic_proofs import CHECKERS
from native_pe_semantic_evidence import FAMILIES
from native_pe_wide_guest import CDECL_EXPORTS, program
from native_pe_semantic_strlen import load


def row(module, export, architecture, **dispatch):
    settings = dict(dispatch='model', callable=True, argc=2, convention='cdecl',
                    return_type='pointer')
    settings.update(dispatch)
    return dict(module=module, export=export, kind='function', architecture=architecture,
                source_fingerprint='f' * 64, rust_dispatch=settings,
                reference_sources=[dict(source='src/emumee/winstrings.py', module=module,
                                        export=export, argc=settings['argc'],
                                        convention=settings['convention'])])


class WideSemanticProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frozen = reference()
        cls.controls = controls(cls.frozen)

    def test_family_is_registered_for_publication_and_independent_rechecking(self):
        self.assertIn('wide', FAMILIES)
        self.assertEqual(CHECKERS[PROFILE], 'native_pe_semantic_wide')

    def test_every_contract_identity_has_contained_controls_and_a_negative_control(self):
        contained = list(self.controls.values())
        self.assertEqual({identity(case) for case in contained},
                         {tuple(key) for key in self.frozen['contracts']})
        self.assertEqual(len(contained), 228)
        # No observation is withheld from the submitted route in this family.
        self.assertEqual(len(self.frozen['cases']) - len(contained), 0)
        by_identity = {}
        for case in contained:
            by_identity.setdefault(identity(case), []).append(case['label'])
        self.assertEqual(len(by_identity), 16)
        for key, labels in by_identity.items():
            with self.subTest(contract=key):
                negatives = [label for label in labels if label.startswith(NEGATIVE_LABELS)]
                self.assertTrue(negatives)
                # The lead-byte probe answers without reading guest memory, so
                # its negative control is an unreadable mapping, not a failure.
                if key[1] == 'IsDBCSLeadByte':
                    self.assertEqual(negatives, ['unreadable-mapping'])

    def test_diagnostics_replace_only_the_import_prefix(self):
        case = next(c for c in self.frozen['cases']
                    if c['export'] == 'wcsncmp' and c['label'] == 'exceeds-limit')
        self.assertEqual(diagnostics(case), ['wcsncmp: comparison exceeds limit'])
        self.assertEqual(diagnostics(next(c for c in self.frozen['cases']
                                          if c['label'] == 'equal-distinct')), [])
        foreign = copy.deepcopy(case)
        foreign['legacy_diagnostics'] = ['other.wcsncmp: comparison exceeds limit']
        with self.assertRaises(AssertionError):
            diagnostics(foreign)
        inconsistent = copy.deepcopy(case)
        inconsistent['unsupported'] = False
        with self.assertRaises(AssertionError):
            diagnostics(inconsistent)

    def test_dispatch_requirements_reject_a_changed_abi_or_route(self):
        pairs = {('ucrtbase', 'wcschr'): dict(),
                 ('msvcrt', 'wcsncmp'): dict(argc=3, return_type='u32'),
                 ('kernel32', 'IsDBCSLeadByte'): dict(argc=1, return_type='u32',
                                                      convention='stdcall')}
        for (module, export), overrides in pairs.items():
            related = [(name, case) for name, case in self.controls.items()
                       if case['module'] == module and case['export'] == export
                       and case['width'] == 4]
            good = row(module, export, 'x86', **overrides)
            with self.subTest(module=module, export=export):
                require_dispatch(good, related)
                self.assertEqual(export in CDECL_EXPORTS,
                                 good['rust_dispatch']['convention'] == 'cdecl')
                self.assertEqual(export in POINTER_EXPORTS,
                                 good['rust_dispatch']['return_type'] == 'pointer')
                for broken in (dict(dispatch='unmodeled'), dict(callable=False),
                               dict(argc=5), dict(convention='fastcall'),
                               dict(return_type='void')):
                    with self.assertRaises(AssertionError):
                        require_dispatch(row(module, export, 'x86', **{**overrides, **broken}), related)
                unrelated = row(module, export, 'x86', **overrides)
                unrelated['reference_sources'] = [dict(source='src/emumee/crt.py', module=module,
                                                       export=export, argc=overrides.get('argc', 2),
                                                       convention='cdecl')]
                with self.assertRaises(AssertionError):
                    require_dispatch(unrelated, related)

    def test_publication_requires_the_atomic_family_publisher(self):
        with self.assertRaisesRegex(AssertionError, 'atomic family publisher'):
            publish_evidence(Path('.'), Path('.'), Path('.'))

    def test_contained_programs_are_distinct_and_fit_one_code_page(self):
        template = (b'MZ' + bytes(510)) * 50
        emitted = {}
        for name, case in self.controls.items():
            if case['width'] != 4 or case['module'] not in ('ucrtbase', 'kernel32'):
                continue
            image = program(case, template)
            emitted[name] = image
            with self.subTest(case=case['label'], export=case['export']):
                self.assertEqual(len(image), 0x6200)
        self.assertEqual(len(set(emitted.values())), len(emitted))
        # The two bound controls carry the guest's own arena fill.
        filled = [case['label'] for name, case in self.controls.items()
                  if name in emitted and case['fill'] is not None]
        self.assertEqual(sorted(set(filled)), ['exceeds-limit'])

    def test_corpus_is_the_published_baseline_artifact(self):
        self.assertEqual(load(CORPUS)['contracts'], self.frozen['contracts'])
        self.assertTrue(CORPUS.is_file() and CORPUS.name.endswith('.json'))


if __name__ == '__main__':
    unittest.main()
