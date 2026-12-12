"""Fast checks of the K-3 II CC0 catalog and its inverse. SPDX-License-Identifier: GPL-2.0-only"""

from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_cc0_limits as m
from verify_isp_numeric import clamp_coefficient, compose, prepare_cc0, s16


class CC0Limits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = m.Engine.load()
        cls.bank, cls.desc = m.products(cls.engine)
        cls.record = json.loads((m.DATA / "cross-cc0-limits.json").read_text(encoding="utf-8"))

    def test_record_and_inverse_at_both_row_limits(self):
        self.assertEqual(self.record["decoded_sha256"], m.SOURCE)
        self.assertEqual(self.record["mode_to_descriptor"], {str(k): v for k, v in self.desc.items()})
        probes = m.probes(self.bank)
        self.assertEqual(probes, self.record["probes"])
        self.assertEqual(probes["boundaries"], {
            "395": {"without_interior_row": 1, "unique": 162},
            "523": {"without_interior_row": 14, "unique": 162},
        })
        self.assertEqual([row["matches"] for row in probes["collisions"]], [2, 2, 2, 13, 20])
        result = self.record["survey"]
        self.assertEqual(result["inputs"], 162 * 65536)
        all_inputs, initial = result["all_inputs"], result["initial_inputs"]
        self.assertEqual(result["singletons"], all_inputs["all_parameters"]["unambiguous_inputs"])
        self.assertEqual(all_inputs["all_parameters"]["intervals"][:2], [[9, 743], [746, 825]])
        self.assertEqual(initial["all_parameters"]["intervals"][:2], [[6, 855], [858, 909]])
        self.assertEqual(all_inputs["descriptor"]["intervals"], [[7, 3105]])
        self.assertEqual(all_inputs["initial_or_other"]["intervals"],
                         [[5, 3557], [3573, 4641], [4662, 5660]])
        self.assertEqual(initial["descriptor"]["intervals"], [[5, 8330], [8445, 8991]])
        for scope in (all_inputs, initial):
            for entry in scope.values():
                spans = entry["intervals"]
                self.assertTrue(all(0 <= a <= b < 65536 for a, b in spans))
                self.assertTrue(all(b + 1 < c for (_, b), (c, _) in zip(spans, spans[1:])))
                self.assertEqual(entry["guaranteed_factors"], sum(b - a + 1 for a, b in spans))

    def test_signed_inverse_including_zero_and_wrap(self):
        targets = (-2048, -2047, -1, 0, 1, 2046, 2047)
        for raw in (-32768, -21353, -1, 0, 1054, 32767):
            expected = defaultdict(list)
            for f in range(65536):
                value = clamp_coefficient((abs(raw) * f // 4096) * (-1 if raw < 0 else 1))
                expected[value].append(f)
            for target in targets:
                actual = [f for a, b in m.spans(raw, target) for f in range(a, b)]
                self.assertEqual(actual, expected[target])
        with self.assertRaisesRegex(ValueError, "12-bit"):
            list(m.identify(self.bank, [0] * 8 + [2048]))
        self.assertEqual(list(m.identify(self.bank, [0] * 8 + [1])), [])

    def test_binary_gaps_and_diagonal_sign_change(self):
        for i, lo, hi in ((8, 3558, 3572), (7, 4642, 4661)):
            for f in range(lo - 1, hi + 2):
                obs = m.cc0(self.bank[4, i, True], f)
                shared = any(k[0] == 0 for _, k in m.identify(self.bank, obs))
                self.assertEqual(shared, lo <= f <= hi)
        raw = self.bank[0, 8, True]
        for f, before, after in ((8444, 32765, 2047), (8445, 32769, -2048)):
            unwrapped = 2 * f - sum(int(x * f / 4096) for x in raw[6:8])
            self.assertEqual(unwrapped, before)
            self.assertEqual(m.cc0(raw, f)[8], after)
            self.assertEqual(clamp_coefficient(s16(unwrapped)), after)
        self.assertEqual([r["descriptors"] for r in self.record["probes"]["initial_index8_adobe"]],
                         [[0], [0, 1, 4], [0, 3], [0]])

    def test_reduced_catalog_against_public_isp(self):
        # A separate, uncompressed tuple grouping. Selector 4 gives gain == factor.
        domain = (0, 4, 6, 8, 9, 395, 523, 744, 745, 856, 857, 3106, 3558, 8028,
                  8331, 8444, 8445, 8991, 8992, 32768, 65535)
        t = self.engine.tables
        matrices = t["matrices"]
        groups = defaultdict(list)
        for entry in self.engine.modes.values():
            if entry["number"] >= 9:  # Mode 9 shares mode 0's descriptor.
                continue
            keys = t["saturation_matrix_sets"][entry["saturation_matrices"]]
            for key, adobe in product(keys, (False, True)):
                first = compose(matrices[key], matrices[entry["mode_matrix"]])
                if adobe:
                    first = compose(t["color_space_matrix"], first)
                for f in domain:
                    obs = prepare_cc0(first, matrices[entry["common_matrix"]], f, 4)
                    groups[obs].append((f, entry["descriptor_index"]))
        result = m.survey(self.bank, domain)
        self.assertEqual(result["distinct_matrices"], len(groups))
        self.assertEqual(result["singletons"], sum(len(g) == 1 for g in groups.values()))
        self.assertEqual(result["largest_group"], max(map(len, groups.values())))
        for scope in ("all_inputs", "initial_inputs"):
            for kind, stats in result[scope].items():
                good = []
                for hits in groups.values():
                    if kind == "all_parameters":
                        unique = len(hits) == 1
                    elif kind == "descriptor":
                        unique = len({d for _, d in hits}) == 1
                    else:
                        unique = len({d == 0 for _, d in hits}) == 1
                    if unique:
                        good.extend(f for f, d in hits if scope == "all_inputs" or d == 0)
                width = 162 if scope == "all_inputs" else 18
                self.assertEqual(stats["unambiguous_inputs"], len(good))
                self.assertEqual([f for a, b in stats["intervals"] for f in range(a, b + 1)],
                                 [f for f in domain if good.count(f) == width])
