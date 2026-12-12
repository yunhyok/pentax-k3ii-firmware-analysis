"""Public-record checks for K-3 II CC0 grouping. SPDX-License-Identifier: GPL-2.0-only"""

from collections import Counter
from itertools import combinations, product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_matrix_groups as matrix


def record(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


class CrossMatrixGroups(unittest.TestCase):
    def test_unique_assignment_required(self):
        weights = {"a": 1, "b": 2}
        self.assertEqual(matrix.fixed_modes(weights, Counter({3: 2, 4: 1})),
                         ({"a": 4, "b": 3}, 4))
        with self.assertRaises(ValueError):
            matrix.fixed_modes({"a": 1, "b": 1}, Counter({3: 1, 4: 1}))
        with self.assertRaises(ValueError):
            matrix.fixed_modes(weights, Counter({3: 4}))

    def test_inconsistent_repeated_record(self):
        data = record("cross-selection.json")
        data["rgby_sha256_by_counter"][5] = data["rgby_sha256_by_counter"][3]
        with self.assertRaisesRegex(ValueError, "unstable record"):
            matrix.partition(data)

    def test_every_index_including_unlocked_reversal(self):
        engine = matrix.Engine.load()
        engine.modes["reversal-film"]["sliders"]["saturation"] = "slider"
        for name, entry in engine.modes.items():
            if entry["number"] < 10:
                for i, adobe in product(range(9), (False, True)):
                    self.assertEqual(matrix.cc0(engine.tables, entry, i, adobe),
                                     tuple(engine.cc0(name, i - 4, adobe_rgb=adobe)))

    def test_observed_groups_and_pair_counts(self):
        groups, counts = matrix.partition(record("cross-selection.json"))
        self.assertEqual((counts["fixed_mode_trials"], counts["solutions"]), (1024, 1))
        pairs = Counter()
        for group in groups:
            for (_, a), (_, b) in combinations(group, 2):
                pairs[tuple(sorted((a, b)))] += 1
        self.assertNotIn((0, 9), pairs)
        self.assertEqual(pairs.pop((6, 6)), 20)
        self.assertEqual(sum(pairs.values()), 33)
        self.assertEqual(sum(len(g) > 1 and g[0][1] != 6 for g in groups), 20)
        self.assertEqual(sum(len(g) > 1 and g[0][1] == 6 for g in groups), 6)

    def test_results(self):
        result = matrix.analyze()
        self.assertEqual(result, record("cross-matrix-groups.json"))
        for space, minimum in (("srgb", 7), ("adobe_rgb", 8)):
            summary = result[space]
            self.assertEqual(summary["overlapping_mode_pairs"], [[0, 9]])
            self.assertEqual(summary["index_comparisons"], 53 * 9 * 9)
            self.assertEqual(summary["disjoint_cc0_pairs"], 33)
            self.assertEqual(summary["distinct_rgby_cc0_free_indices"], {"min": 149, "max": 160})
            self.assertEqual(summary["example"]["min_unequal_cells"], minimum)
