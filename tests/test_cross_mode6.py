"""Independent finite checks for mode 6. SPDX-License-Identifier: GPL-2.0-only"""

from itertools import combinations, product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_mode6 as m
from k3ii_color_engine import Engine


class Mode6(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((m.DATA / "cross-selection.json").read_text())
        cls.rows = {i: (r[5], r[1], r[2]) for i in range(256)
                    if (r := m.choose(i)[1]) and r[0] == 6}
        cls.result = m.analyze()

    def test_published_counts(self):
        self.assertEqual(self.result, json.loads((m.DATA / "cross-mode6.json").read_text()))
        for key, counts in (("same_rgby", (20, 536, 13)), ("all", (136, 5066, 1))):
            data = self.result[key]
            self.assertEqual((data["pairs"], data["patterns"], data["ambiguous_nonconstant"]), counts)
        self.assertEqual(list(self.result["all"]["by_field"].values()), [52, 4140, 877])

    def test_bad_mode_coverage(self):
        with self.assertRaisesRegex(ValueError, "mode 6"):
            m.samples({**self.record, "mode_counts": {"6": 18}})

    def test_binary_projections_independently_bound_all_plans(self):
        # Every bipartition and its complement give the same pairwise equality.
        # Even this subset of all possible outputs rules out 12 inputs.
        masks = set()
        for col in range(3):
            values = [row[col] for row in self.rows.values()]
            for assignment in product((0, 1), repeat=len(set(values))):
                labels = dict(zip(sorted(set(values)), assignment))
                masks.add(sum(labels[v] << j for j, v in enumerate(values)))
        self.assertEqual(len(masks), 410)

        def preserving(n):
            for ids in combinations(range(len(self.rows)), n):
                selected = sum(1 << j for j in ids)
                if len({mask & selected for mask in masks}) == len(masks):
                    yield [list(self.rows)[j] for j in ids]

        self.assertEqual(list(preserving(12)), [])
        plans = list(preserving(13))
        self.assertEqual(len(plans), 14)
        self.assertEqual(plans[0], self.result["complete_plan"]["example"])

    def test_counterexamples_with_model_matrices(self):
        engine = Engine.load()
        mode = "reversal-film"
        engine.modes[mode]["sliders"].update(hue="slider", saturation="slider")
        hashes = self.record["rgby_sha256_by_counter"]
        for matrix in (engine.yc, engine.cc0, lambda m, s: engine.cc0(m, s, adobe_rgb=True)):
            first, other = matrix(mode, 0), matrix(mode, 1)
            self.assertNotEqual(first, other)
            a = {i: other if y == 7 else first for i, (_, y, z) in self.rows.items()}
            b = {i: other if z == 6 else first for i, (_, y, z) in self.rows.items()}
            self.assertEqual(a, b)
            self.assertEqual([i for i in a if a[i] != first], [117])
            hidden = {i: other if y in (2, 7) else first for i, (_, y, z) in self.rows.items()}
            self.assertTrue(all(hidden[i] == hidden[j] for i, j in combinations(hidden, 2)
                                if hashes[i] == hashes[j]))
            self.assertNotEqual(hidden[4], hidden[117])

    def test_separate_injective_signatures(self):
        probe = json.loads((m.DATA / "cross-yc-groups.json").read_text())["mode6_probe"]
        checks = probe["comparisons"]
        signatures = {(True,) * len(checks)}
        for k in range(3):
            signatures.add(tuple(self.rows[i][k] == self.rows[j][k] for i, j in checks))
        assignments = list(product(signatures, repeat=2))
        self.assertEqual(len(assignments), 16)
        self.assertEqual(len({tuple(x and y for x, y in zip(a, b)) for a, b in assignments}), 5)
