"""CC0 across one K-3 II RGBY group. SPDX-License-Identifier: GPL-2.0-only"""

from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_cc0_quartet as m
from verify_isp_numeric import compose, prepare_cc0


def read(name):
    return json.loads((m.DATA / name).read_text(encoding="utf-8"))


class CC0Quartet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = read("cross-cc0-quartet.json")
        engine = m.Engine.load()
        cls.bank, cls.desc = m.products(engine)
        # Form the operands separately from the survey, using the ISP reference.
        t = engine.tables
        mats = t["matrices"]
        cls.terms = {}
        for e in engine.modes.values():
            if e["number"] not in (9, 5, 4, 2, 1):
                continue
            for i, key in enumerate(t["saturation_matrix_sets"][e["saturation_matrices"]]):
                stage = compose(mats[key], mats[e["mode_matrix"]])
                cls.terms[e["descriptor_index"], i] = (compose(t["color_space_matrix"], stage),
                                                       mats[e["common_matrix"]])

    def test_baseline_and_group(self):
        sel = read("cross-selection.json")
        prior = read("cross-cc0-gain.json")
        r = self.record
        self.assertEqual(r["decoded_sha256"], m.SOURCE)
        self.assertEqual(r["selection_sha256"], sel["rgby_sha256"])
        self.assertEqual(r["controls"], m.controls(sel, self.desc))
        self.assertEqual(r["controls"]["inputs"], [34, 158, 12, 92])
        self.assertEqual(r["controls"]["modes"], [5, 4, 2, 1])
        self.assertEqual(r["controls"]["selected"], [8, 4, 2, 1])
        self.assertEqual(r["controls"]["initial"], [0]*4)
        self.assertEqual(r["pair_spaces"], [list(x) for x in product(m.SPACES, repeat=2)])
        self.assertEqual(r["pair_counts"], [0, 0, 0, 123])
        self.assertEqual(r["sorted_pairs_le_i16_sha256"], prior["positive"]["sorted_pairs_le_i16_sha256"])

    def test_counts_and_diagnostics(self):
        a, b, c = self.record["extensions"]
        for row, extra, count, bounds, same in zip((a, b, c), ([12], [92], [12, 92]),
                (229, 868, 1776), ([1, 57], [2, 403], [2, 1040]), (2, 5, 10)):
            self.assertEqual(row["inputs"], [34, 158] + extra)
            self.assertEqual(row["extendible_pairs"], 123)
            self.assertEqual(row["tuples"], count)
            self.assertEqual(row["extensions_per_pair"], bounds)
            self.assertEqual(row["same_gain"], same)
        self.assertEqual(a["same_selectors"], {"34": 164, "12": 171, "34,12": 1})
        self.assertEqual(b["same_selectors"], {"34": 547, "92": 571, "34,92": 0})
        self.assertEqual(c["same_selectors"]["34,12"], 5)
        self.assertEqual(c["same_selectors"]["34,92"], 0)
        self.assertEqual(c["interior_coefficients"], {"0": 92, "1": 1684})
        self.assertEqual(self.record["combining_triples"], dict(candidates=24017, both=1776,
                         selected_only=97, initial_only=932, neither=21212))

    def test_witnesses_with_isp_reference(self):
        both = self.record["change_one_coefficient"]["both"]
        triple = self.record["same_selectors_34_12"]
        self.assertEqual(len(set(map(tuple, both["cc0"]))), 4)
        for name, ds in (("selected", m.DESCS), ("initial", (0,)*4)):
            self.assertEqual(both[name]["gain"], 54018)
            self.assertEqual(triple[name]["selectors"][::2], [4, 0])
            for w in (both, triple):
                side = w[name]
                for j, matrix in enumerate(w["cc0"]):
                    terms = self.terms[ds[j], side["indices"][j]]
                    g, s = side["gain"], side["selectors"][j]
                    self.assertEqual(g * m.MULT[s] // 256, side["factors"][j])
                    self.assertEqual(prepare_cc0(*terms, g, s), tuple(matrix))

    def test_changed_coefficient_by_separate_inverse(self):
        contrast = self.record["change_one_coefficient"]
        obs = {k: list(v) for k, v in zip(m.INPUTS, contrast["both"]["cc0"], strict=True)}
        change = contrast["initial_only"]
        self.assertEqual((change["input"], change["coefficient_one_based"], change["new_value"]),
                         (92, 6, 2047))
        self.assertEqual(obs[92][5], -2048)
        obs[92][5] = 2047
        self.assertEqual(change["gains_together"], {"selected": [], "initial": [[54018, 55346]]})
        for omit, key in ((92, "gains_with_12"), (12, "gains_with_changed_92"), (None, "gains_together")):
            result = m.explain(self.bank, {c: v for c, v in obs.items() if c != omit})
            for name, options in result.items():
                self.assertEqual(options, {"sRGB": [], "Adobe RGB": change[key][name]})

    def test_inverse_selector_constraints_and_zero(self):
        w = self.record["same_selectors_34_12"]
        obs = dict(zip(w["inputs"], w["cc0"], strict=True))
        result = m.explain(self.bank, obs, {34: 4, 12: 0})
        for name, values in result.items():
            self.assertTrue(any(a <= w[name]["gain"] <= b for a, b in values["Adobe RGB"]))
        with self.assertRaises(ValueError):
            m.explain(self.bank, obs, {92: 2})
        with self.assertRaises(ValueError):
            m.explain(self.bank, obs, {34: 5})
        zero = m.explain(self.bank, {34: [0]*9, 158: [0]*9})
        self.assertFalse(any(v for spaces in zero.values() for v in spaces.values()))

    def test_small_domain_against_direct_cartesian_product(self):
        gains = (38192, 49582, 51202, 51870, 54018, 55346, 55347, 58366)
        factors = sorted({g * n // 256 for g in gains for n in m.MULT})
        mask = sum(1 << g for g in gains)
        shared = next(r for a, b, r in m.collisions(self.bank, factors, m.DESCS) if a == b == 1)
        one, _ = m.extend({(): (mask, mask)}, shared[0])
        pairs, _ = m.extend(one, shared[1])
        left, _ = m.extend(pairs, shared[2])
        right, _ = m.extend(pairs, shared[3])
        joint, counts = m.join(left, right)
        self.assertTrue(joint)
        self.assertGreater(counts["candidates"], len(joint))

        # Prune impossible individual matrices, then form full tuples at each gain.
        rows = {(d, g): {prepare_cc0(*self.terms[d, i], g, s) for i, s in product(range(9), range(5))}
                for d, g in product((0,) + m.DESCS, gains)}
        all_rows = {d: set.union(*(rows[d, g] for g in gains)) for d in (0,) + m.DESCS}
        common = [all_rows[d] & all_rows[0] for d in m.DESCS]

        def forward(ds):
            possible = defaultdict(int)
            for g in gains:
                for seq in product(*(rows[d, g] & choices for d, choices in zip(ds, common))):
                    possible[seq] |= 1 << g
            return possible

        selected, initial = forward(m.DESCS), forward((0,)*4)
        expected = {k: (selected[k], initial[k]) for k in selected.keys() & initial.keys()}
        self.assertEqual(joint, expected)
