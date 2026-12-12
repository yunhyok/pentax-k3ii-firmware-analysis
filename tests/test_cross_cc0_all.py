"""K-3 II cross-group CC0 certificates. SPDX-License-Identifier: GPL-2.0-only"""

from itertools import product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_cc0_all as m
from check_cross_cc0_limits import identify
from verify_isp_numeric import compose, prepare_cc0


def read(name):
    return json.loads((m.DATA / name).read_text(encoding="utf-8"))


class CC0AllTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = read("cross-cc0-all.json")
        engine = m.Engine.load()
        cls.bank, cls.desc = m.products(engine)
        cls.terms = {}
        t = engine.tables
        mats = t["matrices"]
        for e in engine.modes.values():
            if e["number"] not in range(10):
                continue
            for i, key in enumerate(t["saturation_matrix_sets"][e["saturation_matrices"]]):
                stage = compose(mats[key], mats[e["mode_matrix"]])
                for ad in (0, 1):
                    first = compose(t["color_space_matrix"], stage) if ad else stage
                    cls.terms[e["descriptor_index"], i, ad] = first, mats[e["common_matrix"]]

    def test_table_and_counter_coverage(self):
        sel = read("cross-selection.json")
        c = self.r["controls"]
        self.assertEqual(self.r["decoded_sha256"], m.SOURCE)
        self.assertEqual(self.r["selection_sha256"], sel["rgby_sha256"])
        self.assertEqual(c, m.controls(sel, self.desc))
        self.assertEqual((c["counters"], c["settings"], c["rgby_groups"]), (256, 160, 123))
        self.assertEqual(c["selected"], [8, 4, 2, 1, 3, 0, 5, 9, 10])
        self.assertEqual(c["modes"], [5, 4, 2, 1, 3, 9, 8, 6, 7])
        self.assertEqual(c["rgby_groups_used"], [[34, 158, 12, 92], [27, 73, 121], [4], [22]])
        six, four = c["mode6_counters"], c["mode4_counters"]
        self.assertEqual((len(six), len(four)), (17, 36))
        hashes = sel["rgby_sha256_by_counter"]
        self.assertFalse({hashes[k] for k in six} & {hashes[k] for k in four})
        self.assertEqual(self.r["neutral"]["counter_pairs"], 612)
        self.assertEqual(self.r["neutral"]["example_inputs"], [4, 158])
        self.assertEqual(self.r["neutral"]["required_and_sufficient_modes"], [6, 4])
        self.assertIn(4, six)
        self.assertIn(158, four)

    def test_all_witnesses_at_every_gain_using_isp_reference(self):
        c = self.r["controls"]
        high = self.r["free"]["witnesses"]
        low = self.r["neutral"]["without_mode4"]
        self.assertIsNone(self.r["free"]["universal_discriminator"])
        for neutral, plan in ((False, high), (True, low)):
            for counter, d in zip(c["inputs"], c["selected"], strict=True):
                coverage = []
                for row in plan:
                    if row["input"] != counter:
                        continue
                    lo, hi = row["gains"]
                    coverage.extend(range(lo, hi + 1))
                    if neutral and d == 9:
                        self.assertEqual(row["selected"][1], 4)
                    for side, table in (("selected", d), ("initial", 0)):
                        s, i = row[side]
                        self.assertIn(s, range(5))
                        self.assertGreater(lo * m.MULT[s] // 256, 0)
                        terms = self.terms[table, i, 1]
                        for gain in range(lo, hi + 1):
                            self.assertEqual(prepare_cc0(*terms, gain, s), tuple(row["cc0"]))
                expected = ([1] if d != 4 else []) if neutral else list(range(54018, 55347))
                self.assertEqual(coverage, expected)
        self.assertEqual(m.cover(self.bank, 121, 5, 54018, 55346),
                         [w for w in high if w["input"] == 121])
        with self.assertRaises(ValueError):
            m.cover(self.bank, 4, 9, 54018, 54018, neutral=True)

    def test_neutral_bounds_and_variable_gain_counterexample(self):
        n = self.r["neutral"]
        self.assertEqual(m.neutral_overlaps(self.bank, (1, 2, 7, 8, 32769, 65535)), n["mode6_overlaps"])
        self.assertEqual(n["gains_per_side_for_factor_1"], [[1, 7]])
        for ad, row in enumerate(n["mode6_overlaps"]):
            self.assertEqual(row["selected_space"], m.SPACES[ad])
            self.assertEqual(row["initial_space"], m.SPACES[ad])
            expected = {(1, (9, 4, ad))} | {(1, (0, i, ad)) for i in range(5+ad, 8+ad)}
            matches = {(f, k) for f, k in identify(self.bank, row["cc0"])
                       if k[0] == 0 or k[:2] == (9, 4)}
            self.assertEqual(matches, expected)

        def small(d):
            return {prepare_cc0(*self.terms[d, i, ad], f, 4)
                    for f, i, ad in product(range(1, 8), range(9), range(2))}

        self.assertFalse(small(4) & small(0))
        v = n["mode4_first_overlap"]
        self.assertEqual(v["min_max_factor"], 8331)
        # If each input can change gain, even the neutral pair can collide.
        for side, d, gain in (("selected", 4, 3558), ("initial", 0, 8331)):
            self.assertEqual(v[side], {"space": "Adobe RGB", "factor": gain, "index": 8})
            self.assertEqual(prepare_cc0(*self.terms[d, 8, 1], gain, 4), tuple(v["cc0"]))

    def test_pair_bounds_against_direct_selector_search(self):
        gains = (1, 7, 8331, 54017, 54018, 54381, 54382, 55346, 55347, 65535)
        factors = sorted({g * k // 256 for g in gains for k in m.MULT if g * k >= 256} | {3558})
        rows, vibrant = m.pair_bounds(self.bank, factors)
        self.assertEqual(vibrant, self.r["neutral"]["mode4_first_overlap"])
        full = self.r["free"]["all_tables_same_gain"]
        self.assertEqual([b["same_gain"] for b in full], [[], [], [], [[54018, 55346]]])

        def direct(d, ad, g):
            return {prepare_cc0(*self.terms[d, i, ad], g, s) for i, s in product(range(9), range(5))
                    if g * m.MULT[s] >= 256}

        for j, (a, b) in enumerate(product(range(2), repeat=2)):
            for g in gains:
                initial = direct(0, b, g)
                expected = all(direct(d, a, g) & initial for d in (8, 4))
                for result in (rows[j], full[j]):
                    self.assertEqual([result["selected"], result["initial"]], [m.SPACES[a], m.SPACES[b]])
                    self.assertEqual(any(x <= g <= y for x, y in result["same_gain"]), expected)
