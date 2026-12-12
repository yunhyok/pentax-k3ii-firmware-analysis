"""Cross-check K-3 II CC0 drift bounds. SPDX-License-Identifier: GPL-2.0-only"""

from itertools import product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_cc0_drift as m
from verify_isp_numeric import compose, prepare_cc0


def read(name):
    return json.loads((m.DATA / name).read_text(encoding="utf-8"))


class CC0Drift(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = read("cross-cc0-drift.json")
        engine = m.Engine.load()
        cls.bank, cls.desc = m.products(engine)
        cls.terms = {}
        t = engine.tables
        mats = t["matrices"]
        # Use mode 9 itself for the initial table, independent of the merged bank.
        for e in engine.modes.values():
            if e["number"] not in (9, 4, 5):
                continue
            keys = t["saturation_matrix_sets"][e["saturation_matrices"]]
            for i, key in enumerate(keys):
                a = compose(mats[key], mats[e["mode_matrix"]])
                for space in m.SPACES:
                    b = a if space == "sRGB" else compose(t["color_space_matrix"], a)
                    cls.terms[e["descriptor_index"], i, space] = (b, mats[e["common_matrix"]])

    def test_record_and_thresholds(self):
        r = self.record
        sel = read("cross-selection.json")
        self.assertEqual(r["decoded_sha256"], m.SOURCE)
        self.assertEqual(r["selection_sha256"], sel["rgby_sha256"])
        choices = m.controls(sel, self.desc)["selected_descriptors"]
        self.assertEqual([choices["34"], choices["158"], self.desc[9]], [8, 4, 0])
        self.assertEqual([row["shared_matrix_counts"] for row in r["by_space"]],
                         [[2, 0], [1, 2717], [1, 29], [7, 1296]])
        self.assertEqual(r["first_common_bound"], 2586)
        self.assertEqual([e["drifts"] for e in r["minimum_examples"]], [[2586, 1363], [13819, 0]])
        self.assertEqual([e["drifts"] for e in r["without_selector_4"]], [[3555, 8328]])
        self.assertEqual(r["input34_factor_pairs_without_selector_4"], [[1, 1], [2, 2], [3, 3]])
        self.assertEqual(r["equal_factors_per_input"]["drifts"], [8989, 8989])
        self.assertEqual(r["selected_space_changes"]["drifts"], [0, 0])

    def test_all_witnesses_using_isp_and_selector_limits(self):
        r = self.record
        rule = read("isp-paths.json")["CC0_coefficient_math"]["factor"]
        mult = rule["multipliers"] + [rule["fallback_multiplier"]]
        self.assertEqual(r["maximum_factor_without_selector_4"],
                         max(65535 * m // 256 for i, m in enumerate(mult) if i != 4))
        for w in (*r["minimum_examples"], *r["without_selector_4"],
                  r["equal_factors_per_input"], r["selected_space_changes"]):
            for side, ds, gap in zip(("selected", "initial"), ((8, 4), (0, 0)), w["drifts"]):
                args = w[side]
                x, y = args["factors"]
                self.assertEqual(abs(x - y), gap)
                if w != r["selected_space_changes"] or side == "initial":
                    self.assertEqual(len(set(args["spaces"])), 1)
                for j, d in enumerate(ds):
                    terms = self.terms[d, args["indices"][j], args["spaces"][j]]
                    f = args["factors"][j]
                    self.assertIn(f, m.FACTORS)
                    for selector, multiplier in enumerate(mult):
                        gain = (f * 256 + multiplier - 1) // multiplier
                        if gain > 65535:
                            self.assertNotIn(w, r["without_selector_4"])
                            continue
                        self.assertEqual(prepare_cc0(*terms, gain, selector), tuple(w["cc0"][j]))
        shared = r["equal_factors_per_input"]
        self.assertEqual(shared["selected"]["factors"], shared["initial"]["factors"])
        self.assertEqual(r["selected_space_changes"]["selected"]["spaces"], ["Adobe RGB", "sRGB"])

    def test_observation_inverse(self):
        # Reverse the scaling constraints for the two saturated matrices.
        w = self.record["minimum_examples"][0]
        result = m.explain_drift(self.bank, *w["cc0"])
        for k, gap in zip(("selected", "initial"), w["drifts"]):
            self.assertEqual(result[k], {"sRGB": None, "Adobe RGB": (gap, *w[k]["factors"])})
        zero = m.explain_drift(self.bank, (0,) * 9, (0,) * 9)
        self.assertFalse(any(x for case in zero.values() for x in case.values()))
        with self.assertRaises(ValueError):
            m.explain_drift(self.bank, [2048] * 9, [0] * 9)

    def test_nearest_and_invalid_domains(self):
        sets = [[1], [2, 3], [3, 5, 10], [2, 4, 7, 32768, 65535]]
        for a, b in product(sets, repeat=2):
            self.assertEqual(m.nearest(a, b), min((abs(x - y), x, y) for x in a for y in b))
        for invalid in ([], [0], [65536], [2, 2], [2, 1], [True]):
            with self.assertRaises(ValueError):
                list(m.collisions(self.bank, invalid))

    def test_reduced_survey_by_direct_factor_quadruples(self):
        # Cover every reported extremum, plus factors adjacent to the main
        # counterexample. Only a small fraction of all quadruples survive.
        domain = [1, 2, 3, 4, 3558, 8331, 8992, 10144, 12072, 34712, 36829, 36830,
                  38191, 38192, 39550, 40525, 41803, 46335, 46996, 46997, 49581,
                  49582, 49694, 50150, 52886, 59600, 60814, 60815, 65535]
        rows = {(d, s, f): {prepare_cc0(*self.terms[d, i, s], f, 4) for i in range(9)}
                for d, s, f in product((0, 4, 8), m.SPACES, domain)}
        reduced, _ = m.survey(self.bank, 46335, domain)
        for r, full in zip(reduced, self.record["by_space"], strict=True):
            def matches(d):
                return [(f, g) for f, g in product(domain, repeat=2)
                        if rows[d, r["selected_space"], f] & rows[0, r["initial_space"], g]]

            points, short, equal = set(), set(), set()
            for (f, g), (t, u) in product(matches(8), matches(4)):
                gap = abs(f - t), abs(g - u)
                points.add(gap)
                if max(f, g, t, u) <= 46335:
                    short.add(gap)
                if f == g and t == u:
                    equal.add(gap[0])
            for field, hits in (("minimum_bounds", points), ("without_selector_4", short)):
                want = sorted([x, y] for x, y in hits if not any(
                    a <= x and b <= y and (x, y) != (a, b) for a, b in hits))
                self.assertEqual(r[field], want)
                self.assertEqual(full[field], want)
            self.assertEqual(r["equal_factors_per_input"], min(equal, default=None))
            self.assertEqual(full["equal_factors_per_input"], min(equal, default=None))
