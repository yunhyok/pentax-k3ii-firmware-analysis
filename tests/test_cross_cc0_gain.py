"""Gain and multiplier checks for K-3 II CC0. SPDX-License-Identifier: GPL-2.0-only"""

from collections import defaultdict
from functools import cache
from itertools import product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_cc0_gain as m
from verify_isp_numeric import compose, prepare_cc0


def read(name):
    return json.loads((m.DATA / name).read_text(encoding="utf-8"))


class CC0Gain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = read("cross-cc0-gain.json")
        cls.pos = cls.record["positive"]
        engine = m.Engine.load()
        cls.bank, cls.desc = m.products(engine)
        t = engine.tables
        mats = t["matrices"]
        cls.terms = {}
        for e in engine.modes.values():
            if e["number"] not in (4, 5, 9):
                continue
            for i, key in enumerate(t["saturation_matrix_sets"][e["saturation_matrices"]]):
                a = compose(mats[key], mats[e["mode_matrix"]])
                for s in m.SPACES:
                    b = a if s == "sRGB" else compose(t["color_space_matrix"], a)
                    cls.terms[e["descriptor_index"], i, s] = (b, mats[e["common_matrix"]])

    def test_scope_and_overlap(self):
        sel = read("cross-selection.json")
        self.assertEqual(self.record["decoded_sha256"], m.SOURCE)
        self.assertEqual(self.record["selection_sha256"], sel["rgby_sha256"])
        mapping = m.controls(sel, self.desc)["selected_descriptors"]
        self.assertEqual((mapping["34"], mapping["158"], self.desc[9]), (8, 4, 0))
        self.assertEqual([(r["selected"], r["initial"]) for r in self.record["by_space"]],
                         list(product(m.SPACES, repeat=2)))
        for r, pos, mixed in zip(self.record["by_space"], (0, 0, 0, 123), (2, 1, 1, 3), strict=True):
            self.assertEqual(r["matrix_pairs"], dict(positive=pos, zero34=0, zero158=mixed, both_zero=1))
        self.assertEqual(self.pos["minimum_selected_gain"], 49582)
        for k, size, same34, fixed in (("allow_unchanged", 21, 102, [3, 4]),
                                       ("require_change_in_both", 17, 100, [])):
            row = self.pos[k]
            self.assertEqual(row["selector_patterns"], size)
            self.assertEqual(row["selected_selectors"], [[4, 0], [4, 2], [4, 3]])
            self.assertEqual(row["unchanged_initial_classes"], fixed)
            self.assertEqual(row["matrix_pairs"], dict(any=123, same_selector34=same34,
                             same_selector158=3, same_selectors=0, same_gain=1))

    def test_gain_masks_against_forward_arithmetic(self):
        rule = read("isp-paths.json")["CC0_coefficient_math"]["factor"]
        self.assertEqual(rule["multipliers"], list(m.MULT))
        self.assertEqual(rule["fallback_multiplier"], m.MULT[2])
        sample = {0, 1, 3, 4, 5, 12395, 13504, 16383, 16384, 32768, 38192, 39131,
                  46335, 46336, 49582, 54018, 54380, 55346, 65534, 65535}
        masks = m.gain_masks(sorted(sample))
        for selector, multiplier in enumerate(rule["multipliers"]):
            expected = {g for g in range(65536) if g * multiplier // rule["divisor"] in sample}
            actual = {g for a, b in m.intervals(masks[selector]) for g in range(a, b + 1)}
            self.assertEqual(actual, expected)
        self.assertEqual(m.gain_masks([]), {})
        self.assertEqual(m.intervals(0), [])
        for invalid in ([-1], [False], [1, 1], [4, 2], [65536]):
            with self.assertRaises(ValueError):
                m.gain_masks(invalid)

    def test_examples_with_separate_isp_model(self):
        for w, gains in ((self.pos["minimum_same_gain"], (54018, 54018)),
                         (self.pos["minimum_max_gain"], (49582, 38192)),
                         (self.record["zero158_same_settings"], (1, 1))):
            for (name, ds), gain in zip(m.SIDES, gains):
                side = w[name]
                self.assertEqual(side["gain"], gain)
                self.assertNotEqual(*side["selectors"])
                for j, d in enumerate(ds):
                    terms = self.terms[d, side["indices"][j], side["space"]]
                    selector = side["selectors"][j]
                    self.assertEqual(gain * m.MULT[selector] // 256, side["factors"][j])
                    self.assertEqual(prepare_cc0(*terms, gain, selector), tuple(w["cc0"][j]))
                    for fallback in (5, 65535):
                        self.assertEqual(prepare_cc0(*terms, gain, fallback), prepare_cc0(*terms, gain, 2))

    def test_inverse_and_known_gain_boundaries(self):
        inv = m.explain_gain(self.bank, *self.pos["minimum_same_gain"]["cc0"])
        u, v = (inv[name]["Adobe RGB"] for name, _ in m.SIDES)
        self.assertFalse(u.keys() & v.keys())
        joint = {(p, q): [[max(a, c), min(b, d)] for a, b in x for c, d in y if max(a, c) <= min(b, d)]
                 for (p, x), (q, y) in product(u.items(), v.items())}
        expected = {((4, 0), (3, 0)): [[54018, 55346]], ((4, 3), (3, 0)): [[54380, 55346]]}
        self.assertEqual({k: w for k, w in joint.items() if w}, expected)
        for k in ("allow_unchanged", "require_change_in_both"):
            self.assertEqual({(tuple(r["selected"]), tuple(r["initial"])): r["gains"]
                              for r in self.pos[k]["same_gain_intervals"]}, expected)
        inv = m.explain_gain(self.bank, m.ZERO, m.ZERO)
        for name, _ in m.SIDES:
            for s in m.SPACES:
                self.assertEqual(inv[name][s][0, 0], [[0, 3]])
                self.assertEqual(inv[name][s][4, 0], [[0, 0]])
        with self.assertRaises(ValueError):
            m.explain_gain(self.bank, m.ZERO, [2048] * 9)

    def test_ambiguous_first_observations(self):
        rows = self.pos["first_matrices_adobe_rgb"]
        self.assertEqual(len(rows), 3)
        for r in rows:
            self.assertEqual(set(r["cc0"]), {-2048, 2047})
            self.assertTrue(set(r["indices"]["selected"]).isdisjoint(r["indices"]["initial"]))
            for name, (d, _) in m.SIDES:
                sub = {k: v for k, v in self.bank.items() if k[0] == d and k[2]}
                self.assertEqual(sorted({k[1] for _, k in m.identify(sub, r["cc0"])}), r["indices"][name])

    def test_reduced_catalog_by_direct_gain_enumeration(self):
        gains = [0, 1, 2, 3, 4, 38192, 49582, 54017, 54018, 54379, 54380, 55346, 55347,
                 58366, 61256, 64433, 65535]
        domain = sorted({g * n // 256 for g in gains for n in m.MULT} - {0})

        @cache
        def direct(ds, space):
            out = defaultdict(lambda: defaultdict(int))
            for j, g in enumerate(gains):
                rows = [[{prepare_cc0(*self.terms[d, i, space], g, s) for i in range(9)}
                         for s in range(5)] for d in ds]
                for x, y in product(range(5), repeat=2):
                    for pair in product(rows[0][x], rows[1][y]):
                        out[pair][x, y] |= 1 << j
            return out

        def restrict(options):
            small = {k: sum(1 << j for j, g in enumerate(gains) if (v >> g) & 1)
                     for k, v in options.items()}
            return {k: v for k, v in small.items() if v}

        for ad, other, (a, b) in m.collisions(self.bank, domain):
            a[m.ZERO] = b[m.ZERO] = ([0], [0])
            left, right = direct((8, 4), m.SPACES[ad]), direct((0, 0), m.SPACES[other])
            got = {}
            for pair, u, v in m.observations(a, b):
                x, y = restrict(u), restrict(v)
                if x and y:
                    got[pair] = x, y
            want = {pair: (dict(left[pair]), dict(right[pair])) for pair in left.keys() & right.keys()}
            self.assertEqual(got, want)
