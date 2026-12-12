"""Independent small-domain checks for K-3 II CC0 pairs. SPDX-License-Identifier: GPL-2.0-only"""

from itertools import combinations, product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_cc0_pairs as m
from verify_isp_numeric import compose, prepare_cc0


def read(name):
    return json.loads((m.DATA / name).read_text(encoding="utf-8"))


class CC0Pairs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        engine = m.Engine.load()
        cls.bank, cls.desc = m.products(engine)
        cls.record = read("cross-cc0-pairs.json")
        cls.ds = sorted(set(cls.desc.values()))
        cls.rows = {}
        t = engine.tables
        mats = t["matrices"]
        for e in engine.modes.values():
            if e["number"] >= 9:
                continue
            for ad in (False, True):
                terms = []
                for key in t["saturation_matrix_sets"][e["saturation_matrices"]]:
                    first = compose(mats[key], mats[e["mode_matrix"]])
                    if ad:
                        first = compose(t["color_space_matrix"], first)
                    terms.append((first, mats[e["common_matrix"]]))
                cls.rows[e["descriptor_index"], ad] = terms

    def row(self, d, f, ad=True):
        # Selector 4 gives factor == gain in the published ISP model.
        return [prepare_cc0(a, b, f, 4) for a, b in self.rows[d, ad]]

    def test_same_rgby_controls(self):
        sel = read("cross-selection.json")
        self.assertEqual(self.record["decoded_sha256"], m.SOURCE)
        self.assertEqual(self.record["selection_sha256"], sel["rgby_sha256"])
        self.assertEqual(self.record["controls"], m.controls(sel, self.desc))
        hashes = sel["rgby_sha256_by_counter"]
        self.assertEqual([i for i, h in enumerate(hashes) if h == hashes[34]], [12, 34, 92, 158])
        self.assertEqual([m.choose(i)[1][0] for i in (34, 158)], [5, 4])

    def test_all_alternatives_have_a_witness(self):
        unresolved = set(combinations(self.ds, 2))
        singles = set(self.ds)
        for w in self.record["adobe_rgb_counterexamples"]:
            initial = set(self.row(0, w["initial_factor"]))
            for d in w["descriptors"]:
                self.assertTrue(initial.intersection(self.row(d, w["selected_factor"])))
                singles.discard(d)
            unresolved.difference_update(combinations(w["descriptors"], 2))
        self.assertEqual(singles, set())
        self.assertEqual(unresolved, {(4, 8)})
        self.assertEqual(self.record["pairs_without_adobe_rgb_counterexample"], [[4, 8]])

    def test_old_controls_can_all_coincide(self):
        # Both 23 and 72 may take the same index. All four cases match.
        for d, i, j in ((4, 8, 7), (5, 8, 8), (0, 8, 6)):
            self.assertEqual(self.row(d, 25334)[i], self.row(0, 36048)[j])
        counts = self.record["unknown_positive_factor_and_space"]
        self.assertEqual([r["factor_pairs"] for r in counts],
                         [0, 0, 0, 122178496, 0, 0, 0, 0, 0, 1486377, 742201, 0])
        for r in counts:
            if not r["factor_pairs"]:
                continue
            f, g = r["example_selected_initial"]
            initial = set(self.row(0, g, r["initial_space"] == "Adobe RGB"))
            for d in r["selected_descriptors"]:
                self.assertTrue(initial.intersection(self.row(d, f, r["selected_space"] == "Adobe RGB")))

    def test_independent_factors_and_zero_remove_guarantee(self):
        self.assertEqual(self.row(8, 1)[0], self.row(0, 1)[0])
        self.assertEqual(self.row(4, 8992)[8], self.row(0, 8992)[8])
        for d, ad in product(self.ds, (False, True)):
            self.assertEqual(set(self.row(d, 0, ad)), {(0,) * 9})
        for domain in ([], [0], [2, 2], [2, 1], [65536]):
            with self.assertRaises(ValueError):
                m.survey(self.bank, domain)

    def test_observation_inverse(self):
        for f, ad in product((1, 128, 8992, 25334, 65535), (False, True)):
            initial = self.row(0, f, ad)
            for picked, a, b in (("initial", initial[0], initial[8]),
                                 ("selected", self.row(8, f, ad)[0], self.row(4, f, ad)[8])):
                result = m.explain_pair(self.bank, a, b)
                self.assertIn((f, m.SPACES[ad]), result[picked])
                self.assertEqual([k for k, v in result.items() if v], [picked])

    def test_reduced_survey_by_direct_ordered_factor_pairs(self):
        # Include all fixed-factor interval boundaries, their neighbors and
        # both factors from each witness. Check without bit masks or packing.
        fixed = self.record["fixed_positive_factor_and_space"]
        values = {1, 128, 65535}
        for fields in fixed.values():
            for spans in fields.values():
                for a, b in spans:
                    values.update((a - 1, a, b, b + 1))
        for r in self.record["unknown_positive_factor_and_space"]:
            values.update(r.get("example_selected_initial", []))
        domain = sorted(v for v in values if 1 <= v <= 65535)
        reduced = m.survey(self.bank, domain)
        sets = {}
        for ad, space in enumerate(m.SPACES):
            for f in domain:
                rows = {d: self.row(d, f, ad) for d in self.ds}
                current = {d: set(row) for d, row in rows.items()}
                sets[space, f] = current
                overlaps = {(a, b) for a, b in combinations(self.ds, 2) if current[a] & current[b]}
                expected = {"all_disjoint": not overlaps, "initial_disjoint": not any(a == 0 for a, _ in overlaps),
                            "selected_4_8_overlap": (4, 8) in overlaps}
                for d in (4, 5, 8):
                    expected[f"initial_vs_{d}_overlap"] = (0, d) in overlaps
                    expected[f"initial_vs_{d}_equal_index_overlap"] = any(
                        x == y for x, y in zip(rows[0], rows[d]))
                for survey in (fixed, reduced["fixed_positive_factor_and_space"]):
                    observed = {k: any(a <= f <= b for a, b in spans) for k, spans in survey[space].items()}
                    self.assertEqual(observed, expected, (space, f))
        for r in reduced["unknown_positive_factor_and_space"]:
            hits = [(f, g) for f, g in product(domain, repeat=2)
                    if all(sets[r["selected_space"], f][d] & sets[r["initial_space"], g][0]
                           for d in r["selected_descriptors"])]
            self.assertEqual(r["factor_pairs"], len(hits))
            self.assertEqual(r.get("example_selected_initial"), list(hits[0]) if hits else None)
