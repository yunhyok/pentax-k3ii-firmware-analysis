"""Public glyph records and counterexamples. SPDX-License-Identifier: GPL-2.0-only"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from math import comb, factorial, prod
from pathlib import Path
from struct import pack
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_ui_glyphs as audit


def read(name):
    return json.loads((ROOT / "analysis" / f"{name}.json").read_bytes())


class GlyphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.analyze()
        cls.raw, cls.color = read("ui-resources"), read("color-ui")
        cls.rows = cls.raw["original_a32"]["text_cases"]
        cls.colors = cls.color["original_a32"]["text_cases"]

    def test_snapshot(self):
        self.assertEqual(self.report, read("ui-glyphs"))
        self.assertEqual(self.report["trials_with_recomputed_output_hash"], 14)
        self.assertEqual(self.report["distinct_output_hashes"], 12)

    def test_terminator_and_byte_order(self):
        for t in self.colors + self.rows[::4]:
            units = [ord(c) - 30 for c in t["label"]] + [0]
            hashed = t.get("prepared_sha256", t.get("output_sha256"))
            self.assertEqual(sha256(pack(f"<{len(units)}H", *units)).hexdigest(), hashed)
            self.assertNotEqual(sha256(pack(f">{len(units)}H", *units)).hexdigest(), hashed)
            self.assertNotEqual(sha256(pack(f"<{len(units)-1}H", *units[:-1])).hexdigest(), hashed)

    def test_equal_lengths(self):
        counts = Counter(t["output_units_including_terminator"] for t in self.rows)
        counts.update(t["units_including_terminator"] for t in self.colors)
        hashes = Counter(t["output_sha256"] for t in self.rows)
        hashes.update(t["prepared_sha256"] for t in self.colors)
        equal = sum(comb(n, 2) for n in counts.values())
        self.assertEqual(equal, self.report["equal_count_pairs"])
        self.assertEqual(equal - sum(comb(n, 2) for n in hashes.values()), 13)
        # PEF at indices 0 and 10 has the same count, but different digests.
        self.assertEqual([t["output_units_including_terminator"] for t in self.rows[4:8:2]], [4, 4])
        self.assertNotEqual(self.rows[4]["output_sha256"], self.rows[6]["output_sha256"])

    def test_assignment_counts_by_multiplicity(self):
        # A permutation preserves an observation iff it stays inside each equal-value group.
        for key, number in (("output_units_including_terminator", 24), ("output_sha256", 6)):
            groups = Counter((t["active_locale_index"], t[key]) for t in self.rows
                             if not t["force_index_zero"])
            self.assertEqual(prod(factorial(n) for n in groups.values()), number)
        model = self.report["raw_source_model"]
        self.assertEqual((model["tested"], model["matching_counts"],
                          model["matching_counts_and_hashes"]), (216, 24, 6))
        self.assertEqual(model["of_those_same_permutation_at_all_indices"], 1)
        empty = self.rows[1::4]
        self.assertEqual(len({r["source"] for r in empty}), 3)
        self.assertEqual({r["output_sha256"] for r in empty}, {sha256(bytes(2)).hexdigest()})

    def test_repeated_allocation_sizes(self):
        logged = []
        repeated = self.report["allocation_check"]["raw_one_based_trials_matching_previous_byte_count"]
        self.assertEqual(repeated, [8, 9, 12])
        for j, row in enumerate(self.rows, 1):
            size = row["output_units_including_terminator"] * 2
            if j not in repeated:
                logged.append(size)
            self.assertEqual(logged[-1], size)

    def test_wrong_values_or_types(self):
        for i, key, value in ((0, "used_locale_index", False), (1, "force_index_zero", 0),
                              (1, "source_unit_bytes", True), (1, "output_units_including_terminator", True),
                              (2, "source_unit_bytes", 1), (6, "source", 0xE0AF5D),
                              (3, "output_sha256", self.rows[2]["output_sha256"])):
            edited = deepcopy(self.raw)
            edited["original_a32"]["text_cases"][i][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit.outputs(edited, True)
        edited = deepcopy(self.color)
        edited["original_a32"]["text_cases"][0]["widget"] += 1
        with self.assertRaises(ValueError):
            audit.outputs(edited, False)

    def test_changed_measurement(self):
        for raw, name, expr in ((True, "ui_resources", "text"), (False, "color_ui", "descriptor")):
            code = (ROOT / f"verify_{name}.py").read_text(encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.harness(code.replace(f'{expr} + 4, "H"', f'{expr} + 4, "I"'), raw)
