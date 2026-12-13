"""Offline Pixel Shift comparisons. SPDX-License-Identifier: GPL-2.0-only"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_pixel_shift as shift


class PixelShiftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = shift.analyze()
        cls.menu = json.loads((ROOT / "analysis/superresolution-menu.json").read_bytes())

    def test_snapshot(self):
        self.assertEqual(self.report, json.loads((ROOT / "analysis/pixel-shift.json").read_bytes()))

    def test_probe_order_and_subtype(self):
        code = (ROOT / "verify_superresolution_menu.py").read_text(encoding="utf-8")
        for old, new in [("value, subtype=0", "value, subtype=1"),
                         ("run_mode(committed)", "run_mode(committed, subtype=1)"),
                         ("run_mode(profile_value)", "run_mode(profile_value, subtype=1)"),
                         ("run_mode(2, subtype=1)", "run_mode(2, subtype=0)"),
                         ("0x655344, r0=controller", "0x655374, r0=controller"),
                         ("run(0x6F4D98, r0=GLOBAL), 2", "run(0x6F4D98, r0=GLOBAL), 1"),
                         ("(0, OFF, 1, 6)", "(1, OFF, 1, 6)")]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                shift.audit(code.replace(old, new))

    def test_direction_and_bank(self):
        t = self.report["trials"]
        self.assertEqual(t["selection_mode_disagreements_1_based"], [8, 9])
        self.assertEqual(t["unchanged_selection_rows_1_based"], [10])
        self.assertEqual(t["events_seen_in_both_directions"], [6])
        self.assertEqual(sum(map(len, t["missing_change_trials"].values())), 32 - 9)
        self.assertEqual(t["distinct_menu_raw_other_inputs"],
                         [[0, 0, 0, 5], [1, 1, 0, 11], [2, 1, 1, 5]])

    def test_record_drift(self):
        for group, field, bad in [("menu_cases", "bank", 0), ("raw_import_cases", "job_mode", 11),
                                  ("other_value", "subtype", 0)]:
            data = deepcopy(self.menu)
            rows = data["numeric"][group]
            (rows[0] if isinstance(rows, list) else rows)[field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                shift.menu_trials(data)

    def test_fixed_probes(self):
        m = self.report["mode_only"]
        self.assertEqual((m["minimum_probes"], m["minimum_sets"]), (3, 10))
        self.assertEqual(m["example"]["inputs"], [[0, 1, 0], [1, 1, 1], [2, 1, 0]])
        self.assertEqual(m["example"]["predictions"], {
            "primary_eq_1": [5, 11, 5], "primary_eq_1_and_subtype_0": [5, 5, 5],
            "primary_nonzero_and_subtype_0": [5, 5, 11], "mirror_eq_1_and_subtype_0": [11, 5, 11]})

    def test_kind_identification_and_return(self):
        five, eleven = (self.report["preparation"][k] for k in ("5", "11"))
        self.assertEqual(five["minimum_flags_menu_kinds"], ["0x2082"])
        self.assertEqual(five["minimum_flags_kinds_0_to_11"], ["0x2080", "0x2081", "0x2082"])
        self.assertEqual(eleven["minimum_flags_kinds_0_to_11"], ["0x2082"])
        self.assertEqual(five["prefix_rows_1_based"], [6, 20])
        self.assertEqual(eleven["prefix_rows_1_based"], [12, 21])
        self.assertEqual(five["full_return_rows_1_based"], [])
        self.assertEqual(eleven["full_return_rows_1_based"], [3])

    def test_inconsistent_boundaries(self):
        policy = json.loads((ROOT / "analysis/pixel-policy.json").read_bytes())
        capture = json.loads((ROOT / "analysis/capture-prepare.json").read_bytes())
        capture["replay"]["prefix_cases"][19]["end_file_offset"] = 0x655380
        with self.assertRaises(ValueError):
            shift.prepare(policy, capture, {5, 11})


if __name__ == "__main__":
    unittest.main()
