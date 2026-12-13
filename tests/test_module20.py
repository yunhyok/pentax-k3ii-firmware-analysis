"""PC record comparisons for module 20. SPDX-License-Identifier: GPL-2.0-only"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_module20 as m20


class Module20Tests(unittest.TestCase):
    def setUp(self):
        self.data = [json.loads((ROOT / "analysis" / (name + ".json")).read_bytes())
                     for name in m20.NAMES]

    def test_snapshot_and_return(self):
        report = m20.analyze()
        self.assertEqual(report, json.loads((ROOT / "analysis/module20.json").read_bytes()))
        row = report["prepare11"]
        self.assertEqual((row["position_1_based"], row["virtual_entries"]), (14, 16))
        self.assertEqual(row["later_entries_including_tail"],
                         ["0x65fc48", "0x65fd88", "0x654ebc", "0x654eb8"])

    def test_return_path_missing_entry(self):
        self.data[0]["replay"]["whole_prepare"]["returned_cases"][2]["call_path"].pop(-3)
        with self.assertRaisesRegex(ValueError, "return path"):
            m20.compare(*self.data)

    def test_same_mask_different_modes(self):
        rows = m20.compare(*self.data)["compatible_inputs_only"]
        self.assertEqual(rows["0x40"], {"mask_matches": 7, "also_2080_eq_1": 6,
                                        "remaining_modes": [11],
                                        "excluded_mode_layout_enum": [[0, 1, 3]]})
        self.assertEqual(rows["0x4"]["remaining_modes"], [5, 7])

    def test_repeated_grid_cell(self):
        cells = self.data[1]["original_a32"]["mask_cases"]
        cells[-1] = cells[-2]
        with self.assertRaisesRegex(ValueError, "grid"):
            m20.compare(*self.data)

    def test_completion_ranges(self):
        self.data[3]["range_hashes"]["module20_mask_update"]["end_exclusive"] += 4
        with self.assertRaisesRegex(ValueError, "completion range"):
            m20.compare(*self.data)

    def test_aliases_and_separated_control(self):
        current = m20.layout(0x2000, 0x16470)
        self.assertEqual(current["overlapping_extent_pairs"], 10)
        self.assertEqual(current["owner_offset_other_slot_shared_bytes"],
                         [[0, "0x20b4", 1, 8, 1], [0, "0x20d0", 1, 15, 4],
                          [1, "0x20c4", 2, 12, 4], [2, "0x20c4", 3, 12, 4],
                          [3, "0x20c4", 4, 12, 4]])
        self.assertEqual(current["distinct_plane_fields_disjoint_from_controls"], 18)
        separate = m20.layout(0x18000, 0x16470)
        self.assertEqual(separate["overlapping_extent_pairs"], 0)
        self.assertFalse(separate["owner_offset_other_slot_shared_bytes"])
        with self.assertRaisesRegex(ValueError, "control/plane overlap"):
            m20.layout(0x20B4 - 0x13C, 0x16470)

    def test_harness_changes(self):
        sources = [(ROOT / ("verify_" + name.replace("-", "_") + ".py")).read_text(encoding="utf-8")
                   for name in m20.NAMES]
        for i, old, new in [(1, "before, 1)", "after, 1)"),
                            (2, "job + 0x2000 *", "job + 0x18000 *"),
                            (2, 'write(job + 0x20B4, mask', 'read(job + 0x2080)\n        write(job + 0x20B4, mask'),
                            (3, "0x65DD90, 0x65DD14", "0x65DC34, 0x65DD14")]:
            altered = sources.copy()
            altered[i] = altered[i].replace(old, new)
            with self.subTest(old=old), self.assertRaises(ValueError):
                m20.audit(altered)


if __name__ == "__main__":
    unittest.main()
