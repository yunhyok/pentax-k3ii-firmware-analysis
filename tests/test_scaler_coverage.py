"""Offline checks for the scaler coverage report. SPDX-License-Identifier: GPL-2.0-only"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_scaler_coverage as coverage


class ScalerCoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = [(ROOT / ("verify_" + n.replace("-", "_") + ".py")).read_text(encoding="utf-8")
                       for n in coverage.NAMES]
        cls.inputs = coverage.audit(*cls.sources)

    def setUp(self):
        self.records = [json.loads((ROOT / "analysis" / (n + ".json")).read_bytes())
                        for n in coverage.NAMES]
        self.controller = self.records[0]["original_a32"]
        self.masked, self.cpp = (r["synthetic_a32"] for r in self.records[1:])

    def test_snapshot(self):
        expected = json.loads((ROOT / "analysis/scaler-coverage.json").read_bytes())
        self.assertEqual(coverage.analyze(), expected)
        self.assertEqual(len(expected["input_sha256"]), 6)

    def test_tied_outputs(self):
        grid = coverage.grid_coverage(self.controller)
        self.assertEqual((grid["recorded"], grid["absent"], grid["independent_binary_model"]),
                         (64, 192, 256))
        self.assertEqual(grid["absent_by_mismatch"],
                         {"3e_45_only": 64, "3f_46_only": 64, "both": 64})
        rows = self.controller["cases"]
        rows[0] = rows[1]
        with self.assertRaisesRegex(ValueError, "grid"):
            coverage.grid_coverage(self.controller)

    def test_submission_pointer(self):
        self.controller["cases"][1]["submission"]["fields"][1] += 4
        with self.assertRaisesRegex(ValueError, "request"):
            coverage.grid_coverage(self.controller)

    def test_references_and_ranges(self):
        refs = coverage.boundaries(*self.records)["notification_references"]
        self.assertEqual([(r["event"], r["in_masked_worker_interval"]) for r in refs],
                         [("0x020c0001", True), ("0x020c0002", False)])
        self.records[2]["static"]["ranges"]["scaler_alternate_gate"]["end_exclusive"] = 0x5808A8
        with self.assertRaisesRegex(ValueError, "consumer ranges"):
            coverage.boundaries(*self.records)

    def test_launch_and_jpeg_counts(self):
        replay = coverage.layout_coverage(self.masked, self.cpp, self.inputs)
        self.assertEqual((replay["cpp_loop_rows"], replay["cpp_injected_after_loop"]), (4, 1))
        self.assertEqual(replay["masked_stage_calls_after_injection"], 6)
        self.assertEqual(replay["jpeg_input_triplets_after_injection_and_seeded_completion"],
                         {"equal": 2, "plus_0x10000": 1, "all_zero": 2})
        self.assertEqual(replay["jpeg_only_after_initialized_control"], 0)

    def test_unmatched_second_call(self):
        last = self.masked["layout_cases"][-1]
        last["jpeg_ancillary_inputs"].append(
            {"descriptor": 0x2204, "planes": last["ordinary_plane_triplets"][2]})
        with self.assertRaisesRegex(ValueError, "JPEG order"):
            coverage.layout_coverage(self.masked, self.cpp, self.inputs)

    def test_single_plane_drift(self):
        self.masked["layout_cases"][-1]["auxiliary_plane_triplets"][1][2] -= 8
        with self.assertRaisesRegex(ValueError, "plane deltas"):
            coverage.layout_coverage(self.masked, self.cpp, self.inputs)

    def test_harness_changes(self):
        for i, old, new in [
            (0, "0x45, outputs & 1", "0x45, flags & 1"),
            (0, "write(sp + 0x2C, payload)", "write(sp + 0x2C, other)"),
            (1, "r6=0x020C0002", "r6=notices[0]"),
            (1, "write(job + 0x65, reservation", "write(job + 0x65, 0"),
            (1, "write(scaler + 0x38, 1,", "notices.clear()\n        write(scaler + 0x38, 1,"),
            (1, "write(scaler + 0x38, 1,", "require(notices, [], 'early')\n        write(scaler + 0x38, 1,"),
            (2, "0x5804A0, 0x5804D8", "0x5804A0, 0x5808A8"),
        ]:
            altered = list(self.sources)
            self.assertIn(old, altered[i])
            altered[i] = altered[i].replace(old, new)
            with self.subTest(change=new), self.assertRaises(ValueError):
                coverage.audit(*altered)


if __name__ == "__main__":
    unittest.main()
