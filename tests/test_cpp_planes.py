"""Check CPP plane comparisons against independent counterexamples.

SPDX-License-Identifier: GPL-2.0-only
"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cpp_planes as cpp


class PlaneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = [(ROOT / p).read_text(encoding="utf-8") for p in cpp.FILES[4:]]
        cls.inputs = cpp.audit(*cls.sources)

    def setUp(self):
        self.records = [json.loads((ROOT / p).read_bytes()) for p in cpp.FILES[:4]]

    def test_snapshot(self):
        actual = (json.dumps(cpp.analyze(), indent=2) + "\n").encode()
        self.assertEqual(actual, (ROOT / "analysis/cpp-planes.json").read_bytes())

    def test_grouping_and_repeated_values(self):
        report = cpp.compare(*self.records, self.inputs)
        self.assertEqual(report["case_numbers_from_one"], {
            "built": {"direct": [1, 5], "masked": [2, 3, 4]},
            "seeded": {"direct": [7], "masked": [8]}})
        self.assertEqual(report["gate_closed_cases"], [6])
        self.assertEqual(report["alternate_passes"], 11)
        self.assertEqual(report["equal_to_previous_readback_case_and_zero_based_pass"],
                         [[2, 0], [3, 0]])
        self.assertEqual(report["buffer_history"]["mask_pairs"], [[4, 8], [64, 128]])

    def test_power_of_two_bounds(self):
        # A low residue of 7 excludes spacing <= 4. A preserved bit 5 excludes >= 64.
        self.assertEqual(cpp.matches([(0x11400007, 0x11400000), (0x11000160, 0x11000160)]),
                         [8, 16, 32])
        report = cpp.compare(*self.records, self.inputs)
        self.assertEqual(report["alternate_alignment_bytes"], [8, 16, 32])
        self.assertEqual(report["b2y_with_handoff_and_direct_controls"],
                         {"comparisons": 45, "alignment_bytes": [8, 16, 32]})
        self.assertEqual(report["separate_jpeg_codec"],
                         {"comparisons": 8, "alignment_bytes": [2**n for n in range(4, 13)]})

    def test_discriminating_controls(self):
        cases = cpp.predictions()
        self.assertEqual([int(r["b2y_if_8"][0], 16) for r in cases],
                         [0x11000160, 0x11200038, 0x11200018, 0x11010160])
        for row in cases[1:3]:
            for x, y in zip(row["payload"], row["b2y_if_8"]):
                self.assertEqual(cpp.matches([(int(x, 16), int(y, 16))]), [8])
        for base in range(0x1000, 0x1040):
            pos, result = base, []
            for delta in (0, 133, 66):
                pos = (((pos + delta + 31) & ~31) + 3 * 11 + 31) & ~31
                result.append(pos)
            self.assertEqual(cpp.planes(base), result)

    def test_probe_edits(self):
        for i, old, new in [
            (0, "write(job + 0x2358,", "write(job + 0x2354,"),
            (0, "passes = []", "passes = []\n        write(0x20022440, 0)"),
            (0, '"planes": expected', '"planes": mmio'),
            (1, "r5=job + 0x2000", "r5=secondary + 0x2000"),
            (2, "run(0x6597E0,", "run(0x659790,"),
            (3, "fp=cpp)", "fp=blend)"),
        ]:
            src = self.sources.copy()
            self.assertIn(old, src[i])
            src[i] = src[i].replace(old, new)
            with self.subTest(change=new), self.assertRaises(ValueError):
                cpp.audit(*src)

    def test_gate_and_plane_drift(self):
        rows = self.records[0]["synthetic_a32"]["cpp_cases"]
        rows[5]["passes_entering_output_branch"].append({})
        with self.assertRaisesRegex(ValueError, "gate"):
            cpp.compare(*self.records, self.inputs)
        rows[5]["passes_entering_output_branch"].clear()
        p = rows[6]["passes_entering_output_branch"][0]
        p["b2y_first_slot"][1] += 8
        with self.assertRaisesRegex(ValueError, "readback"):
            cpp.compare(*self.records, self.inputs)
        p["b2y_first_slot"][1] -= 8
        p["planes"][0] -= 1
        with self.assertRaisesRegex(ValueError, "payload"):
            cpp.compare(*self.records, self.inputs)

    def test_cross_record_drift(self):
        self.records[1]["synthetic_a32"]["mask_routes"][0]["masked_planes"][1] += 4
        with self.assertRaisesRegex(ValueError, "backings"):
            cpp.compare(*self.records, self.inputs)
        self.records[2]["static"]["ranges"]["b2y_output_programming"]["end_exclusive"] -= 4
        with self.assertRaisesRegex(ValueError, "B2Y range"):
            cpp.static_checks(*self.records, self.sources[0])

    def test_public_static_mask(self):
        source = self.sources[0]
        site = source.index("0x550794:")
        end = source.index(",", site)
        modified = source[:end - 1] + "F" + source[end:]
        with self.assertRaisesRegex(ValueError, "static mask"):
            cpp.static_checks(*self.records, modified)


if __name__ == "__main__":
    unittest.main()
