"""Public JPEG layout controls. SPDX-License-Identifier: GPL-2.0-only"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_jpeg_layout as jpeg


class LayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = [(ROOT / f).read_text(encoding="utf-8") for f in jpeg.FILES[2:]]
        cls.inputs = jpeg.audit(*cls.sources)

    def setUp(self):
        self.alt, self.store = [json.loads((ROOT / f).read_bytes()) for f in jpeg.FILES[:2]]
        self.observed, self.middle = jpeg.records(self.alt, self.store, self.inputs)

    def test_snapshot(self):
        expected = (ROOT / "analysis/jpeg-layout.json").read_bytes()
        self.assertEqual((json.dumps(jpeg.analyze(), indent=2) + "\n").encode(), expected)

    def test_controls(self):
        self.assertEqual(self.observed, ["0000", "0101", "1001", "1110"])
        self.assertFalse(jpeg.pairs(self.observed))
        self.assertEqual([r["request_addresses"] for r in self.middle],
                         [["0x11000010", "0x11002010"], ["0x11000010", "0x11000010"]])

    def test_minimum(self):
        design = jpeg.design(self.observed)
        self.assertEqual([r["most_groups"] for r in design["search"]], [0, 3, 5, 7, 8])
        self.assertEqual([r["complete_sets"] for r in design["search"]], [0, 0, 0, 0, 11])
        self.assertEqual(design["one_minimum_addition"], ["0001", "0010", "1100", "1101"])
        self.assertEqual(len(design["pairs"]), 8)
        for key, (a, b) in design["pairs"].items():
            axis, _, fixed = key.split()
            k, v = fixed.split("=")
            self.assertEqual([pos for pos, x, y in zip(jpeg.BITS, a, b) if x != y], [axis])
            self.assertEqual(a[jpeg.BITS.index(k)], v)
            self.assertEqual(k, "+0x6b" if axis == "+0x65" else "+0x65")

    def test_rounding_collision(self):
        for bits in ("1000", "1001", "1100", "1101"):
            other = bits[:2] + "1" + bits[-1]
            self.assertEqual(jpeg.layout(bits), jpeg.layout(other))
            for cap in range(1, 641):
                slots, regions = jpeg.layout(bits, (273, cap))
                expected = (slots[0] + cap + 31) & ~31
                self.assertEqual(regions[1], expected)
                self.assertEqual(expected - slots[0] == 304, 273 <= cap <= 304)

    def test_discriminating_capacity(self):
        edge = jpeg.capacity_model(self.observed)
        self.assertEqual((edge["distance_from_prefix"], edge["distance_from_slot"]), (320, 304))
        self.assertEqual(edge["span_to_distance_from_slot"], {"272": 272, "273": 304, "304": 304, "305": 336})
        a, b = [edge["unrun_predictions"][bits] for bits in ("1100", "1110")]
        self.assertEqual(a["slots"], b["slots"])
        self.assertEqual(a["slots"], ["0x12000030"] * 2)
        self.assertEqual([int(x, 16) - int(y, 16) for x, y in zip(a["regions"], b["regions"])],
                         [0, 32, 32])

    def test_input_splice(self):
        self.alt["synthetic_a32"]["jpeg_layouts"][2]["primary_span_flag"] = 1
        with self.assertRaisesRegex(ValueError, "input flags"):
            jpeg.records(self.alt, self.store, self.inputs)

    def test_address_drift(self):
        self.alt["synthetic_a32"]["jpeg_layouts"][3]["reserved_region_starts"][2] += 32
        with self.assertRaisesRegex(ValueError, "recorded layout"):
            jpeg.records(self.alt, self.store, self.inputs)
        self.store["jpeg_completion_bridge"]["connected_cases"][0]["requests"][1]["address"] -= 16
        with self.assertRaisesRegex(ValueError, "middle controls"):
            jpeg.records(json.loads((ROOT / jpeg.FILES[0]).read_bytes()), self.store, self.inputs)

    def test_probe_changes(self):
        for i, old, new in [
            (0, "0x40, add_offset", "0x40, reserved"),
            (0, "cap0 if pick_primary", "cap1 if pick_primary"),
            (0, "read(job + 0x1D8, 3)", "read(job + 0x1D8, 2)"),
            (1, "run(0x660808, end", "run(0x660778, end"),
            (1, "0x6B, int(split)", "0x6B, 1"),
        ]:
            changed = self.sources.copy()
            self.assertIn(old, changed[i])
            changed[i] = changed[i].replace(old, new)
            with self.subTest(change=new), self.assertRaisesRegex(ValueError, "probe sequence"):
                jpeg.audit(*changed)


if __name__ == "__main__":
    unittest.main()
