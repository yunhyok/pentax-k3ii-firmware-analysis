"""SPDX-License-Identifier: GPL-2.0-only"""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_processing as cp


class CrossProcessing(unittest.TestCase):
    def test_interpolate_signed_and_clamp(self):
        t = [4, 1, 4] + [29] * 253
        self.assertEqual([cp.lookup(t, x) for x in (0, 1, 32, 64, 96, 16320, 16384)],
                         [4, 4, 3, 1, 2, 29, 29])

    def test_channels_and_luma(self):
        tables = [[v] * 256 for v in (9363, 11575, 10727)]
        self.assertEqual(cp.split_gamma([8894], tables), [[9363], [11575], [10727], [10813]])

    def test_preset_record_and_common_curves(self):
        data = json.loads((ROOT / "analysis/cross-processing.json").read_text(encoding="utf-8"))
        model = cp.Engine.load()
        self.assertEqual([p["preset"] for p in data["presets"]], [1, 2, 3])
        for row in data["presets"]:
            gamma = model.gamma("muted", key=row["key"], contrast=row["contrast"])
            self.assertEqual(row["common_at_32"], gamma[32])
            self.assertEqual(tuple(row["rgb_indices"]), cp.PRESETS[row["preset"]][1])
        self.assertEqual(data["expanded_values_checked"], 6 * 4 * 1280)
        self.assertEqual(data["k3iii"]["identical_bytes"], 1536)

