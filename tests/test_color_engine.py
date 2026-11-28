"""Unit tests for the firmware-free PENTAX K-3 II colour engine and DCP builder.

SPDX-License-Identifier: GPL-2.0-only
Uses unittest.TestCase assertions so checks remain active under python -O.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import check_color_engine       # noqa: E402
import k3ii_color_engine        # noqa: E402

HAS_NUMPY = importlib.util.find_spec("numpy") is not None


class TestK3IIColorEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tables_path = ROOT / "analysis" / "k3ii-color-tables.json"
        cls.checks_path = ROOT / "analysis" / "k3ii-color-engine-checks.json"
        cls.engine = k3ii_color_engine.Engine.load(cls.tables_path)

    def test_tables_match_published_check_hashes(self) -> None:
        published = json.loads(self.checks_path.read_text(encoding="utf-8"))
        computed = check_color_engine.survey(decoded=None, full=False)
        self.assertEqual(computed["modes"], published["modes"])
        self.assertEqual(computed["all_tone_settings_natural"], published["all_tone_settings_natural"])

    def test_cc0_row_sums_and_monochrome_filters(self) -> None:
        for mode in self.engine.modes:
            for adobe in (False, True):
                for sat in (-4, 0, 4):
                    mat = self.engine.cc0(mode, saturation=sat, adobe_rgb=adobe)
                    self.assertEqual(len(mat), 9)
                    for row in range(3):
                        self.assertEqual(sum(mat[3 * row:3 * row + 3]), 256)
        mono = self.engine.cc0("monochrome", saturation=4)
        self.assertEqual(mono, [87, 182, -13, 87, 182, -13, 87, 182, -13])

    def test_yc_toning_and_gamma_invariants(self) -> None:
        yc = self.engine.yc("natural")
        self.assertEqual(yc, [1224, 2403, 469, -691, -1357, 2048, 2048, -1715, -333])
        self.assertEqual(self.engine.chroma_offset("natural", 3), (0, 0))
        self.assertEqual(self.engine.chroma_offset("bleach-bypass", 1, "srgb"), (-8, -16))
        self.assertEqual(
            self.engine.gamma("reversal-film", key=4, contrast=-4, highlight=4, shadow=-4),
            self.engine.gamma("reversal-film"),
        )
        nat = self.engine.gamma("natural")
        self.assertEqual(len(nat), 256)
        self.assertEqual(nat[0], 0)
        self.assertEqual(nat[-1], 16384)
        self.assertTrue(all(a <= b for a, b in zip(nat, nat[1:])))
        self.assertEqual(len(self.engine.expand_gamma(nat)), 1280)

    @unittest.skipUnless(HAS_NUMPY, "numpy optional for DCP look-table self-test")
    def test_dcp_self_test(self) -> None:
        import make_k3ii_profile  # noqa: E402

        result = make_k3ii_profile._self_test()
        self.assertEqual(result["status"], "passed")
        self.assertGreater(result["self_test"]["dcp_bytes"], 100)


if __name__ == "__main__":
    unittest.main()
