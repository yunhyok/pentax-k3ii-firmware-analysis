"""Independent K-3 II CC0 checks. SPDX-License-Identifier: GPL-2.0-only"""

from itertools import combinations, product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_mode9 as m
from verify_isp_numeric import compose, prepare_cc0


def record(name):
    return json.loads((m.DATA / (name + ".json")).read_text(encoding="utf-8"))


class Mode9(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = m.Engine.load()
        cls.bank, cls.desc = m.products(cls.engine)
        cls.result = m.analyze()

    def test_record(self):
        self.assertEqual(self.result, record("cross-mode9"))
        self.assertEqual(self.result["synthetic_isp_cases"], {"matched": 10, "with_interior_row": 7})
        limits = self.result["factor_ranges"]
        self.assertEqual(limits["all_unique"], [9, 394])
        self.assertEqual(limits["shared_unique"], [6, 522])
        self.assertEqual(limits["shared_table_only"], [5, 522])

    def test_public_isp_model_at_boundaries_and_wrapped_factors(self):
        # Selecting multiplier 256 makes the gain input equal to the requested factor.
        t = self.engine.tables
        matrices = t["matrices"]
        for entry in self.engine.modes.values():
            if entry["number"] > 9:
                continue
            for i, adobe in product(range(9), (False, True)):
                key = (entry["descriptor_index"], i, adobe)
                sat = t["saturation_matrix_sets"][entry["saturation_matrices"]][i]
                first = compose(matrices[sat], matrices[entry["mode_matrix"]])
                if adobe:
                    first = compose(t["color_space_matrix"], first)
                common = matrices[entry["common_matrix"]]
                for f in (4, 5, 6, 8, 9, 64, 91, 128, 181, 256, 394, 395, 522, 523, 32772, 33162, 65535):
                    self.assertEqual(m.cc0(self.bank[key], f), prepare_cc0(first, common, f, 4))

    def test_low_factor_collisions(self):
        for f, mode, i, other, j in ((4, 0, 2, 6, 1), (5, 0, 0, 0, 1), (8, 7, 0, 7, 1)):
            a, b = (self.desc[mode], i, True), (self.desc[other], j, True)
            left = m.cc0(self.bank[a], f)
            self.assertEqual(left, m.cc0(self.bank[b], f))
            self.assertCountEqual(m.identify(self.bank, left), [(f, a), (f, b)])

    def test_shared_descriptor_and_clipped_rows(self):
        for sat in range(-4, 5):
            for adobe in (False, True):
                self.assertEqual(self.engine.cc0("natural", sat, adobe),
                                 self.engine.cc0("cross-processing", sat, adobe))
            self.assertEqual(self.engine.yc("natural", sat), self.engine.yc("cross-processing", sat))
        for mode, limit in ((8, 395), (0, 523)):
            key = (self.desc[mode], 8, False)
            raw = self.bank[key]
            self.assertIsNone(m.identify(self.bank, m.cc0(raw, limit)))
            for f in (9, 128, 256, limit - 1):
                matrix = m.cc0(raw, f)
                self.assertEqual(m.factors(matrix), (f, f + 32768))
                self.assertEqual(m.identify(self.bank, matrix), [(f, key)])

    def test_invalid_or_inconsistent_rows(self):
        with self.assertRaisesRegex(ValueError, "12-bit"):
            m.factors([2048] * 9)
        self.assertEqual(m.factors([1] * 9), ())
        self.assertEqual(m.factors([0] * 8 + [2]), ())
        self.assertEqual(m.factors([-2] * 9), (32765, 65533))
        self.assertEqual(m.identify(self.bank, [0] * 8 + [1]), [])

    def test_selection_controls(self):
        selection = record("cross-selection")
        visits = selection["mode_counts"]
        self.assertEqual(sum(visits[str(i)] for i in range(1, 9)), 211)
        rows = {i: row for i in range(256) if (row := m.choose(i)[1])}
        self.assertEqual(len(rows), 155)
        self.assertEqual(sum(r[0] == 9 for r in rows.values()), 13)
        # A fixed record accounts for the remaining 16 visits to mode 0.
        self.assertEqual(sum(r[0] == 0 for r in rows.values()), 16)
        self.assertEqual(self.result["selection"]["different_table_settings"], 160 - (16 + 1 + 13))
        matches = [(a, b) for a, b in combinations(rows, 2) if 9 in (rows[a][0], rows[b][0])
                   and rows[a][0] != rows[b][0] and rows[a][1:6] == rows[b][1:6]]
        self.assertEqual(matches, [(23, 153)])
        self.assertEqual([rows[i][0] for i in (23, 153, 72, 171)], [9, 4, 9, 8])
        hashes = selection["rgby_sha256_by_counter"]
        self.assertNotEqual(hashes[23], hashes[153])
        self.assertEqual(hashes[72], hashes[171])
