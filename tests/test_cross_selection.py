"""SPDX-License-Identifier: GPL-2.0-only"""

from collections import Counter
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_selection as selection


class CrossSelection(unittest.TestCase):
    def test_reference_cases(self):
        self.assertEqual(selection.choose(0), (0x2C, None))
        self.assertEqual(selection.choose(1), (0x6C, None))
        self.assertEqual(selection.choose(3), (0x0C, (1, 3, 8, 8, 8, 2, 0, 1, 2)))
        self.assertEqual(selection.choose(4), (0x0C, (6, 5, 3, 5, 2, 4, 1, 2, 0)))

    def test_counter_domain(self):
        rows = [selection.choose(i) for i in range(256)]
        self.assertEqual(rows, [selection.choose(i | 0xA5B6C700) for i in range(256)])
        data = json.loads((ROOT / "analysis/cross-selection.json").read_text(encoding="utf-8"))
        self.assertEqual(Counter(hex(off) for off, _ in rows), data["record_counts"])
        generated = [row for _, row in rows if row is not None]
        self.assertEqual(len(generated), 155)
        self.assertEqual(len(set(generated)), 155)
        self.assertEqual(Counter("".join(map(str, row[6:])) for row in generated),
                         data["generated_rgb_orders"])
        self.assertEqual(data["dispatch_by_input_0_to_8"], [None, *range(8)])
        self.assertEqual(data["distinct_settings"], 160)
        hashes = data["rgby_sha256_by_counter"]
        self.assertEqual(len(hashes), 256)
        self.assertEqual(len(set(hashes)), data["distinct_rgby"])
        self.assertEqual(data["distinct_rgby"], 123)
        self.assertTrue(all(len(bytes.fromhex(h)) == 32 for h in hashes))
        for off in (0x2C, 0x4C, 0x6C, 0x8C, 0xAC):
            self.assertEqual(len({h for h, (addr, _) in zip(hashes, rows) if addr == off}), 1)
        self.assertEqual(sum(data["mode_counts"].values()), 256)
        self.assertEqual(data["upper_byte_controls"], 256)
        self.assertEqual(data["context_round_trips"], 256 * 4)
        self.assertEqual(data["rgby_values_checked"], 256 * 4 * 256)
        self.assertEqual(data["rgby_sha256"],
                         "fbdf1f2a4fd4668c17fb76286fb679bb9f29c2408e0ca58e83e74c44faf9396d")
