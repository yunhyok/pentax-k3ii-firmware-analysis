"""Public-record tests for the YC comparison. SPDX-License-Identifier: GPL-2.0-only"""

from itertools import combinations, product
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_yc_groups as yc


class CrossYC(unittest.TestCase):
    def test_rounding_and_clipping(self):
        left = [4096, 0, 0, 0, 8192, 0, 0, 0, 16384]
        right = [-3, -1, 1, -4100, 4096, 0, 16384, -16385, 2]
        self.assertEqual(yc.yc(left, right), (-1, 0, 1, -4096, 4095, 0, -4096, 4095, 4))

    def test_detect_modified_raw_offset(self):
        engine = yc.Engine.load()
        engine.tables["toning"]["raw_14bit"]["adobergb"][3][1] += 1
        with self.assertRaisesRegex(ValueError, "YCOF disagreement"):
            yc.candidates(engine, "adobergb")

    def test_candidates_and_neutral_overlap(self):
        engine = yc.Engine.load()
        for space in yc.SPACES:
            bank = yc.candidates(engine, space)
            self.assertEqual(bank[5] & bank[9], bank[6])
            self.assertEqual(bank[5], bank[7])
            self.assertEqual(len(bank[5] | bank[9]), 17)
            self.assertEqual(len({m for m, _ in bank[5]}), 1)
            self.assertEqual(len({m for m, _ in bank[9]}), 9)

    def test_record(self):
        data = yc.analyze()
        self.assertEqual(data, json.loads((yc.DATA / "cross-yc-groups.json").read_text()))
        classes = data["pairs_per_space"]
        self.assertEqual(sum(c["pairs"] for c in classes.values()), 53)
        self.assertEqual(sum(c["pairs"]*c["equal_per_pair"] for c in classes.values()), 261)
        self.assertEqual([classes[k]["pairs"] for k in
                          ("hue_hue", "hue_toning", "toning_toning", "locked")], [25, 7, 1, 20])

    def test_probe_with_actual_model_outputs(self):
        # Exercise the two independent controls in all 16 assignments.
        engine = yc.Engine.load()
        mode = "reversal-film"
        engine.modes[mode]["sliders"].update(hue="slider", saturation="slider")
        experiment = yc.analyze()["mode6_probe"]
        self.assertEqual(experiment["counters"], [56, 75, 84, 169])
        self.assertEqual(experiment["minimum_plans"], 1)
        self.assertEqual(experiment["separating_triples"], 16)
        self.assertEqual(experiment["triples_checked"], 1140)
        self.assertEqual(experiment["equal_pairs"], {
            "fixed": 20, "+0x08": 8, "+0x10": 2, "+0x14": 1, "two_distinct_fields": 0})
        values = {}
        for i in experiment["counters"]:
            _, row = yc.choose(i)
            values[i] = {"fixed": 4, "+0x08": row[5], "+0x10": row[1], "+0x14": row[2]}
        for sat, hue, adobe in product(values[56], values[56], (False, True)):
            outputs = {i: (engine.cc0(mode, v[sat]-4, adobe_rgb=adobe),
                           engine.yc(mode, v[hue]-4)) for i, v in values.items()}
            bits = "".join(str(int(outputs[i] == outputs[j]))
                           for i, j in experiment["comparisons"])
            fields = {sat, hue} - {"fixed"}
            label = "two_distinct_fields" if len(fields) == 2 else next(iter(fields), "fixed")
            self.assertEqual(bits, experiment["equal_bits"][label])

    def test_no_three_counters_can_separate_the_hypotheses(self):
        record = json.loads((yc.DATA / "cross-selection.json").read_text())
        rows = {i: yc.choose(i)[1] for i in range(256)}
        ids = [i for i, row in rows.items() if row and row[0] == 6]
        self.assertEqual(len(ids), 17)
        hashes = record["rgby_sha256_by_counter"]
        for triple in combinations(ids, 3):
            pairs = [(a,b) for a,b in combinations(triple, 2) if hashes[a] == hashes[b]]
            signatures = {tuple(all(rows[a][k] == rows[b][k] for k in fields) for a,b in pairs)
                          for fields in ((), (1,), (2,), (5,), (1, 2))}
            self.assertLess(len(signatures), 5)
