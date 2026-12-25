"""Firmware-free checks of the Cross Processing colour path record. SPDX-License-Identifier: GPL-2.0-only"""

from collections import Counter
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_cross_color_path as path
from check_cross_matrix_groups import cc0 as free_cc0, partition


def data(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


class CrossColorPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = data("cross-color-path.json")
        cls.selection = data("cross-selection.json")
        cls.engine = path.Engine.load()

    def test_record_follows_from_public_tables(self):
        record = self.record
        expected = path.summarize([p["record"] for p in record["presets"]], record["internal_records"])
        self.assertEqual({key: record[key] for key in expected}, expected)
        self.assertEqual(record["decoded_sha256"], path.SOURCE)
        self.assertEqual(record["call_order"], [hex(pc) for pc in path.ORDER])
        self.assertEqual(record["call_sites"], {hex(a): hex(b) for a, b in path.CALLS.items()})
        self.assertEqual(record["returned_at_once"], [hex(pc) for pc in path.SKIPPED])
        # control, three presets and 256 inputs, then 9 + 9 + 6 + 10 control runs; two colour spaces each
        self.assertEqual(record["parent_calls_checked"], 2 * (1 + 3 + 256 + 9 + 9 + 6 + len(path.GAINS)))
        self.assertEqual(record["controls"]["gain_steps"]["gains"],
                         [min(512, int(256 * 2 ** (step / 8) + 0.5)) for step in range(len(path.GAINS))])

    def test_presets_match_the_public_engine(self):
        published = {row["preset"]: row for row in data("cross-processing.json")["presets"]}
        names = self.engine.tables["toning"]["names"]
        muted = self.engine.modes["muted"]
        for preset, tone in zip(self.record["presets"], ("cyan", "red", "yellow"), strict=True):
            mode, saturation, toning, key, contrast, _, *rgb = preset["record"]
            old = published[preset["preset"]]
            self.assertEqual((mode, key - 4, contrast - 4, rgb),
                             (old["mode"], old["key"], old["contrast"], old["rgb_indices"]))
            self.assertEqual((mode, preset["descriptor"], names[toning]),
                             (muted["number"], muted["descriptor_index"], tone))
            for space in path.SPACES:
                seen = preset[space]
                self.assertEqual(seen["cc0"], self.engine.cc0("muted", saturation - 4, space == "adobergb"))
                self.assertEqual(seen["yc"], self.engine.yc("muted"))
                self.assertEqual(seen["ycof"], [16 * v for v in self.engine.chroma_offset("muted", toning, space)])

    def test_internal_records_agree_with_the_inferred_modes(self):
        rows = path.selected(self.record["internal_records"])
        groups, _ = partition(self.selection)
        for counter, mode in (pair for group in groups for pair in group):
            self.assertEqual(rows[counter][0], mode)
        self.assertEqual(dict(Counter(str(row[0]) for row in rows)), self.selection["mode_counts"])
        self.assertEqual(self.record["internal_records"]["0x2c"], self.record["presets"][1]["record"])

    def test_tables_follow_the_selected_mode(self):
        random = self.record["random"]
        descriptor = {entry["number"]: entry["descriptor_index"] for entry in self.engine.modes.values()}
        counts = Counter()
        for mode, n in self.selection["mode_counts"].items():
            counts[str(descriptor[int(mode)])] += n
        self.assertEqual(random["descriptor_counts"], dict(counts))
        self.assertEqual(random["not_initial_descriptor"],
                         data("cross-mode9.json")["selection"]["different_table_counters"])
        seen = random["examples"]
        self.assertEqual([seen[i]["descriptor"] for i in ("23", "153", "72", "171")], [0, 4, 0, 5])
        self.assertEqual(seen["23"]["indices"], seen["153"]["indices"])
        self.assertNotEqual(seen["23"]["srgb"]["cc0"], seen["153"]["srgb"]["cc0"])

    def test_reversal_film_uses_the_stored_indices(self):
        entry, tables = self.engine.modes["reversal-film"], self.engine.tables
        seen = {i: self.record["random"]["examples"][str(i)] for i in (56, 75, 84, 169, 117)}
        for case in seen.values():
            self.assertEqual((case["mode"], case["descriptor"]), (6, entry["descriptor_index"]))
            for space in path.SPACES:
                self.assertEqual(tuple(case[space]["cc0"]),
                                 free_cc0(tables, entry, case["indices"][0], space == "adobergb"))
                self.assertEqual(case[space]["ycof"], [0, 0])
        # The comparison planned in #cross-yc-groups: is each matrix the same in the two inputs?
        same = [(seen[a]["srgb"]["cc0"] == seen[b]["srgb"]["cc0"], seen[a]["srgb"]["yc"] == seen[b]["srgb"]["yc"])
                for a, b in ((56, 75), (56, 169), (75, 84))]
        self.assertEqual(same, [(False, False), (True, False), (False, True)])
        # The menu model keeps Reversal Film at the neutral index; input 56 stores saturation index 5.
        self.assertNotEqual(self.engine.cc0("reversal-film"), seen[56]["srgb"]["cc0"])

