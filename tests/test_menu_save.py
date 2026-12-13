"""Independent checks of public menu and save comparisons. SPDX-License-Identifier: GPL-2.0-only"""

from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_menu_save as model


def read(name):
    return json.loads((ROOT / "analysis" / f"{name}.json").read_bytes())


class MenuSave(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = model.analyze()
        cls.c, cls.r, cls.s, cls.d, cls.p, cls.m = [read(name) for name in model.NAMES]
        cls.color = cls.c["original_a32"]["lifecycle_cases"]
        cls.raw = cls.r["original_a32"]["event_cases"]
        cls.saves = cls.s["original_a32"]["connected_save_cases"]

    def test_snapshot_and_save_fixture(self):
        self.assertEqual(self.result, read("menu-save"))
        self.assertEqual(self.result["save_fixture_from_verifier"],
                         {"active_index": 0, "bank": 0, "setter": "0x700e84"})

    def test_mutated_save_fixture_rejected(self):
        source = (ROOT / "verify_settings_storage.py").read_text(encoding="utf-8")
        for old, new in [
            ("cfg + 0x23C8, 0", "cfg + 0x23C8, 1"),
            ("cfg + 0x23C8, 0", "cfg + 0x23C7, 0"),
            ("cfg, key, value, 0xFF", "cfg, key, initial, 0xFF"),
            ("cfg + 0x14, key, value, 0", "cfg + 0x14, key, value, 1"),
            ("MIRROR, key, value, 0", "MIRROR, key, value, 2"),
            ("MIRROR, key, value, 0", "MIRROR, value, key, 0"),
        ]:
            self.assertIn(old, source)
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                model.check_fixture(source.replace(old, new))

    def test_projection_counts_by_histograms(self):
        # Count frequencies separately and multiply, without pairing records.
        save = Counter((s["key"], s["initial"], s["value"]) for s in self.saves)
        request = Counter((s["key"], s["initial"], s["value"])
                          for s in self.saves if s["sector_requests"])
        result = self.result["projections"]
        self.assertEqual([result[k] for k in ("cross_product", "key", "key_initial")], [220, 92, 49])
        for field, expected in zip(("choice", "pending", "ram"), ((34, 32, 10), (34, 31, 9), (27, 22, 0))):
            ui, no_store = Counter(), Counter()
            for c in self.color:
                value = {"choice": c["chosen"], "pending": c["pending_after_action"],
                         "ram": c["pending_after_reopen"]}[field]
                key = (348, c["initial"], value)
                ui[key] += 1
                no_store[key] += int(not c["mirror_byte_writes"])
            for r in self.raw:
                value = {"choice": r["selected_widget"] - 0x01500043,
                         "pending": r["pending_after"], "ram": r["stored_value"]}[field]
                key = (151, r["initial"], value)
                ui[key] += 1
                no_store[key] += int(not r["profile_committed"])
            counts = tuple(sum(n * b[key] for key, n in a.items())
                           for a, b in ((ui, save), (ui, request), (no_store, request)))
            self.assertEqual(counts, expected)
            actual = result["key_initial_and"][field]
            self.assertEqual(counts, (actual["pairs"], actual["save_side_requested"],
                                      actual["requested_but_menu_did_not_write"]))

    def test_same_counts_different_pairs(self):
        p = self.result["projections"]
        self.assertEqual(p["choice_only_vs_pending"], [["R11", "raw_dng_a_to_b"]])
        self.assertEqual(p["pending_only_vs_choice"], [["C7", "same_color_adobergb"]])
        self.assertIsNone(self.color[6]["chosen"])
        self.assertEqual((self.raw[10]["apply_event"], self.raw[10]["pending_after"]), (15, 0))
        self.assertEqual(Counter(x for x, _ in p["pending_only_vs_ram"]), {"C3": 7, "C4": 1, "R12": 1})
        self.assertEqual(p["ram_only_vs_pending"], [["C3", "same_color_srgb"], ["C4", "same_color_adobergb"]])
        correct, wrong = self.raw[2], self.raw[11]
        self.assertEqual([(r["active_index"], r["initial"], r["selected_widget"],
                           r["apply_event"], r["pending_after"]) for r in (correct, wrong)],
                         [(1, 0, 0x01500044, 6, 1)] * 2)
        self.assertNotEqual(correct["apply_item"], wrong["apply_item"])
        self.assertEqual((correct["stored_value"], wrong["stored_value"]), (1, 0))

    def test_cancel_and_reopen_are_distinct_observations(self):
        c, r = self.color[3], self.raw[9]
        for x in (c, r):
            self.assertEqual((x["active_index"], x["storage_bank"], x["initial"]), (2, 2, 1))
        self.assertEqual((c["chosen"], c["action"], c["pending_after_action"],
                          c["pending_after_reopen"], c["saved"]), (0, 3, 0, 1, 1))
        self.assertEqual((r["selected_widget"], r["apply_event"], r["pending_after"],
                          r["stored_value"]), (0x01500043, 3, 1, 1))

    def test_bank_zero_and_index_zero_differ(self):
        p = self.result["projections"]
        self.assertEqual(p["ram_and_bank"], 17)
        subset = p["ram_bank_and_both_stores"]
        self.assertEqual((subset["pairs"], subset["menu_rows"], subset["save_rows"],
                          subset["save_side_requested"]), (16, 10, 10, 14))
        self.assertEqual(p["also_same_active_index"], [["C5", "same_color_srgb"]])
        mapping = subset["by_menu_row"]
        self.assertEqual(mapping["C1"], [r["name"] for r in self.saves
                                        if r["key"] == 348 and r["initial"] == 0 and r["value"] == 1])
        self.assertEqual(len(mapping["C1"]), 7)
        self.assertEqual([mapping[f"R{i}"] for i in range(1, 8)], [["raw_dng_a_to_b"]] * 7)
        self.assertEqual([self.color[0]["active_index"]] + [r["active_index"] for r in self.raw[:7]], [1] * 8)

    def test_digest_does_not_determine_destination_or_return(self):
        a, b = self.saves[2:4]
        self.assertEqual({k for k in a if a[k] != b[k]},
                         {"name", "source", "selected", "main_selected", "sector_requests"})
        x, y = a["sector_requests"][0], b["sector_requests"][0]
        self.assertEqual({k for k in x if x[k] != y[k]}, {"destination"})
        self.assertEqual((x["destination"], y["destination"]), (0x022C0000, 0x021A0000))
        self.assertEqual([s["returned"] for s in self.saves if s["sector_requests"] == [x]], [0, 1, 2, 3])
        mixed = self.saves[-1]
        self.assertNotEqual(mixed["selected"], mixed["main_selected"])
        self.assertEqual(mixed["sector_requests"][0]["destination"], x["destination"])
        for i, key, value in [(2, "destination", y["destination"]), (3, "staged_sha256", "0" * 64),
                              (6, "metadata_counter", 7)]:
            bad = deepcopy(self.s)
            bad["original_a32"]["connected_save_cases"][i]["sector_requests"][0][key] = value
            with self.subTest(i=i), self.assertRaises(ValueError):
                model.check_saves(bad)

    def test_live_span_and_inverse_bank_maps(self):
        layout = self.result["conditional_layout"]
        self.assertEqual(layout["profile_live_range_half_open"][1], layout["active_index_offset"])
        table = layout["mirror_offsets_by_active_index"]
        pairs = list(zip(table["0x15c"], table["0x97"], strict=True))
        self.assertEqual([i for i, x in enumerate(pairs) if x == ("0x6e4", "0x61f")], [0, 1])
        self.assertEqual(len(set(pairs)), 7)
        self.assertEqual(len(set(table["0x98"])), 8)
        self.assertEqual(layout["distinct_pixel_shift_alone"], 8)
        self.assertEqual(len(set(zip(*table.values()))), 8)
        for key, offsets in table.items():
            for i, offset in enumerate(offsets):
                bank, position = divmod(int(offset, 16) - 0x588, 0x418)
                self.assertEqual(position, int(key, 16))
                self.assertEqual(bank, 0 if i == 1 and key != "0x98" else i)
                self.assertLess(int(offset, 16), self.s["regions"][0]["bytes"])

    def test_inconsistent_menu_evidence_rejected(self):
        for case, field, value in [(3, "pending_after_action", 1), (3, "pending_after_reopen", 0),
                                   (6, "live_byte_writes", 0), (0, "storage_bank", 1)]:
            bad = deepcopy(self.c)
            bad["original_a32"]["lifecycle_cases"][case][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                model.menu_rows(bad, self.r)
        bad = deepcopy(self.r)
        bad["original_a32"]["event_cases"][11]["apply_item"] = self.r["screen"]["item_id"]
        with self.assertRaises(ValueError):
            model.menu_rows(self.c, bad)
        bad = deepcopy(self.d)
        bad["replay"]["dispatch"]["parent_notification_cases"][0]["pending"]["target"] = 0xB4
        with self.assertRaises(ValueError):
            model.separate_controls(self.c, self.r, bad, self.p, self.m)
        bad = deepcopy(self.p)
        bad["profile_setting"]["banks_by_active_index"][1] = 0
        with self.assertRaises(ValueError):
            model.location_model(self.c, self.r, bad, self.s)


if __name__ == "__main__":
    unittest.main()
