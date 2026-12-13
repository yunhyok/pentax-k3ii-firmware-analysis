"""Independent checks on public K-3 II UI trials. SPDX-License-Identifier: GPL-2.0-only"""
from copy import deepcopy
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_ui_handoff as audit


def read(name):
    return json.loads((ROOT / "analysis" / f"{name}.json").read_bytes())


def values(r):
    return tuple(r[k] for k in ("target", "source", "kind", "action", "arg_byte", "arg0", "arg1"))


def payload(r):
    return pack("<BBBIBII", *values(r))


def compatible(a, b, out):
    # Exhaustively try both sources for each position. Do not count equalities.
    pairs = list(zip(a, b, strict=True))
    return sum(all(pair[bit] == v for pair, bit, v in zip(pairs, bits, out, strict=True))
               for bits in product((0, 1), repeat=len(a)))


class UIHandoff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.analyze()
        cls.ui, cls.color = read("ui-dispatch"), read("color-ui")
        cls.d = cls.ui["replay"]["dispatch"]
        cls.rows = cls.d["nonzero_typed_copy_controls"]
        cls.script = (ROOT / "verify_ui_dispatch.py").read_text(encoding="utf-8")
        cls.color_script = (ROOT / "verify_color_ui.py").read_text(encoding="utf-8")
        cls.model = cls.report["conditional_two_source_model"]

    def test_snapshot_and_missing_cell(self):
        self.assertEqual(self.report, read("ui-handoff"))
        table = self.report["direct_occupied_grid_null_means_untested"]
        self.assertEqual([(r["kind"], r["action"]) for r in table if r["changed"] is None],
                         [(2, "0x1d")])
        self.assertEqual([(r["kind"], r["action"]) for r in table if r["changed"]],
                         [(1, "0xb"), (1, "0x2e")])
        self.assertEqual(self.report["separate_copy_trials"]["occupied_writer"],
                         {"kind": 1, "action": "0xb"})

    def test_records_and_all_three_masks(self):
        parent = self.d["task_copy_reset"]["active"]
        self.assertEqual(values(parent), (180, 66, 1, 29, 0, 0, 0))
        a = (180, 66, 1, 11, 51, 0x11223344, 0x55667788)
        b = (119, 66, 2, 11, 51, 0x99AABBCC, 0x55667788)
        empty = (0, 0, 23, 0, 0, 0, 0)
        for row in self.rows:
            expected = (empty, b, a, empty) if row["wake"] == 2**31 else (a, empty, empty, b)
            self.assertEqual(tuple(values(row[k]) for k in ("active", "secondary", "pending",
                                                           "high_pending")), expected)
            self.assertNotIn(values(parent), expected)

    def test_exhaustive_copy_origins(self):
        # Read the two preserved inputs from opposite trials instead of reconstructing
        # them from harness dictionaries. Each count refers to one populated output.
        a = self.rows[1]["pending"]
        b = self.rows[0]["high_pending"]
        observed = self.model["per_mask_observed_values"]
        for r in self.rows:
            out = r["active"] if r["active"]["target"] else r["secondary"]
            self.assertEqual(compatible(values(a), values(b), values(out)), 16)
            self.assertEqual(compatible(payload(a), payload(b), payload(out)), 1024)
        self.assertEqual((observed["compatible_field_choices"], observed["compatible_byte_choices"]),
                         (16, 1024))
        self.assertEqual(observed["equal_byte_offsets"],
                         [hex(i) for i in (5, 8, 9, 10, 11, 12, 20, 21, 22, 23)])

    def test_witnesses_and_minimum_edits(self):
        a, b = self.rows[1]["pending"], self.rows[0]["high_pending"]
        edits = self.model["unexecuted_high_input_edits"]
        variants = [b | {f: int(v, 16) for f, v in edit["changes_vs_recorded"].items()} for edit in edits]
        for edit, high, count in zip(edits, variants, (8, 1), strict=True):
            self.assertEqual(compatible(values(a), values(high), values(a)), 1)
            self.assertEqual(compatible(payload(a), payload(high), payload(a)), count)
            self.assertEqual(edit["compatible_byte_choices"], count)
        # The full edit differs everywhere that used to tie. Try every subset of
        # those edits, in both models. Any omitted tied coordinate remains ambiguous.
        for convert, key, size in ((values, "fields", 4), (payload, "bytes", 10)):
            source, old, new = (convert(r) for r in (a, b, variants[-1]))
            changes = [tuple({i, j}) for i, j in zip(old, new, strict=True)]
            successes = [sum(i != j for i, j in zip(old, v, strict=True))
                         for v in product(*changes) if all(i != j for i, j in zip(source, v, strict=True))]
            self.assertEqual(successes, [size])
            self.assertEqual(self.model["minimum_changes_to_second_input_for_full_separation"][key], size)

    def test_accepted_denied_and_alternate_boundaries(self):
        p = self.report["parent_and_separate_transition_controls"]
        self.assertEqual(p["accepted"]["start"], "0x30aa38")
        self.assertEqual(p["accepted"]["stop_before"], "0x712828")
        self.assertEqual(p["denied"]["start"], p["alternate_trial"]["stop_before"])
        self.assertEqual(p["denied"]["cleared_offsets"], ["0x56", "0x58"])
        self.assertFalse(p["alternate_trial"]["other_fields_rechecked"])
        self.assertEqual(p["shared_observed_calls"], ["0x3099a0", "0x2f8a84", "0x2f915c"])
        for key, field, value in (("allocation_boundary", "registry_ids", [180, 66]),
                                  ("wake_0x10_rejection", "app_0x58", 1),
                                  ("alternate_priority", "selected_record_offset", 0x68)):
            d = deepcopy(self.d)
            d[key][field] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit.transitions(d)

    def test_changed_harness_boundaries_fail(self):
        for before, after in (
            ("write(stack + 0xC, wakes[-1])", "write(stack + 0xC, 0x800)"),
            ("0x30AA38, 0x712828", "0x3099A0, 0x712828"),
            ("0x3099A0, 0x309CAC, r0=app, r1=active", "0x3099A0, 0x309CAC, r0=app, r1=alternate"),
            ("write(app + 0x58, 1, 1)", "write(app + 0x58, 0, 1)"),
            ("write(alternate + 4, 0x55, 1)", "write(alternate + 4, 0xB4, 1)"),
            ("0x30AA38, 0x3099A0", "0x30AA38, 0x309CAC"),
            ("r2=1, r3=0xB)", "r2=1, r3=0x2E)"),
            ("0x2F8A84, BASE + 0x2F915C", "0x2F8A84, BASE + 0x2F915D"),
            ("write(high + off, high_fields[key], width)", "write(high + off, 0, width)"),
        ):
            self.assertIn(before, self.script)
            with self.subTest(before=before), self.assertRaises(ValueError):
                audit.check_harness(self.script.replace(before, after), self.d)

    def test_output_mutations_fail(self):
        for key in ("active", "secondary", "pending", "high_pending"):
            d = deepcopy(self.d)
            d["nonzero_typed_copy_controls"][2][key]["arg1"] ^= 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit.copy_controls(d, d["task_copy_reset"]["active"], audit.check_harness(self.script, d))

    def test_shared_factory_is_a_separate_fixture(self):
        result = self.report["comparison_to_separate_color_trial"]
        self.assertEqual(int(result["slot_offset"], 16), 4 * 180)
        self.assertEqual(int(result["pending_byte_offset"], 16) + 1, 232)
        self.assertFalse(result["single_run_through_allocator_and_constructor"])
        altered = deepcopy(self.color)
        altered["range_hashes"][result["shared_range"]] = "0" * 64
        with self.assertRaises(ValueError):
            audit.color_comparison(self.ui, altered, self.color_script)
        with self.assertRaises(ValueError):
            audit.color_comparison(self.ui, self.color, self.color_script.replace(
                "0x6D8F3C, end=0x6DA178", "0x6D9E84, end=0x6DA178"))
