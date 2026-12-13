"""RAW application and lookup controls. SPDX-License-Identifier: GPL-2.0-only"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_raw_apply as raw


class RawApplyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = (ROOT / "verify_ui_resources.py").read_text(encoding="utf-8")
        cls.record = json.loads((ROOT / "analysis/ui-resources.json").read_bytes())
        cls.report = raw.analyze()

    def test_snapshot(self):
        self.assertEqual(self.report, json.loads((ROOT / "analysis/raw-apply.json").read_bytes()))

    def test_observer_and_dispatch(self):
        for old, new in [('0x6FE52C, record_store', '0x6FE544, record_store'),
                         ('range(4)))', 'range(3)))'), ('stores.clear()', 'pass'),
                         ('screen, departed)', 'screen, chosen)'),
                         ('screen, apply_item, event)', 'screen, event, apply_item)'),
                         ('screen, ITEM)', 'screen, apply_item)'),
                         ('DNG if final else PEF', 'DNG if final_pending else PEF'),
                         ('check_bank(2, 2)', 'check_bank(2, 0)'),
                         ('[initial, initial]', '[initial, 0]'),
                         ('(cfg + 0x14, mirror)', '(mirror, cfg)')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                raw.audit(self.code.replace(old, new))

    def test_trials_are_bound_to_inputs(self):
        for key, bad in [('active_index', 0), ('storage_bank', 1), ('departed_widget', 0x01500044),
                         ('apply_item', 0x0150000A), ('apply_event', 3), ('profile_committed', True),
                         ('stored_value', 1), ('pending_after', 0)]:
            changed = deepcopy(self.record)
            changed["original_a32"]["event_cases"][-1][key] = bad
            with self.subTest(key=key), self.assertRaises(ValueError):
                raw.compare(changed)

    def test_only_item_control_and_missing_prefix(self):
        t = self.report["trials"]
        self.assertEqual(t["pairs_differing_only_in_apply_item"], [[3, 12]])
        self.assertEqual(t["without_matching_control"], [8])
        self.assertEqual(t["noncommitting_controls_by_commit"],
                         {**{str(i): [11, 12] for i in range(1, 8)}, "8": [], "9": [10]})
        self.assertEqual(t["no_setter_entry"], [10, 11, 12])

    def test_pending_counterexample_and_invalid_control(self):
        t = self.report["trials"]
        d = t["reverse_disagreements"]
        self.assertEqual(d["pending"], [12])
        self.assertEqual(d["initial"], d["departed"])
        self.assertEqual(d["initial"], list(range(1, 10)))
        self.assertEqual(d["selected"], [10, 11, 12])
        self.assertFalse(d["cached"] or d["live"] or d["mirror"])
        self.assertEqual(t["reverse_widget_by_value"],
                         {"0": "0x01500043", "1": "0x01500044", "2": "0x00000000"})
        self.assertEqual(t["low_bit_prediction_for_2"], "0x01500043")

    def test_conditional_phases(self):
        m = self.report["models"]
        self.assertEqual(m["pairs_from_cumulative_log_alone"], 6)
        branches = m["if_each_call_writes_its_byte_synchronously_once_and_exclusively"]
        self.assertEqual(branches, {str(n): [["depart"] * n + ["apply"] * (2-n)] for n in range(3)})

    def test_two_binary_probes(self):
        controls = self.report["models"]["binary_controls"]
        self.assertEqual(controls["max_distinct_sources_in_one_test"], 2)
        # Assign three distinct two-bit results to three fields, removing test order.
        self.assertEqual(controls["separating_unordered_pairs"], 4 * 3 * 2 // 2)
        self.assertEqual(len(set(zip(*controls["example"]))), 3)


if __name__ == "__main__":
    unittest.main()
