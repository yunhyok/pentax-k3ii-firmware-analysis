"""Tests of public menu log projections. SPDX-License-Identifier: GPL-2.0-only"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import check_ui_requests as audit


class RequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit.analyze()
        cls.code = (ROOT / "verify_color_ui.py").read_text(encoding="utf-8")

    def test_counts_and_snapshot(self):
        self.assertEqual(self.report, json.loads((ROOT / "analysis/ui-requests.json").read_bytes()))
        c = self.report["color"]
        self.assertEqual((c["request_count_checked"], c["no_request_count_check"]), (14, 1))
        self.assertEqual((c["depart_selected"], c["depart_selected_different_from_initial"]), (7, 5))

    def test_windows_and_arguments(self):
        for old, new in [('reg("r3")', 'reg("r2")'), ('reg("r2")', 'reg("r3")'),
                         ('[[1, selected], [0, 0]]', '[[0, 0], [1, selected]]'),
                         ('root_requests.clear()', 'pass'), ('memory_writes, []', 'memory_writes, [1]'),
                         ('run(0x6D5F38, screen, action, 0)', 'notifications.clear()'),
                         ('0x6D5EDC, screen, selected', '0x6D5EDC, screen, CHOICES[initial]')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                audit.audit_color(self.code.replace(old, new))

    def test_boundaries(self):
        # k fixed cuts form k+1 bins. Two requests can share a bin or occupy two different bins.
        result = audit.phase_model()
        self.assertEqual(result["distinct_pairs_by_fixed_intermediate_count_checks"],
                         [n + n * (n - 1) // 2 for n in range(1, 6)])
        self.assertEqual(result["ordered_pairs_allowing_same_phase"], 15)

    def test_orders(self):
        orders = self.report["color"]["orders_permitted_by_log_comparisons"]
        self.assertEqual(set(orders), {"ABLM", "AB", "LM"})
        for chain, alternatives in orders.items():
            self.assertEqual({order.replace("N", "") for order in alternatives}, {chain})
            self.assertEqual({order.index("N") for order in alternatives}, set(range(len(chain) + 1)))
        self.assertIn("ANBLM", orders["ABLM"])
        self.assertIn("ABLNM", orders["ABLM"])

    def test_conditional_prefixes(self):
        rows = json.loads((ROOT / "analysis/color-ui.json").read_bytes())["original_a32"]["lifecycle_cases"]
        prefix = audit.common_inputs(rows)
        self.assertEqual(prefix["no_notice_before_action_if_assumed"], [
            ["sRGB to AdobeRGB", "cancel AdobeRGB"], ["AdobeRGB to sRGB", "cancel sRGB"]])
        self.assertEqual(len(prefix["no_request_before_choice_if_assumed"]), 2)
        rows[0]["active_index"] = 7
        self.assertEqual(len(audit.common_inputs(rows)["no_notice_before_action_if_assumed"]), 1)

    def test_observing_the_values(self):
        c = self.report["color"]
        self.assertEqual(len(c["distinguishable_by_value_pair"]), 3)
        self.assertEqual(len(c["indistinguishable_by_value_pair"]), 3)
        for old in (0, 1):
            self.assertEqual(audit.notice_model(old, old), [(old, old)] * 3)
            new = 1 - old
            self.assertEqual(audit.notice_model(old, new), [(old, old), (new, old), (new, new)])

    def test_raw_departure_is_opposite(self):
        code = (ROOT / "verify_ui_resources.py").read_text(encoding="utf-8")
        data = json.loads((ROOT / "analysis/ui-resources.json").read_bytes())
        self.assertEqual(self.report["raw"]["depart_initial"], 12)
        changed = deepcopy(data)
        row = changed["original_a32"]["event_cases"][0]
        row["departed_widget"] = row["selected_widget"]
        with self.assertRaises(ValueError):
            audit.raw_trials(code, changed)
        with self.assertRaises(ValueError):
            audit.raw_trials(code.replace("run(0x6D5EDC, screen, departed)", "pass"), data)


if __name__ == "__main__":
    unittest.main()
